#!/usr/bin/env python3
"""Unit tests for scripts/swarm_bridge.py (self-registration, @mention wake, dynamic member definition, security)."""

import concurrent.futures
import json
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))

import swarm_bridge as sb  # noqa: E402


class FakeClient:
    def __init__(self):
        self.rooms = {}
        self.registered = []
        self.posted = []

    def status(self, swarm_id: str):
        if swarm_id not in self.rooms:
            raise RuntimeError("HTTP 400: swarm not found")
        return {"swarm_id": swarm_id, "recent_posts": [{"post_id": 5}]}

    def init_room(self, swarm_id: str, title: str, repo_dir: str = "."):
        self.rooms[swarm_id] = {"title": title, "repo_dir": repo_dir}
        return {"ok": True}

    def register_member(self, swarm_id: str, spec: sb.AgentSpec):
        self.registered.append((swarm_id, spec.handle, spec.role, spec.owned_files))
        return {"ok": True}

    def post(self, swarm_id: str, sender: str, to: list[str], tag: str, message: str):
        self.posted.append({"swarm_id": swarm_id, "sender": sender, "to": to, "tag": tag, "message": message})
        return {"ok": True}


class TestSwarmBridge(unittest.TestCase):
    def test_parse_define_and_register_announcement(self):
        spec = sb.parse_define_command(
            '/define @agy-docs role=worker agent=writer owned=docs/,README.md ac="Keep docs synced"'
        )
        self.assertIsNotNone(spec)
        self.assertEqual(spec.handle, "@agy-docs")
        self.assertEqual(spec.agy_agent, "writer")
        self.assertEqual(spec.owned_files, ["docs/", "README.md"])
        self.assertEqual(spec.acceptance, "Keep docs synced")
        self.assertFalse(spec.cold_start)
        self.assertEqual(spec.extra_args, [])

        ann = sb.parse_register_announcement(
            "Registered `@agy-qa` as **verifier** (owned: `-`). AC: cold_start=true agent=reviewer"
        )
        self.assertIsNotNone(ann)
        self.assertEqual(ann.handle, "@agy-qa")
        self.assertEqual(ann.role, "verifier")
        self.assertEqual(ann.agy_agent, "reviewer")
        self.assertTrue(ann.cold_start)

    def test_security_boundaries_repo_traversal_and_flag_injection(self):
        with tempfile.TemporaryDirectory() as td:
            ws = Path(td)
            with self.assertRaises(ValueError):
                sb.validate_repo_dir(ws, "../../etc")
            with self.assertRaises(ValueError):
                sb.validate_repo_dir(ws, "/etc")
            with self.assertRaises(ValueError):
                sb.validate_agy_agent("--dangerously-skip-permissions")
            with self.assertRaises(ValueError):
                sb.parse_define_command("/define @evil agent=--flag")

            client = FakeClient()
            bridge = sb.SwarmBridge(
                client=client,
                swarm_id="sec-room",
                title="Sec",
                workspace_root=ws,
                agents={"@verifier": sb.AgentSpec(handle="@verifier", role="verifier", cold_start=True)},
                state_file=ws / "s.json",
                runner=lambda s, p, c: (True, "ok", None),
            )
            with concurrent.futures.ThreadPoolExecutor(max_workers=1) as pool:
                # Untrusted worker cannot run /define
                bridge.handle_post(
                    {"post_id": 1, "from": "@worker-a", "to": ["@all"], "tag": "update", "message": "/define @rogue"},
                    pool,
                )
                self.assertNotIn("@rogue", bridge.agents)

                # Trusted owner cannot overwrite @verifier or escape workspace
                bridge.handle_post(
                    {"post_id": 2, "from": "@owner", "to": ["@all"], "tag": "update", "message": "/define @verifier role=worker"},
                    pool,
                )
                self.assertEqual(bridge.agents["@verifier"].role, "verifier")
                self.assertEqual(client.posted[-1]["tag"], "blocked")

                bridge.handle_post(
                    {"post_id": 3, "from": "@owner", "to": ["@all"], "tag": "update", "message": "/define @escape repo=../../"},
                    pool,
                )
                self.assertNotIn("@escape", bridge.agents)
                self.assertEqual(client.posted[-1]["tag"], "blocked")

    def test_build_agy_command_and_json_parse(self):
        worker = sb.AgentSpec(handle="@agy-rust", role="worker", agy_agent="coder", cold_start=False)
        cmd = sb.build_agy_command("agy", worker, "fix bug", conversation_id="conv-123")
        self.assertEqual(
            cmd,
            ["agy", "--agent", "coder", "--conversation", "conv-123", "-p", "fix bug", "--output-format", "json"],
        )

        verifier = sb.AgentSpec(handle="@verifier", role="verifier", agy_agent="default", cold_start=True)
        cmd_v = sb.build_agy_command("agy", verifier, "audit", conversation_id="conv-old")
        self.assertNotIn("--conversation", cmd_v)

        text, cid = sb.parse_agy_json_output(
            "Warning: banner line\n" + json.dumps({"response": "All green", "conversation_id": "conv-999"})
        )
        self.assertEqual(text, "All green")
        self.assertEqual(cid, "conv-999")

    def test_bootstrap_wake_resume_and_dynamic_define(self):
        with tempfile.TemporaryDirectory() as td:
            td_path = Path(td)
            cfg_file = td_path / "agents.json"
            state_file = td_path / "sessions.json"
            client = FakeClient()
            calls = []

            def fake_runner(spec, prompt, conv_id):
                calls.append((spec.handle, conv_id))
                if spec.role == "verifier":
                    return (True, "VERDICT: APPROVED\nLooks solid.", "v-ignore")
                return (True, f"Done by {spec.handle}", f"conv-{spec.handle[1:]}-1")

            agents = {
                "@agy-rust": sb.AgentSpec(handle="@agy-rust", role="worker", owned_files=["src/"]),
                "@verifier": sb.AgentSpec(handle="@verifier", role="verifier", cold_start=True),
            }
            bridge = sb.SwarmBridge(
                client=client,
                swarm_id="demo-proj",
                title="Demo",
                workspace_root=td_path,
                agents=agents,
                state_file=state_file,
                config_file=cfg_file,
                runner=fake_runner,
            )

            latest = bridge.bootstrap()
            self.assertEqual(latest, 5)
            self.assertEqual(len(client.registered), 2)

            with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
                for post in [
                    {"post_id": 6, "from": "@owner", "to": ["@agy-rust"], "tag": "update", "message": "Fix OAuth"},
                    {"post_id": 7, "from": "@owner", "to": ["@agy-rust"], "tag": "update", "message": "Add test"},
                    {"post_id": 8, "from": "@owner", "to": ["@verifier"], "tag": "update", "message": "Audit diff"},
                ]:
                    for f in bridge.handle_post(post, pool):
                        f.result()

                # Dynamically define @agy-docs via chat command and immediately wake it
                bridge.handle_post(
                    {
                        "post_id": 9,
                        "from": "@owner",
                        "to": ["@all"],
                        "tag": "update",
                        "message": "/define @agy-docs role=worker owned=README.md",
                    },
                    pool,
                )
                self.assertIn("@agy-docs", bridge.agents)
                self.assertEqual(len(client.registered), 3)
                # Ack post uses tag="register" so it never loops back into agent wakes
                self.assertEqual(client.posted[-1]["tag"], "register")

                # Adopt member registered via Web UI
                bridge.handle_post(
                    {
                        "post_id": 10,
                        "from": "@coordinator",
                        "to": ["@agy-ui"],
                        "tag": "register",
                        "message": "Registered `@agy-ui` as **worker** (owned: `src/swarm_ui.rs`). AC: agy_agent=frontend",
                    },
                    pool,
                )
                self.assertIn("@agy-ui", bridge.agents)
                self.assertEqual(bridge.agents["@agy-ui"].agy_agent, "frontend")

                for f in bridge.handle_post(
                    {"post_id": 11, "from": "@owner", "to": ["@agy-docs"], "tag": "update", "message": "Update README"},
                    pool,
                ):
                    f.result()

            self.assertEqual(len(calls), 4)
            self.assertEqual(calls[0], ("@agy-rust", None))
            self.assertEqual(calls[1], ("@agy-rust", "conv-agy-rust-1"))
            self.assertEqual(calls[2], ("@verifier", None))
            self.assertEqual(calls[3], ("@agy-docs", None))
            self.assertEqual(client.posted[2]["tag"], "approved")
            self.assertTrue(cfg_file.exists())

            # Verify example config loads cleanly
            sid, _, ex_agents = sb.load_agents_config(ROOT / "deploy" / "swarm-agents.example.json")
            self.assertEqual(sid, "gemini-web-mcp")
            self.assertIn("@verifier", ex_agents)


if __name__ == "__main__":
    unittest.main()
