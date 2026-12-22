#!/usr/bin/env python3
"""Antigravity (agy) Swarm Bridge for gemini-web-mcp.

Turns Gemini Web into the decision layer and local `agy` instances into an
always-on, self-registering, @mention-awakened execution swarm:

1. Self-registers configured `agy` members into the project's persistent room.
2. Instant wake-up via `GET /api/swarms/{swarm_id}/wait` whenever `@handle` is mentioned.
3. Resumes the exact `agy` conversation (`--agent <name> --conversation <id> -p ...`)
   for workers while keeping `@verifier` strictly cold-start (fresh session every time).
4. Supports dynamic new-member definition directly from the Web UI ("+ Define Agent" /
   `/api/swarms/{id}/register`) or chat command (`/define @handle role=worker agent=default owned=src/ ac="..."`),
   with strict workspace containment, agent-name allowlisting, and sender authorization.
"""

from __future__ import annotations

import argparse
import concurrent.futures
import json
import os
import re
import signal
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any


HANDLE_RE = re.compile(r"^@[A-Za-z0-9][A-Za-z0-9_-]{0,39}$")
AGENT_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$")
DEFINE_CMD_RE = re.compile(r"^\s*/(?:define|spawn)\s+(@?[A-Za-z0-9][A-Za-z0-9_-]{0,39})(.*)$", re.IGNORECASE | re.DOTALL)
KV_RE = re.compile(r"([a-zA-Z_]+)=(\"[^\"]*\"|'[^']*'|[^\s]+)")
MAX_DYNAMIC_AGENTS = 16
DEFAULT_TRUSTED_SENDERS = frozenset({"@owner", "@coordinator"})


def norm_handle(raw: str) -> str:
    s = raw.strip()
    if not s:
        raise ValueError("empty handle")
    if not s.startswith("@"):
        s = f"@{s}"
    if not HANDLE_RE.match(s):
        raise ValueError(f"invalid handle: {raw!r}")
    return s


def validate_agy_agent(raw: str) -> str:
    name = (raw or "default").strip()
    if not AGENT_NAME_RE.match(name):
        raise ValueError(f"invalid agy_agent: {raw!r}")
    return name


def validate_repo_dir(workspace_root: Path, raw_repo_dir: str) -> str:
    rel = (raw_repo_dir or ".").strip()
    candidate = Path(rel)
    if candidate.is_absolute():
        raise ValueError(f"absolute repo_dir not allowed: {raw_repo_dir!r}")
    root_resolved = workspace_root.resolve()
    resolved = (root_resolved / candidate).resolve()
    if not resolved.is_relative_to(root_resolved):
        raise ValueError(f"repo_dir escapes workspace_root: {raw_repo_dir!r}")
    rel_out = str(resolved.relative_to(root_resolved))
    return rel_out if rel_out else "."


@dataclass
class AgentSpec:
    handle: str
    role: str = "worker"
    agy_agent: str = "default"
    repo_dir: str = "."
    owned_files: list[str] = field(default_factory=list)
    acceptance: str = ""
    cold_start: bool = False
    extra_args: list[str] = field(default_factory=list)
    auto_wake_on_all: bool = False

    def to_dict(self) -> dict[str, Any]:
        return {
            "handle": self.handle,
            "role": self.role,
            "agy_agent": self.agy_agent,
            "repo_dir": self.repo_dir,
            "owned_files": self.owned_files,
            "acceptance": self.acceptance,
            "cold_start": self.cold_start,
            "extra_args": self.extra_args,
            "auto_wake_on_all": self.auto_wake_on_all,
        }

    @classmethod
    def from_dict(cls, raw: dict[str, Any], workspace_root: Path | None = None) -> "AgentSpec":
        handle = norm_handle(str(raw["handle"]))
        role = str(raw.get("role", "worker")).strip().lower()
        if role not in {"worker", "verifier", "monitor", "coordinator"}:
            role = "worker"
        agy_agent = validate_agy_agent(str(raw.get("agy_agent") or "default"))
        repo_dir = str(raw.get("repo_dir") or ".").strip()
        if workspace_root is not None:
            repo_dir = validate_repo_dir(workspace_root, repo_dir)
        cold_default = role == "verifier"
        return cls(
            handle=handle,
            role=role,
            agy_agent=agy_agent,
            repo_dir=repo_dir,
            owned_files=[str(x).strip() for x in raw.get("owned_files", []) if str(x).strip()],
            acceptance=str(raw.get("acceptance") or "").strip(),
            cold_start=bool(raw.get("cold_start", cold_default)),
            extra_args=[str(x) for x in raw.get("extra_args", []) if str(x).strip()],
            auto_wake_on_all=bool(raw.get("auto_wake_on_all", False)),
        )


def parse_define_command(message: str, default_repo_dir: str = ".") -> AgentSpec | None:
    """Parse `/define @agy-docs role=worker agent=default owned=docs/,README.md cold_start=false ac="Keep docs fresh"`."""
    m = DEFINE_CMD_RE.match(message or "")
    if not m:
        return None
    handle = norm_handle(m.group(1))
    rest = m.group(2) or ""
    kv: dict[str, str] = {}
    for k, v in KV_RE.findall(rest):
        v_clean = v.strip()
        if len(v_clean) >= 2 and v_clean[0] == v_clean[-1] and v_clean[0] in {"'", '"'}:
            v_clean = v_clean[1:-1]
        kv[k.lower()] = v_clean
    role = kv.get("role", "worker").lower()
    if role not in {"worker", "verifier", "monitor", "coordinator"}:
        role = "worker"
    owned_raw = kv.get("owned", kv.get("owned_files", ""))
    owned = [p.strip() for p in owned_raw.split(",") if p.strip()]
    cold_str = kv.get("cold_start", "true" if role == "verifier" else "false").lower()
    cold = cold_str in {"1", "true", "yes", "on"}
    agy_agent = validate_agy_agent(kv.get("agent", kv.get("agy_agent", "default")))
    return AgentSpec(
        handle=handle,
        role=role,
        agy_agent=agy_agent,
        repo_dir=kv.get("repo", kv.get("repo_dir", default_repo_dir)),
        owned_files=owned,
        acceptance=kv.get("ac", kv.get("acceptance", "")),
        cold_start=cold,
    )


def parse_register_announcement(message: str, default_repo_dir: str = ".") -> AgentSpec | None:
    """Detect dynamically registered members from Web UI (`Registered `@handle` as **role** ...`)."""
    m = re.match(
        r"^Registered\s+`(@[A-Za-z0-9][A-Za-z0-9_-]{0,39})`\s+as\s+\*\*([a-z]+)\*\*\s+\(owned:\s+`([^`]*)`\)\.(.*)$",
        (message or "").strip(),
        re.DOTALL,
    )
    if not m:
        return None
    handle = norm_handle(m.group(1))
    role = m.group(2).strip().lower()
    owned_str = m.group(3).strip()
    owned = [] if owned_str in {"", "-"} else [x.strip() for x in owned_str.split(",") if x.strip()]
    tail = m.group(4).strip()
    ac = tail[3:].strip() if tail.startswith("AC:") else tail
    kv = {k.lower(): v.strip("\"'") for k, v in KV_RE.findall(ac)}
    agy_agent = validate_agy_agent(kv.get("agy_agent", kv.get("agent", "default")))
    return AgentSpec(
        handle=handle,
        role=role if role in {"worker", "verifier", "monitor", "coordinator"} else "worker",
        agy_agent=agy_agent,
        repo_dir=default_repo_dir,
        owned_files=owned,
        acceptance=ac,
        cold_start=(kv.get("cold_start", "").lower() in {"1", "true", "yes"}) or (role == "verifier"),
    )


class SwarmHttpClient:
    def __init__(self, base_url: str, token: str, timeout: float = 40.0) -> None:
        self.base_url = base_url.rstrip("/")
        self.token = token
        self.timeout = timeout

    def _request(self, method: str, path: str, payload: dict[str, Any] | None = None, timeout: float | None = None) -> dict[str, Any]:
        url = f"{self.base_url}{path}"
        headers = {
            "Authorization": f"Bearer {self.token}",
            "Accept": "application/json",
            "User-Agent": "gemini-web-mcp-swarm-bridge/0.4",
        }
        data = None
        if payload is not None:
            headers["Content-Type"] = "application/json"
            data = json.dumps(payload).encode("utf-8")
        req = urllib.request.Request(url, data=data, headers=headers, method=method)
        try:
            with urllib.request.urlopen(req, timeout=timeout or self.timeout) as resp:
                raw = resp.read().decode("utf-8")
                return json.loads(raw) if raw.strip() else {}
        except urllib.error.HTTPError as e:
            body = e.read().decode("utf-8", errors="replace")
            raise RuntimeError(f"HTTP {e.code} {method} {path}: {body}") from e

    def status(self, swarm_id: str) -> dict[str, Any]:
        return self._request("GET", f"/api/swarms/{urllib.parse.quote(swarm_id)}")

    def init_room(self, swarm_id: str, title: str, repo_dir: str = ".") -> dict[str, Any]:
        return self._request("POST", "/api/swarms/init", {"swarm_id": swarm_id, "title": title, "repo_dir": repo_dir})

    def register_member(self, swarm_id: str, spec: AgentSpec) -> dict[str, Any]:
        return self._request(
            "POST",
            f"/api/swarms/{urllib.parse.quote(swarm_id)}/register",
            {
                "handle": spec.handle,
                "role": spec.role,
                "owned_files": spec.owned_files,
                "acceptance": spec.acceptance,
            },
        )

    def wait_for_update(self, swarm_id: str, since_post_id: int, timeout_secs: int = 25) -> dict[str, Any]:
        q = urllib.parse.urlencode({"since_post_id": since_post_id, "timeout_secs": timeout_secs})
        return self._request(
            "GET",
            f"/api/swarms/{urllib.parse.quote(swarm_id)}/wait?{q}",
            timeout=timeout_secs + 15,
        )

    def post(self, swarm_id: str, sender: str, to: list[str], tag: str, message: str) -> dict[str, Any]:
        return self._request(
            "POST",
            f"/api/swarms/{urllib.parse.quote(swarm_id)}/post",
            {
                "sender": sender,
                "to": to,
                "tag": tag,
                "message": message,
            },
        )


def build_agy_command(
    agy_bin: str,
    spec: AgentSpec,
    prompt: str,
    conversation_id: str | None = None,
) -> list[str]:
    agent_name = validate_agy_agent(spec.agy_agent)
    cmd = [agy_bin]
    if agent_name != "default":
        cmd.extend(["--agent", agent_name])
    if conversation_id and not spec.cold_start:
        cmd.extend(["--conversation", conversation_id])
    cmd.extend(["-p", prompt, "--output-format", "json"])
    if spec.extra_args:
        cmd.extend(spec.extra_args)
    return cmd


def _extract_json_dict(raw: str) -> dict[str, Any] | None:
    try:
        obj = json.loads(raw)
        if isinstance(obj, dict):
            return obj
    except json.JSONDecodeError:
        pass
    # Fallback: recover trailing JSON object after CLI warning banners.
    start = raw.find("{")
    end = raw.rfind("}")
    if 0 <= start < end:
        try:
            obj = json.loads(raw[start : end + 1])
            if isinstance(obj, dict):
                return obj
        except json.JSONDecodeError:
            pass
    return None


def parse_agy_json_output(stdout: str) -> tuple[str, str | None]:
    """Extract (reply_text, conversation_id) from `agy -p ... --output-format json`."""
    raw = (stdout or "").strip()
    if not raw:
        return ("(empty agy output)", None)
    obj = _extract_json_dict(raw)
    if obj is not None:
        conv_id = (
            obj.get("conversation_id")
            or obj.get("conversationId")
            or obj.get("session_id")
            or obj.get("sessionId")
        )
        for key in ("response", "text", "result", "output"):
            if key in obj and obj[key] is not None:
                txt = str(obj[key]).strip()
                return (txt or "(empty response)", str(conv_id).strip() if conv_id else None)
    return (raw, None)


class SwarmBridge:
    def __init__(
        self,
        client: SwarmHttpClient,
        swarm_id: str,
        title: str,
        workspace_root: Path,
        agents: dict[str, AgentSpec],
        state_file: Path,
        config_file: Path | None = None,
        agy_bin: str = "agy",
        max_concurrency: int = 2,
        cmd_timeout_secs: int = 300,
        trusted_define_senders: frozenset[str] = DEFAULT_TRUSTED_SENDERS,
        max_agents: int = MAX_DYNAMIC_AGENTS,
        runner=None,
    ) -> None:
        self.client = client
        self.swarm_id = swarm_id
        self.title = title
        self.workspace_root = workspace_root.resolve()
        self.agents = agents
        self.state_file = state_file
        self.config_file = config_file
        self.agy_bin = agy_bin
        self.max_concurrency = max(1, max_concurrency)
        self.cmd_timeout_secs = cmd_timeout_secs
        self.trusted_define_senders = trusted_define_senders
        self.max_agents = max(1, max_agents)
        self.runner = runner or self._run_agy_subprocess
        self._lock = threading.Lock()
        self.stop_event = threading.Event()
        self.sessions: dict[str, str] = self._load_sessions()
        self._busy_handles: set[str] = set()

    def _load_sessions(self) -> dict[str, str]:
        if not self.state_file.exists():
            return {}
        try:
            data = json.loads(self.state_file.read_text(encoding="utf-8"))
            if isinstance(data, dict):
                return {str(k): str(v) for k, v in data.items() if v}
        except Exception:
            pass
        return {}

    def _save_sessions(self) -> None:
        self.state_file.parent.mkdir(parents=True, exist_ok=True)
        tmp = self.state_file.with_suffix(".tmp")
        tmp.write_text(json.dumps(self.sessions, indent=2, ensure_ascii=False), encoding="utf-8")
        tmp.replace(self.state_file)

    def _save_config_if_bound(self) -> None:
        if not self.config_file:
            return
        payload = {
            "swarm_id": self.swarm_id,
            "title": self.title,
            "agents": [spec.to_dict() for spec in self.agents.values()],
        }
        self.config_file.parent.mkdir(parents=True, exist_ok=True)
        tmp = self.config_file.with_suffix(".tmp")
        tmp.write_text(json.dumps(payload, indent=2, ensure_ascii=False), encoding="utf-8")
        tmp.replace(self.config_file)

    def bootstrap(self) -> int:
        """Ensure room exists, self-register all configured agents, and return latest_post_id."""
        shm = Path("/dev/shm")
        if shm.is_dir():
            try:
                (shm / "agy-brain").mkdir(parents=True, exist_ok=True)
            except OSError:
                pass

        try:
            st = self.client.status(self.swarm_id)
        except RuntimeError as e:
            if "swarm not found" in str(e).lower() or "http 404" in str(e).lower():
                self.client.init_room(self.swarm_id, self.title, ".")
                st = self.client.status(self.swarm_id)
            else:
                raise

        with self._lock:
            specs = list(self.agents.values())
        for spec in specs:
            try:
                self.client.register_member(self.swarm_id, spec)
                print(f"[bridge] registered {spec.handle} (role={spec.role}, agy_agent={spec.agy_agent})")
            except RuntimeError as e:
                print(f"[bridge] register warning for {spec.handle}: {e}", file=sys.stderr)

        posts = st.get("recent_posts") or []
        return max((int(p.get("post_id", 0)) for p in posts), default=0)

    def adopt_member(self, spec: AgentSpec, register_remote: bool = False, allow_overwrite: bool = False) -> None:
        spec.agy_agent = validate_agy_agent(spec.agy_agent)
        spec.repo_dir = validate_repo_dir(self.workspace_root, spec.repo_dir)
        if spec.handle == "@coordinator":
            raise ValueError("cannot dynamically define @coordinator")
        with self._lock:
            if not allow_overwrite and spec.handle in self.agents:
                raise ValueError(f"member already exists: {spec.handle}")
            if spec.handle not in self.agents and len(self.agents) >= self.max_agents:
                raise ValueError(f"max dynamic agents limit reached ({self.max_agents})")
            self.agents[spec.handle] = spec
            self._save_config_if_bound()
        if register_remote:
            self.client.register_member(self.swarm_id, spec)
        print(f"[bridge] adopted dynamic member {spec.handle} (role={spec.role}, agent={spec.agy_agent})")

    def matching_targets(self, post: dict[str, Any]) -> list[AgentSpec]:
        sender = str(post.get("from") or "")
        tag = str(post.get("tag") or "")
        if tag in {"init", "register", "closed"}:
            return []
        recipients = [str(r) for r in (post.get("to") or [])]
        targets: list[AgentSpec] = []
        with self._lock:
            for handle, spec in self.agents.items():
                if sender == handle:
                    continue
                if handle in recipients or ("@all" in recipients and spec.auto_wake_on_all):
                    targets.append(spec)
        return targets

    def _build_prompt(self, spec: AgentSpec, post: dict[str, Any]) -> str:
        if spec.owned_files:
            owned = ", ".join(spec.owned_files)
        elif spec.role == "verifier":
            owned = "(none — read-only)"
        else:
            owned = "(unassigned)"
        mode_note = (
            "COLD-START VERIFIER MODE: perform independent red-team verification; start verdict with `VERDICT: APPROVED` or `VERDICT: CHANGES_REQUESTED`."
            if spec.cold_start or spec.role == "verifier"
            else "PERSISTENT WORKER MODE: continue from prior context, stay strictly within owned_files, run tests, and report concisely."
        )
        return (
            f"[Swarm Room: {self.swarm_id}] You are `{spec.handle}` (role: {spec.role}).\n"
            f"Owned files: {owned}\n"
            f"Acceptance criteria: {spec.acceptance or '(follow decision-layer instruction)'}\n"
            f"{mode_note}\n\n"
            f"Incoming message #{post.get('post_id')} from {post.get('from')} (tag={post.get('tag')}):\n"
            f"{post.get('message')}\n\n"
            "Respond with a concise engineering update (changes made, files touched, verification results, or blockers)."
        )

    def _run_agy_subprocess(self, spec: AgentSpec, prompt: str, conv_id: str | None) -> tuple[bool, str, str | None]:
        safe_rel = validate_repo_dir(self.workspace_root, spec.repo_dir)
        cmd = build_agy_command(self.agy_bin, spec, prompt, conv_id)
        cwd = (self.workspace_root / safe_rel).resolve()
        try:
            proc = subprocess.run(
                cmd,
                cwd=str(cwd),
                capture_output=True,
                text=True,
                errors="replace",
                timeout=self.cmd_timeout_secs,
                check=False,
            )
            text, new_conv = parse_agy_json_output(proc.stdout)
            err = (proc.stderr or "").strip()
            if proc.returncode != 0:
                detail = f"{err}\n{text}".strip() if (err and text and text != "(empty agy output)") else (err or text)
                return (False, f"`agy` exited {proc.returncode}: {detail}"[:3500], None)
            if err:
                print(f"[bridge] agy stderr ({spec.handle}): {err[:300]}", file=sys.stderr)
            return (True, text[:3500], new_conv)
        except subprocess.TimeoutExpired:
            return (False, f"`agy` timed out after {self.cmd_timeout_secs}s", None)
        except (FileNotFoundError, OSError) as e:
            return (False, f"`{self.agy_bin}` execution failed: {e}", None)

    def wake_agent(self, spec: AgentSpec, post: dict[str, Any]) -> None:
        session_key = f"{self.swarm_id}:{spec.handle}"
        with self._lock:
            if spec.handle in self._busy_handles:
                print(f"[bridge] {spec.handle} is busy; skipping duplicate wake for post #{post.get('post_id')}")
                return
            self._busy_handles.add(spec.handle)
            conv_id = None if spec.cold_start else self.sessions.get(session_key)

        try:
            prompt = self._build_prompt(spec, post)
            ok, reply, new_conv = self.runner(spec, prompt, conv_id)
            if ok and new_conv and not spec.cold_start:
                with self._lock:
                    self.sessions[session_key] = new_conv
                    self._save_sessions()
            reply_to = [str(post.get("from") or "@coordinator")]
            if not ok:
                tag = "blocked"
            elif spec.role == "verifier":
                upper = reply.lstrip().upper()
                if upper.startswith("VERDICT: APPROVED"):
                    tag = "approved"
                elif upper.startswith("VERDICT: CHANGES_REQUESTED"):
                    tag = "changes-requested"
                else:
                    tag = "update"
            else:
                tag = "ready-for-review"
            self.client.post(self.swarm_id, spec.handle, reply_to, tag, reply)
        finally:
            with self._lock:
                self._busy_handles.discard(spec.handle)

    def handle_post(self, post: dict[str, Any], pool: concurrent.futures.ThreadPoolExecutor) -> list[concurrent.futures.Future]:
        msg = str(post.get("message") or "")
        tag = str(post.get("tag") or "")
        sender = str(post.get("from") or "")

        # 1. System tags first: never process `/define` on init/register/closed posts.
        if tag == "register":
            try:
                announced = parse_register_announcement(msg)
                if announced is not None and announced.handle not in self.agents and announced.handle != "@coordinator":
                    self.adopt_member(announced, register_remote=False)
            except ValueError as e:
                print(f"[bridge] ignored invalid register announcement: {e}", file=sys.stderr)
            return []
        if tag in {"init", "closed"}:
            return []

        # 2. Authorized dynamic member definition via `/define @handle ...` command in chat
        if DEFINE_CMD_RE.match(msg):
            if sender not in self.trusted_define_senders:
                print(f"[bridge] denied /define from untrusted sender {sender}", file=sys.stderr)
                return []
            try:
                defined = parse_define_command(msg)
                if defined is not None:
                    self.adopt_member(defined, register_remote=True)
                    self.client.post(
                        self.swarm_id,
                        "@coordinator",
                        [sender],
                        "register",
                        f"Bridge activated `{defined.handle}` (role={defined.role}, agy_agent={defined.agy_agent}, cold_start={defined.cold_start}). Mention `{defined.handle}` to wake it.",
                    )
            except ValueError as e:
                self.client.post(self.swarm_id, "@coordinator", [sender], "blocked", f"Invalid /define: {e}")
            return []

        # 3. Wake matching @mentioned local agents
        futures = []
        for spec in self.matching_targets(post):
            print(f"[bridge] waking {spec.handle} for post #{post.get('post_id')} from {sender}")
            fut = pool.submit(self.wake_agent, spec, post)
            fut.add_done_callback(self._log_future_error)
            futures.append(fut)
        return futures

    @staticmethod
    def _log_future_error(fut: concurrent.futures.Future) -> None:
        if fut.cancelled():
            return
        exc = fut.exception()
        if exc is not None:
            print(f"[bridge] worker exception: {exc}", file=sys.stderr)

    def run_forever(self, wait_timeout: int = 25) -> None:
        since_id = self.bootstrap()
        print(f"[bridge] watching swarm `{self.swarm_id}` from post_id={since_id} (max_concurrency={self.max_concurrency})")
        with concurrent.futures.ThreadPoolExecutor(max_workers=self.max_concurrency) as pool:
            while not self.stop_event.is_set():
                try:
                    res = self.client.wait_for_update(self.swarm_id, since_id, timeout_secs=wait_timeout)
                    latest = int(res.get("latest_post_id", since_id))
                    if latest < since_id:
                        print(f"[bridge] room post_id reset ({latest} < {since_id}); re-bootstrapping")
                        since_id = self.bootstrap()
                        continue
                    posts = res.get("posts") or []
                    for post in posts:
                        pid = int(post.get("post_id", 0))
                        if pid > since_id:
                            since_id = pid
                        self.handle_post(post, pool)
                    if latest > since_id:
                        since_id = latest
                    if res.get("swarm_status") == "closed":
                        self.stop_event.wait(3.0)
                except KeyboardInterrupt:
                    print("\n[bridge] shutting down.")
                    self.stop_event.set()
                    break
                except Exception as e:
                    print(f"[bridge] poll error: {e}; retrying in 3s", file=sys.stderr)
                    self.stop_event.wait(3.0)


def load_agents_config(path: Path, workspace_root: Path | None = None) -> tuple[str, str, dict[str, AgentSpec]]:
    raw = json.loads(path.read_text(encoding="utf-8"))
    swarm_id = str(raw.get("swarm_id") or "default-project").strip()
    title = str(raw.get("title") or swarm_id).strip()
    agents: dict[str, AgentSpec] = {}
    for item in raw.get("agents", []):
        spec = AgentSpec.from_dict(item, workspace_root=workspace_root)
        agents[spec.handle] = spec
    return swarm_id, title, agents


def main() -> int:
    ap = argparse.ArgumentParser(description="Self-registering Antigravity (agy) Swarm Bridge")
    ap.add_argument("--base-url", default=os.environ.get("PUBLIC_BASE_URL", "http://127.0.0.1:8787"))
    ap.add_argument("--token", default=os.environ.get("STATIC_BEARER_TOKEN", ""))
    ap.add_argument("--config", required=True, help="Path to swarm-agents.json")
    ap.add_argument("--workspace", default=os.environ.get("ALLOWED_ROOT", "."))
    ap.add_argument("--state-file", default=os.path.expanduser("~/.local/share/gemini-web-mcp/bridge_sessions.json"))
    ap.add_argument("--agy-bin", default=os.environ.get("AGY_BIN", "agy"))
    ap.add_argument("--max-concurrency", type=int, default=2)
    ap.add_argument("--timeout", type=int, default=300)
    args = ap.parse_args()

    if not args.token:
        print("Error: --token or STATIC_BEARER_TOKEN is required", file=sys.stderr)
        return 2

    workspace = Path(args.workspace).resolve()
    cfg_path = Path(args.config).resolve()
    swarm_id, title, agents = load_agents_config(cfg_path, workspace_root=workspace)
    client = SwarmHttpClient(args.base_url, args.token)
    bridge = SwarmBridge(
        client=client,
        swarm_id=swarm_id,
        title=title,
        workspace_root=workspace,
        agents=agents,
        state_file=Path(args.state_file),
        config_file=cfg_path,
        agy_bin=args.agy_bin,
        max_concurrency=args.max_concurrency,
        cmd_timeout_secs=args.timeout,
    )

    def _handle_sig(_signum, _frame):
        bridge.stop_event.set()

    signal.signal(signal.SIGTERM, _handle_sig)
    signal.signal(signal.SIGINT, _handle_sig)
    bridge.run_forever()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
