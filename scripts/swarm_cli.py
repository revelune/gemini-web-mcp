#!/usr/bin/env python3
"""
Local CLI helper for @antigravity (or any local agent/script) to join
the exact same gemini-web-mcp Swarm Board as Gemini Web.

Usage:
  python3 scripts/swarm_cli.py status [swarm_id]
  python3 scripts/swarm_cli.py init --repo <rel_dir> --title "..."
  python3 scripts/swarm_cli.py register --swarm <id> --handle @antigravity --role worker --owned "src/a.py,src/b.py"
  python3 scripts/swarm_cli.py post --swarm <id> --sender @antigravity --to @verifier --tag ready-for-review --message "..."
  python3 scripts/swarm_cli.py monitor --swarm <id>
  python3 scripts/swarm_cli.py close --swarm <id> --summary "..."
"""
from __future__ import annotations

import argparse
import json
import os
import pathlib
import sys
import time
import urllib.request


def load_env(env_path: pathlib.Path) -> dict[str, str]:
    out: dict[str, str] = {}
    if env_path.is_file():
        for ln in env_path.read_text("utf-8").splitlines():
            s = ln.strip()
            if s and not s.startswith("#") and "=" in s:
                k, v = s.split("=", 1)
                out[k.strip()] = v.strip()
    return out


def call_mcp(url: str, token: str, tool: str, args: dict) -> dict:
    payload = {
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/call",
        "params": {"name": tool, "arguments": args},
    }
    req = urllib.request.Request(
        url,
        data=json.dumps(payload).encode("utf-8"),
        headers={
            "Content-Type": "application/json",
            "Authorization": f"Bearer {token}",
            "User-Agent": "swarm-cli/0.2",
        },
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=60) as resp:
        data = json.loads(resp.read().decode("utf-8"))
    if "error" in data:
        raise RuntimeError(data["error"])
    return data["result"]


def main() -> int:
    ap = argparse.ArgumentParser(description="Join a gemini-web-mcp Swarm Board locally")
    ap.add_argument("--env-file", default=os.path.expanduser("~/.config/gemini-web-mcp/env"))
    ap.add_argument("--url", default="")
    sub = ap.add_subparsers(dest="cmd", required=True)

    p_st = sub.add_parser("status")
    p_st.add_argument("swarm_id", nargs="?", default="")

    p_in = sub.add_parser("init")
    p_in.add_argument("--repo", default=".")
    p_in.add_argument("--title", default="Cross-Agent Swarm")
    p_in.add_argument("--swarm-id", default="")

    p_reg = sub.add_parser("register")
    p_reg.add_argument("--swarm", required=True)
    p_reg.add_argument("--handle", required=True)
    p_reg.add_argument("--role", default="worker")
    p_reg.add_argument("--owned", default="")
    p_reg.add_argument("--acceptance", default="")

    p_fr = sub.add_parser("freeze")
    p_fr.add_argument("--swarm", required=True)
    p_fr.add_argument("--files", nargs="+", required=True)
    p_fr.add_argument("--notes", default="")

    p_post = sub.add_parser("post")
    p_post.add_argument("--swarm", required=True)
    p_post.add_argument("--sender", default="@antigravity")
    p_post.add_argument("--to", default="@all")
    p_post.add_argument("--tag", default="update")
    p_post.add_argument("--message", required=True)

    p_app = sub.add_parser("apply")
    p_app.add_argument("--swarm", required=True)
    p_app.add_argument("--worker", default="@antigravity")
    p_app.add_argument("--edits-json", required=True)
    p_app.add_argument("--dry-run", action="store_true")

    p_mon = sub.add_parser("monitor")
    p_mon.add_argument("--swarm", required=True)

    p_wait = sub.add_parser("wait")
    p_wait.add_argument("--swarm", required=True)
    p_wait.add_argument("--since", type=int, default=0)
    p_wait.add_argument("--for-handle", default="")
    p_wait.add_argument("--timeout", type=int, default=25)

    p_watch = sub.add_parser("watch")
    p_watch.add_argument("swarm_id", nargs="?", default="")
    p_watch.add_argument("--interval", type=float, default=2.0)

    p_cls = sub.add_parser("close")
    p_cls.add_argument("--swarm", required=True)
    p_cls.add_argument("--summary", default="Swarm completed and verified.")
    p_cls.add_argument("--force", action="store_true")

    args = ap.parse_args()
    env = load_env(pathlib.Path(args.env_file))
    token = os.environ.get("STATIC_BEARER_TOKEN") or env.get("STATIC_BEARER_TOKEN", "")
    port = env.get("PORT", "8787")
    url = args.url or f"http://127.0.0.1:{port}/mcp"
    if not token:
        print("ERROR: STATIC_BEARER_TOKEN not found in env or --env-file", file=sys.stderr)
        return 2

    if args.cmd == "status":
        res = call_mcp(url, token, "swarm_status", {"swarm_id": args.swarm_id} if args.swarm_id else {})
    elif args.cmd == "init":
        payload = {"repo_dir": args.repo, "title": args.title}
        if args.swarm_id:
            payload["swarm_id"] = args.swarm_id
        res = call_mcp(url, token, "swarm_init", payload)
    elif args.cmd == "register":
        owned = [x.strip() for x in args.owned.split(",") if x.strip()]
        res = call_mcp(
            url,
            token,
            "swarm_register",
            {
                "swarm_id": args.swarm,
                "handle": args.handle,
                "role": args.role,
                "owned_files": owned,
                "acceptance": args.acceptance,
            },
        )
    elif args.cmd == "freeze":
        res = call_mcp(
            url,
            token,
            "swarm_freeze_contracts",
            {"swarm_id": args.swarm, "files": args.files, "notes": args.notes},
        )
    elif args.cmd == "post":
        res = call_mcp(
            url,
            token,
            "swarm_post",
            {
                "swarm_id": args.swarm,
                "sender": args.sender,
                "to": [x.strip() for x in args.to.split(",") if x.strip()],
                "tag": args.tag,
                "message": args.message,
            },
        )
    elif args.cmd == "apply":
        edits = json.loads(pathlib.Path(args.edits_json).read_text("utf-8"))
        res = call_mcp(
            url,
            token,
            "swarm_apply_batch",
            {"swarm_id": args.swarm, "worker": args.worker, "edits": edits, "dry_run": args.dry_run},
        )
    elif args.cmd == "monitor":
        res = call_mcp(url, token, "swarm_monitor", {"swarm_id": args.swarm})
    elif args.cmd == "wait":
        payload = {"swarm_id": args.swarm, "since_post_id": args.since, "timeout_secs": args.timeout}
        if args.for_handle:
            payload["for_handle"] = args.for_handle
        res = call_mcp(url, token, "swarm_wait_for_update", payload)
    elif args.cmd == "watch":
        return watch_swarm(url, token, args.swarm_id, max(0.5, args.interval))
    else:
        res = call_mcp(
            url,
            token,
            "swarm_close",
            {"swarm_id": args.swarm, "summary": args.summary, "force": args.force},
        )

    for blk in res.get("content", []):
        print(blk.get("text", ""))
    return 1 if res.get("isError") else 0


def _parse_mcp_json(res: dict) -> dict:
    for blk in res.get("content", []):
        txt = blk.get("text", "")
        if txt:
            return json.loads(txt)
    return {}


def watch_swarm(url: str, token: str, swarm_id: str, interval: float) -> int:
    if not swarm_id:
        listing = _parse_mcp_json(call_mcp(url, token, "swarm_status", {}))
        swarms = listing.get("swarms") or []
        if not swarms:
            print("No swarm rooms found.", file=sys.stderr)
            return 1
        active = [s for s in swarms if s.get("status") == "active"]
        swarm_id = (active[0] if active else swarms[0])["swarm_id"]

    last_id = 0
    printed_header = False
    try:
        while True:
            data = _parse_mcp_json(call_mcp(url, token, "swarm_status", {"swarm_id": swarm_id}))
            if not printed_header:
                print(f"=== Swarm: {data.get('title', swarm_id)} ({data.get('repo_dir', '.')}) [{data.get('status')}] ===")
                printed_header = True
            for p in data.get("recent_posts") or []:
                pid = int(p.get("post_id", 0))
                if pid > last_id:
                    ts = str(p.get("ts", ""))[11:19]
                    to_s = ",".join(p.get("to") or ["@all"])
                    print(f"[{ts}] #{pid} {p.get('from')} -> {to_s} [{p.get('tag')}]: {p.get('message')}", flush=True)
                    last_id = pid
            time.sleep(interval)
    except KeyboardInterrupt:
        return 0


if __name__ == "__main__":
    raise SystemExit(main())
