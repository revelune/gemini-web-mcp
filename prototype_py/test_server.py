#!/usr/bin/env python3
"""End-to-end tests for gemini-web-mcp Python prototype."""
from __future__ import annotations

import base64
import hashlib
import http.client
import json
import os
import pathlib
import secrets
import shutil
import subprocess
import sys
import tempfile
import threading
import unittest
import urllib.parse

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import server  # noqa: E402


def _b64url(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode("ascii")


class GeminiWebMcpProtoTest(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = pathlib.Path(tempfile.mkdtemp(prefix="gwm_test_"))
        self.repo = self.tmp / "repo"
        self.state = self.tmp / "state"
        self.repo.mkdir()
        (self.repo / "src").mkdir()
        (self.repo / "src" / "app.py").write_text(
            "def greet(name: str) -> str:\n    # shortcut: naive concat\n    return 'hi ' + name\n\n"
            "def run():\n    return greet('world')\n",
            encoding="utf-8",
        )
        (self.repo / ".env").write_text("SECRET_KEY=topsecret\n", encoding="utf-8")
        (self.repo / "README.md").write_text("See `src/app.py` and `src/missing.py`.\n", encoding="utf-8")
        outside = self.tmp / "outside.txt"
        outside.write_text("OUTSIDE_SECRET", encoding="utf-8")
        (self.repo / "evil_link.txt").symlink_to(outside)

        subprocess.run(["git", "init", "-q"], cwd=str(self.repo), check=True)

        os.environ["ALLOWED_ROOT"] = str(self.repo)
        os.environ["STATE_DIR"] = str(self.state)
        os.environ["OWNER_PASSCODE"] = "correct-horse-battery"
        os.environ["STATIC_BEARER_TOKEN"] = "static-test-token"
        os.environ["PORT"] = "0"
        self.cfg = server.Config()
        self.store = server.OAuthStore(self.cfg)
        self.limiter = server.RateLimiter(120)
        self.guard = server.LoginGuard(max_attempts=3, lock_secs=60)
        self.httpd = server.ThreadingHTTPServer(
            ("127.0.0.1", 0), server.make_handler(self.cfg, self.store, self.limiter, self.guard)
        )
        self.port = self.httpd.server_address[1]
        self.cfg.public_base_url = f"http://127.0.0.1:{self.port}"
        self.thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)
        self.thread.start()

    def tearDown(self) -> None:
        self.httpd.shutdown()
        self.httpd.server_close()
        shutil.rmtree(self.tmp, ignore_errors=True)

    def _req(self, method: str, path: str, body: bytes | None = None, headers: dict[str, str] | None = None):
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=10)
        conn.request(method, path, body=body, headers=headers or {})
        resp = conn.getresponse()
        data = resp.read()
        hdrs = dict(resp.getheaders())
        conn.close()
        return resp.status, hdrs, data

    def _rpc(self, token: str, method: str, params: dict | None = None, req_id: int = 1):
        payload = {"jsonrpc": "2.0", "id": req_id, "method": method}
        if params is not None:
            payload["params"] = params
        st, hdrs, data = self._req(
            "POST",
            "/mcp",
            json.dumps(payload).encode("utf-8"),
            {"Content-Type": "application/json", "Authorization": f"Bearer {token}"},
        )
        return st, hdrs, json.loads(data.decode("utf-8"))

    def test_oauth_pkce_dcr_full_flow(self) -> None:
        st, hdrs, _ = self._req("POST", "/mcp", b'{"jsonrpc":"2.0","id":1,"method":"ping"}', {"Content-Type": "application/json"})
        self.assertEqual(st, 401)
        self.assertIn("oauth-protected-resource", hdrs.get("WWW-Authenticate", ""))

        st, _, reg_raw = self._req(
            "POST",
            "/register",
            json.dumps({"client_name": "Gemini Web", "redirect_uris": ["http://127.0.0.1:9999/cb"], "token_endpoint_auth_method": "none"}).encode(),
            {"Content-Type": "application/json"},
        )
        self.assertEqual(st, 201)
        client_id = json.loads(reg_raw)["client_id"]

        verifier = secrets.token_urlsafe(48)
        challenge = _b64url(hashlib.sha256(verifier.encode("ascii")).digest())
        q = urllib.parse.urlencode(
            {
                "client_id": client_id,
                "redirect_uri": "http://127.0.0.1:9999/cb",
                "response_type": "code",
                "code_challenge": challenge,
                "code_challenge_method": "S256",
                "state": "xyz123",
            }
        )
        st, _, html_raw = self._req("GET", f"/authorize?{q}")
        self.assertEqual(st, 200)
        import re

        csrf = re.search(r'name="csrf" value="([^"]+)"', html_raw.decode()).group(1)

        # Wrong passcode rejected
        st, _, _ = self._req(
            "POST",
            "/authorize",
            urllib.parse.urlencode({"csrf": csrf, "passcode": "wrong"}).encode(),
            {"Content-Type": "application/x-www-form-urlencoded"},
        )
        self.assertEqual(st, 403)

        # Fresh CSRF + right passcode
        st, _, html_raw = self._req("GET", f"/authorize?{q}")
        csrf = re.search(r'name="csrf" value="([^"]+)"', html_raw.decode()).group(1)
        st, _, bridge_raw = self._req(
            "POST",
            "/authorize",
            urllib.parse.urlencode({"csrf": csrf, "passcode": "correct-horse-battery"}).encode(),
            {"Content-Type": "application/x-www-form-urlencoded"},
        )
        self.assertEqual(st, 200)
        loc_match = re.search(r'url=([^"]+)"', bridge_raw.decode())
        self.assertIsNotNone(loc_match)
        import html as _html
        cb = urllib.parse.urlparse(_html.unescape(loc_match.group(1)))
        cb_q = urllib.parse.parse_qs(cb.query)
        self.assertEqual(cb_q["state"][0], "xyz123")
        code = cb_q["code"][0]

        # Bad PKCE verifier fails
        st, _, _ = self._req(
            "POST",
            "/token",
            urllib.parse.urlencode(
                {
                    "grant_type": "authorization_code",
                    "code": code,
                    "client_id": client_id,
                    "redirect_uri": "http://127.0.0.1:9999/cb",
                    "code_verifier": "bad" * 20,
                }
            ).encode(),
            {"Content-Type": "application/x-www-form-urlencoded"},
        )
        # Re-issue fresh code since consumed on failed check (strict replay protection)
        st, _, html_raw = self._req("GET", f"/authorize?{q}")
        csrf = re.search(r'name="csrf" value="([^"]+)"', html_raw.decode()).group(1)
        st, _, bridge_raw = self._req(
            "POST",
            "/authorize",
            urllib.parse.urlencode({"csrf": csrf, "passcode": "correct-horse-battery"}).encode(),
            {"Content-Type": "application/x-www-form-urlencoded"},
        )
        self.assertEqual(st, 200)
        code = urllib.parse.parse_qs(urllib.parse.urlparse(_html.unescape(re.search(r'url=([^"]+)"', bridge_raw.decode()).group(1))).query)["code"][0]
        st, _, tok_raw = self._req(
            "POST",
            "/token",
            urllib.parse.urlencode(
                {
                    "grant_type": "authorization_code",
                    "code": code,
                    "client_id": client_id,
                    "redirect_uri": "http://127.0.0.1:9999/cb",
                    "code_verifier": verifier,
                }
            ).encode(),
            {"Content-Type": "application/x-www-form-urlencoded"},
        )
        self.assertEqual(st, 200)
        tok = json.loads(tok_raw)
        at = tok["access_token"]
        rt = tok["refresh_token"]

        st, _, init_res = self._rpc(at, "initialize", {"protocolVersion": "2025-06-18"})
        self.assertEqual(st, 200)
        self.assertEqual(init_res["result"]["protocolVersion"], "2025-06-18")

        # Refresh token rotation
        st, _, tok2_raw = self._req(
            "POST",
            "/token",
            urllib.parse.urlencode({"grant_type": "refresh_token", "refresh_token": rt, "client_id": client_id}).encode(),
            {"Content-Type": "application/x-www-form-urlencoded"},
        )
        self.assertEqual(st, 200)
        self.assertNotEqual(json.loads(tok2_raw)["access_token"], at)

    def test_security_and_all_tools(self) -> None:
        tok = "static-test-token"
        st, _, list_res = self._rpc(tok, "tools/list")
        self.assertEqual(st, 200)
        tools = {t["name"]: t for t in list_res["result"]["tools"]}
        self.assertEqual(len(tools), 8)
        self.assertTrue(tools["dev_design_pack"]["annotations"]["readOnlyHint"])
        self.assertFalse(tools["dev_ast_patch"]["annotations"]["readOnlyHint"])
        self.assertTrue(tools["dev_ast_patch"]["annotations"]["destructiveHint"])

        # Sensitive file blocked
        _, _, r = self._rpc(tok, "tools/call", {"name": "dev_pack_slices", "arguments": {"slices": [".env:1-5"]}})
        self.assertTrue(r["result"]["isError"])
        self.assertIn("SECURITY_DENIED", r["result"]["content"][0]["text"])

        # Traversal blocked
        _, _, r = self._rpc(tok, "tools/call", {"name": "dev_pack_slices", "arguments": {"slices": ["../outside.txt:1-2"]}})
        self.assertTrue(r["result"]["isError"])

        # Symlink escape blocked
        _, _, r = self._rpc(tok, "tools/call", {"name": "dev_pack_slices", "arguments": {"slices": ["evil_link.txt:1-2"]}})
        self.assertTrue(r["result"]["isError"])

        # Trace callers_only excludes [DEF]
        _, _, r = self._rpc(tok, "tools/call", {"name": "dev_trace_symbol", "arguments": {"symbol": "greet", "callers_only": True}})
        txt = r["result"]["content"][0]["text"]
        self.assertIn("[CALL]", txt)
        self.assertNotIn("[DEF]", txt)

        # Audit flags missing doc path
        _, _, r = self._rpc(tok, "tools/call", {"name": "dev_audit_pack", "arguments": {}})
        self.assertIn("MISSING_DOC_CODE_PATH", r["result"]["content"][0]["text"])

        # Debt scan flags missing trigger
        _, _, r = self._rpc(tok, "tools/call", {"name": "dev_debt_scan", "arguments": {}})
        debt = json.loads(r["result"]["content"][0]["text"])
        self.assertEqual(debt["total"], 1)
        self.assertEqual(debt["missing_triggers"], 1)

        # Atomic patch + backup + verify
        _, _, r = self._rpc(
            tok,
            "tools/call",
            {
                "name": "dev_ast_patch",
                "arguments": {
                    "edits": [{"path": "src/app.py", "hunks": [{"old": "'hi ' + name", "new": "f'hello {name}'"}]}]
                },
            },
        )
        self.assertFalse(r["result"]["isError"])
        self.assertIn("f'hello {name}'", (self.repo / "src" / "app.py").read_text())

        # Protected config write denied
        _, _, r = self._rpc(
            tok,
            "tools/call",
            {"name": "dev_ast_patch", "arguments": {"edits": [{"path": ".gemini-devkit.json", "content": "{}"}]}},
        )
        self.assertTrue(r["result"]["isError"])

        # Allowlisted verify succeeds; unknown check rejected
        _, _, r = self._rpc(tok, "tools/call", {"name": "dev_fast_verify", "arguments": {"checks": ["py_compile", "git_status"], "files": ["src/app.py"]}})
        self.assertFalse(r["result"]["isError"])
        _, _, r = self._rpc(tok, "tools/call", {"name": "dev_fast_verify", "arguments": {"checks": ["rm -rf /"]}})
        self.assertTrue(r["result"]["isError"])


if __name__ == "__main__":
    unittest.main(verbosity=2)
