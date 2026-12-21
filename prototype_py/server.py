#!/usr/bin/env python3
"""
gemini-web-mcp Python prototype (pure Python 3.9+ stdlib).

Validates the exact architecture before compiling the Rust production binary
via GitHub Actions:
  - Streamable HTTP MCP endpoint (`/mcp`) with honest ToolAnnotations
  - OAuth 2.1 + PKCE (S256) + Dynamic Client Registration (`/register`)
    + RFC 9728 / RFC 8414 metadata + owner passcode consent page with CSRF
  - Optional static Bearer token for local/CLI debugging
  - Strict Path Jail + sensitive file blocklist (reads & writes)
  - 8 tools: dev_design_pack, dev_audit_pack, dev_pack_slices,
    dev_trace_symbol, dev_debt_scan, dev_git_safe_diff,
    dev_ast_patch (atomic + backup + py_compile rollback),
    dev_fast_verify (strictly allowlisted argv runners, zero shell=True)
"""
from __future__ import annotations

import ast
import base64
import hashlib
import hmac
import html
import json
import os
import pathlib
import re
import secrets
import shutil
import sqlite3
import subprocess
import sys
import threading
import time
import urllib.parse
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any

PROTOCOL_VERSIONS = ("2025-11-25", "2025-06-18", "2025-03-26", "2024-11-05")
SKIP_DIRS = {
    ".git",
    "node_modules",
    ".venv",
    "venv",
    "__pycache__",
    "target",
    "dist",
    "build",
    ".gradle",
    ".idea",
    ".next",
    ".pytest_cache",
    ".mypy_cache",
    ".ruff_cache",
    ".tmp_agent",
}
TEXT_EXTS = {
    ".py",
    ".rs",
    ".ts",
    ".tsx",
    ".js",
    ".jsx",
    ".mjs",
    ".cjs",
    ".kt",
    ".kts",
    ".java",
    ".go",
    ".c",
    ".h",
    ".cpp",
    ".hpp",
    ".json",
    ".toml",
    ".yaml",
    ".yml",
    ".md",
    ".txt",
    ".sh",
    ".sql",
    ".html",
    ".css",
    ".xml",
    ".gradle",
    ".ini",
    ".cfg",
}

SENSITIVE_NAME_PATTERNS = (
    re.compile(r"^\.env(?:\..+)?$", re.I),
    re.compile(r"\.(?:pem|key|p12|pfx|jks|keystore)$", re.I),
    re.compile(r"^id_(?:rsa|dsa|ecdsa|ed25519)(?:\..+)?$", re.I),
    re.compile(r"^(?:hosts\.yml|\.netrc|\.pypirc|\.npmrc|credentials\.json|service[-_]?account.*\.json)$", re.I),
    re.compile(r"\.sqlite3?(?:-(?:wal|shm|journal))?$", re.I),
)
SENSITIVE_PATH_PARTS = {".ssh", ".gnupg", ".aws", ".kube"}
SENSITIVE_REL_SUFFIXES = (".git/config", ".git/credentials", ".config/gh/hosts.yml")
WRITE_PROTECTED_NAMES = {".gemini-devkit.json", "trusted_checks.json"}
WRITE_PROTECTED_PARTS = {".git", ".ssh", ".gnupg", ".aws", ".kube"}

DEBT_RE = re.compile(r"(?:#|//)\s*(shortcut|ponytail)\s*:\s*(.+)", re.I)
TRIGGER_RE = re.compile(r"\b(?:when|if|once|after|upgrade|revisit|replace|until|before|trigger|>=|<=|>|<)\b", re.I)
MD_CODE_PATH_RE = re.compile(r"`([A-Za-z0-9_.\-]+/[A-Za-z0-9_./\-]+\.[A-Za-z0-9]{1,8})`")


class SecurityError(Exception):
    pass


class Config:
    def __init__(self) -> None:
        self.bind = os.environ.get("BIND_ADDR", "127.0.0.1")
        self.port = int(os.environ.get("PORT", "8787"))
        self.public_base_url = os.environ.get("PUBLIC_BASE_URL", f"http://127.0.0.1:{self.port}").rstrip("/")
        self.allowed_root = pathlib.Path(os.environ.get("ALLOWED_ROOT", os.getcwd())).expanduser().resolve()
        self.state_dir = pathlib.Path(
            os.environ.get("STATE_DIR", str(pathlib.Path.home() / ".local/share/gemini-web-mcp"))
        ).expanduser().resolve()
        self.owner_passcode = os.environ.get("OWNER_PASSCODE", "")
        self.static_bearer_token = os.environ.get("STATIC_BEARER_TOKEN", "")
        self.max_output_chars = int(os.environ.get("MAX_OUTPUT_CHARS", "32000"))
        self.max_body_bytes = int(os.environ.get("MAX_BODY_BYTES", str(1024 * 1024)))
        self.rate_limit_per_min = int(os.environ.get("RATE_LIMIT_PER_MIN", "90"))
        self.access_ttl = int(os.environ.get("ACCESS_TOKEN_TTL_SECS", "86400"))
        self.refresh_ttl = int(os.environ.get("REFRESH_TOKEN_TTL_SECS", str(30 * 86400)))
        self.allow_http_redirect_localhost = os.environ.get("ALLOW_LOCALHOST_REDIRECT", "true").lower() == "true"
        self.enable_write = os.environ.get("ENABLE_WRITE_TOOL", "true").lower() == "true"
        self.enable_verify = os.environ.get("ENABLE_VERIFY_TOOL", "true").lower() == "true"


class RateLimiter:
    def __init__(self, limit_per_min: int) -> None:
        self.limit = max(1, limit_per_min)
        self._lock = threading.RLock()
        self._buckets: dict[str, list[float]] = {}

    def allow(self, key: str) -> bool:
        now = time.monotonic()
        cutoff = now - 60.0
        with self._lock:
            arr = [t for t in self._buckets.get(key, []) if t >= cutoff]
            if len(arr) >= self.limit:
                self._buckets[key] = arr
                return False
            arr.append(now)
            self._buckets[key] = arr
            return True


class LoginGuard:
    def __init__(self, max_attempts: int = 5, lock_secs: int = 900) -> None:
        self.max_attempts = max_attempts
        self.lock_secs = lock_secs
        self._lock = threading.RLock()
        self._fails: dict[str, tuple[int, float]] = {}

    def is_locked(self, ip: str) -> bool:
        now = time.time()
        with self._lock:
            cnt, until = self._fails.get(ip, (0, 0.0))
            if until > now:
                return True
            if until and until <= now:
                self._fails.pop(ip, None)
            return False

    def record_failure(self, ip: str) -> None:
        now = time.time()
        with self._lock:
            cnt, until = self._fails.get(ip, (0, 0.0))
            if until and until <= now:
                cnt = 0
            cnt += 1
            lock_until = now + self.lock_secs if cnt >= self.max_attempts else 0.0
            self._fails[ip] = (cnt, lock_until)

    def reset(self, ip: str) -> None:
        with self._lock:
            self._fails.pop(ip, None)


def _b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _sha256_hex(val: str) -> str:
    return hashlib.sha256(val.encode("utf-8")).hexdigest()


def _verify_pkce_s256(verifier: str, challenge: str) -> bool:
    if not verifier or len(verifier) < 43 or len(verifier) > 128:
        return False
    digest = _b64url(hashlib.sha256(verifier.encode("ascii")).digest())
    return hmac.compare_digest(digest, challenge)


def _hash_passcode(passcode: str, salt: bytes | None = None) -> str:
    if salt is None:
        salt = secrets.token_bytes(16)
    dk = hashlib.pbkdf2_hmac("sha256", passcode.encode("utf-8"), salt, 200_000)
    return f"pbkdf2_sha256$200000${salt.hex()}${dk.hex()}"


def _verify_passcode(passcode: str, stored: str) -> bool:
    if not stored:
        return False
    parts = stored.split("$")
    if len(parts) != 4 or parts[0] != "pbkdf2_sha256":
        return False
    iters = int(parts[1])
    salt = bytes.fromhex(parts[2])
    expected = parts[3]
    actual = hashlib.pbkdf2_hmac("sha256", passcode.encode("utf-8"), salt, iters).hex()
    return hmac.compare_digest(actual, expected)


class OAuthStore:
    def __init__(self, cfg: Config) -> None:
        self.cfg = cfg
        cfg.state_dir.mkdir(parents=True, exist_ok=True)
        try:
            os.chmod(cfg.state_dir, 0o700)
        except OSError:
            pass
        self.db_path = cfg.state_dir / "state.sqlite3"
        self.audit_path = cfg.state_dir / "audit.jsonl"
        self.backup_dir = cfg.state_dir / "backups"
        self.backup_dir.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        self._conn = sqlite3.connect(str(self.db_path), check_same_thread=False)
        self._conn.execute("PRAGMA journal_mode=WAL")
        self._conn.execute("PRAGMA busy_timeout=3000")
        self._init_schema()
        self.passcode_hash = _hash_passcode(cfg.owner_passcode) if cfg.owner_passcode else ""

    def _init_schema(self) -> None:
        self._conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS clients (
                client_id TEXT PRIMARY KEY,
                client_secret_hash TEXT,
                client_name TEXT,
                redirect_uris_json TEXT NOT NULL,
                auth_method TEXT NOT NULL,
                created_at REAL NOT NULL
            );
            CREATE TABLE IF NOT EXISTS csrf_tokens (
                token TEXT PRIMARY KEY,
                params_json TEXT NOT NULL,
                expires_at REAL NOT NULL
            );
            CREATE TABLE IF NOT EXISTS auth_codes (
                code_hash TEXT PRIMARY KEY,
                client_id TEXT NOT NULL,
                redirect_uri TEXT NOT NULL,
                code_challenge TEXT NOT NULL,
                scope TEXT NOT NULL,
                expires_at REAL NOT NULL,
                used INTEGER NOT NULL DEFAULT 0
            );
            CREATE TABLE IF NOT EXISTS tokens (
                token_hash TEXT PRIMARY KEY,
                kind TEXT NOT NULL,
                client_id TEXT NOT NULL,
                scope TEXT NOT NULL,
                expires_at REAL NOT NULL,
                revoked INTEGER NOT NULL DEFAULT 0
            );
            """
        )
        self._conn.commit()

    def audit(self, entry: dict[str, Any]) -> None:
        entry = {"ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), **entry}
        line = json.dumps(entry, ensure_ascii=False) + "\n"
        with self._lock:
            with self.audit_path.open("a", encoding="utf-8") as fh:
                fh.write(line)

    def _validate_redirect_uri(self, uri: str) -> bool:
        try:
            u = urllib.parse.urlparse(uri)
        except Exception:
            return False
        if u.fragment or not u.scheme or not u.netloc:
            return False
        if u.scheme == "https":
            return True
        if u.scheme == "http" and self.cfg.allow_http_redirect_localhost:
            return u.hostname in ("127.0.0.1", "localhost", "::1")
        return False

    def register_client(self, payload: dict[str, Any]) -> dict[str, Any]:
        uris = payload.get("redirect_uris")
        if not isinstance(uris, list) or not uris or not all(isinstance(u, str) for u in uris):
            raise ValueError("redirect_uris must be a non-empty array of strings")
        if not all(self._validate_redirect_uri(u) for u in uris):
            raise ValueError("redirect_uris must use https:// (or localhost http:// for dev)")
        auth_method = str(payload.get("token_endpoint_auth_method") or "none")
        if auth_method not in ("none", "client_secret_post", "client_secret_basic"):
            auth_method = "none"
        client_id = "mcp_" + secrets.token_urlsafe(18)
        client_secret = None
        secret_hash = None
        if auth_method != "none":
            client_secret = "mcs_" + secrets.token_urlsafe(28)
            secret_hash = _sha256_hex(client_secret)
        name = str(payload.get("client_name") or "MCP Client")[:120]
        now = time.time()
        with self._lock:
            self._conn.execute(
                "INSERT INTO clients(client_id, client_secret_hash, client_name, redirect_uris_json, auth_method, created_at) VALUES(?,?,?,?,?,?)",
                (client_id, secret_hash, name, json.dumps(uris), auth_method, now),
            )
            self._conn.commit()
        resp: dict[str, Any] = {
            "client_id": client_id,
            "client_id_issued_at": int(now),
            "client_name": name,
            "redirect_uris": uris,
            "grant_types": ["authorization_code", "refresh_token"],
            "response_types": ["code"],
            "token_endpoint_auth_method": auth_method,
        }
        if client_secret:
            resp["client_secret"] = client_secret
            resp["client_secret_expires_at"] = 0
        return resp

    def get_client(self, client_id: str) -> dict[str, Any] | None:
        with self._lock:
            row = self._conn.execute(
                "SELECT client_id, client_secret_hash, client_name, redirect_uris_json, auth_method FROM clients WHERE client_id=?",
                (client_id,),
            ).fetchone()
        if not row:
            return None
        return {
            "client_id": row[0],
            "client_secret_hash": row[1],
            "client_name": row[2],
            "redirect_uris": json.loads(row[3]),
            "auth_method": row[4],
        }

    def create_csrf(self, params: dict[str, str]) -> str:
        tok = secrets.token_urlsafe(24)
        with self._lock:
            self._conn.execute("DELETE FROM csrf_tokens WHERE expires_at < ?", (time.time(),))
            self._conn.execute(
                "INSERT INTO csrf_tokens(token, params_json, expires_at) VALUES(?,?,?)",
                (tok, json.dumps(params), time.time() + 600),
            )
            self._conn.commit()
        return tok

    def consume_csrf(self, tok: str) -> dict[str, str] | None:
        with self._lock:
            row = self._conn.execute(
                "SELECT params_json, expires_at FROM csrf_tokens WHERE token=?",
                (tok,),
            ).fetchone()
            self._conn.execute("DELETE FROM csrf_tokens WHERE token=?", (tok,))
            self._conn.commit()
        if not row or row[1] < time.time():
            return None
        return json.loads(row[0])

    def issue_code(self, client_id: str, redirect_uri: str, code_challenge: str, scope: str) -> str:
        code = secrets.token_urlsafe(32)
        with self._lock:
            self._conn.execute(
                "INSERT INTO auth_codes(code_hash, client_id, redirect_uri, code_challenge, scope, expires_at, used) VALUES(?,?,?,?,?,?,0)",
                (_sha256_hex(code), client_id, redirect_uri, code_challenge, scope, time.time() + 120),
            )
            self._conn.commit()
        return code

    def exchange_code(
        self, code: str, client_id: str, redirect_uri: str, verifier: str, client_secret: str | None
    ) -> dict[str, Any]:
        client = self.get_client(client_id)
        if not client:
            raise PermissionError("invalid_client")
        if client["auth_method"] != "none":
            if not client_secret or not hmac.compare_digest(
                _sha256_hex(client_secret), client["client_secret_hash"] or ""
            ):
                raise PermissionError("invalid_client")
        ch = _sha256_hex(code)
        with self._lock:
            row = self._conn.execute(
                "SELECT client_id, redirect_uri, code_challenge, scope, expires_at, used FROM auth_codes WHERE code_hash=?",
                (ch,),
            ).fetchone()
            if not row:
                raise PermissionError("invalid_grant")
            c_id, r_uri, challenge, scope, exp, used = row
            if used or exp < time.time() or c_id != client_id or r_uri != redirect_uri:
                self._conn.execute("UPDATE auth_codes SET used=1 WHERE code_hash=?", (ch,))
                self._conn.commit()
                raise PermissionError("invalid_grant")
            if not _verify_pkce_s256(verifier, challenge):
                raise PermissionError("invalid_grant")
            self._conn.execute("UPDATE auth_codes SET used=1 WHERE code_hash=?", (ch,))
            self._conn.commit()
        return self._mint_tokens(client_id, scope)

    def refresh_token(self, refresh: str, client_id: str | None, client_secret: str | None) -> dict[str, Any]:
        rh = _sha256_hex(refresh)
        with self._lock:
            row = self._conn.execute(
                "SELECT client_id, scope, expires_at, revoked FROM tokens WHERE token_hash=? AND kind='refresh'",
                (rh,),
            ).fetchone()
            if not row or row[3] or row[2] < time.time():
                raise PermissionError("invalid_grant")
            stored_client_id, scope, _, _ = row
            if client_id and client_id != stored_client_id:
                raise PermissionError("invalid_grant")
            client = self.get_client(stored_client_id)
            if client and client["auth_method"] != "none":
                if not client_secret or not hmac.compare_digest(
                    _sha256_hex(client_secret), client["client_secret_hash"] or ""
                ):
                    raise PermissionError("invalid_client")
            self._conn.execute("UPDATE tokens SET revoked=1 WHERE token_hash=?", (rh,))
            self._conn.commit()
        return self._mint_tokens(stored_client_id, scope)

    def _mint_tokens(self, client_id: str, scope: str) -> dict[str, Any]:
        now = time.time()
        at = "gwm_at_" + secrets.token_urlsafe(32)
        rt = "gwm_rt_" + secrets.token_urlsafe(32)
        with self._lock:
            self._conn.execute(
                "INSERT INTO tokens(token_hash, kind, client_id, scope, expires_at, revoked) VALUES(?,?,?,?,?,0)",
                (_sha256_hex(at), "access", client_id, scope, now + self.cfg.access_ttl),
            )
            self._conn.execute(
                "INSERT INTO tokens(token_hash, kind, client_id, scope, expires_at, revoked) VALUES(?,?,?,?,?,0)",
                (_sha256_hex(rt), "refresh", client_id, scope, now + self.cfg.refresh_ttl),
            )
            self._conn.commit()
        return {
            "access_token": at,
            "refresh_token": rt,
            "token_type": "Bearer",
            "expires_in": self.cfg.access_ttl,
            "scope": scope,
        }

    def verify_bearer(self, token: str) -> str | None:
        if not token:
            return None
        if self.cfg.static_bearer_token and hmac.compare_digest(token, self.cfg.static_bearer_token):
            return "static_bearer"
        th = _sha256_hex(token)
        with self._lock:
            row = self._conn.execute(
                "SELECT client_id, expires_at, revoked FROM tokens WHERE token_hash=? AND kind='access'",
                (th,),
            ).fetchone()
        if not row or row[2] or row[1] < time.time():
            return None
        return str(row[0])

    def revoke(self, token: str) -> None:
        if not token:
            return
        with self._lock:
            self._conn.execute("UPDATE tokens SET revoked=1 WHERE token_hash=?", (_sha256_hex(token),))
            self._conn.commit()


# ---------------------------------------------------------------------------
# Security: Path Jail & Sensitive File Protection
# ---------------------------------------------------------------------------

def is_sensitive_path(rel_posix: str, for_write: bool = False) -> bool:
    p = pathlib.PurePosixPath(rel_posix)
    parts_lower = [pt.lower() for pt in p.parts]
    name = p.name
    if any(pt in SENSITIVE_PATH_PARTS for pt in parts_lower):
        return True
    if any(rel_posix.lower().endswith(sfx) for sfx in SENSITIVE_REL_SUFFIXES):
        return True
    for rx in SENSITIVE_NAME_PATTERNS:
        if rx.search(name):
            return True
    if for_write:
        if any(pt in WRITE_PROTECTED_PARTS for pt in parts_lower):
            return True
        if name in WRITE_PROTECTED_NAMES:
            return True
    return False


def resolve_repo(cfg: Config, repo_dir: str = "") -> pathlib.Path:
    root = cfg.allowed_root
    if not repo_dir or repo_dir.strip() in ("", "."):
        return root
    raw = repo_dir.strip()
    cand = pathlib.Path(raw)
    if not cand.is_absolute():
        cand = root / cand
    resolved = cand.resolve()
    if resolved != root and root not in resolved.parents:
        raise SecurityError(f"repo_dir escapes ALLOWED_ROOT: {repo_dir!r}")
    if not resolved.is_dir():
        raise SecurityError(f"repo_dir does not exist: {repo_dir!r}")
    return resolved


def safe_path(cfg: Config, repo: pathlib.Path, rel_path: str, for_write: bool = False) -> pathlib.Path:
    cleaned = rel_path.strip().replace("\\", "/").lstrip("/")
    if not cleaned or "\x00" in cleaned:
        raise SecurityError(f"Unsafe path: {rel_path!r}")
    pure = pathlib.PurePosixPath(cleaned)
    if ".." in pure.parts:
        raise SecurityError(f"Path traversal blocked: {rel_path!r}")
    if is_sensitive_path(cleaned, for_write=for_write):
        raise SecurityError(f"Access denied to protected/sensitive path: {cleaned!r}")
    # Resolve existing prefix for new files to prevent symlink escape.
    target = repo / pure
    probe = target
    while not probe.exists() and probe != probe.parent:
        probe = probe.parent
    probe_res = probe.resolve()
    if probe_res != cfg.allowed_root and cfg.allowed_root not in probe_res.parents:
        raise SecurityError(f"Symlink escape blocked: {rel_path!r}")
    if probe_res != repo and repo not in probe_res.parents:
        raise SecurityError(f"Path escapes repo root: {rel_path!r}")
    final_res = target.resolve(strict=False)
    if final_res != repo and repo not in final_res.parents:
        raise SecurityError(f"Resolved path escapes repo root: {rel_path!r}")
    rel_final = final_res.relative_to(repo).as_posix()
    if is_sensitive_path(rel_final, for_write=for_write):
        raise SecurityError(f"Resolved path is protected/sensitive: {rel_final!r}")
    return final_res


def _iter_repo_files(cfg: Config, repo: pathlib.Path, scopes: list[str] | None = None) -> list[pathlib.Path]:
    bases: list[pathlib.Path] = []
    if scopes:
        for sc in scopes:
            try:
                p = safe_path(cfg, repo, sc, for_write=False)
            except SecurityError:
                continue
            bases.append(p)
    else:
        bases = [repo]
    out: list[pathlib.Path] = []
    seen: set[pathlib.Path] = set()
    for base in bases:
        if base.is_file():
            if base not in seen:
                seen.add(base)
                out.append(base)
            continue
        for dirpath, dirnames, filenames in os.walk(base, followlinks=False):
            dirnames[:] = sorted(d for d in dirnames if d not in SKIP_DIRS)
            for fn in sorted(filenames):
                fp = pathlib.Path(dirpath) / fn
                if fp.is_symlink():
                    continue
                if fp.suffix.lower() not in TEXT_EXTS and fn not in ("Makefile", "Dockerfile", "AGENTS.md"):
                    continue
                try:
                    rel = fp.relative_to(repo).as_posix()
                except ValueError:
                    continue
                if is_sensitive_path(rel, for_write=False):
                    continue
                if fp not in seen:
                    seen.add(fp)
                    out.append(fp)
    return out


def _truncate(text: str, limit: int) -> str:
    if len(text) <= limit:
        return text
    return text[:limit] + f"\n... [TRUNCATED at {limit}/{len(text)} chars]"


# ---------------------------------------------------------------------------
# Engine: 8 MCP Tools
# ---------------------------------------------------------------------------

def _outline_file(fp: pathlib.Path) -> list[str]:
    try:
        src = fp.read_text("utf-8", errors="ignore")
    except OSError:
        return []
    lines = src.splitlines()
    out: list[str] = []
    if fp.suffix == ".py":
        try:
            tree = ast.parse(src)
            for node in tree.body:
                if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                    kind = "class" if isinstance(node, ast.ClassDef) else "def"
                    out.append(f"L{node.lineno}: {kind} {node.name}")
            return out[:40]
        except SyntaxError:
            pass
    sym_re = re.compile(r"^\s*(?:pub\s+)?(?:async\s+)?(?:fn|struct|enum|trait|impl|class|fun|interface|export\s+(?:default\s+)?(?:function|class|const|interface|type))\s+([A-Za-z_][A-Za-z0-9_]*)")
    for idx, ln in enumerate(lines, 1):
        if sym_re.match(ln):
            out.append(f"L{idx}: {ln.strip()[:100]}")
            if len(out) >= 40:
                break
    return out


def tool_design_pack(cfg: Config, args: dict[str, Any]) -> str:
    repo = resolve_repo(cfg, str(args.get("repo_dir", "")))
    keywords = [str(k).lower() for k in (args.get("keywords") or []) if str(k).strip()]
    targets = [str(t) for t in (args.get("target_files") or []) if str(t).strip()]
    max_chars = min(int(args.get("max_chars") or cfg.max_output_chars), cfg.max_output_chars)
    files = _iter_repo_files(cfg, repo)
    parts: list[str] = [f"# Design Pack ({repo.name})", f"Total indexed files: {len(files)}"]
    scored: list[tuple[int, pathlib.Path]] = []
    for fp in files:
        rel = fp.relative_to(repo).as_posix()
        score = sum(3 for kw in keywords if kw in rel.lower())
        if keywords and score == 0:
            try:
                head = fp.read_text("utf-8", errors="ignore")[:4000].lower()
                score += sum(1 for kw in keywords if kw in head)
            except OSError:
                pass
        if score > 0 or not keywords:
            scored.append((score, fp))
    scored.sort(key=lambda x: (-x[0], x[1].as_posix()))
    parts.append("## Top Matching Files & Outlines")
    for _, fp in scored[:18]:
        rel = fp.relative_to(repo).as_posix()
        outline = _outline_file(fp)
        parts.append(f"- `{rel}`" + (": " + " | ".join(outline[:8]) if outline else ""))
    if targets:
        parts.append("## Target Contracts")
        for t in targets[:8]:
            p = safe_path(cfg, repo, t, for_write=False)
            if p.is_file():
                body = p.read_text("utf-8", errors="ignore")
                parts.append(f"### `{p.relative_to(repo).as_posix()}`\n```\n{_truncate(body, 3000)}\n```")
    return _truncate("\n".join(parts), max_chars)


def _is_inside_quotes(prefix: str, check_single: bool = True) -> bool:
    in_double = False
    in_single = False
    escaped = False
    for ch in prefix:
        if escaped:
            escaped = False
            continue
        if ch == "\\" and (in_double or in_single):
            escaped = True
            continue
        if ch == '"' and not in_single:
            in_double = not in_double
        elif check_single and ch == "'" and not in_double:
            in_single = not in_single
    return in_double or in_single


def _doc_path_exists(repo: pathlib.Path, doc_file: pathlib.Path, ref_path: str) -> bool:
    if (repo / ref_path).exists():
        return True
    parent = doc_file.parent
    if (parent / ref_path).exists():
        return True
    if parent.name == "references" and (parent.parent / ref_path).exists():
        return True
    return False


def tool_audit_pack(cfg: Config, args: dict[str, Any]) -> str:
    repo = resolve_repo(cfg, str(args.get("repo_dir", "")))
    targets = [str(t) for t in (args.get("targets") or []) if str(t).strip()]
    max_chars = min(int(args.get("max_chars") or cfg.max_output_chars), cfg.max_output_chars)
    files = _iter_repo_files(cfg, repo, targets or None)
    debt = tool_debt_scan(cfg, {"repo_dir": str(args.get("repo_dir", "")), "paths": targets})
    doc_issues: list[str] = []
    findings: list[str] = []
    for fp in files:
        rel = fp.relative_to(repo).as_posix()
        try:
            text = fp.read_text("utf-8", errors="ignore")
        except OSError:
            continue
        if fp.suffix == ".md":
            for m in MD_CODE_PATH_RE.finditer(text):
                ref = m.group(1)
                if not _doc_path_exists(repo, fp, ref):
                    doc_issues.append(f"{rel}: MISSING_DOC_CODE_PATH `{ref}`")
        if fp.suffix == ".py":
            if "shell=True" in text:
                findings.append(f"{rel}: PY_SHELL_TRUE")
            if re.search(r"except\s*:\s*\n\s*pass\b", text):
                findings.append(f"{rel}: BARE_EXCEPT_PASS")
        if len(text.splitlines()) > 1000:
            findings.append(f"{rel}: LARGE_FILE ({len(text.splitlines())} lines)")
    parts = [
        f"# Audit Pack ({repo.name})",
        f"Scanned files: {len(files)}",
        f"Shortcut debt items: {debt['total']} (missing triggers: {debt['missing_triggers']})",
        "## Static Findings",
        "\n".join(f"- {f}" for f in sorted(findings)[:50]) or "- (none)",
        "## Doc Code Path Checks",
        "\n".join(f"- {d}" for d in sorted(doc_issues)[:30]) or "- (none)",
    ]
    return _truncate("\n".join(parts), max_chars)


def tool_pack_slices(cfg: Config, args: dict[str, Any]) -> str:
    repo = resolve_repo(cfg, str(args.get("repo_dir", "")))
    max_chars = min(int(args.get("max_chars") or cfg.max_output_chars), cfg.max_output_chars)
    parts: list[str] = []
    for rel in args.get("files") or []:
        p = safe_path(cfg, repo, str(rel), for_write=False)
        if p.is_file():
            outline = _outline_file(p)
            parts.append(f"## Outline `{p.relative_to(repo).as_posix()}`\n" + ("\n".join(outline) or "(no symbols)"))
    for spec in args.get("slices") or []:
        raw = str(spec)
        if ":" not in raw:
            continue
        rel, ranges = raw.split(":", 1)
        p = safe_path(cfg, repo, rel, for_write=False)
        if not p.is_file():
            continue
        lines = p.read_text("utf-8", errors="ignore").splitlines()
        out_lines = [f"## Slice `{p.relative_to(repo).as_posix()}` ({ranges})"]
        for r in ranges.split(","):
            r = r.strip()
            if "-" in r:
                a, b = r.split("-", 1)
                start, end = max(1, int(a)), min(len(lines), int(b))
            else:
                start = end = max(1, min(len(lines), int(r)))
            for ln in range(start, end + 1):
                out_lines.append(f"{ln:5d} | {lines[ln - 1]}")
        parts.append("\n".join(out_lines))
    grep_pat = str(args.get("grep") or "").strip()
    if grep_pat:
        rx = re.compile(re.escape(grep_pat))
        hits: list[str] = []
        for fp in _iter_repo_files(cfg, repo):
            rel = fp.relative_to(repo).as_posix()
            try:
                for idx, ln in enumerate(fp.read_text("utf-8", errors="ignore").splitlines(), 1):
                    if rx.search(ln):
                        hits.append(f"{rel}:{idx}: {ln.strip()[:120]}")
                        if len(hits) >= 80:
                            break
            except OSError:
                continue
            if len(hits) >= 80:
                break
        parts.append(f"## Grep `{grep_pat}`\n" + ("\n".join(hits) or "(no matches)"))
    return _truncate("\n\n".join(parts) or "(empty pack)", max_chars)


def tool_trace_symbol(cfg: Config, args: dict[str, Any]) -> str:
    repo = resolve_repo(cfg, str(args.get("repo_dir", "")))
    symbol = str(args.get("symbol") or "").strip()
    if not symbol:
        raise ValueError("symbol is required")
    scopes = [str(s) for s in (args.get("scopes") or []) if str(s).strip()]
    callers_only = bool(args.get("callers_only", False))
    max_results = min(int(args.get("max_results") or 60), 200)
    word_re = re.compile(rf"\b{re.escape(symbol)}\b")
    def_re = re.compile(rf"\b(?:def|class|fn|struct|enum|trait|fun|function|interface|type|const|let)\s+{re.escape(symbol)}\b")
    hits: list[str] = []
    for fp in _iter_repo_files(cfg, repo, scopes or None):
        rel = fp.relative_to(repo).as_posix()
        try:
            lines = fp.read_text("utf-8", errors="ignore").splitlines()
        except OSError:
            continue
        for idx, ln in enumerate(lines, 1):
            if not word_re.search(ln):
                continue
            tag = "[DEF]" if def_re.search(ln) else "[CALL]"
            if callers_only and tag == "[DEF]":
                continue
            hits.append(f"{tag} {rel}:{idx}: {ln.strip()[:140]}")
            if len(hits) >= max_results:
                return "\n".join(hits)
    return "\n".join(hits) or "(no matches)"


def tool_debt_scan(cfg: Config, args: dict[str, Any]) -> dict[str, Any]:
    repo = resolve_repo(cfg, str(args.get("repo_dir", "")))
    paths = [str(p) for p in (args.get("paths") or []) if str(p).strip()]
    items: list[dict[str, Any]] = []
    missing = 0
    for fp in _iter_repo_files(cfg, repo, paths or None):
        rel = fp.relative_to(repo).as_posix()
        try:
            lines = fp.read_text("utf-8", errors="ignore").splitlines()
        except OSError:
            continue
        check_single = fp.suffix.lower() != ".rs"
        for idx, ln in enumerate(lines, 1):
            m = DEBT_RE.search(ln)
            if not m or _is_inside_quotes(ln[: m.start()], check_single=check_single):
                continue
            body = m.group(2).strip()
            has_trigger = bool(TRIGGER_RE.search(body))
            if not has_trigger:
                missing += 1
            items.append({"file": rel, "line": idx, "kind": m.group(1).lower(), "text": body[:160], "has_trigger": has_trigger})
    return {"total": len(items), "missing_triggers": missing, "items": items[:100]}


def tool_git_safe_diff(cfg: Config, args: dict[str, Any]) -> str:
    repo = resolve_repo(cfg, str(args.get("repo_dir", "")))
    max_chars = min(int(args.get("max_chars") or cfg.max_output_chars), cfg.max_output_chars)
    cmd = ["git", "--no-pager", "diff", "--no-ext-diff"]
    if args.get("staged"):
        cmd.append("--staged")
    if args.get("stat_only"):
        cmd.append("--stat")
    paths = args.get("paths") or []
    if paths:
        cmd.append("--")
        for p in paths:
            rp = safe_path(cfg, repo, str(p), for_write=False)
            cmd.append(rp.relative_to(repo).as_posix())
    r = subprocess.run(cmd, cwd=str(repo), capture_output=True, text=True, timeout=20)
    out = (r.stdout + ("\n" + r.stderr if r.stderr else "")).strip()
    return _truncate(out or "(no diff)", max_chars)


def _apply_hunk(text: str, hunk: dict[str, Any]) -> str:
    if "old" in hunk:
        old = str(hunk["old"])
        new = str(hunk.get("new", ""))
        if not old:
            raise ValueError("Hunk 'old' must be non-empty")
        cnt = text.count(old)
        if cnt == 0:
            raise ValueError(f"old anchor not found: {old[:60]!r}")
        if cnt > 1 and not hunk.get("replace_all", False):
            raise ValueError(f"old anchor matched {cnt} times: {old[:60]!r}")
        return text.replace(old, new) if hunk.get("replace_all") else text.replace(old, new, 1)
    if "insert_after" in hunk:
        anchor = str(hunk["insert_after"])
        new = str(hunk.get("new", ""))
        cnt = text.count(anchor)
        if cnt != 1:
            raise ValueError(f"insert_after matched {cnt} times (must be 1)")
        idx = text.find(anchor) + len(anchor)
        sep = "" if (not new or anchor.endswith("\n") or new.startswith("\n")) else "\n"
        return text[:idx] + sep + new + text[idx:]
    if "start_anchor" in hunk and "end_anchor" in hunk:
        sa, ea = str(hunk["start_anchor"]), str(hunk["end_anchor"])
        new = str(hunk.get("new", ""))
        s_idx = text.find(sa)
        if s_idx == -1:
            raise ValueError(f"start_anchor not found: {sa[:60]!r}")
        e_idx = text.find(ea, s_idx + len(sa))
        if e_idx == -1:
            raise ValueError(f"end_anchor not found: {ea[:60]!r}")
        return text[:s_idx] + new + text[e_idx + len(ea):]
    raise ValueError(f"Unsupported hunk keys: {sorted(hunk.keys())}")


def tool_ast_patch(cfg: Config, store: OAuthStore, args: dict[str, Any]) -> dict[str, Any]:
    if not cfg.enable_write:
        raise SecurityError("dev_ast_patch is disabled by server policy")
    repo = resolve_repo(cfg, str(args.get("repo_dir", "")))
    edits = args.get("edits")
    if not isinstance(edits, list) or not edits:
        raise ValueError("edits must be a non-empty list")
    dry_run = bool(args.get("dry_run", False))
    staged: list[tuple[pathlib.Path, str, str, bool]] = []
    errors: list[str] = []
    for ed in edits:
        rel_in = str(ed.get("path") or "")
        try:
            target = safe_path(cfg, repo, rel_in, for_write=True)
            existed = target.exists()
            orig = target.read_text("utf-8") if existed else ""
            if "content" in ed:
                updated = str(ed["content"])
            elif "hunks" in ed and isinstance(ed["hunks"], list):
                if not existed:
                    raise ValueError(f"Cannot apply hunks to non-existent file: {rel_in}")
                updated = orig
                for h in ed["hunks"]:
                    updated = _apply_hunk(updated, h)
            else:
                raise ValueError(f"Edit for {rel_in} must specify 'content' or 'hunks'")
            if target.suffix == ".py":
                ast.parse(updated, filename=target.name)
            staged.append((target, orig, updated, existed))
        except Exception as exc:
            errors.append(f"{rel_in}: {exc}")
    if errors:
        return {"ok": False, "dry_run": dry_run, "errors": errors, "files": []}
    results: list[dict[str, Any]] = []
    ts_tag = time.strftime("%Y%m%dT%H%M%SZ", time.gmtime()) + "_" + secrets.token_hex(4)
    for target, orig, updated, existed in staged:
        rel = target.relative_to(repo).as_posix()
        backup_rel = None
        if not dry_run:
            if existed:
                bpath = store.backup_dir / ts_tag / rel
                bpath.parent.mkdir(parents=True, exist_ok=True)
                bpath.write_text(orig, encoding="utf-8")
                backup_rel = str(bpath.relative_to(store.backup_dir))
            target.parent.mkdir(parents=True, exist_ok=True)
            tmp = target.with_name(f".{target.name}.gwm_tmp_{secrets.token_hex(4)}")
            tmp.write_text(updated, encoding="utf-8")
            os.replace(tmp, target)
        results.append({"path": rel, "existed": existed, "bytes_before": len(orig), "bytes_after": len(updated), "backup": backup_rel})
    return {"ok": True, "dry_run": dry_run, "files": results, "errors": []}


def tool_fast_verify(cfg: Config, args: dict[str, Any]) -> dict[str, Any]:
    if not cfg.enable_verify:
        raise SecurityError("dev_fast_verify is disabled by server policy")
    repo = resolve_repo(cfg, str(args.get("repo_dir", "")))
    checks = args.get("checks") or ["git_status", "debt_scan"]
    files = [str(f) for f in (args.get("files") or []) if str(f).strip()]
    safe_files = [safe_path(cfg, repo, f, for_write=False).relative_to(repo).as_posix() for f in files]
    results: list[dict[str, Any]] = []
    all_ok = True
    for chk in checks:
        chk = str(chk)
        if chk == "py_compile":
            py_files = [f for f in safe_files if f.endswith(".py")]
            if not py_files:
                results.append({"check": chk, "ok": True, "output": "(no .py files specified)"})
                continue
            r = subprocess.run([sys.executable, "-m", "py_compile", *py_files], cwd=str(repo), capture_output=True, text=True, timeout=30)
            ok = r.returncode == 0
            all_ok = all_ok and ok
            results.append({"check": chk, "ok": ok, "output": _truncate((r.stdout + r.stderr).strip(), 4000)})
        elif chk == "unittest":
            cmd = [sys.executable, "-m", "unittest", "discover"]
            r = subprocess.run(cmd, cwd=str(repo), capture_output=True, text=True, timeout=60)
            ok = r.returncode == 0
            all_ok = all_ok and ok
            results.append({"check": chk, "ok": ok, "output": _truncate((r.stdout + r.stderr).strip(), 6000)})
        elif chk == "pytest":
            if not shutil.which("pytest"):
                results.append({"check": chk, "ok": False, "output": "pytest not installed"})
                all_ok = False
                continue
            cmd = ["pytest", "-q"]
            r = subprocess.run(cmd, cwd=str(repo), capture_output=True, text=True, timeout=60)
            ok = r.returncode == 0
            all_ok = all_ok and ok
            results.append({"check": chk, "ok": ok, "output": _truncate((r.stdout + r.stderr).strip(), 6000)})
        elif chk == "git_status":
            r = subprocess.run(["git", "--no-pager", "status", "--short"], cwd=str(repo), capture_output=True, text=True, timeout=15)
            ok = r.returncode == 0
            all_ok = all_ok and ok
            results.append({"check": chk, "ok": ok, "output": _truncate((r.stdout + r.stderr).strip(), 4000)})
        elif chk == "git_diff_stat":
            r = subprocess.run(["git", "--no-pager", "diff", "--no-ext-diff", "--stat"], cwd=str(repo), capture_output=True, text=True, timeout=15)
            ok = r.returncode == 0
            all_ok = all_ok and ok
            results.append({"check": chk, "ok": ok, "output": _truncate((r.stdout + r.stderr).strip(), 4000)})
        elif chk == "debt_scan":
            res = tool_debt_scan(cfg, {"repo_dir": str(args.get("repo_dir", ""))})
            results.append({"check": chk, "ok": True, "output": json.dumps({"total": res["total"], "missing_triggers": res["missing_triggers"]})})
        else:
            all_ok = False
            results.append({"check": chk, "ok": False, "output": f"Disallowed check name: {chk!r}"})
    return {"ok": all_ok, "results": results}


def tool_specs(cfg: Config) -> list[dict[str, Any]]:
    ro = {"readOnlyHint": True, "destructiveHint": False, "idempotentHint": True, "openWorldHint": False}
    specs = [
        {
            "name": "dev_design_pack",
            "description": "One-shot repository design & contract pack with file outlines and matched targets.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "keywords": {"type": "array", "items": {"type": "string"}},
                    "target_files": {"type": "array", "items": {"type": "string"}},
                    "repo_dir": {"type": "string"},
                    "max_chars": {"type": "integer"},
                },
                "required": ["keywords"],
            },
            "annotations": ro,
        },
        {
            "name": "dev_audit_pack",
            "description": "3-hop static audit radar: large files, Python anti-patterns, debt count, doc path checks.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "targets": {"type": "array", "items": {"type": "string"}},
                    "repo_dir": {"type": "string"},
                    "max_chars": {"type": "integer"},
                },
            },
            "annotations": ro,
        },
        {
            "name": "dev_pack_slices",
            "description": "Batch multi-file outlines, line-range slices ('a.py:1-40'), and literal grep.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "files": {"type": "array", "items": {"type": "string"}},
                    "slices": {"type": "array", "items": {"type": "string"}},
                    "grep": {"type": "string"},
                    "repo_dir": {"type": "string"},
                    "max_chars": {"type": "integer"},
                },
            },
            "annotations": ro,
        },
        {
            "name": "dev_trace_symbol",
            "description": "Denoised symbol tracer tagging [DEF] vs [CALL], with optional callers_only filter.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "symbol": {"type": "string"},
                    "scopes": {"type": "array", "items": {"type": "string"}},
                    "callers_only": {"type": "boolean"},
                    "max_results": {"type": "integer"},
                    "repo_dir": {"type": "string"},
                },
                "required": ["symbol"],
            },
            "annotations": ro,
        },
        {
            "name": "dev_debt_scan",
            "description": "Scan shortcut:/ponytail: technical debt comments and flag missing upgrade triggers.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "paths": {"type": "array", "items": {"type": "string"}},
                    "repo_dir": {"type": "string"},
                },
            },
            "annotations": ro,
        },
        {
            "name": "dev_git_safe_diff",
            "description": "Read-only git diff --no-ext-diff inside authorized workspace.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "paths": {"type": "array", "items": {"type": "string"}},
                    "staged": {"type": "boolean"},
                    "stat_only": {"type": "boolean"},
                    "repo_dir": {"type": "string"},
                    "max_chars": {"type": "integer"},
                },
            },
            "annotations": ro,
        },
    ]
    if cfg.enable_write:
        specs.append(
            {
                "name": "dev_ast_patch",
                "description": "Atomic multi-file writer & zero-line-number hunk patcher with backup & Python syntax validation.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "edits": {"type": "array", "items": {"type": "object"}},
                        "repo_dir": {"type": "string"},
                        "dry_run": {"type": "boolean"},
                    },
                    "required": ["edits"],
                },
                "annotations": {"readOnlyHint": False, "destructiveHint": True, "idempotentHint": False, "openWorldHint": False},
            }
        )
    if cfg.enable_verify:
        specs.append(
            {
                "name": "dev_fast_verify",
                "description": "Run allowlisted verification checks (py_compile, unittest, pytest, git_status, git_diff_stat, debt_scan).",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "checks": {"type": "array", "items": {"type": "string"}},
                        "files": {"type": "array", "items": {"type": "string"}},
                        "repo_dir": {"type": "string"},
                    },
                },
                "annotations": {"readOnlyHint": False, "destructiveHint": False, "idempotentHint": True, "openWorldHint": False},
            }
        )
    return specs


def dispatch_tool(cfg: Config, store: OAuthStore, name: str, args: dict[str, Any]) -> dict[str, Any]:
    try:
        if name == "dev_design_pack":
            txt = tool_design_pack(cfg, args)
            return {"content": [{"type": "text", "text": txt}], "isError": False}
        if name == "dev_audit_pack":
            txt = tool_audit_pack(cfg, args)
            return {"content": [{"type": "text", "text": txt}], "isError": False}
        if name == "dev_pack_slices":
            txt = tool_pack_slices(cfg, args)
            return {"content": [{"type": "text", "text": txt}], "isError": False}
        if name == "dev_trace_symbol":
            txt = tool_trace_symbol(cfg, args)
            return {"content": [{"type": "text", "text": txt}], "isError": False}
        if name == "dev_debt_scan":
            res = tool_debt_scan(cfg, args)
            return {"content": [{"type": "text", "text": json.dumps(res, ensure_ascii=False, indent=2)}], "isError": False}
        if name == "dev_git_safe_diff":
            txt = tool_git_safe_diff(cfg, args)
            return {"content": [{"type": "text", "text": txt}], "isError": False}
        if name == "dev_ast_patch":
            res = tool_ast_patch(cfg, store, args)
            return {"content": [{"type": "text", "text": json.dumps(res, ensure_ascii=False, indent=2)}], "isError": not res["ok"]}
        if name == "dev_fast_verify":
            res = tool_fast_verify(cfg, args)
            return {"content": [{"type": "text", "text": json.dumps(res, ensure_ascii=False, indent=2)}], "isError": not res["ok"]}
        return {"content": [{"type": "text", "text": f"Unknown tool: {name}"}], "isError": True}
    except SecurityError as exc:
        return {"content": [{"type": "text", "text": f"SECURITY_DENIED: {exc}"}], "isError": True}
    except Exception as exc:
        return {"content": [{"type": "text", "text": f"TOOL_ERROR: {exc}"}], "isError": True}


# ---------------------------------------------------------------------------
# HTTP Server
# ---------------------------------------------------------------------------

def make_handler(cfg: Config, store: OAuthStore, limiter: RateLimiter, login_guard: LoginGuard):
    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, format: str, *args: Any) -> None:
            pass

        def _client_ip(self) -> str:
            cf = self.headers.get("CF-Connecting-IP")
            if cf:
                return cf.strip()
            return self.client_address[0] if self.client_address else "unknown"

        def _send_bytes(self, status: int, body: bytes, content_type: str, extra_headers: dict[str, str] | None = None) -> None:
            self.send_response(status)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("X-Frame-Options", "DENY")
            if extra_headers:
                for k, v in extra_headers.items():
                    self.send_header(k, v)
            self.end_headers()
            if body:
                self.wfile.write(body)

        def _send_json(self, status: int, obj: Any, extra_headers: dict[str, str] | None = None) -> None:
            self._send_bytes(status, json.dumps(obj, ensure_ascii=False).encode("utf-8"), "application/json", extra_headers)

        def _read_body(self) -> bytes | None:
            length_hdr = self.headers.get("Content-Length", "0")
            try:
                length = int(length_hdr)
            except ValueError:
                return None
            if length < 0 or length > cfg.max_body_bytes:
                return None
            return self.rfile.read(length) if length > 0 else b""

        def _resource_meta_url(self) -> str:
            return f"{cfg.public_base_url}/.well-known/oauth-protected-resource"

        def _extract_bearer(self) -> str:
            auth = self.headers.get("Authorization", "")
            if auth.lower().startswith("bearer "):
                return auth[7:].strip()
            return ""

        def _parse_basic(self) -> tuple[str | None, str | None]:
            auth = self.headers.get("Authorization", "")
            if auth.lower().startswith("basic "):
                try:
                    raw = base64.b64decode(auth[6:].strip()).decode("utf-8")
                    if ":" in raw:
                        u, p = raw.split(":", 1)
                        return urllib.parse.unquote(u), urllib.parse.unquote(p)
                except Exception:
                    return None, None
            return None, None

        def do_OPTIONS(self) -> None:
            self._send_bytes(
                HTTPStatus.NO_CONTENT,
                b"",
                "text/plain",
                {
                    "Access-Control-Allow-Methods": "GET, POST, DELETE, OPTIONS",
                    "Access-Control-Allow-Headers": "Authorization, Content-Type, Accept, Mcp-Session-Id, MCP-Protocol-Version",
                },
            )

        def do_GET(self) -> None:
            parsed = urllib.parse.urlparse(self.path)
            path = parsed.path
            if path == "/healthz":
                self._send_json(200, {"ok": True, "service": "gemini-web-mcp-py"})
                return
            if path in ("/.well-known/oauth-protected-resource", "/.well-known/oauth-protected-resource/mcp"):
                self._send_json(
                    200,
                    {
                        "resource": f"{cfg.public_base_url}/mcp",
                        "authorization_servers": [cfg.public_base_url],
                        "bearer_methods_supported": ["header"],
                        "scopes_supported": ["mcp:read", "mcp:write", "mcp:verify"],
                    },
                )
                return
            if path == "/.well-known/oauth-authorization-server":
                self._send_json(
                    200,
                    {
                        "issuer": cfg.public_base_url,
                        "authorization_endpoint": f"{cfg.public_base_url}/authorize",
                        "token_endpoint": f"{cfg.public_base_url}/token",
                        "registration_endpoint": f"{cfg.public_base_url}/register",
                        "revocation_endpoint": f"{cfg.public_base_url}/revoke",
                        "response_types_supported": ["code"],
                        "grant_types_supported": ["authorization_code", "refresh_token"],
                        "code_challenge_methods_supported": ["S256"],
                        "token_endpoint_auth_methods_supported": ["none", "client_secret_post", "client_secret_basic"],
                        "scopes_supported": ["mcp:read", "mcp:write", "mcp:verify"],
                    },
                )
                return
            if path == "/authorize":
                qs = {k: v[0] for k, v in urllib.parse.parse_qs(parsed.query).items()}
                client_id = qs.get("client_id", "")
                redirect_uri = qs.get("redirect_uri", "")
                code_challenge = qs.get("code_challenge", "")
                method = qs.get("code_challenge_method", "")
                response_type = qs.get("response_type", "")
                scope = qs.get("scope", "mcp:read mcp:write mcp:verify")
                state = qs.get("state", "")
                client = store.get_client(client_id)
                if (
                    not client
                    or redirect_uri not in client["redirect_uris"]
                    or response_type != "code"
                    or method != "S256"
                    or not code_challenge
                ):
                    self._send_json(400, {"error": "invalid_request"})
                    return
                csrf = store.create_csrf(
                    {
                        "client_id": client_id,
                        "redirect_uri": redirect_uri,
                        "code_challenge": code_challenge,
                        "scope": scope,
                        "state": state,
                    }
                )
                page = f"""<!doctype html>
<html lang="zh-CN"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Authorize MCP Access</title>
<style>body{{font-family:system-ui,sans-serif;max-width:440px;margin:48px auto;padding:0 16px;background:#f7f5ef;color:#111}}
.card{{background:#fff;border:2px solid #111;padding:24px;box-shadow:4px 4px 0 #111}}
input,button{{width:100%;box-sizing:border-box;padding:10px;margin-top:12px;font-size:15px}}
button{{background:#111;color:#fff;border:0;cursor:pointer}}button:disabled{{opacity:.6}}</style></head>
<body><div class="card"><h2>授权接入 gemini-web-mcp</h2>
<p>客户端：<b>{html.escape(client['client_name'])}</b></p>
<p>回调：<code>{html.escape(redirect_uri)}</code></p>
<p>权限范围：<code>{html.escape(scope)}</code></p>
<form method="POST" action="/authorize" onsubmit="var b=this.querySelector('button');if(b){{b.disabled=true;b.textContent='正在跳转回客户端...';}}">
<input type="hidden" name="csrf" value="{html.escape(csrf)}">
<label>主人口令：<input type="password" name="passcode" required autofocus></label>
<button type="submit">确认授权</button>
</form></div></body></html>""".encode("utf-8")
                self._send_bytes(200, page, "text/html; charset=utf-8", {"Content-Security-Policy": "default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; form-action 'self'"})
                return
            if path == "/mcp":
                self._send_bytes(405, b"Method Not Allowed", "text/plain", {"Allow": "POST, DELETE, OPTIONS"})
                return
            self._send_json(404, {"error": "not_found"})

        def do_DELETE(self) -> None:
            if urllib.parse.urlparse(self.path).path == "/mcp":
                self._send_bytes(204, b"", "text/plain")
                return
            self._send_json(404, {"error": "not_found"})

        def do_POST(self) -> None:
            path = urllib.parse.urlparse(self.path).path
            ip = self._client_ip()
            if not limiter.allow(f"ip:{ip}"):
                self._send_json(429, {"error": "rate_limit_exceeded"})
                return
            raw = self._read_body()
            if raw is None:
                self._send_json(413, {"error": "payload_too_large"})
                return
            if path == "/register":
                try:
                    payload = json.loads(raw.decode("utf-8"))
                    reg = store.register_client(payload)
                    self._send_json(201, reg)
                except Exception as exc:
                    self._send_json(400, {"error": "invalid_client_metadata", "error_description": str(exc)})
                return
            if path == "/authorize":
                if login_guard.is_locked(ip):
                    self._send_json(429, {"error": "temporarily_locked"})
                    return
                form = {k: v[0] for k, v in urllib.parse.parse_qs(raw.decode("utf-8")).items()}
                params = store.consume_csrf(form.get("csrf", ""))
                if not params:
                    err_page = "<!doctype html><html lang='zh-CN'><meta charset='utf-8'><body><h2>授权页面已提交或已过期</h2><p>请关闭此页，回到 Gemini 重新点击连接。</p></body></html>".encode("utf-8")
                    self._send_bytes(400, err_page, "text/html; charset=utf-8", {"Content-Security-Policy": "default-src 'none'"})
                    return
                if not _verify_passcode(form.get("passcode", ""), store.passcode_hash):
                    login_guard.record_failure(ip)
                    store.audit({"event": "oauth_login_failed", "ip": ip})
                    self._send_bytes(403, b"Invalid passcode", "text/plain")
                    return
                login_guard.reset(ip)
                code = store.issue_code(
                    params["client_id"], params["redirect_uri"], params["code_challenge"], params["scope"]
                )
                q = {"code": code}
                if params.get("state"):
                    q["state"] = params["state"]
                sep = "&" if "?" in params["redirect_uri"] else "?"
                loc = params["redirect_uri"] + sep + urllib.parse.urlencode(q)
                loc_html = html.escape(loc)
                loc_js = json.dumps(loc).replace("</", "<\\/")
                store.audit({"event": "oauth_code_issued", "ip": ip, "client_id": params["client_id"]})
                bridge = f"""<!doctype html><html lang="zh-CN"><head><meta charset="utf-8"><meta http-equiv="refresh" content="0;url={loc_html}"><title>授权成功</title></head><body><h2>授权成功</h2><p><a href="{loc_html}">点击返回客户端</a></p><script>window.location.replace({loc_js});</script></body></html>""".encode("utf-8")
                self._send_bytes(200, bridge, "text/html; charset=utf-8", {"Content-Security-Policy": "default-src 'none'; script-src 'unsafe-inline'"})
                return
            if path == "/token":
                ctype = self.headers.get("Content-Type", "")
                if "application/json" in ctype:
                    data = json.loads(raw.decode("utf-8") or "{}")
                else:
                    data = {k: v[0] for k, v in urllib.parse.parse_qs(raw.decode("utf-8")).items()}
                bu, bp = self._parse_basic()
                client_id = data.get("client_id") or bu or ""
                client_secret = data.get("client_secret") or bp
                grant = data.get("grant_type", "")
                try:
                    if grant == "authorization_code":
                        tok = store.exchange_code(
                            data.get("code", ""),
                            client_id,
                            data.get("redirect_uri", ""),
                            data.get("code_verifier", ""),
                            client_secret,
                        )
                        self._send_json(200, tok)
                        return
                    if grant == "refresh_token":
                        tok = store.refresh_token(data.get("refresh_token", ""), client_id or None, client_secret)
                        self._send_json(200, tok)
                        return
                    self._send_json(400, {"error": "unsupported_grant_type"})
                except PermissionError as exc:
                    self._send_json(400, {"error": str(exc)})
                return
            if path == "/revoke":
                data = {k: v[0] for k, v in urllib.parse.parse_qs(raw.decode("utf-8")).items()}
                store.revoke(data.get("token", ""))
                self._send_json(200, {"ok": True})
                return
            if path == "/mcp":
                subject = store.verify_bearer(self._extract_bearer())
                if not subject:
                    self._send_json(
                        401,
                        {"error": "unauthorized"},
                        {
                            "WWW-Authenticate": f'Bearer realm="gemini-web-mcp", resource_metadata="{self._resource_meta_url()}"'
                        },
                    )
                    return
                if not limiter.allow(f"sub:{subject}"):
                    self._send_json(429, {"error": "rate_limit_exceeded"})
                    return
                try:
                    msg = json.loads(raw.decode("utf-8"))
                except Exception:
                    self._send_json(400, {"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": "Parse error"}})
                    return
                t0 = time.monotonic()
                resp_obj = self._handle_rpc(msg, subject)
                if resp_obj is None:
                    self._send_bytes(202, b"", "application/json")
                    return
                extra = {}
                if isinstance(msg, dict) and msg.get("method") == "initialize":
                    extra["Mcp-Session-Id"] = secrets.token_hex(16)
                store.audit(
                    {
                        "event": "mcp_rpc",
                        "subject": subject,
                        "method": msg.get("method") if isinstance(msg, dict) else "batch",
                        "tool": msg.get("params", {}).get("name") if isinstance(msg, dict) and msg.get("method") == "tools/call" else None,
                        "ms": round((time.monotonic() - t0) * 1000, 1),
                    }
                )
                self._send_json(200, resp_obj, extra)
                return
            self._send_json(404, {"error": "not_found"})

        def _handle_rpc(self, msg: Any, subject: str) -> Any:
            if isinstance(msg, list):
                out = [self._handle_single_rpc(m, subject) for m in msg]
                out = [x for x in out if x is not None]
                return out or None
            return self._handle_single_rpc(msg, subject)

        def _handle_single_rpc(self, msg: dict[str, Any], subject: str) -> dict[str, Any] | None:
            if not isinstance(msg, dict):
                return {"jsonrpc": "2.0", "id": None, "error": {"code": -32600, "message": "Invalid Request"}}
            method = str(msg.get("method") or "")
            req_id = msg.get("id")
            if "id" not in msg or method.startswith("notifications/"):
                return None
            params = msg.get("params") or {}
            if method == "initialize":
                req_ver = str(params.get("protocolVersion") or "2025-06-18")
                ver = req_ver if req_ver in PROTOCOL_VERSIONS else "2025-06-18"
                return {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {
                        "protocolVersion": ver,
                        "capabilities": {"tools": {"listChanged": False}},
                        "serverInfo": {"name": "gemini-web-mcp-py", "version": "0.1.0"},
                    },
                }
            if method == "ping":
                return {"jsonrpc": "2.0", "id": req_id, "result": {}}
            if method == "tools/list":
                return {"jsonrpc": "2.0", "id": req_id, "result": {"tools": tool_specs(cfg)}}
            if method == "tools/call":
                tname = str(params.get("name") or "")
                targs = params.get("arguments") or {}
                if not isinstance(targs, dict):
                    return {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32602, "message": "arguments must be an object"}}
                res = dispatch_tool(cfg, store, tname, targs)
                return {"jsonrpc": "2.0", "id": req_id, "result": res}
            return {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32601, "message": f"Method not found: {method}"}}

    return Handler


def main() -> None:
    cfg = Config()
    if not cfg.owner_passcode and not cfg.static_bearer_token:
        raise SystemExit("ERROR: Set OWNER_PASSCODE and/or STATIC_BEARER_TOKEN before starting.")
    store = OAuthStore(cfg)
    limiter = RateLimiter(cfg.rate_limit_per_min)
    guard = LoginGuard()
    srv = ThreadingHTTPServer((cfg.bind, cfg.port), make_handler(cfg, store, limiter, guard))
    print(f"gemini-web-mcp Python prototype listening on http://{cfg.bind}:{cfg.port}/mcp (root={cfg.allowed_root})")
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        srv.server_close()


if __name__ == "__main__":
    main()
