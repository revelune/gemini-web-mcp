# gemini-web-mcp

Secure **Streamable HTTP MCP server** ported from the core engine ideas of [`aiignite/gemini-desktop-devkit`](https://github.com/aiignite/gemini-desktop-devkit), designed to connect **Gemini Web Custom Apps** (`gemini.google.com`) to a local workspace over **Cloudflare Tunnel**.

## Highlights

- **Built in Rust** (`axum` + `tokio` + `rusqlite` + `ignore` + `argon2`), with a pure Python 3.9+ stdlib prototype under `prototype_py/` for rapid protocol/security verification.
- **GitHub Actions builds** for both `linux-arm64` (`ubuntu-24.04-arm`) and `linux-amd64` (`ubuntu-24.04`) — zero local compilation required.
- **OAuth 2.1 + PKCE (S256) + Dynamic Client Registration (`/register`)** with RFC 9728 (`/.well-known/oauth-protected-resource`) and RFC 8414 (`/.well-known/oauth-authorization-server`) discovery, CSRF-protected owner passcode consent page, per-IP brute-force lockout, refresh-token rotation, and optional static Bearer token for CLI tests.
- **Layered Security**:
  - Honest MCP `ToolAnnotations` (read tools marked read-only; `dev_ast_patch` marked destructive/non-read-only; `dev_fast_verify` marked non-read-only).
  - Scope enforcement (`mcp:read`, `mcp:write`, `mcp:verify`).
  - Strict Path Jail rooted at `ALLOWED_ROOT` (canonicalizes nearest existing ancestor to block `../` traversal and symlink escapes even on new files).
  - Sensitive file blocklist for both reads and writes (`.env*`, `*.pem`, `*.key`, `*.keystore`, `id_rsa*`, `id_ed25519*`, `.ssh/`, `hosts.yml`, `*.sqlite3*`, `.git/config`, etc.).
  - Protected write rules (blocks writing into `.git/`, `.ssh/`, `STATE_DIR`, `.gemini-devkit.json`, and `trusted_checks.json`).
  - Allowlisted argv execution in `dev_fast_verify` (never `sh -c`). Owner-defined checks can be registered outside the workspace in `$STATE_DIR/trusted_checks.json`.
  - Automatic file backups under `$STATE_DIR/backups/` before `dev_ast_patch` overwrites any file, plus Python AST syntax validation before commit.
  - Per-IP & per-subject rate limiting, request body cap (`1MB`), output cap (`32KB`), and JSONL audit log without secret or file-content logging.

## Tools (8)

| Tool | Scope | Mode | Purpose |
| :--- | :--- | :--- | :--- |
| `dev_design_pack` | `mcp:read` | Read-only | Keyword-ranked files, symbol outlines, and target contracts |
| `dev_audit_pack` | `mcp:read` | Read-only | Large-file radar, Python anti-patterns, debt count, Markdown code-path checks |
| `dev_pack_slices` | `mcp:read` | Read-only | Batch outlines, line-range slices (`path:1-40`), and literal grep |
| `dev_trace_symbol` | `mcp:read` | Read-only | Tags `[DEF]` vs `[CALL]` with optional `callers_only` filter |
| `dev_debt_scan` | `mcp:read` | Read-only | Scans `shortcut:` / `ponytail:` comments and flags missing upgrade triggers |
| `dev_git_safe_diff` | `mcp:read` | Read-only | `git --no-pager diff --no-ext-diff` inside authorized workspace |
| `dev_ast_patch` | `mcp:write` | Write | Atomic multi-file write / zero-line-number hunk patch with backup & Python syntax check |
| `dev_fast_verify` | `mcp:verify` | Exec | Allowlisted checks (`py_compile`, `unittest`, `pytest`, `git_status`, `git_diff_stat`, `debt_scan`, `check_docs`, plus `$STATE_DIR/trusted_checks.json`) |

## Swarm Mode & Ported DevKit Assets (v0.3.0)

Includes **20 MCP tools** (10 core + 10 swarm), plus **13 adapted generic skills**, **6 reference cards**, and **5 deterministic Python 3.9+ offline scripts** under `skills/` (ported and de-macOS'd from `aiignite/gemini-desktop-devkit`):

- New core MCP tools: `dev_3hop_review_pack` (compact diff + 1-hop related files + static audit) and `dev_snapshot_pack` (deterministic `mtime=0` `.tar.gz` snapshot outside workspace with SHA-256)
- Ready-to-paste Gemini Web Gems: `docs/GEMS_PACK.md` (4 consolidated Gems) & `docs/GEMINI_WEB_SWARM_PROMPT.md`
- Offline cached scripts (`skills/`): `_cache_store.py`, `_ast_probes.py`, `freeze_signatures.py`, `build_3hop_review_pack.py`, `pack_repo_snapshot.py`

### Swarm Tools

- `swarm_init` / `swarm_status` / `swarm_monitor` / `swarm_close` (refuses closing until every worker is approved by `@verifier`)
- `swarm_register` (strict disjoint `owned_files` collision checking)
- `swarm_freeze_contracts` (Wave 0.5 signature freeze into `CONTRACTS.md`)
- `swarm_apply_batch` (enforces `owned_files` boundary, backs up files, auto-posts `ready-for-review` to `@verifier`)
- `swarm_post` (enforces `Author != Reviewer`: blocks self-approval)
- `swarm_wait_for_update` (long-poll relay tool powered by `tokio::sync::Notify`, wakes Gemini Web Task Mode immediately when another agent posts)
- `swarm_dispatch` (optional concurrent OpenAI-compat / Anthropic API workers + cold-start `@verifier`; degrades cleanly to `bundle_staged_no_api_key` when no key is set)

See `docs/GEMINI_WEB_SWARM_PROMPT.md` for a ready-to-paste Gemini Web Orchestrator Gem prompt.

## Quick Start

1. Copy `deploy/config.env.example` to `~/.config/gemini-web-mcp/env` (`chmod 600`) and set `PUBLIC_BASE_URL`, `ALLOWED_ROOT`, and `OWNER_PASSCODE`.
2. Download the matching binary from GitHub Actions artifacts (`gemini-web-mcp-linux-arm64` or `gemini-web-mcp-linux-amd64`), verify its `.sha256`, and install it to `/usr/local/bin/gemini-web-mcp`.
3. Point a Cloudflare Tunnel (`cloudflared`) hostname at `http://127.0.0.1:8787` (see `deploy/cloudflared-config.example.yml`).
4. In `gemini.google.com`, go to **Settings → Connected Apps → Custom apps → Add a custom app**, enter `https://<your-domain>/mcp`, and complete the owner passcode consent popup.

## Local Python Prototype Verification

```bash
python3 -m unittest discover -s prototype_py -p 'test_*.py' -v
```

## License

MIT
