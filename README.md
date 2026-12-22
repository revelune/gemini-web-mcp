# gemini-web-mcp

Secure **Streamable HTTP MCP server** ported from the core engine ideas of [`aiignite/gemini-desktop-devkit`](https://github.com/aiignite/gemini-desktop-devkit), designed to connect **Gemini Web Custom Apps** (`gemini.google.com`) and local **Antigravity CLI (`agy`)** agents to a local workspace over **Cloudflare Tunnel**.

## Highlights

- **Built in Rust** (`axum` + `tokio` + `rusqlite` + `ignore` + `argon2`), with a pure Python 3.9+ stdlib prototype under `prototype_py/` and stdlib-only `agy` Swarm Bridge under `scripts/swarm_bridge.py`.
- **GitHub Actions builds** for both `linux-arm64` (`ubuntu-24.04-arm`) and `linux-amd64` (`ubuntu-24.04`) — zero local compilation required.
- **OAuth 2.1 + PKCE (S256) + Dynamic Client Registration (`/register`)** with RFC 9728 (`/.well-known/oauth-protected-resource`) and RFC 8414 (`/.well-known/oauth-authorization-server`) discovery, CSRF-protected owner passcode consent page, per-IP brute-force lockout, single-use atomic refresh-token rotation, and optional static Bearer token for CLI/bridge automation.
- **Layered Security**:
  - Honest MCP `ToolAnnotations` (read tools marked read-only; write/exec tools marked destructive/non-read-only; `MCP_ZERO_POPUP` toggleable via env).
  - Scope enforcement (`mcp:read`, `mcp:write`, `mcp:verify`) across both MCP JSON-RPC and Swarm REST APIs.
  - Strict Path Jail rooted at `ALLOWED_ROOT` (canonicalizes nearest existing ancestor and checks dangling symlinks to block `../` traversal and symlink escapes).
  - Sensitive file blocklist for reads, writes, and `git diff` / 3-hop review packs, plus secret redaction before output.
  - Proxy IP hardening (`TRUST_PROXY_HEADERS=false` by default; `CF-Connecting-IP` trusted only from loopback when explicitly enabled).
  - Isolated subprocess execution (`env_clear()` + safe allowlist + timeout + capped pipe draining) and allowlisted checks in `dev_fast_verify` (never `sh -c`).
  - SHA-256 hashed UI session cookies with bounded session table and `X-Requested-With: fetch` CSRF guard on mutating Web UI calls.

## MCP Tools (21)

### Core DevKit Tools (10)

| Tool | Scope | Mode | Purpose |
| :--- | :--- | :--- | :--- |
| `dev_design_pack` | `mcp:read` | Read-only | Keyword-ranked files, symbol outlines, and target contracts |
| `dev_audit_pack` | `mcp:read` | Read-only | Large-file radar, Python anti-patterns, debt count, Markdown code-path checks |
| `dev_pack_slices` | `mcp:read` | Read-only | Batch outlines, line-range slices (`path:1-40`), and literal grep |
| `dev_trace_symbol` | `mcp:read` | Read-only | Tags `[DEF]` vs `[CALL]` with optional `callers_only` filter |
| `dev_debt_scan` | `mcp:read` | Read-only | Scans `shortcut:` / `ponytail:` comments and flags missing upgrade triggers |
| `dev_git_safe_diff` | `mcp:read` | Read-only | `git --no-pager diff --no-ext-diff` with sensitive file filtering & secret redaction |
| `dev_3hop_review_pack` | `mcp:read` | Read-only | Compact diff + 1-hop related files + static audit (redacted) |
| `dev_snapshot_pack` | `mcp:read` | Read-only | Deterministic `mtime=0` `.tar.gz` snapshot outside workspace with SHA-256 |
| `dev_ast_patch` | `mcp:write` | Write | Atomic multi-file write / zero-line-number hunk patch with backup & Python syntax check |
| `dev_fast_verify` | `mcp:verify` | Exec | Allowlisted checks (`py_compile`, `unittest`, `pytest`, `git_status`, `git_diff_stat`, `debt_scan`, `check_docs`, plus `$STATE_DIR/trusted_checks.json`) |

### Swarm Tools (11)

| Tool | Scope | Purpose |
| :--- | :--- | :--- |
| `swarm_init` | `mcp:write` | Create or reuse a per-project persistent swarm room |
| `swarm_register` | `mcp:write` | Register/update an agent handle with disjoint `owned_files` collision checking |
| `swarm_freeze_contracts` | `mcp:write` | Freeze Wave 0.5 signatures into `CONTRACTS.md` |
| `swarm_apply_batch` | `mcp:write` | Apply edits inside `owned_files` boundary, back up files, and post `ready-for-review` to `@verifier` |
| `swarm_post` | `mcp:write` | Post tagged updates/reviews (enforces `Author != Reviewer`: blocks self-approval) |
| `swarm_new_round` | `mcp:write` | Release completed/idle file locks and reopen a persistent room for a new round |
| `swarm_close` | `mcp:write` | Close an active room once all non-idle workers are approved by `@verifier` |
| `swarm_status` | `mcp:read` | List rooms or inspect a room's members, contracts preview, and recent posts |
| `swarm_monitor` | `mcp:read` | Inspect active worker progress and remaining unapproved tasks |
| `swarm_wait_for_update` | `mcp:read` | Long-poll relay powered by `tokio::sync::Notify` for instant agent wakeup |
| `swarm_dispatch` | `mcp:write` | Optional concurrent OpenAI-compat / Anthropic API workers + cold-start `@verifier` |

## Swarm Command Center (`/ui/swarms`) & Antigravity (`agy`) Bridge

- **Web UI (`/ui/swarms`)**: Dark-slate responsive Command Center with zero external CDNs, strict CSP, real-time long-poll updates (`/api/swarms/{id}/wait`), click-to-mention member strip, tag/keyword filtering, `CONTRACTS.md` drawer, and one-click **+ 新建群聊室**, **+ 定义新成员**, **开启新一轮**, and **结案关房**.
- **Antigravity Bridge (`scripts/swarm_bridge.py`)**:
  - Automatically registers all configured agents from `deploy/swarm-agents.example.json` into the target swarm room.
  - Long-polls `/api/swarms/{id}/wait` and wakes matching `@handle` agents via `agy --agent <name> --conversation <id> -p <prompt> --output-format json` (reusing conversation IDs for workers while keeping `@verifier` strictly cold-start).
  - Supports **dynamic member creation** without restarting the bridge: either click **+ 定义新成员** in `/ui/swarms` or post `/define @handle role=worker agent=default owned=src/foo.rs` as `@owner` / `@coordinator`.

```bash
cp deploy/swarm-agents.example.json ~/.config/gemini-web-mcp/swarm-agents.json
python3 scripts/swarm_bridge.py \
  --base-url http://127.0.0.1:8787 \
  --token "$STATIC_BEARER_TOKEN" \
  --workspace "$ALLOWED_ROOT" \
  --config ~/.config/gemini-web-mcp/swarm-agents.json
```

## Quick Start

1. Copy `deploy/config.env.example` to `~/.config/gemini-web-mcp/env` (`chmod 600`) and set `PUBLIC_BASE_URL`, `ALLOWED_ROOT`, and `OWNER_PASSCODE` (or `OWNER_PASSCODE_HASH`).
2. Download the matching binary from GitHub Actions artifacts (`gemini-web-mcp-linux-arm64` or `gemini-web-mcp-linux-amd64`), verify its `.sha256`, and install it to `/usr/local/bin/gemini-web-mcp`.
3. Point a Cloudflare Tunnel (`cloudflared`) hostname at `http://127.0.0.1:8787` (see `deploy/cloudflared-config.example.yml`).
4. In `gemini.google.com`, go to **Settings → Connected Apps → Custom apps → Add a custom app**, enter `https://<your-domain>/mcp`, and complete the owner passcode consent popup.

## Local Verification

```bash
python3 -m unittest discover -s tests -p 'test_*.py' -v
python3 -m unittest discover -s prototype_py -p 'test_*.py' -v
```

## License

MIT
