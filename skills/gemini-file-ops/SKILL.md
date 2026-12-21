---
name: gemini-file-ops
description: Zero-popup Gemini App local/cloud file routing, batch patching, and 8-second deterministic seam/AST/security verification (`dev_fast_verify` + `_ast_probes.py`).
allowed-tools: client default_api
---
# gemini-file-ops

Single source of truth (SSOT) for **Gemini App dual-plane tool routing** and **deterministic offline verification**.

## Gemini App Dual-Plane Physics (Local Mac vs. Cloud VM)

- **Local Mac (`client:*`, Connected Folders)**: Holds real repo, Git, and `.venv`. Hard constraints: `<= 4` concurrent `client:*` calls/turn, `RequiresNetworkAccess: false` for zero popups, and a **10s sync timeout** (keep routine commands **`< 8s`** to avoid extra LLM polling turns). Never invoke unrequested external MCP tools.
- **Cloud VM (`execute_bash`, `invoke_subagent`)**: Isolated Linux container with no 4-concurrency cap and full HTML/PDF/Python analysis stack. Use zero-token transfer (`dev_snapshot_pack` -> `materialize_contrib` for local->cloud; `stage_for_device` -> `dev_ast_patch` for cloud->local).
- **Resident Local Scripts (Zero `get_skill_resources` Waste)**:
  - `DEVKIT_SKILLS="<repo_root>/packages/gemini-desktop-devkit/skills"`
  - `dev_fast_verify` (domain-routed fast gate) & `_ast_probes.py` (pure-stdlib, runnable both locally and on Cloud VM snapshots): `$DEVKIT_SKILLS/gemini-file-ops/scripts/`

## Steps

1. **Slice-First Read, Fast Search & Batch Patch (`RequiresNetworkAccess: false`)**:
   - **No Full-File Reads `> 400L`**: Never call `dev_pack_slices` without line bounds on local files `> 400` lines; use `nl -ba <file> | sed -n 'a,bp'` via `dev_fast_verify` (prints exact line numbers while cutting ~85% tokens). For `10+` files, use `dev_pack_slices` or `trace "<symbol>"`.
   - **Anchor Before Edit**: Before calling `dev_ast_patch` on large files, run `grep -n` to lock exact start/end line numbers and avoid blind line-range retries.
   - **Fast Cross-Module Search**: Restrict `dev_trace_symbol` to single files or small subfolders; for cross-module search, use `rg -n` (or `grep -rn --exclude-dir=.venv --exclude-dir=node_modules --exclude-dir=__pycache__`) via `dev_fast_verify` to avoid 25s timeouts.
   - Apply `1-3` edits via `dev_ast_patch` / `write_to_file`; apply `4+` edits via a single local batch script (`dev_ast_patch` or Python) to bypass the 4-call IPC ceiling. Store scratch files in `$GEMINI_WORKSPACE_DIR` (`IsArtifact: true`).

2. **Two-Tier Deterministic Exit Gate (`RequiresNetworkAccess: false`)**:
   - **Command 1 (Tests, Incremental Typecheck & Line Caps)**: Run repo-native tests (`pytest -q --tb=short` / `dev_fast_verify --strict-lines`), preserving full `passed/failed/skipped` counts and the first failure traceback. For frontend TypeScript checks, use `./node_modules/.bin/tsc --noEmit --incremental --tsBuildInfoFile /tmp/gwm-tsc.tsbuildinfo` (repeat runs `< 2s`).
   - **Command 2 (Seam, AST & Delta Repo Gates)**:
     - **Iteration / Stage 2 (Default Fast Mode, target `1-6s` sync)**:
       `python3 "$DEVKIT_SKILLS/gemini-file-ops/scripts/dev_fast_verify" --repo <repo_root>`
       Uses directory-routed `scripts/check_*.py` (per-script timeout `8s` default, configurable via `--gate-timeout`), AST static route-shadowing (upgrading to real `app.main` import when `main.py`/`modules/` change or `--real-app-probe`), diff-scoped `MISSING_REQUIRE_PERMISSION`, pure-stdlib `_ast_probes.py`, and out-of-repo SQLite WAL cache (`_cache_store.py`; pass `--no-cache` or `DEVKIT_DISABLE_CACHE=1` to bypass) with `[P0-BLOCKER]` findings sorted first.
     - **Pre-Commit / Full Audit (`--all-gates`)**: Append `--all-gates` to run the full-repo `scripts/check_*.py` radar.
   - Fix every reported violation until both commands exit `0`. Flip `task.md` checkboxes via targeted `replace_file_content` (not full-file overwrites) to preserve Prompt KV-Cache efficiency.
