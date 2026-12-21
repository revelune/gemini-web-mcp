---
name: gemini-ponytail-review
description: 'Read-only 3-hop code & spec quality review (correctness, security, load, tests, lean). Uses local 3-hop packs + AST probes, with optional Cloud VM subagent escalation for strict/high-risk changes.'
---
# gemini-ponytail-review

Review uncommitted changes, a commit, a PR, or a `docs/design/` blueprint (Stage 1.5 Spec Review) like the senior developer paged at 3 a.m. Read-only one-shot report; change no code. Follow `gemini-file-ops` for zero-popup offline execution.

## When to Use

- **Code Review Mode**: Uncommitted changes, commits, PR diffs, or Stage 3 of `gemini-workflow` / `gemini-swarm`.
- **Spec Review Mode (Stage 1.5)**: Auditing a `docs/design/*.md` blueprint against real on-disk source code, permissions, callers, and tests before implementation.

## Dual-Plane Execution (Local First, Cloud for High-Risk)

1. **Build Deterministic 3-Hop Pack Locally (`RequiresNetworkAccess: false`, `< 8s`)**:
   - `BUILD_PACK="<repo_root>/packages/gemini-desktop-devkit/skills/gemini-ponytail-review/scripts/build_3hop_review_pack.py"`
   - `SEAM_SCRIPT="<repo_root>/packages/gemini-desktop-devkit/skills/gemini-file-ops/scripts/dev_fast_verify"`
   - **Code Review**: `python3 "$BUILD_PACK" --repo <repo_root> --seam-script "$SEAM_SCRIPT" --out "$GEMINI_WORKSPACE_DIR/review_3hop.md"`
   - **Spec Review**: `python3 "$BUILD_PACK" --repo <repo_root> --spec <docs/design/path_or_dir> --out "$GEMINI_WORKSPACE_DIR/review_3hop_spec.md"`
   - Check `references/redteam-6classes-and-format.md` only when you need the full 6-class taxonomy or exact output template.

2. **Cross-Layer Runtime Checklist (Mandatory for auth, middleware, workers, routes, or tests)**:
   - **Middleware & Default Mode**: Verify security/scope hooks (e.g., `data_scope`, RBAC middleware) bind request context in the live HTTP chain and aren't stuck in `observe`/no-op mode.
   - **Worker & Scheduler Parity**: Verify background workers (`arq` `WorkerSettings`, `aps_tasks`, `cron_jobs`, `docker-compose.prod.yml`) instantiate cleanly (no `@staticmethod` on `redis_settings`) and are enabled in prod config.
   - **Gate-Default, Stub & Test-Filter Bypass**: Flag `Query(default=True)` gate params, single-arg `require_permission("a:b")`, `UNDEFINED_NAME` (F821), ignored-`db` stub enrichers, and test harnesses mocking away real seams.

3. **Routing & Cloud Subagent Escalation**:
   - **Local Default (`<= 15` files, single-volume, non-P0)**: Inspect `review_3hop.md` + targeted `dev_turbo.py pack --slices` locally; no cloud upload needed.
   - **Cloud Escalation (`--strict`, P0 security/auth/migration, or multi-volume)**: Bundle touched files, 1-hop imports, core auth/config contracts, and `review_3hop.md` in one shot:
     `python3 <repo_root>/packages/gemini-desktop-devkit/skills/gemini-workflow/scripts/pack_repo_snapshot.py --repo <repo_root> --auto-3hop --extra-file "$GEMINI_WORKSPACE_DIR/review_3hop.md" --out "$GEMINI_WORKSPACE_DIR/review_snap.tar.gz"`
     Upload once via `dev_snapshot_pack` and pass the `contrib://` URI directly to the read-only Cloud subagent (**`<= 15` steps**, `<= 4 KB` reply) so it calls `materialize_contrib` into its own `/working_dir/` (never paste `review_3hop.md` into the prompt). Read results with `conversations:read(only_user_visible_turns=true)`.
   - **Fresh Delta Re-Verify (`<= 8` steps)**: After fixing Round-1 blockers and passing local gates, spawn a **new** lightweight subagent with only `delta.patch`, Round-1 findings, and local test output. Never `send_message` onto a `50+`-step review subagent.

4. **Confirm on Disk & Emit Report**:
   - Re-verify exact `file:line` coordinates on disk; output ranked `Must fix / Should fix / Nice to have / Verdict / Lean / Not checked`.
   - **Blocking Threshold**: Block on `Must fix > 0` (track `Should fix` in `gemini-ponytail-debt`); under `--strict` or P0 gates, block on `Must fix > 0` or `Should fix > 0`.
