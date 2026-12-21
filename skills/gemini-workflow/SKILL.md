---
name: gemini-workflow
description: Orchestrate multi-stage Gemini App workflows chaining gemini-* skills with per-volume gates, 8-second local verification, `--auto-3hop` cloud red-team review, and live task tracking.
---
# gemini-workflow

Chain `gemini-*` skills in a repeatable, quota-efficient pipeline with live checkboxes in `$GEMINI_WORKSPACE_DIR/artifacts/planner/task.md` (`IsArtifact: true`, piggybacked onto substantive turns). Follow `gemini-file-ops` for dual-plane zero-popup execution.

## Resident Scripts (`DEVKIT_SKILLS="<repo_root>/packages/gemini-desktop-devkit/skills"`)

- `design_preflight.py` / `freeze_signatures.py`: `$DEVKIT_SKILLS/gemini-design/scripts/`
- `dev_fast_verify` / `_ast_probes.py`: `$DEVKIT_SKILLS/gemini-file-ops/scripts/`
- `build_3hop_review_pack.py`: `$DEVKIT_SKILLS/gemini-ponytail-review/scripts/`
- `pack_repo_snapshot.py`: `$DEVKIT_SKILLS/gemini-workflow/scripts/`

## Modes & Commands

- `/gemini-workflow list` | `/gemini-workflow save <name>` (schema in `references/workflow-file-schema.md`)
- `/gemini-workflow <preset> [--lite] [--local-review] [--strict] [--audit] <task>`:
  - **`--lite` (`<= 8` files)**: Local batch edits + 8s domain-routed gate + 1 local `gemini-ponytail-review` pass.
  - **`--local-review` (single volume `<= 15` files, non-P0)**: Full Stage 1 -> 1.5 -> 2 locally + 1 local `gemini-ponytail-review` pass via `build_3hop_review_pack.py`.
  - **`--strict` / Author != Reviewer Mandatory (`>= 2` volumes, `> 15` files, or migrations/RBAC/shared facades)**: Single-packet `--auto-3hop` upload + cold-start read-only Cloud `gemini-ponytail-review` subagent (`<= 15` steps) + fresh Delta subagent (`<= 8` steps) if blocking items are fixed; requires `Must fix == 0` AND `Should fix == 0`.

## Mandatory Stage Exit Gates

1. **Per-Volume Serial Loop, Phase Handoff & Cache Hygiene**:
   - Execute **one volume at a time** (`00` foundation must hit `Must fix == 0` before `01` starts). Batch-load only confirmed required skills in Turn 1.
   - **Anti-Compaction Phase Handoff**: After flipping a volume to `implemented` or closing a multi-turn audit/fix milestone, emit a concise `<= 5`-line handoff summary (verified files, gate status, next volume/task) and recommend opening a fresh chat to prevent long-session compaction token bloat.
2. **Stage 1 & 1.5 (Preflight Blueprint + Local Spec Review)**:
   - Load `gemini-design` + `gemini-ponytail`; run local `design_preflight.py` + `freeze_signatures.py` before drafting.
   - Run `build_3hop_review_pack.py --spec <docs/design/...>` locally; Stage 2 cannot start until spec `Must fix == 0`.
3. **Stage 2 Exit (Local `exit_code == 0` Gate)**:
   - Run compiles/tests locally (`RequiresNetworkAccess: false`; never upload `.venv`/`node_modules` to Cloud VM).
   - Iteration loop uses fast domain-routed `dev_fast_verify` (`1-6s` sync); **before `git commit`**, run `dev_fast_verify --repo <repo_root> --files <all_staged_files>` until `exit_code == 0` (catches F821, `check_docs_stats.py` migration drift, single-arg `require_permission`, `Query(default=True)`, `WorkerSettings` staticmethod, Alembic multi-head).
4. **Stage 3 Exit (Tiered Review & Author != Reviewer Isolation)**:
   - Build `$GEMINI_WORKSPACE_DIR/review_3hop.md` locally via `build_3hop_review_pack.py`.
   - Under `--strict` / multi-volume / `> 15` files / migrations-RBAC-facades, **ban Author-only self-review**: pack 1 compact closure archive (`< 1.5 MB`) in 1 command:
     `python3 "$DEVKIT_SKILLS/gemini-workflow/scripts/pack_repo_snapshot.py" --repo <repo_root> --auto-3hop --extra-file "$GEMINI_WORKSPACE_DIR/review_3hop.md" --out "$GEMINI_WORKSPACE_DIR/review_pkg.tar.gz" --json`
     Transfer once via `dev_snapshot_pack` -> `materialize_contrib`, extract to `/working_dir/<conv_id>/repo_snapshot/`, and dispatch a cold-start read-only `gemini-ponytail-review` subagent (`<= 15` steps). Never `send_message` onto a `50+`-step subagent; use a fresh `<= 8`-step Delta subagent for re-verification.
5. **Stage 4 Exit (Honest `implemented` Flip)**:
   - Flip `docs/design/*.md` to `implemented` ONLY when gate thresholds pass (`Must fix == 0` routine; `Must fix == 0` & `Should fix == 0` under `--strict`), claimed CI gates exist under `.github/workflows/`, and seeds/flags are wired end-to-end.

## Built-in Presets

- **`ponytail-swarm-loop`**: `[gemini-deep-research]` -> `gemini-design + gemini-ponytail` -> Stage 1.5 spec pack -> Stage 2 batch edits + local tests/gates -> Stage 3 tiered / `--auto-3hop` cloud review -> Stage 4 flip + `gemini-ponytail-debt`.
- **`feature-e2e`**: `gemini-domain-router + gemini-design` -> Stage 1.5 -> Stage 2 -> Stage 3 + `gemini-ponytail-debt`.
- **`audit-and-refactor`**: `gemini-ponytail-audit + gemini-ponytail-debt` -> Stage 1.5 appendix -> Stage 2 batch fix -> Stage 3 Delta review.

## Token & Context Discipline

- **Turn-1 Prefix Freeze & Incremental `task.md`**: Batch-load all required skills in Turn 1 (avoid mid-session `skill router` / `retriever:expand_tools` churn that busts Prompt KV-Cache), and flip `task.md` checkboxes via targeted `replace_file_content` piggybacked onto substantive turns instead of full-file `write_to_file`.
- **One-Upload-Many-Materialize**: Reuse one deterministic `contrib://` URI (`pack_repo_snapshot.py` `mtime=0` + L3 hash cache) across all concurrent Cloud subagents; never paste diffs or `review_3hop.md` into subagent prompts.
- **Compact Readback**: Always read completed subagents via `conversations:read(only_user_visible_turns=true)` (`<= 4 KB` reply cap), and keep `dev_fast_verify` at default `--top 20` (L1/L2/L3 out-of-repo cache active by default; pass `--no-cache` to bypass).
