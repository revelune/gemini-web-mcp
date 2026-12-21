---
name: gemini-swarm
description: 'Orchestrate Gemini App dual-plane multi-volume execution (5-20 files/volume): Wave 0.5 AST signature freeze, local batch writes, parallel Cloud VM read-only audit/review subagents, and explicit multi-agent 3-role (Orchestrator + dynamic N Workers + Verifier) mode.'
allowed-tools: gemini-web-mcp
---
# gemini-swarm

Orchestrate multi-layer feature implementation (`5-20` source files) in Gemini Web + gemini-web-mcp / Antigravity without signature drift, IPC bottlenecks, or blind self-certification. Follow `gemini-file-ops` and `gemini-dev-engine`.

## Gemini App Dual-Plane Division (Critical)

Because `invoke_subagent` runs on the **Cloud VM** and cannot directly write to the user's local Connected Folder:
- **Local Mac (Orchestrator / Parent Agent)**: Owns all local repository writes (using single-turn batch patch scripts for `4+` files to beat the 4-call IPC cap), local `.venv` / `pytest` / incremental `tsc` execution, and 8s `dev_fast_verify` runs.
- **Cloud VM (`invoke_subagent`)**: Runs parallel subagents visible as independent agent items in the Gemini App sidebar—handling multi-track research, dynamic `N`-worker patch drafting (in Multi-Agent Mode), `@redteam-tests` test-case design, multi-track `gemini-ponytail-audit`, and cold-start Author != Reviewer `gemini-ponytail-review`.

## Execution Modes

- **Default Fast Mode** (routine tasks without an explicit multi-agent request): Parent Agent performs local batch writes directly and dispatches Cloud subagents only for parallel audit/review/research to minimize latency and tokens.
- **Explicit Multi-Agent Mode** (triggered whenever the user explicitly says `多代理`, `多智能体`, `multi-agent`, or `--multi-agent`): Activates the full **3-Role Swarm Topology** (**Orchestrator + Dynamic `N` Workers + Independent Verifier(s)**):
  1. **Orchestrator (主管 — Local Parent Agent)**: Freezes Wave 0.5 AST signatures (`freeze_signatures.py`), dynamically defines **`N` Worker Agents** (`N >= 2`, sized to actual domain/layer boundaries — e.g., Backend Domain, Frontend UI, Migration/Schema, Integration Tests, Docs — never hardcoded to 2) with strictly disjoint `owned_files`, packs 1 shared snapshot (`contrib://` URI), and tracks all agents/shards in `task.md`.
  2. **`N` Parallel Worker Agents (工作 Agent — Concurrent Cloud VM Subagents)**: Launched concurrently via `invoke_subagent` (each with a clear `role` title for sidebar visibility) using template §4 in `references/worker-prompt-template.md`. Each worker materializes the shared `contrib://` snapshot in its own `/working_dir/`, edits ONLY its assigned `owned_files`, exports a clean unified `.patch` (or file bundle) via `stage_for_device`, and returns ONLY its staged `contrib://` patch URI + a `<= 4 KB` summary.
  3. **Atomic Local Merge & Local Gates (主管合入与本地门禁)**: Orchestrator reads completed workers via `conversations:read(only_user_visible_turns=true)`, transfers and applies all `N` patches atomically onto Local Mac, resolves any cross-shard seam, and runs local `pytest` + incremental `tsc` + `dev_fast_verify` until `exit 0`.
  4. **Independent Verifier Agent(s) (验证 Agent — Cold-Start Cloud VM Subagents)**: After local gates pass, Orchestrator packs 1 updated `--auto-3hop` closure archive (`contrib://`) and dispatches 1+ cold-start read-only Verifier subagent(s) (`Author != Reviewer`) until `Must fix == 0` (use a fresh `<= 8`-step Delta verifier after any fix).

## Steps

1. **Single-Volume Scope Cap (`<= 20` Source Files)**:
   - Execute `00` shared foundation first (`Must fix == 0`), then one domain volume at a time. Split `> 12`-file volumes into Wave A (DB/SDK/Core) -> Wave B (Routes/Pages/Hooks).

2. **Wave 0.5 AST Signature Freeze & Disjoint Ownership**:
   - Assign 100% of touched files (including root routers, permission maps, parent pages, Alembic head) to disjoint ownership shards (`N` shards matching actual domains/layers).
   - Write shared SDK/`ModuleAPI` stubs locally first, then run resident `freeze_signatures.py` to generate `$GEMINI_WORKSPACE_DIR/_wave05_signatures.md`.

3. **Implementation (Default Local Batch OR Explicit `N`-Worker Multi-Agent)**:
   - **Default Mode**: Apply production code edits locally in clean batches (zero mock generators in production code), write full-`app.main:app` + real-DB + external-fixture tests, and run existing domain regression suites locally.
   - **Multi-Agent Mode (`多代理` / `多智能体` / `multi-agent`)**: Pack 1 repo snapshot (`pack_repo_snapshot.py --repo <repo_root> --extra-file "$GEMINI_WORKSPACE_DIR/_wave05_signatures.md" --out "$GEMINI_WORKSPACE_DIR/swarm_snap.tar.gz" --json`), obtain 1 shared `contrib://` URI (`dev_snapshot_pack`), launch `N` parallel Worker Agents (`invoke_subagent` with template §4), then atomically merge all staged patches locally and run local tests.

4. **Deterministic Seam Gate + Independent Cloud Verifier(s)**:
   - Run local tests (`pytest` + `./node_modules/.bin/tsc --noEmit --incremental --tsBuildInfoFile /tmp/gwm-tsc.tsbuildinfo`) AND `dev_fast_verify --repo <repo_root>` until both exit `0`.
   - For routine Default Mode runs (`<= 15` files, non-P0): run 1 local `gemini-ponytail-review` pass via `build_3hop_review_pack.py`.
   - For Multi-Agent Mode, `> 15` files, multi-volume, or P0 security/auth/migration: pack 1 closure archive with `pack_repo_snapshot.py --auto-3hop --extra-file "$GEMINI_WORKSPACE_DIR/review_3hop.md"`, upload once (`AsUri` -> `materialize_contrib`), and dispatch cold-start read-only Cloud Verifier subagent(s) (`<= 15` steps; fresh `<= 8`-step Delta verifier after fixes).
