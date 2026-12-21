---
name: gemini-ponytail-audit
description: Read-only module or full-repo red-team quality audit for Gemini App: full-repo gate radar, Four-Point Penetration Rubric, Cloud VM parallel subagent sweeps, and ranked plain-language findings.
allowed-tools: client default_api
---
# gemini-ponytail-audit

Audit a target module, subsystem, or entire repository like the senior developer who will be paged when it breaks. Read-only one-shot report; change no code. Follow `gemini-file-ops` for dual-plane execution.

## Steps

1. **Run Full-Repo Deterministic Gate Radar First (`RequiresNetworkAccess: false`)**:
   - Load `references/redteam-6classes-and-format.md` via `get_skill_resources` (lands directly on Cloud VM for subagents too).
   - Run `dev_fast_verify --repo <repo_root> --all-gates` locally to surface ALL discovered `scripts/check_*.py` failures, `check_docs_stats.py`, and `_ast_probes.py` findings—never judge repo health from only 3-5 headline scripts.

2. **Choose Execution Plane by Scope Size**:
   - **Small/Single-Module Scope (`< 5,000` LOC)**: Run `dev_turbo.py audit-pack <targets...>` locally and perform 3-Hop Dual-Track sweep via `client:*`.
   - **Large/Full-Repo Scope (`>= 5,000` LOC — Gemini App Cloud Parallel Mode)**:
     1. Pack source snapshot once locally via `pack_repo_snapshot.py --repo <repo_root> --out "$GEMINI_WORKSPACE_DIR/audit_snap.tar.gz" --json` and upload once via `dev_snapshot_pack` to obtain a single `contrib://` URI (0 Token).
     2. Materialize once on Cloud VM (`materialize_contrib`) and run pure-stdlib `_ast_probes.py` across all Python files (`< 2s`); optionally bundle AST results via `stage_for_device` into one shared `contrib://` URI.
     3. **Zero-Token Broadcast**: Dispatch **2-4 parallel read-only Cloud subagents** (`invoke_subagent`) passing only that shared `contrib://` URI (each subagent calls `materialize_contrib` into its own `/working_dir/`—never assume shared parent paths or paste source into prompts). Cap each subagent reply at `<= 4 KB` and read results with `conversations:read(only_user_visible_turns=true)`.

3. **Enforce Four-Point Penetration Gate (Before Marking Any Module "Complete")**:
   1. *Production Entry Wired*: Routes, middleware hooks, schedulers, and workers are registered and active under production defaults (not `observe`-only, `False`-by-default, or broken on standalone worker startup).
   2. *Function Body Real*: Read actual implementation bodies (not filenames/imports) to rule out ignored-`db` constant-dict stubs, single-arg `require_permission("a:b")`, and `Query(default=True)` gate params.
   3. *Consumer & UI Reachable*: Non-test runtime callers, active event subscribers (`0` dead publishes), and reachable UI pages. **Cross-Page Deep-Link 3-Hop Check**: For every newly added `navigate('/...?tab=...&section=...')` button or link, trace all 3 hops on the target page: (1) URL param -> lifecycle/profile resolver, (2) section/tab helper & merge logic, and (3) sidebar `moduleConfig.groups` / visibility filter across both legacy persisted configs and newly introduced prefixes/asset types.
   4. *Anti-Fake-Green Spot-Check*: Inspect at least 1 test/eval harness per domain to verify real DB/business assertions rather than regex self-checks or mock tautologies.

4. **Verify Findings on Disk & Emit Report**:
   - Confirm exact `file:line` triggers, respect explicit `shortcut: <limit>, <upgrade trigger>` comments unless $N_{\text{target}}$ crosses `<limit>`, and emit the ranked `Must fix / Should fix / Nice to have / Verdict / Lean / Not checked` report (or static HTML report on Cloud VM via `google:show_file` for large multi-domain audits).
