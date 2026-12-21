---
name: gemini-design
description: 'Contract-first architecture & feature design (/plan) for polyglot repos. Produces Executable Blueprints backed by AST-frozen signatures, deterministic preflight facts, and Stage 1.5 local spec checks.'
---
# gemini-design

Contract-first `/plan` design skill for polyglot desktop/web/worker repos. Follow `gemini-file-ops` for zero-popup offline execution.

## When to Use

Trigger on `/plan`, feature/architecture design, module gap audits, performance optimization plans, or writing/updating `docs/design/` specs. For performance audits, inspect 1-hop callers/services and capture real baseline metrics before proposing rewrites.

## Core Invariants

- **Single-Volume Scope Cap (`<= 20` Source Files)**: Never design cross-volume big-bang waves. Complete and audit foundation volume `00` (`Must fix == 0`) before domain volumes `01..N`, and split `> 15`-file single volumes into Wave A (DB/SDK/Core) + Wave B (Routes/UI/Hooks).
- **Zero Guessed Facts**: Line counts (`<= 1,000L` and `<repo>/scripts/monolith_line_baseline.json` `file_growth` caps), `api_permission_map.py` rules (`ENFORCE_RULES` + `SENSITIVE_READ_RULES`), imported Services, upstream callers, and affected test files MUST come from `design_preflight.py` and disk reads.
- **In-Place Iteration**: Append post-audit remediations directly to existing `docs/design/*.md` files (never `*-v2.md`).
- **Authoritative Spine & Zero Orphans**: Extend active routers/hubs/compliance gates instead of creating shadowed paths, and name the exact parent `frontend/src/pages/*.tsx` mount for every UI component.
- **Cross-Stack Parity Checklist**: Whenever a feature shares constants across backend and frontend (prefixes, enums, `extAttrMap` keys, tab/section IDs, status codes), list the exact SSOT table in the blueprint and verify both sides match 1:1 before Stage 2 exit.

## Steps

1. **Deterministic Preflight & Signature Freeze (`RequiresNetworkAccess: false`, `< 8s`)**:
   - Update `$GEMINI_WORKSPACE_DIR/artifacts/planner/task.md` and run `dev_turbo.py ctx <domains...> --files <targets...>` / `trace "<symbol>"`.
   - Run resident local scripts directly on candidate `owned_files`:
     - `python3 "$DEVKIT_SKILLS/gemini-design/scripts/design_preflight.py" --repo <repo> --files <targets...>`
     - `python3 "$DEVKIT_SKILLS/gemini-design/scripts/freeze_signatures.py" --repo <repo> --files <targets...>`
   - For desktop agents, commercial CAD/CAE/EDA/CLI integrations, or 3D/WebGL canvases, read `$DEVKIT_SKILLS/gemini-design/references/host-agent-and-3d-rules.md`.

2. **Clarify Bounded Trade-Offs**:
   - Call `ask_question` once if 2-4 genuine architectural choices remain open; otherwise draft directly.

3. **Write the 9-Section Executable Blueprint (`<= 350L` standard / `<= 450L` two-wave)**:
   - Follow `$DEVKIT_SKILLS/gemini-design/references/blueprint-9section-spec.md`: populate verbatim preflight facts, AST signatures, `camelCase` frontend DTOs, RBAC/trust-boundary tables (including `SENSITIVE_READ_RULES` and session revocation), disjoint `owned_files`, and 1:1 full-app DoD tests.

4. **Mandatory Stage 1.5 Local Pre-Coding Red-Team Gate**:
   - Run local `python3 "$DEVKIT_SKILLS/gemini-ponytail-review/scripts/build_3hop_review_pack.py" --repo <repo> --spec <blueprint>` (no cloud subagent needed) and resolve all `Must fix` items in-place before Stage 2 coding.

## Gotchas

- Never touch sibling ORM tables lacking matching Alembic `add_column` migrations, and never design module-level Python `dict` state caches (use DB/Redis with TTL cleanup).
- Never recommend PostgreSQL-only SQL (`GROUPING SETS`, parenthesized `LIMIT UNION ALL`) without verifying SQLite compatibility for `backend/tests/`.
- Never enable global `DataTable` virtualization on multi-line tables without `measureElement` + `sticky` headers, and verify `AuthService.revoke_all_user_sessions` on user privilege downgrades.
