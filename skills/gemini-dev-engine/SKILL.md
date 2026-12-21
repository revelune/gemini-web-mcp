---
name: gemini-dev-engine
description: High-integrity implementation & anti-tautological TDD engine for Gemini App: exact signatures, stateless workers, full-app DB tests.
allowed-tools: gemini-web-mcp
---
# gemini-dev-engine

Single source of truth (SSOT) for **production coding integrity** and **anti-tautological TDD** (`1-20` files directly, or per-worker inside `gemini-swarm`). Pair with `gemini-file-ops` for zero-popup tool routing and `dev_fast_verify` verification.

## When to Use

- Implementing, fixing, or refactoring backend, agent, or frontend code from a user request or `docs/design/` spec.
- Writing unit, integration, or golden evaluation tests for new or modified features.

## Steps

1. **Track Progress & Lock Signatures Upfront**:
   - Maintain live hierarchical checkboxes (`- [ ]` / `- [/]` / `- [x]`) in `$GEMINI_WORKSPACE_DIR/artifacts/planner/task.md` (`IsArtifact: true`), checking items off immediately as each step completes.
   - Read exact signatures and fields of every existing callee (`ModuleAPI`, `*ImportService`, SDK, ORM model such as `User`, shared-prefix router) before writing callers. When touching file uploads, archive extraction, shell/C codegen, subprocesses, or desktop agents, load `references/trust-boundary-and-host-io.md` via `get_skill_resources`.

2. **Implement Without Defensive Fakery, Fail-Open Bypasses, or Seam Drift**:
   - **Exact Calls**: Never use `inspect.signature` to guess internal kwargs, and never wrap persistence/archival/import calls in `except (Exception, TypeError): pass / None`.
   - **Fail-Closed Security & No Early-Return Guard Bypass**: Every allowlist, routing override, or lookup fallback (`form_fields`, `button_key`, `definition_key`, approval matrix unresolved fallback) MUST **fail closed** when config is empty or a client parameter is omitted (never silently fall through or allow arbitrary keys/targets). Never `return` early from a branch (e.g., `mode == "matrix"`) ahead of shared tail guards (SoD pre-filtering, incident logging, write-freeze bypass, or sibling-task cleanup).
   - **Canonical Writes & Concurrency Conflicts**: Normalize aliases (`resolve_entity_type`, canonical codes) BEFORE persisting to DB so unique indexes cannot be bypassed by raw aliases; catch DB `IntegrityError` on unique constraints and raise `ConflictException` (409) instead of 500.
   - **Single Spine & Real Mounts**: Extend existing route schemas on shared prefixes (zero duplicate shadowed paths), wire checks into the active hub and master compliance gate, delegate duplicate agent code to shared SDK re-exports, and mount every new UI component (`camelCase` props, zero `: any`, zero `transition-all`) into its parent `frontend/src/pages/*.tsx` view.
   - **Stateless Multi-Worker & ORM Precision**: Store cross-request state in PostgreSQL/Redis with TTL (zero module-level mutable `dict`s in `services/`), modify only ORM columns backed by the active Alembic migration, use `SELECT ... FOR UPDATE` on callbacks/`repair_attempts <= 2`, keep soft-delete filters, timezone-aware timestamps, domain exceptions, and `<= 1,000` lines/file.

3. **Verify with 5 Anti-Tautological TDD Rules**:
   - **Full-App Router Graph & Middleware Penetration**: Hit endpoints through `app.main:app` (never an isolated sub-router). Every core write workflow (`create -> update -> complete`) MUST exercise at least one real HTTP write endpoint (`POST`/`PATCH`/`PUT`/`DELETE`) through `app.main:app` (including `APIPermissionMiddleware`), never bypassing all write endpoints with ORM `db_session.add()`.
   - **Real DB & Document Sinks**: Keep archival/import enabled and `SELECT` target DB rows asserting non-null FKs and row counts `> 0`.
   - **No Mock Hallucinations & Adversarial Negative Cases**: Never use `SimpleNamespace` to fake `User` or core ORM models (instantiate real ORM models or `MagicMock(spec=User)` so missing attributes fail immediately). Every security/routing guard MUST have at least one adversarial negative test covering empty config, omitted parameter, cross-entity misuse, and unique-constraint conflict.
   - **Frozen External Spec Fixtures**: Test parsers/solvers against hand-verified third-party fixtures (including edge cases like symmetric half-planes, negated `!C` booleans, function pointers)—never `parse(serialize(x))` self-checks.
   - **Real Subprocess & Exit Gates**: Run `dev_fast_verify` (or repo-native `pytest` + `./node_modules/.bin/tsc --noEmit --incremental --tsBuildInfoFile /tmp/gwm-tsc.tsbuildinfo`) + `dev_fast_verify` + domain regression suites until exit `0`.

## Gotchas

- Never place `create_mock_*` fallbacks, synthetic physics formulas, or request-body binary/disk-path overrides (`qacli_bin`, `target_disk_path`, `simulate_converged_on_attempt`) inside production code.
