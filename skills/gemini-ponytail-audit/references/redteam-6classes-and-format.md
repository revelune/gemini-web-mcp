# 6 Adversarial Red-Team Failure Classes & Report Format

Shared authoritative reference for `gemini-ponytail-review` and `gemini-ponytail-audit`. Priority order: **correct -> safe -> holds under load -> tested -> fast -> lean**.

## 1. Six Mandatory Hunting Dimensions

1. **Broken Seams, Undefined Names, Route Shadowing & Unwired Runtime**:
   - **Undefined Names & Runtime Crashes**: `UNDEFINED_NAME` (F821 — e.g., referencing an unimported `Project` ORM class inside a sync engine, causing guaranteed 500 `NameError` at runtime);
   - **Worker / Scheduler Instantiation Crashes**: `@staticmethod` on `redis_settings` or class-attribute mismatches in ARQ `WorkerSettings` (`aps_tasks.py`), or `ARQ_QUEUE_ENABLED=False` leaving prod queues dormant;
   - **Dead Events & Orphan Modules**: `DEAD_EVENT_PUBLISH` (publishing outbox/event strings with zero subscribers across `backend/app/`) or `ORPHAN_BACKEND_MODULE` (`0` non-test callers across backend/frontend);
   - Duplicate `(method, path)` on a new router mounted after an existing router on the same prefix (100% shadowed in FastAPI), or dual-hub/queue split;
   - Wrong kwargs or non-existent ORM attributes hidden behind `inspect.signature` guessing, `SimpleNamespace` test fakes, or `except (Exception, TypeError): pass / doc_id = None`;
   - Cross-domain SSOT catalog drift (role codes vs. `seed_enterprise_role_matrix.py`, permission mappings vs. `ALL_PERMISSION_CODES` / `ENTITY_TYPE_REGISTRY`, multi-template entities missing unique `is_default=True`);
   - Orphan frontend components (`0` non-test imports), `snake_case` TS interfaces breaking `client.ts` `camelCase` transforms, or fake 2D SVG placeholders in place of 3D `.glb` views.

2. **Security Holes, RBAC Gaps, Fail-Open Bypasses & Observe-Mode Traps**:
   - **Single-Arg `require_permission` Misuse**: Calling `require_permission("module:action")` (1 arg instead of `(module, action)`) silently breaks RBAC and returns 403 for all non-superusers;
   - **Fail-Open Gate Defaults**: `Query(default=True)` on security/bypass/auto-approve gate parameters (`DEFAULT_TRUE_GATE_QUERY`), empty-config allowlists passing everything, omitted `button_key` letting raw `target_node_key` jump nodes, or unknown `definition_key` falling back to another workflow;
   - **Observe-Mode & Missing HTTP Context Injection**: Row-level `data_scope` or RBAC hooks defaulting to `observe`/no-op mode, or HTTP middleware never binding request context (`ContextVar`) so live endpoints silently bypass scoping;
   - Routes, auxiliary endpoints (`/incidents`, `/status`, `/latest-instance`, `/batch-*`), or mutating AI tools missing `require_permission`, ownership checks (`user_id` IDOR), sensitive field redaction, or DB-queried baseline status checks;
   - **Early-Return Guard Bypass**: Branches returning early and skipping tail SoD pre-filtering, incident recording, write-freeze checks, or sibling-task cancellation;
   - Request bodies/queries feeding `subprocess` binaries, disk paths without `Path.resolve().is_relative_to(root)`, installer templates, long-lived `?token=` URLs, or missing token expiry checks.

3. **Production Fakery, Stub Enrichers & Host-Protocol Bugs**:
   - **Stub Enrichers / Adapters Overwriting Real Queries**: Async enrichers or service adapters accepting `db` (`AsyncSession`) yet executing zero DB queries and returning hardcoded/empty dicts (`STUB_ENRICHER_OR_ADAPTER`), silently masking real lookup paths;
   - Production modules importing/generating `mock_*` executables, exposing fake convergence flags, or returning synthetic math formulas instead of real vendor schemas/APIs (off-by-N `.ldt` headers, broken Type C symmetry folding, invalid `.glb`/`.step` chunks, double-negated MC/DC vectors, unfiltered Win32 killers, wrong `finally` license-disconnect order, or POSIX-only `os.killpg`/`sh -c` in Windows agents).

4. **DB Schema Skew, Migration Chains & Multi-Worker State Loss**:
   - **Alembic Multi-Head & Broken Chains**: Multiple Alembic heads (`ALEMBIC_MULTI_HEAD`), ORM columns added without matching `add_column` (`UndefinedColumnError` 500), non-deferrable FK violation order, or migrations parented on an untracked `down_revision`;
   - Raw aliases persisted instead of canonical keys (bypassing partial unique indexes) or missing `except IntegrityError` -> HTTP 409 conflict mapping;
   - Module-level mutable Python `dict` stores (`_PROPOSAL_STORE`, `_CANDIDATES`) that 404 across multi-worker Gunicorn and leak RAM;
   - Missing `SELECT ... FOR UPDATE` / atomic conditional `UPDATE` on callbacks or retries, or uncleaned temp spools/bundles.

5. **Scale & Event-Loop Stalls at $N_{\text{target}}$**:
   - Batch endpoints missing `max_length` caps or running serial `for`-loop N+1 DB queries;
   - Multi-MB Base64/meshes stuffed into PostgreSQL JSONB instead of streaming to `doc_documents`; full-file `read_bytes()` log polling, sync `subprocess.run`/`time.sleep`, or heavy CPU loops blocking `asyncio`; binary corruption from blind `\r\n -> \n` normalization; unindexed or unbounded SQL/solver loops.

6. **Tautological ("Fake Green") Tests, Doc-vs-Code Drift & Lean Waste**:
   - Sub-router-only tests hiding route shadowing, `SimpleNamespace` faking ORM models, regex/self-check eval suites (`parse(serialize(x))`) passing without real runtime execution, `archive=False` skipping DB sinks, or missing negative tests for empty/omitted inputs;
   - **Doc-vs-Code Parity**: Verify on-disk counts (migrations, matrices, file LOC, CI wiring, seeded defaults) against any doc/spec claiming `implemented`;
   - Un-migrated copy-paste packages that should delegate to a shared SDK, dead classes (`0` callers), duplicate agent/backend algorithms, or fragile `sys.path.insert` cross-container imports.

## 2. Four-Part Finding & Verdict Output Template

Write in plain, direct language matching the user's query language:
1. **Opening (2-3 sentences)**: What the change/module does + the target production load ($N_{\text{target}}$) assumed (plus a compact subsystem readiness table when reviewing multi-module suites).
2. **Ranked Findings (`1..20`, grouped into `Must fix` / `Should fix` / `Nice to have`, skip empty groups)**:
   Each finding MUST include exact `file:line` coordinates and 4 crisp parts:
   - **这是什么 / What this is**
   - **问题 / Problem** (concrete input/state -> exact crash, breach, or wrong output)
   - **修复 / Fix** (minimal code change; prefer deleting code)
   - **不修后果 / If we skip it**
3. **Closing Footer**:
   - **Verdict**: Ship or hold + ordered remediation sequence (and whether spec status must stay `ready`/`in-progress`).
   - **Lean**: Estimated lines / duplicate files removable without new dependencies.
   - **Not checked**: Hardware, OS, or live-DB gates that could not be executed locally.

## 3. Concurrent Audit/Review Subagent KV-Cache Shared-Prefix Template

When dispatching `>= 2` concurrent Cloud read-only audit/review tracks, keep the leading block **byte-identical** across all sibling prompts and place Track/Scope differences at the **bottom** so sibling subagents share Prompt Prefix KV-Cache:

```text
[SHARED PREFIX — KEEP BYTE-IDENTICAL ACROSS CONCURRENT TRACKS]
Shared Snapshot URI: <contrib://...>
Step 1: Call `materialize_contrib(contrib_uri="<contrib://...>", target_path="/working_dir/<your_conv_id>/snap.tar.gz")` and extract via `tar -xzf` in your own `/working_dir/`.
Step 2: Hunt all 6 failure classes (Broken Seams/F821, Security/RBAC/Fail-Open, Production Fakery/Stubs, DB Schema/Multi-Worker, Scale/Event-Loop, Fake-Green Tests) within `<= 15` steps.
Output Cap: Return ONLY ranked findings (`file:line` + 4-part summary) strictly `<= 4 KB` (`<= 1,500` words).

[TRACK-SPECIFIC ASSIGNMENT]
Track / Scope: <Track A Backend/Security | Track B Frontend/Tests | Domain X>
```
