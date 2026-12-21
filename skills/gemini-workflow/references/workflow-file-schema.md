# Custom Project Workflow File Schema (`.agent/workflows/<name>.md`)

When running `/gemini-workflow save <name>`, write a concise Markdown workflow definition to `<connected_repo>/.agent/workflows/<name>.md`:

```markdown
---
name: <kebab-case-name>
description: <1-sentence trigger and purpose>
max_files_per_volume: 20
---
# <Workflow Title>

## Stages
1. **Design, Preflight & Signature Freeze** (`gemini-design`, `gemini-ponytail`):
   - Run `design_preflight.py` and `freeze_signatures.py` on candidate `owned_files`.
1.5. **Blueprint 3-Hop Red-Team Gate** (`gemini-ponytail-review --spec`):
   - Run `build_3hop_review_pack.py --spec <blueprint>`; require `Must fix == 0` before coding starts.
2. **Implementation & Seam Gate** (`gemini-dev-engine` / `gemini-swarm`, `gemini-file-ops`):
   - Gate: `dev_fast_verify --strict-lines` == 0 AND `dev_fast_verify` == 0.
3. **Full-Repo Snapshot + Cold-Start Adversarial Review** (`gemini-ponytail-review`):
   - Pack full-repo snapshot via `pack_repo_snapshot.py` + 3-hop pack via `build_3hop_review_pack.py`, materialize & unpack into Cloud sandbox, and run cold-start subagent review; require `Must fix == 0` & `Should fix == 0`.
4. **Closure** (`gemini-ponytail-debt`):
   - Re-verify gates after fixes; update `docs/design/*.md` in-place to `implemented`.
```
