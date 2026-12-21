---
name: gemini-domain-router
description: Zero-bloat router to repo-local SSOT skills (.claude/.cursor/.agents/skills), workflows, and AGENTS.md/CLAUDE.md guidebooks.
---

# gemini-domain-router

Bridge Gemini Desktop Task mode to any repository's authoritative local skills, workflows, and architecture guardrails without copying project-specific manuals into global prompts or triggering MCP popups.

## When to Use

- Starting work in a repository that defines local conventions (`AGENTS.md`, `CLAUDE.md`, `.gemini-devkit.json`), domain skills, or `.agent/workflows/`
- Checking whether a project provides official patterns for adding modules, cross-module `ModuleAPI` boundaries, UI layout archetypes, database migrations, 3D assets, or deployment

## Discovery & Selective Loading Steps

1. **Discover Local Skills & Guardrails in One Zero-Popup Probe**:
   - Run offline `python3 <devkit>/engine/dev_turbo.py skills <keyword>` or `dev_turbo.py ctx <keyword>` (`RequiresNetworkAccess: false`) to enumerate matching `SKILL.md` files across `.claude/skills/`, `.cursor/skills/`, `.agents/skills/` (or custom `skill_roots` in `.gemini-devkit.json`).
   - Check `.gemini-devkit.json` (`hooks.gate_cmds`, `guardrails`), `AGENTS.md` / `CLAUDE.md`, and `<repo>/docs/spec-design-index.md` when present.
2. **Load Selectively (Zero Context Bloat)**:
   - Read ONLY the 1–2 matched `SKILL.md` files (via `dev_pack_slices`) and the specific `references/` or `templates/` files relevant to the active task.
   - Never preload unrelated domain skills into the conversation.
3. **Honor Single Source of Truth (SSOT) & Sync When Needed**:
   - Repository-local `SKILL.md`, `AGENTS.md`, and `.gemini-devkit.json` `hooks.gate_cmds` always override generic defaults for naming, module boundaries, migrations, testing, and line caps.
   - To mirror DevKit's universal skills into a repository for Claude Code / Cursor parity, run `python3 <devkit>/installer/gemini_devkit_setup.py sync-local-skills --repo <repo>`.
