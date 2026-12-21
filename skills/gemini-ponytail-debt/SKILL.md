---
name: gemini-ponytail-debt
description: Collect shortcuts and gemini-ponytail comments across the repo into a debt ledger and flag entries missing upgrade triggers.
---

# gemini-ponytail-debt

Every deliberate Ponytail deferral is marked with `# shortcut: <ceiling>, <when to upgrade>` (or `// shortcut: ...` / legacy `ponytail:`). This skill collects all markers into one clean ledger and flags rot risks (`MISSING_TRIGGER`) so temporary shortcuts never silently become permanent bugs.

## 1. Zero-Popup Scan

Run one offline command (`RequiresNetworkAccess: false`):

```bash
python3 <devkit>/engine/dev_turbo.py debt --repo <repo_path>
```

(Or fallback to `git grep --no-index --exclude-standard -nE '(#|//|/[*]+) *(shortcut|gemini-ponytail):'` when `dev_turbo.py` is unavailable. If the user specifies a custom marker such as `/gemini-ponytail-debt TODO`, scan for that comment marker instead.)

Skip prose mentions inside Markdown docs that are not code comments, and skip non-debt domain comments (such as UI keyboard shortcut labels).

## 2. Output Format

Group rows by file, one concise line per marker:

- `<file>:<line>` — `<what was simplified>`. **Ceiling:** `<limit named>`. **Upgrade:** `<trigger to revisit>` (append **`[no-trigger]`** if the comment omits when to upgrade).

End with:
- `<N> markers, <M> with no trigger.` (or `No shortcut debt. Clean ledger.` when `N == 0`).

Read-only one-shot report; modifies no files unless the user explicitly asks to export `PONYTAIL-DEBT.md`.
