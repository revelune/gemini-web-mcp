#!/usr/bin/env python3
"""Universal 3-hop diff review pack builder for Gemini Web & Antigravity.

Pure Python 3.9+ stdlib. Works on any Git repository:
  1. Collects changed files from `git --no-pager diff --name-only [base_ref]`
  2. Finds 1-hop callers / importers mentioning each changed file stem
  3. Runs universal `_ast_probes.py` on changed Python files (with L1 cache)
  4. Scans `shortcut:` / `ponytail:` debt missing upgrade triggers
  5. Outputs a compact Markdown review pack ready for cold-start @verifier review
"""
from __future__ import annotations

import argparse
import pathlib
import re
import subprocess
import sys

HERE = pathlib.Path(__file__).resolve().parent
PROBES_DIR = HERE.parent.parent / "gemini-file-ops" / "scripts"
if str(PROBES_DIR) not in sys.path:
    sys.path.insert(0, str(PROBES_DIR))

import _ast_probes  # noqa: E402

SKIP_DIRS = frozenset({".git", ".venv", "venv", "node_modules", "__pycache__", "dist", "build", "target"})
DEBT_RE = re.compile(r"(?:#|//)\s*(shortcut|ponytail)\s*:\s*(.+)", re.I)
TRIGGER_RE = re.compile(r"\b(?:when|if|once|after|upgrade|revisit|replace|until|before|trigger)\b|>=|<=|>|<", re.I)


def _git(repo: pathlib.Path, args: list[str]) -> str:
    r = subprocess.run(["git", "--no-pager", *args], cwd=str(repo), capture_output=True, text=True, timeout=20)
    return (r.stdout or "").strip()


def build_pack(repo: pathlib.Path, base_ref: str = "", max_chars: int = 28000, no_cache: bool = False) -> str:
    repo = repo.resolve()
    diff_args = ["diff", "--no-ext-diff"]
    name_args = ["diff", "--name-only"]
    if base_ref:
        diff_args.append(base_ref)
        name_args.append(base_ref)
    changed = [ln.strip() for ln in _git(repo, name_args).splitlines() if ln.strip()]
    diff_text = _git(repo, diff_args)
    if not changed and not base_ref:
        changed = [ln.strip() for ln in _git(repo, ["diff", "--staged", "--name-only"]).splitlines() if ln.strip()]
        diff_text = _git(repo, ["diff", "--no-ext-diff", "--staged"])

    py_changed = [f for f in changed if f.endswith(".py") and (repo / f).is_file()]
    probe = _ast_probes.scan_repo(repo, py_changed, no_cache=no_cache) if py_changed else {"findings": []}

    # 1-hop importer / caller lookup by stem
    stems = sorted({pathlib.Path(f).stem for f in changed if len(pathlib.Path(f).stem) >= 3 and pathlib.Path(f).stem != "__init__"})
    related: set[str] = set()
    changed_set = set(changed)
    if stems:
        pat = re.compile(r"\b(?:" + "|".join(re.escape(s) for s in stems[:15]) + r")\b")
        for fp in sorted(repo.rglob("*")):
            if not fp.is_file() or fp.is_symlink() or any(p in SKIP_DIRS for p in fp.parts):
                continue
            if fp.suffix.lower() not in {".py", ".rs", ".ts", ".tsx", ".js", ".kt", ".go", ".md"}:
                continue
            rel = fp.relative_to(repo).as_posix()
            if rel in changed_set:
                continue
            try:
                if pat.search(fp.read_text("utf-8", errors="ignore")):
                    related.add(rel)
            except OSError:
                continue
            if len(related) >= 40:
                break

    debt_missing: list[str] = []
    for f in changed:
        fp = repo / f
        if not fp.is_file():
            continue
        for idx, line in enumerate(fp.read_text("utf-8", errors="ignore").splitlines(), 1):
            m = DEBT_RE.search(line)
            if m and not TRIGGER_RE.search(m.group(2)):
                debt_missing.append(f"{f}:L{idx}: {m.group(2).strip()[:120]}")

    parts = [
        f"# 3-Hop Review Pack ({repo.name})",
        f"Changed files ({len(changed)}): {', '.join(f'`{c}`' for c in changed[:30]) or '(none)'}",
        f"1-hop related files ({len(related)}): {', '.join(f'`{r}`' for r in sorted(related)[:30]) or '(none)'}",
        "",
        "## AST Anti-Pattern Findings",
        "\n".join(f"- {x}" for x in probe["findings"]) or "- (none)",
        "",
        "## Shortcut Debt Missing Triggers",
        "\n".join(f"- {x}" for x in debt_missing) or "- (none)",
        "",
        "## Git Diff",
        "```diff",
        diff_text[: max(4000, max_chars // 2)] or "(no diff)",
        "```",
    ]
    out = "\n".join(parts)
    if len(out) > max_chars:
        out = out[:max_chars] + f"\n... [TRUNCATED at {max_chars}/{len(out)} chars]"
    return out


def main() -> int:
    ap = argparse.ArgumentParser(description="Build universal 3-hop diff review pack")
    ap.add_argument("--repo", default=".")
    ap.add_argument("--base", default="")
    ap.add_argument("--max-chars", type=int, default=28000)
    ap.add_argument("--no-cache", action="store_true")
    ap.add_argument("--out", default="")
    args = ap.parse_args()
    pack = build_pack(pathlib.Path(args.repo), args.base, args.max_chars, args.no_cache)
    if args.out:
        out_p = pathlib.Path(args.out)
        out_p.parent.mkdir(parents=True, exist_ok=True)
        out_p.write_text(pack, "utf-8")
        print(f"Wrote {len(pack)} chars -> {out_p}")
    else:
        print(pack)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
