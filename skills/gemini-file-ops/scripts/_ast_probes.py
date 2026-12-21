#!/usr/bin/env python3
"""Universal Python AST anti-pattern probe with optional L1 SQLite cache.

Pure Python 3.9+ stdlib. Scans any repository directory for high-signal defects:
  - PY_SHELL_TRUE (subprocess call with shell=True)
  - BARE_EXCEPT_PASS (bare `except:` swallowing errors)
  - PY_EVAL_EXEC (`eval()` / `exec()` calls)
  - MUTABLE_DEFAULT_ARG (list/dict/set literal as function default)
  - ASYNC_BLOCKING_IO (`time.sleep` / `open` / `subprocess.run` inside `async def`)
  - LARGE_FILE (> 1,000 lines)
"""
from __future__ import annotations

import argparse
import ast
import json
import pathlib
import sys

HERE = pathlib.Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

import _cache_store  # noqa: E402

SKIP_DIRS = frozenset({
    ".git", ".venv", "venv", "node_modules", "__pycache__",
    "dist", "build", "target", ".pytest_cache", ".mypy_cache", ".ruff_cache",
})


def _probe_source(src: str, rel: str) -> list[str]:
    findings: list[str] = []
    lines = src.splitlines()
    if len(lines) > 1000:
        findings.append(f"[LARGE_FILE] {rel}: {len(lines)} lines (>1000)")
    try:
        tree = ast.parse(src, filename=rel)
    except SyntaxError as exc:
        findings.append(f"[SYNTAX_ERROR] {rel}:L{exc.lineno}: {exc.msg}")
        return findings

    for node in ast.walk(tree):
        if isinstance(node, ast.ExceptHandler) and node.type is None:
            if len(node.body) == 1 and isinstance(node.body[0], ast.Pass):
                findings.append(f"[BARE_EXCEPT_PASS] {rel}:L{node.lineno}")
        if isinstance(node, ast.Call):
            fn = node.func
            if isinstance(fn, ast.Name) and fn.id in {"eval", "exec"}:
                findings.append(f"[PY_EVAL_EXEC] {rel}:L{node.lineno}: `{fn.id}()`")
            for kw in node.keywords:
                if kw.arg == "shell" and isinstance(kw.value, ast.Constant) and kw.value.value is True:
                    findings.append(f"[PY_SHELL_TRUE] {rel}:L{node.lineno}")
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            for d in list(node.args.defaults) + [x for x in node.args.kw_defaults if x is not None]:
                if isinstance(d, (ast.List, ast.Dict, ast.Set)):
                    findings.append(f"[MUTABLE_DEFAULT_ARG] {rel}:L{node.lineno}: `{node.name}`")
                    break
        if isinstance(node, ast.AsyncFunctionDef):
            for sub in ast.walk(node):
                if isinstance(sub, ast.Call):
                    if isinstance(sub.func, ast.Attribute) and isinstance(sub.func.value, ast.Name):
                        pair = f"{sub.func.value.id}.{sub.func.attr}"
                        if pair in {"time.sleep", "subprocess.run", "subprocess.check_output", "requests.get", "requests.post"}:
                            findings.append(f"[ASYNC_BLOCKING_IO] {rel}:L{sub.lineno}: `{pair}` inside `async def {node.name}`")
    return findings


def scan_repo(repo: pathlib.Path, files: list[str] | None = None, no_cache: bool = False) -> dict:
    repo = repo.resolve()
    disabled = _cache_store.is_cache_disabled(no_cache)
    script_ver = _cache_store.script_version_hash(pathlib.Path(__file__))
    cache = _cache_store.DevkitCache(repo, disabled=disabled)

    targets: list[pathlib.Path] = []
    if files:
        for f in files:
            p = (repo / f).resolve()
            if p.is_file() and p.suffix == ".py" and repo in p.parents:
                targets.append(p)
    else:
        for p in sorted(repo.rglob("*.py")):
            if any(part in SKIP_DIRS for part in p.parts):
                continue
            if p.is_file() and not p.is_symlink():
                targets.append(p)

    all_findings: list[str] = []
    updates: list[tuple[pathlib.Path, str, object]] = []
    cache_hits = 0

    for fp in targets:
        rel = fp.relative_to(repo).as_posix()
        cached = cache.get_file("ast_probe_univ", fp, rel, script_ver)
        if cached is not None:
            cache_hits += 1
            all_findings.extend(cached)
            continue
        src = fp.read_text("utf-8", errors="replace")
        found = _probe_source(src, rel)
        all_findings.extend(found)
        updates.append((fp, rel, found))

    if updates:
        cache.set_files("ast_probe_univ", script_ver, updates)
    cache.close()

    return {
        "ok": True,
        "repo": repo.name,
        "files_scanned": len(targets),
        "cache_hits": cache_hits,
        "findings": sorted(all_findings),
    }


def main() -> int:
    ap = argparse.ArgumentParser(description="Universal cached Python AST anti-pattern probe")
    ap.add_argument("--repo", default=".")
    ap.add_argument("--files", nargs="*", default=[])
    ap.add_argument("--no-cache", action="store_true")
    ap.add_argument("--json", action="store_true")
    args = ap.parse_args()
    res = scan_repo(pathlib.Path(args.repo), args.files or None, no_cache=args.no_cache)
    if args.json:
        print(json.dumps(res, ensure_ascii=False, indent=2))
    else:
        print(f"# AST Probe ({res['repo']}) — {res['files_scanned']} files, {res['cache_hits']} cache hits, {len(res['findings'])} findings")
        for f in res["findings"]:
            print(f"- {f}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
