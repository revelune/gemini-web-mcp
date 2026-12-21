#!/usr/bin/env python3
"""freeze_signatures.py — Verbatim AST Call-Signature, ORM Column & Occupied Route Freezer.

Bundled with `plm-design-fast` (and used in `gemini-swarm` Wave 0.5). Compatible with Python 3.9–3.13+ (including macOS /usr/bin/python3).
Eliminates cross-shard and existing-service parameter guessing by dumping exact:
  1. Python function / class method signatures (positional, `*` kw-only, defaults, return types)
  2. SQLAlchemy ORM `__tablename__` + `mapped_column` schemas (PK, FK, nullable)
  3. Existing FastAPI `APIRouter(prefix=...)` + occupied `(HTTP_METHOD, full_path)` routes
  4. TypeScript `export interface` / `export type` / `export function` / `export const` arrow contracts
"""
from __future__ import annotations

import argparse
import ast
import pathlib
import re
import sys

if sys.version_info < (3, 9):
    raise SystemExit("freeze_signatures.py requires Python 3.9+ (ast.unparse / Path.is_relative_to).")


def _format_py_args(args: ast.arguments) -> str:
    parts: list[str] = []
    pos_args = list(args.posonlyargs) + list(args.args)
    defaults_pad = [None] * (len(pos_args) - len(args.defaults)) + list(args.defaults)
    for a, d in zip(pos_args, defaults_pad):
        ann = f": {ast.unparse(a.annotation)}" if a.annotation else ""
        df = f" = {ast.unparse(d)}" if d is not None else ""
        parts.append(f"{a.arg}{ann}{df}")
    if args.vararg:
        ann = f": {ast.unparse(args.vararg.annotation)}" if args.vararg.annotation else ""
        parts.append(f"*{args.vararg.arg}{ann}")
    elif args.kwonlyargs:
        parts.append("*")
    for a, d in zip(args.kwonlyargs, args.kw_defaults):
        ann = f": {ast.unparse(a.annotation)}" if a.annotation else ""
        df = f" = {ast.unparse(d)}" if d is not None else ""
        parts.append(f"{a.arg}{ann}{df}")
    if args.kwarg:
        ann = f": {ast.unparse(args.kwarg.annotation)}" if args.kwarg.annotation else ""
        parts.append(f"**{args.kwarg.arg}{ann}")
    return ", ".join(parts)


def extract_python_contracts(fp: pathlib.Path, rel: str, symbol_filter: set[str]) -> list[str]:
    src = fp.read_text("utf-8", errors="replace")
    try:
        tree = ast.parse(src, filename=rel)
    except SyntaxError as exc:
        return [f"## `{rel}` — SYNTAX ERROR L{exc.lineno}: {exc.msg}"]

    out: list[str] = [f"## `{rel}`"]
    router_prefixes: dict[str, str] = {}
    for node in tree.body:
        if isinstance(node, ast.Assign) and isinstance(node.value, ast.Call):
            if ast.unparse(node.value.func).endswith("APIRouter"):
                rname = ast.unparse(node.targets[0])
                pref = ""
                if node.value.args and isinstance(node.value.args[0], ast.Constant) and isinstance(node.value.args[0].value, str):
                    pref = node.value.args[0].value
                for kw in node.value.keywords:
                    if kw.arg == "prefix" and isinstance(kw.value, ast.Constant):
                        pref = str(kw.value.value)
                router_prefixes[rname] = pref

    if router_prefixes:
        out.append("- **Router Prefixes**: " + ", ".join(f"`{k}` -> `{v or '/'}`" for k, v in router_prefixes.items()))

    for node in tree.body:
        if isinstance(node, ast.ClassDef):
            if symbol_filter and node.name not in symbol_filter:
                matched_methods = [
                    m for m in node.body if isinstance(m, (ast.FunctionDef, ast.AsyncFunctionDef)) and m.name in symbol_filter
                ]
                if not matched_methods:
                    continue
            tname = ""
            cols: list[str] = []
            methods: list[str] = []
            for item in node.body:
                if isinstance(item, ast.Assign):
                    for t in item.targets:
                        if isinstance(t, ast.Name) and t.id == "__tablename__" and isinstance(item.value, ast.Constant):
                            tname = str(item.value.value)
                elif isinstance(item, ast.AnnAssign) and isinstance(item.target, ast.Name):
                    ann = ast.unparse(item.annotation)
                    val_s = ast.unparse(item.value) if item.value else ""
                    flags: list[str] = []
                    if "primary_key=True" in val_s:
                        flags.append("PK")
                    fkm = re.search(r"ForeignKey\(([^)]+)\)", val_s)
                    if fkm:
                        flags.append(f"FK->{fkm.group(1).split(',')[0].strip(chr(34)+chr(39))}")
                    flag_s = f" [{' '.join(flags)}]" if flags else ""
                    cols.append(f"  - `{item.target.id}: {ann}`{flag_s}")
                elif isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    if item.name.startswith("_") and item.name != "__init__":
                        continue
                    if symbol_filter and node.name not in symbol_filter and item.name not in symbol_filter:
                        continue
                    kw = "async def" if isinstance(item, ast.AsyncFunctionDef) else "def"
                    ret = f" -> {ast.unparse(item.returns)}" if item.returns else ""
                    decos = [f"@{ast.unparse(d)}" for d in item.decorator_list if ast.unparse(d) in ("classmethod", "staticmethod")]
                    deco_s = (" ".join(decos) + " ") if decos else ""
                    methods.append(f"  - L{item.lineno}: `{deco_s}{kw} {item.name}({_format_py_args(item.args)}){ret}`")

            hdr = f"### `class {node.name}` (L{node.lineno})" + (f" — table `{tname}`" if tname else "")
            out.append(hdr)
            if cols:
                out.extend(cols)
            if methods:
                out.extend(methods)

        elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            if node.name.startswith("_") and (not symbol_filter or node.name not in symbol_filter):
                continue
            if symbol_filter and node.name not in symbol_filter and not node.decorator_list:
                continue
            kw = "async def" if isinstance(node, ast.AsyncFunctionDef) else "def"
            ret = f" -> {ast.unparse(node.returns)}" if node.returns else ""
            route_tags: list[str] = []
            for d in node.decorator_list:
                if isinstance(d, ast.Call) and isinstance(d.func, ast.Attribute):
                    r_obj = ast.unparse(d.func.value)
                    m_verb = d.func.attr.upper()
                    if r_obj in router_prefixes and m_verb in {"GET", "POST", "PUT", "PATCH", "DELETE", "WEBSOCKET"}:
                        sub_p = str(d.args[0].value) if (d.args and isinstance(d.args[0], ast.Constant)) else ""
                        route_tags.append(f"[OCCUPIED ROUTE: {m_verb} {router_prefixes[r_obj]}{sub_p}]")
            r_prefix = (" ".join(route_tags) + " ") if route_tags else ""
            out.append(f"- L{node.lineno}: {r_prefix}`{kw} {node.name}({_format_py_args(node.args)}){ret}`")

    return out


def extract_ts_contracts(fp: pathlib.Path, rel: str) -> list[str]:
    txt = fp.read_text("utf-8", errors="replace")
    out = [f"## `{rel}` ({len(txt.splitlines())}L)"]
    for m in re.finditer(r"^export\s+(interface|type)\s+([A-Za-z0-9_]+)[^{=]*([={])", txt, re.M):
        lno = txt[: m.start()].count("\n") + 1
        kind, name, sep = m.group(1), m.group(2), m.group(3)
        if sep == "{":
            end_i = txt.find("\n}", m.end())
            body = txt[m.end() : (end_i if end_i != -1 else m.end() + 900)]
            fields = [
                re.sub(r"\s+", " ", ln.strip())
                for ln in body.splitlines()
                if ln.strip() and not ln.strip().startswith("//")
            ][:18]
            out.append(f"### L{lno} `export {kind} {name}`")
            out.extend(f"  - `{f}`" for f in fields)
        else:
            semi = txt.find(";", m.end())
            rhs = re.sub(r"\s+", " ", txt[m.end() : (semi if semi != -1 else m.end() + 200)]).strip()
            out.append(f"- L{lno}: `export type {name} = {rhs}`")
    for m in re.finditer(r"^export\s+(?:default\s+)?(?:async\s+)?function\s+([A-Za-z0-9_]+)\s*\(([^)]*)\)", txt, re.M):
        lno = txt[: m.start()].count("\n") + 1
        params = re.sub(r"\s+", " ", m.group(2)).strip()
        out.append(f"- L{lno}: `export function {m.group(1)}({params[:140]})`")
    for m in re.finditer(r"^export\s+const\s+([A-Za-z0-9_]+)\s*=\s*(?:async\s*)?\(([^)]*)\)\s*(?::\s*[^=]+)?=>", txt, re.M):
        lno = txt[: m.start()].count("\n") + 1
        params = re.sub(r"\s+", " ", m.group(2)).strip()
        out.append(f"- L{lno}: `export const {m.group(1)} = ({params[:140]}) => ...`")
    return out


def main() -> int:
    ap = argparse.ArgumentParser(description="Freeze verbatim AST signatures, ORM columns, and occupied routes.")
    ap.add_argument("--repo", default=".", help="Repository root")
    ap.add_argument("--files", nargs="+", required=True, help="Relative file paths (optionally `path.py::Symbol1,Symbol2`)")
    ap.add_argument("--out", default="", help="Optional output markdown file path")
    ns = ap.parse_args()

    repo = pathlib.Path(ns.repo).resolve()
    blocks: list[str] = [
        "# Wave 0.5 Locked Call-Signatures, ORM Schemas & Occupied Routes",
        "",
        "> AUTO-GENERATED FROM DISK AST. Call exact parameter names/types below; never use `inspect.signature` guessing or `except Exception: pass`.",
        "",
    ]

    for spec in ns.files:
        path_part, _, sym_part = spec.partition("::")
        syms = {s.strip() for s in sym_part.split(",") if s.strip()}
        fp = (repo / path_part.strip()).resolve()
        if not fp.is_file():
            blocks.append(f"## `{path_part}` — MISSING ON DISK")
            continue
        rel = str(fp.relative_to(repo)) if fp.is_relative_to(repo) else str(fp)
        if fp.suffix == ".py":
            blocks.extend(extract_python_contracts(fp, rel, syms))
        elif fp.suffix in {".ts", ".tsx"}:
            blocks.extend(extract_ts_contracts(fp, rel))
        blocks.append("")

    rendered = "\n".join(blocks).rstrip() + "\n"
    if ns.out:
        out_p = pathlib.Path(ns.out).expanduser().resolve()
        out_p.parent.mkdir(parents=True, exist_ok=True)
        out_p.write_text(rendered, "utf-8")
        print(f"Wrote locked signatures to {out_p} ({len(rendered)} chars, {len(ns.files)} files)")
    else:
        sys.stdout.write(rendered)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
