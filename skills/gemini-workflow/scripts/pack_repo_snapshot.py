#!/usr/bin/env python3
"""pack_repo_snapshot.py — Lightweight Auto-Sharded Source Snapshot Packer for Gemini App Cloud Subagents.

Bundled with `gemini-workflow`. Compatible with Python 3.9-3.13+ (including macOS /usr/bin/python3).
Supports:
  - `--auto-3hop`: auto-packs touched files + 1-hop Python imports + core auth/config contracts into 1 compact archive (<1.5 MB).
  - `--extra-file`: bundles external workspace artifacts (e.g. `review_3hop.md`) into `.snapshot_meta/` for single-shot `AsUri` upload.
  - Auto-sharding (`--max-part-mb`, default 8.0 MB) for full-repo snapshots.
"""
from __future__ import annotations

import argparse
import io
import json
import pathlib
import re
import subprocess
import sys
import tarfile
import time

if sys.version_info < (3, 9):
    raise SystemExit("pack_repo_snapshot.py requires Python 3.9+.")

EXCLUDE_DIRS = frozenset({
    ".git",
    ".venv",
    "venv",
    "node_modules",
    "__pycache__",
    ".pytest_cache",
    ".mypy_cache",
    ".ruff_cache",
    "dist",
    "build",
    "target",
    "coverage",
    "outputs",
    "uploads",
    ".next",
    ".nuxt",
    ".tmp_agent",
    "backups",
})

EXCLUDE_PREFIXES = (
    "backend/.venv/",
    "backend/static/",
    "backend/uploads/",
    "frontend/dist/",
    "frontend/public/",
    "docs/presentations/",
    "packages/gemini-desktop-devkit/dist/",
    ".hcm_",
    "_tmp",
    "tmp_",
)

BINARY_AND_CACHE_SUFFIXES = (
    ".pyc", ".pyo", ".pyd", ".so", ".dll", ".dylib", ".exe", ".bin", ".o", ".a",
    ".whl", ".zip", ".tar", ".gz", ".tgz", ".bz2", ".xz", ".7z", ".rar",
    ".glb", ".gltf", ".stl", ".step", ".stp", ".obj", ".fbx", ".blend",
    ".db", ".sqlite", ".sqlite3", ".parquet", ".arrow",
    ".png", ".jpg", ".jpeg", ".webp", ".gif", ".bmp", ".ico", ".tiff", ".psd",
    ".mp4", ".mov", ".avi", ".mkv", ".webm", ".mp3", ".wav", ".m4a", ".flac", ".ogg",
    ".pdf", ".xlsx", ".xls", ".xlsm", ".pptx", ".ppt", ".docx", ".doc",
    ".ttf", ".otf", ".woff", ".woff2", ".eot",
    ".log", ".DS_Store",
)


def _should_exclude(rel: str, include_binaries: bool = False) -> bool:
    if not rel or rel.startswith(EXCLUDE_PREFIXES):
        return True
    parts = rel.split("/")
    if any(p in EXCLUDE_DIRS for p in parts[:-1]):
        return True
    name = parts[-1]
    lower_name = name.lower()
    if name == ".env" or name.startswith(".env."):
        if not lower_name.endswith((".example", ".template", ".sample")):
            return True
    if any(seg in {".ssh", ".gnupg", ".aws", ".kube"} for seg in (p.lower() for p in parts)):
        return True
    if lower_name.endswith((".pem", ".key", ".p12", ".pfx", ".jks", ".keystore", ".sqlite3-wal", ".sqlite3-shm")):
        return True
    if lower_name in {"hosts.yml", ".netrc", ".pypirc", ".npmrc", "credentials.json", "id_rsa", "id_ed25519"} or lower_name.startswith(("id_rsa.", "id_ed25519.")):
        return True
    if not include_binaries and lower_name.endswith(BINARY_AND_CACHE_SUFFIXES):
        return True
    return False


def _normalize_tarinfo(info: tarfile.TarInfo) -> tarfile.TarInfo:
    """Zero volatile metadata so identical source trees yield byte-identical .tar.gz archives."""
    info.mtime = 0
    info.uid = 0
    info.gid = 0
    info.uname = ""
    info.gname = ""
    return info


def _add_bytes(tf: tarfile.TarFile, arcname: str, data: bytes) -> None:
    info = tarfile.TarInfo(name=arcname)
    info.size = len(data)
    info.mtime = 0
    info.uid = 0
    info.gid = 0
    info.uname = ""
    info.gname = ""
    tf.addfile(info, io.BytesIO(data))


def _shard_path(base_out: pathlib.Path, idx: int, total: int) -> pathlib.Path:
    if total == 1:
        return base_out
    name = base_out.name
    if name.endswith(".tar.gz"):
        stem = name[:-7]
        return base_out.with_name(f"{stem}.part{idx:02d}.tar.gz")
    return base_out.with_name(f"{base_out.stem}.part{idx:02d}{base_out.suffix}")


def _discover_auto_3hop_scope(repo: pathlib.Path, base_ref: str, max_files: int = 250) -> tuple[list[str], int]:
    """Resolve priority-ordered touched files + core contracts + 1-hop Python imports + domain tests."""
    touched: set[str] = set()
    st = subprocess.run(["git", "-c", "core.quotepath=false", "status", "-uall", "--porcelain"], cwd=repo, capture_output=True, text=True, check=False)
    for raw in st.stdout.splitlines():
        if len(raw) >= 4 and "D" not in raw[:2]:
            rel = raw[3:].strip().strip('"').split(" -> ")[-1].strip('"')
            if (repo / rel).is_file():
                touched.add(rel)
    if not touched:
        df = subprocess.run(["git", "-c", "core.quotepath=false", "diff", "--name-only", base_ref], cwd=repo, capture_output=True, text=True, check=False)
        for ln in df.stdout.splitlines():
            rel = ln.strip().strip('"')
            if rel and (repo / rel).is_file():
                touched.add(rel)

    core_refs: list[str] = []
    if any(f.startswith("backend/app/") for f in touched):
        for core_ref in (
            "backend/app/shared/api_permission_map.py",
            "backend/app/shared/permission_catalog.py",
            "backend/app/config.py",
        ):
            if (repo / core_ref).is_file():
                core_refs.append(core_ref)

    imports_1hop: set[str] = set()
    domain_tests: set[str] = set()
    import_re = re.compile(r"^\s*(?:from|import)\s+(app\.[A-Za-z0-9_.]+)", re.M)
    for rel in sorted(touched):
        fp = repo / rel
        if not fp.is_file() or fp.suffix != ".py":
            continue
        txt = fp.read_text("utf-8", errors="replace")
        for mod in import_re.findall(txt):
            mod_path = "backend/" + mod.replace(".", "/")
            for cand in (mod_path + ".py", mod_path + "/__init__.py"):
                if (repo / cand).is_file():
                    imports_1hop.add(cand)
                    break
        stem = fp.stem
        for tcand in (
            f"backend/tests/test_{stem}.py",
            f"backend/tests/{fp.parent.name}/test_{stem}.py",
        ):
            if (repo / tcand).is_file():
                domain_tests.add(tcand)

    ordered: list[str] = []
    seen: set[str] = set()
    for bucket in (sorted(touched), core_refs, sorted(imports_1hop), sorted(domain_tests)):
        for rel in bucket:
            if rel not in seen:
                seen.add(rel)
                ordered.append(rel)

    if max_files > 0 and len(ordered) > max_files:
        return ordered[:max_files], len(ordered) - max_files
    return ordered, 0


def _compute_snapshot_input_hash(
    selected: list[tuple[str, pathlib.Path, int]],
    status_bytes: bytes,
    diff_bytes: bytes,
    extra_files: list[str],
    max_part_mb: float,
) -> str:
    import hashlib
    h = hashlib.sha256()
    h.update(f"snap_v1|part={max_part_mb}".encode("utf-8"))
    for rel, fp, sz in selected:
        try:
            st = fp.stat()
            h.update(f"|f:{rel}:{st.st_mtime_ns}:{sz}".encode("utf-8", "surrogateescape"))
        except OSError:
            pass
    h.update(b"|st:")
    h.update(hashlib.sha256(status_bytes).digest())
    h.update(b"|df:")
    h.update(hashlib.sha256(diff_bytes).digest())
    for ef in sorted(extra_files):
        ep = pathlib.Path(ef).expanduser().resolve()
        if ep.is_file():
            h.update(b"|ef:")
            h.update(ep.name.encode("utf-8"))
            h.update(hashlib.sha256(ep.read_bytes()).digest())
    return h.hexdigest()[:24]


def main() -> int:
    ap = argparse.ArgumentParser(description="Pack auto-sharded source snapshot (.tar.gz) for Cloud sandbox subagents.")
    ap.add_argument("--repo", default=".", help="Path to git repository root")
    ap.add_argument("--out", required=True, help="Output .tar.gz path (sharded as .part01.tar.gz if needed)")
    ap.add_argument("--scope", nargs="*", default=[], help="Optional repo-relative subdirectories/files to limit snapshot")
    ap.add_argument("--auto-3hop", action="store_true", help="Auto-pack touched files + 1-hop Python imports + core auth/config contracts")
    ap.add_argument("--max-files", type=int, default=0, help="Max files in --auto-3hop closure (default: 250 when --auto-3hop is set, 0 = unlimited)")
    ap.add_argument("--extra-file", action="append", default=[], help="Optional external file(s) (e.g. review_3hop.md) to bundle into .snapshot_meta/")
    ap.add_argument("--max-file-mb", type=float, default=1.0, help="Skip individual files larger than this MB (default: 1.0)")
    ap.add_argument("--max-part-mb", type=float, default=8.0, help="Target max compressed MB per .tar.gz shard (default: 8.0)")
    ap.add_argument("--base", default="HEAD", help="Git ref for .snapshot_meta/git_diff.patch (default: HEAD)")
    ap.add_argument("--include-binaries", action="store_true", help="Do not skip binary media/office extensions")
    ap.add_argument("--no-diff-meta", action="store_true", help="Omit .snapshot_meta/git_status.txt and git_diff.patch")
    ap.add_argument("--no-cache", action="store_true", help="Rebuild archive even if deterministic snapshot hash matches")
    ap.add_argument("--json", action="store_true", help="Print JSON summary of generated shard paths")
    ns = ap.parse_args()

    t0 = time.monotonic()
    repo = pathlib.Path(ns.repo).resolve()
    out_p = pathlib.Path(ns.out).expanduser().resolve()
    out_p.parent.mkdir(parents=True, exist_ok=True)
    max_file_bytes = int(ns.max_file_mb * 1024 * 1024)
    target_raw_per_shard = max(4 * 1024 * 1024, int(ns.max_part_mb * 4.0 * 1024 * 1024))

    effective_scope = list(ns.scope)
    files_capped = 0
    if ns.auto_3hop:
        cap = ns.max_files if ns.max_files > 0 else 250
        auto_files, files_capped = _discover_auto_3hop_scope(repo, ns.base, max_files=cap)
        effective_scope.extend(auto_files)
        effective_scope = sorted(dict.fromkeys(effective_scope))

    cmd = ["git", "ls-files", "-z", "--cached", "--others", "--exclude-standard"]
    if effective_scope:
        cmd.extend(["--", *effective_scope])
    proc = subprocess.run(cmd, cwd=repo, capture_output=True, check=False)
    if proc.returncode != 0:
        raise SystemExit(f"git ls-files failed in {repo}: {proc.stderr.decode('utf-8', 'replace')}")

    raw_paths = [p.decode("utf-8", "surrogateescape") for p in proc.stdout.split(b"\x00") if p]
    selected: list[tuple[str, pathlib.Path, int]] = []
    skipped_large = 0
    skipped_excluded = 0

    for rel in sorted(dict.fromkeys(raw_paths)):
        if _should_exclude(rel, include_binaries=ns.include_binaries):
            skipped_excluded += 1
            continue
        fp = repo / rel
        if not fp.is_file() or fp.is_symlink():
            continue
        try:
            sz = fp.stat().st_size
        except OSError:
            continue
        if sz > max_file_bytes:
            skipped_large += 1
            continue
        selected.append((rel, fp, sz))

    shards: list[list[tuple[str, pathlib.Path, int]]] = []
    cur_shard: list[tuple[str, pathlib.Path, int]] = []
    cur_raw = 0
    for item in selected:
        if cur_shard and cur_raw + item[2] > target_raw_per_shard:
            shards.append(cur_shard)
            cur_shard = []
            cur_raw = 0
        cur_shard.append(item)
        cur_raw += item[2]
    if cur_shard or not shards:
        shards.append(cur_shard)

    status_bytes = b""
    diff_bytes = b""
    if not ns.no_diff_meta:
        st = subprocess.run(["git", "status", "-uall", "--short"], cwd=repo, capture_output=True, check=False)
        if st.returncode == 0:
            status_bytes = st.stdout
        df = subprocess.run(["git", "diff", "--no-ext-diff", "-U5", ns.base], cwd=repo, capture_output=True, check=False)
        if df.returncode == 0:
            diff_bytes = df.stdout[: 512 * 1024]

    snap_hash = _compute_snapshot_input_hash(selected, status_bytes, diff_bytes, ns.extra_file, ns.max_part_mb)
    cache_hit = False
    archive_records: list[dict[str, object]] = []
    total_shards = len(shards)

    cache = None
    if not ns.no_cache:
        try:
            file_ops_scripts = pathlib.Path(__file__).resolve().parents[2] / "gemini-file-ops/scripts"
            if file_ops_scripts.is_dir() and str(file_ops_scripts) not in sys.path:
                sys.path.insert(0, str(file_ops_scripts))
            from _cache_store import DevkitCache
            cache = DevkitCache(repo, disabled=False)
            cached = cache.get_kv("repo_snapshot_v1", f"{out_p}:{snap_hash}")
            if isinstance(cached, list) and cached and all(pathlib.Path(str(a["path"])).is_file() for a in cached):
                archive_records = cached
                cache_hit = True
        except Exception:
            cache = None

    if not cache_hit:
        import gzip
        for idx, items in enumerate(shards, 1):
            sp = _shard_path(out_p, idx, total_shards)
            with sp.open("wb") as raw_fh, gzip.GzipFile(filename="", mode="wb", fileobj=raw_fh, compresslevel=6, mtime=0) as gz:
                with tarfile.open(fileobj=gz, mode="w") as tf:
                    for rel, fp, _ in items:
                        tf.add(fp, arcname=rel, recursive=False, filter=_normalize_tarinfo)
                    if idx == 1:
                        if not ns.no_diff_meta:
                            if status_bytes:
                                _add_bytes(tf, ".snapshot_meta/git_status.txt", status_bytes)
                            if diff_bytes:
                                _add_bytes(tf, ".snapshot_meta/git_diff.patch", diff_bytes)
                        for ef in sorted(ns.extra_file):
                            ep = pathlib.Path(ef).expanduser().resolve()
                            if ep.is_file():
                                tf.add(ep, arcname=f".snapshot_meta/{ep.name}", recursive=False, filter=_normalize_tarinfo)
            archive_records.append({
                "path": str(sp),
                "files": len(items),
                "size_mb": round(sp.stat().st_size / (1024 * 1024), 2),
            })
        if cache is not None:
            cache.set_kv("repo_snapshot_v1", f"{out_p}:{snap_hash}", archive_records)
    if cache is not None:
        cache.close()

    elapsed = round(time.monotonic() - t0, 2)
    total_mb = round(sum(float(a["size_mb"]) for a in archive_records), 2)
    summary = {
        "ok": True,
        "repo": str(repo),
        "auto_3hop": bool(ns.auto_3hop),
        "snapshot_sha256": snap_hash,
        "cache_hit": cache_hit,
        "shard_count": total_shards,
        "total_size_mb": total_mb,
        "files_included": len(selected),
        "files_capped": files_capped,
        "files_excluded": skipped_excluded,
        "files_skipped_large": skipped_large,
        "elapsed_sec": elapsed,
        "archives": archive_records,
    }
    if ns.json:
        print(json.dumps(summary, ensure_ascii=False, indent=2))
    else:
        names = ", ".join(f"{pathlib.Path(str(a['path'])).name} ({a['size_mb']} MB)" for a in archive_records)
        hit_tag = " [cached]" if cache_hit else ""
        print(
            f"Packed repo snapshot ({total_shards} shard(s), {total_mb:.2f} MB total, "
            f"{len(selected)} files, {skipped_excluded} excluded, {skipped_large} >{ns.max_file_mb}MB skipped, {elapsed}s){hit_tag}: {names}"
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
