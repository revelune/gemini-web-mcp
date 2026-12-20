use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use anyhow::{bail, Result};
use ignore::WalkBuilder;
use regex::Regex;
use serde::Deserialize;
use serde_json::{json, Value};

use crate::config::Config;
use crate::oauth::OAuthStore;
use crate::security::{is_sensitive_rel, resolve_repo, safe_path, sanitize_check_arg, truncate_text};

const SKIP_DIRS: &[&str] = &[
    ".git",
    "node_modules",
    ".venv",
    "venv",
    "__pycache__",
    "target",
    "dist",
    "build",
    ".gradle",
    ".idea",
    ".next",
    ".pytest_cache",
    ".mypy_cache",
    ".ruff_cache",
    ".tmp_agent",
];

const TEXT_EXTS: &[&str] = &[
    "py", "rs", "ts", "tsx", "js", "jsx", "mjs", "cjs", "kt", "kts", "java", "go", "c", "h", "cpp",
    "hpp", "json", "toml", "yaml", "yml", "md", "txt", "sh", "sql", "html", "css", "xml", "gradle",
    "ini", "cfg",
];

fn is_indexed_text(path: &Path) -> bool {
    if let Some(ext) = path.extension().and_then(|e| e.to_str()) {
        if TEXT_EXTS.contains(&ext.to_ascii_lowercase().as_str()) {
            return true;
        }
    }
    matches!(
        path.file_name().and_then(|n| n.to_str()),
        Some("Makefile" | "Dockerfile" | "AGENTS.md" | "CLAUDE.md")
    )
}

fn iter_repo_files(cfg: &Config, repo: &Path, scopes: &[String]) -> Vec<PathBuf> {
    let bases: Vec<PathBuf> = if scopes.is_empty() {
        vec![repo.to_path_buf()]
    } else {
        scopes
            .iter()
            .filter_map(|s| safe_path(cfg, repo, s, false).ok())
            .collect()
    };

    let mut out = Vec::new();
    for base in bases {
        if base.is_file() {
            if is_indexed_text(&base) {
                out.push(base);
            }
            continue;
        }
        let walker = WalkBuilder::new(&base)
            .hidden(false)
            .follow_links(false)
            .git_ignore(true)
            .git_exclude(false)
            .git_global(false)
            .filter_entry(|e| {
                if e.file_type().map(|t| t.is_dir()).unwrap_or(false) {
                    if let Some(name) = e.file_name().to_str() {
                        return !SKIP_DIRS.contains(&name);
                    }
                }
                true
            })
            .build();
        for entry in walker.flatten() {
            if !entry.file_type().map(|t| t.is_file()).unwrap_or(false) {
                continue;
            }
            let p = entry.into_path();
            if !is_indexed_text(&p) {
                continue;
            }
            let Ok(rel) = p.strip_prefix(repo) else {
                continue;
            };
            let rel_s = rel.to_string_lossy().replace('\\', "/");
            if is_sensitive_rel(&rel_s, false) {
                continue;
            }
            out.push(p);
        }
    }
    out.sort();
    out.dedup();
    out
}

fn extract_outline(path: &Path) -> Vec<String> {
    let Ok(src) = fs::read_to_string(path) else {
        return Vec::new();
    };
    let sym_re = Regex::new(
        r"^\s*(?:pub(?:\([^)]*\))?\s+)?(?:async\s+)?(?:def|class|fn|struct|enum|trait|impl|fun|interface|export\s+(?:default\s+)?(?:async\s+)?(?:function|class|const|interface|type))\s+([A-Za-z_][A-Za-z0-9_]*)",
    )
    .unwrap();
    let mut out = Vec::new();
    for (idx, line) in src.lines().enumerate() {
        if sym_re.is_match(line) {
            let trimmed: String = line.trim().chars().take(100).collect();
            out.push(format!("L{}: {trimmed}", idx + 1));
            if out.len() >= 40 {
                break;
            }
        }
    }
    out
}

pub fn design_pack(cfg: &Config, args: &Value) -> Result<String> {
    let repo = resolve_repo(cfg, args.get("repo_dir").and_then(|v| v.as_str()).unwrap_or(""))?;
    let keywords: Vec<String> = args
        .get("keywords")
        .and_then(|v| v.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|v| v.as_str().map(|s| s.trim().to_ascii_lowercase()))
                .filter(|s| !s.is_empty())
                .collect()
        })
        .unwrap_or_default();
    let targets: Vec<String> = args
        .get("target_files")
        .and_then(|v| v.as_array())
        .map(|arr| arr.iter().filter_map(|v| v.as_str().map(String::from)).collect())
        .unwrap_or_default();
    let max_chars = args
        .get("max_chars")
        .and_then(|v| v.as_u64())
        .map(|n| n as usize)
        .unwrap_or(cfg.max_output_chars)
        .min(cfg.max_output_chars);

    let files = iter_repo_files(cfg, &repo, &[]);
    let repo_name = repo.file_name().and_then(|n| n.to_str()).unwrap_or("workspace");
    let mut parts = vec![
        format!("# Design Pack ({repo_name})"),
        format!("Total indexed files: {}", files.len()),
    ];

    let mut scored: Vec<(usize, PathBuf)> = Vec::new();
    for fp in &files {
        let rel = fp.strip_prefix(&repo).unwrap_or(fp).to_string_lossy().replace('\\', "/");
        let rel_l = rel.to_ascii_lowercase();
        let mut score: usize = keywords.iter().filter(|k| rel_l.contains(k.as_str())).count() * 3;
        if !keywords.is_empty() && score == 0 {
            if let Ok(content) = fs::read_to_string(fp) {
                let head: String = content.chars().take(4000).collect::<String>().to_ascii_lowercase();
                score += keywords.iter().filter(|k| head.contains(k.as_str())).count();
            }
        }
        if score > 0 || keywords.is_empty() {
            scored.push((score, fp.clone()));
        }
    }
    scored.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.cmp(&b.1)));

    parts.push("## Top Matching Files & Outlines".to_string());
    for (_, fp) in scored.iter().take(18) {
        let rel = fp.strip_prefix(&repo).unwrap_or(fp).to_string_lossy().replace('\\', "/");
        let outline = extract_outline(fp);
        if outline.is_empty() {
            parts.push(format!("- `{rel}`"));
        } else {
            let preview = outline.iter().take(8).cloned().collect::<Vec<_>>().join(" | ");
            parts.push(format!("- `{rel}`: {preview}"));
        }
    }

    if !targets.is_empty() {
        parts.push("## Target Contracts".to_string());
        for t in targets.iter().take(8) {
            let p = safe_path(cfg, &repo, t, false)?;
            if p.is_file() {
                let rel = p.strip_prefix(&repo).unwrap_or(&p).to_string_lossy().replace('\\', "/");
                let body = fs::read_to_string(&p).unwrap_or_default();
                parts.push(format!("### `{rel}`\n```\n{}\n```", truncate_text(&body, 3000)));
            }
        }
    }

    Ok(truncate_text(&parts.join("\n"), max_chars))
}

pub fn debt_scan(cfg: &Config, args: &Value) -> Result<Value> {
    let repo = resolve_repo(cfg, args.get("repo_dir").and_then(|v| v.as_str()).unwrap_or(""))?;
    let paths: Vec<String> = args
        .get("paths")
        .and_then(|v| v.as_array())
        .map(|arr| arr.iter().filter_map(|v| v.as_str().map(String::from)).collect())
        .unwrap_or_default();
    let debt_re = Regex::new(r"(?i)(?:#|//)\s*(shortcut|ponytail)\s*:\s*(.+)").unwrap();
    let trigger_re = Regex::new(r"(?i)\b(?:when|if|once|after|upgrade|revisit|replace|until|before|trigger)\b|>=|<=|>|<").unwrap();

    let files = iter_repo_files(cfg, &repo, &paths);
    let mut items = Vec::new();
    let mut missing = 0usize;
    for fp in files {
        let rel = fp.strip_prefix(&repo).unwrap_or(&fp).to_string_lossy().replace('\\', "/");
        let Ok(text) = fs::read_to_string(&fp) else {
            continue;
        };
        for (idx, line) in text.lines().enumerate() {
            if let Some(cap) = debt_re.captures(line) {
                let kind = cap[1].to_ascii_lowercase();
                let body = cap[2].trim();
                let has_trigger = trigger_re.is_match(body);
                if !has_trigger {
                    missing += 1;
                }
                let text_trim: String = body.chars().take(160).collect();
                items.push(json!({
                    "file": rel,
                    "line": idx + 1,
                    "kind": kind,
                    "text": text_trim,
                    "has_trigger": has_trigger,
                }));
            }
        }
    }
    let total = items.len();
    items.truncate(100);
    Ok(json!({
        "total": total,
        "missing_triggers": missing,
        "items": items,
    }))
}

pub fn audit_pack(cfg: &Config, args: &Value) -> Result<String> {
    let repo = resolve_repo(cfg, args.get("repo_dir").and_then(|v| v.as_str()).unwrap_or(""))?;
    let targets: Vec<String> = args
        .get("targets")
        .and_then(|v| v.as_array())
        .map(|arr| arr.iter().filter_map(|v| v.as_str().map(String::from)).collect())
        .unwrap_or_default();
    let max_chars = args
        .get("max_chars")
        .and_then(|v| v.as_u64())
        .map(|n| n as usize)
        .unwrap_or(cfg.max_output_chars)
        .min(cfg.max_output_chars);

    let files = iter_repo_files(cfg, &repo, &targets);
    let debt = debt_scan(cfg, &json!({
        "repo_dir": args.get("repo_dir").and_then(|v| v.as_str()).unwrap_or(""),
        "paths": targets,
    }))?;
    let md_path_re = Regex::new(r"`([A-Za-z0-9_.\-]+/[A-Za-z0-9_./\-]+\.[A-Za-z0-9]{1,8})`").unwrap();
    let bare_except_re = Regex::new(r"except\s*:\s*\r?\n\s*pass\b").unwrap();

    let mut findings = Vec::new();
    let mut doc_issues = Vec::new();
    for fp in &files {
        let rel = fp.strip_prefix(&repo).unwrap_or(fp).to_string_lossy().replace('\\', "/");
        let Ok(text) = fs::read_to_string(fp) else {
            continue;
        };
        let line_count = text.lines().count();
        if line_count > 1000 {
            findings.push(format!("{rel}: LARGE_FILE ({line_count} lines)"));
        }
        match fp.extension().and_then(|e| e.to_str()) {
            Some("py") => {
                if text.contains("shell=True") {
                    findings.push(format!("{rel}: PY_SHELL_TRUE"));
                }
                if bare_except_re.is_match(&text) {
                    findings.push(format!("{rel}: BARE_EXCEPT_PASS"));
                }
            }
            Some("md") => {
                for cap in md_path_re.captures_iter(&text) {
                    let ref_path = &cap[1];
                    if !ref_path.contains('*') && !repo.join(ref_path).exists() {
                        doc_issues.push(format!("{rel}: MISSING_DOC_CODE_PATH `{ref_path}`"));
                    }
                }
            }
            _ => {}
        }
    }
    findings.sort();
    doc_issues.sort();

    let repo_name = repo.file_name().and_then(|n| n.to_str()).unwrap_or("workspace");
    let findings_md = if findings.is_empty() {
        "- (none)".to_string()
    } else {
        findings.iter().take(50).map(|s| format!("- {s}")).collect::<Vec<_>>().join("\n")
    };
    let docs_md = if doc_issues.is_empty() {
        "- (none)".to_string()
    } else {
        doc_issues.iter().take(30).map(|s| format!("- {s}")).collect::<Vec<_>>().join("\n")
    };
    let out = format!(
        "# Audit Pack ({repo_name})\nScanned files: {}\nShortcut debt items: {} (missing triggers: {})\n## Static Findings\n{findings_md}\n## Doc Code Path Checks\n{docs_md}",
        files.len(),
        debt["total"],
        debt["missing_triggers"],
    );
    Ok(truncate_text(&out, max_chars))
}

pub fn pack_slices(cfg: &Config, args: &Value) -> Result<String> {
    let repo = resolve_repo(cfg, args.get("repo_dir").and_then(|v| v.as_str()).unwrap_or(""))?;
    let max_chars = args
        .get("max_chars")
        .and_then(|v| v.as_u64())
        .map(|n| n as usize)
        .unwrap_or(cfg.max_output_chars)
        .min(cfg.max_output_chars);

    let mut parts = Vec::new();
    if let Some(files) = args.get("files").and_then(|v| v.as_array()) {
        for f in files.iter().filter_map(|v| v.as_str()) {
            let p = safe_path(cfg, &repo, f, false)?;
            if p.is_file() {
                let rel = p.strip_prefix(&repo).unwrap_or(&p).to_string_lossy().replace('\\', "/");
                let outline = extract_outline(&p);
                let body = if outline.is_empty() {
                    "(no symbols)".to_string()
                } else {
                    outline.join("\n")
                };
                parts.push(format!("## Outline `{rel}`\n{body}"));
            }
        }
    }

    if let Some(slices) = args.get("slices").and_then(|v| v.as_array()) {
        for spec in slices.iter().filter_map(|v| v.as_str()) {
            let Some((rel_in, ranges)) = spec.split_once(':') else {
                continue;
            };
            let p = safe_path(cfg, &repo, rel_in, false)?;
            if !p.is_file() {
                continue;
            }
            let rel = p.strip_prefix(&repo).unwrap_or(&p).to_string_lossy().replace('\\', "/");
            let text = fs::read_to_string(&p).unwrap_or_default();
            let lines: Vec<&str> = text.lines().collect();
            let mut block = vec![format!("## Slice `{rel}` ({ranges})")];
            for r in ranges.split(',') {
                let r = r.trim();
                let (start, end) = if let Some((a, b)) = r.split_once('-') {
                    (
                        a.trim().parse::<usize>().unwrap_or(1).max(1),
                        b.trim().parse::<usize>().unwrap_or(lines.len()).min(lines.len()),
                    )
                } else {
                    let n = r.parse::<usize>().unwrap_or(1).max(1).min(lines.len().max(1));
                    (n, n)
                };
                for ln in start..=end.min(lines.len()) {
                    block.push(format!("{ln:5} | {}", lines[ln - 1]));
                }
            }
            parts.push(block.join("\n"));
        }
    }

    if let Some(grep) = args.get("grep").and_then(|v| v.as_str()).map(str::trim) {
        if !grep.is_empty() {
            let mut hits = Vec::new();
            for fp in iter_repo_files(cfg, &repo, &[]) {
                let rel = fp.strip_prefix(&repo).unwrap_or(&fp).to_string_lossy().replace('\\', "/");
                let Ok(text) = fs::read_to_string(&fp) else {
                    continue;
                };
                for (idx, line) in text.lines().enumerate() {
                    if line.contains(grep) {
                        let snippet: String = line.trim().chars().take(120).collect();
                        hits.push(format!("{rel}:{}: {snippet}", idx + 1));
                        if hits.len() >= 80 {
                            break;
                        }
                    }
                }
                if hits.len() >= 80 {
                    break;
                }
            }
            let body = if hits.is_empty() { "(no matches)".to_string() } else { hits.join("\n") };
            parts.push(format!("## Grep `{grep}`\n{body}"));
        }
    }

    let joined = if parts.is_empty() {
        "(empty pack)".to_string()
    } else {
        parts.join("\n\n")
    };
    Ok(truncate_text(&joined, max_chars))
}

pub fn trace_symbol(cfg: &Config, args: &Value) -> Result<String> {
    let repo = resolve_repo(cfg, args.get("repo_dir").and_then(|v| v.as_str()).unwrap_or(""))?;
    let symbol = args.get("symbol").and_then(|v| v.as_str()).unwrap_or("").trim();
    if symbol.is_empty() {
        bail!("symbol is required");
    }
    let scopes: Vec<String> = args
        .get("scopes")
        .and_then(|v| v.as_array())
        .map(|arr| arr.iter().filter_map(|v| v.as_str().map(String::from)).collect())
        .unwrap_or_default();
    let callers_only = args.get("callers_only").and_then(|v| v.as_bool()).unwrap_or(false);
    let max_results = args
        .get("max_results")
        .and_then(|v| v.as_u64())
        .map(|n| n as usize)
        .unwrap_or(60)
        .min(200);

    let esc = regex::escape(symbol);
    let word_re = Regex::new(&format!(r"\b{esc}\b"))?;
    let def_re = Regex::new(&format!(
        r"\b(?:def|class|fn|struct|enum|trait|fun|function|interface|type|const|let)\s+{esc}\b"
    ))?;

    let mut hits = Vec::new();
    for fp in iter_repo_files(cfg, &repo, &scopes) {
        let rel = fp.strip_prefix(&repo).unwrap_or(&fp).to_string_lossy().replace('\\', "/");
        let Ok(text) = fs::read_to_string(&fp) else {
            continue;
        };
        for (idx, line) in text.lines().enumerate() {
            if !word_re.is_match(line) {
                continue;
            }
            let tag = if def_re.is_match(line) { "[DEF]" } else { "[CALL]" };
            if callers_only && tag == "[DEF]" {
                continue;
            }
            let snippet: String = line.trim().chars().take(140).collect();
            hits.push(format!("{tag} {rel}:{}: {snippet}", idx + 1));
            if hits.len() >= max_results {
                return Ok(hits.join("\n"));
            }
        }
    }
    Ok(if hits.is_empty() {
        "(no matches)".to_string()
    } else {
        hits.join("\n")
    })
}

pub fn git_safe_diff(cfg: &Config, args: &Value) -> Result<String> {
    let repo = resolve_repo(cfg, args.get("repo_dir").and_then(|v| v.as_str()).unwrap_or(""))?;
    let max_chars = args
        .get("max_chars")
        .and_then(|v| v.as_u64())
        .map(|n| n as usize)
        .unwrap_or(cfg.max_output_chars)
        .min(cfg.max_output_chars);

    let mut cmd = Command::new("git");
    cmd.args(["--no-pager", "diff", "--no-ext-diff"]).current_dir(&repo);
    if args.get("staged").and_then(|v| v.as_bool()).unwrap_or(false) {
        cmd.arg("--staged");
    }
    if args.get("stat_only").and_then(|v| v.as_bool()).unwrap_or(false) {
        cmd.arg("--stat");
    }
    if let Some(paths) = args.get("paths").and_then(|v| v.as_array()) {
        let mut safe = Vec::new();
        for p in paths.iter().filter_map(|v| v.as_str()) {
            let rp = safe_path(cfg, &repo, p, false)?;
            safe.push(rp.strip_prefix(&repo)?.to_string_lossy().replace('\\', "/"));
        }
        if !safe.is_empty() {
            cmd.arg("--");
            cmd.args(safe);
        }
    }
    let out = cmd.output()?;
    let combined = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let trimmed = combined.trim();
    Ok(truncate_text(
        if trimmed.is_empty() { "(no diff)" } else { trimmed },
        max_chars,
    ))
}

#[derive(Deserialize)]
struct TrustedChecks {
    #[serde(default)]
    checks: HashMap<String, Vec<String>>,
}

fn load_trusted_checks(store: &OAuthStore) -> HashMap<String, Vec<String>> {
    let p = store.state_dir.join("trusted_checks.json");
    let Ok(raw) = fs::read_to_string(p) else {
        return HashMap::new();
    };
    serde_json::from_str::<TrustedChecks>(&raw)
        .map(|t| t.checks)
        .unwrap_or_default()
}

pub fn fast_verify(cfg: &Config, store: &OAuthStore, args: &Value) -> Result<Value> {
    if !cfg.enable_verify_tool {
        bail!("SECURITY_DENIED: dev_fast_verify is disabled by server policy");
    }
    let repo_dir = args.get("repo_dir").and_then(|v| v.as_str()).unwrap_or("");
    let repo = resolve_repo(cfg, repo_dir)?;
    let checks: Vec<String> = args
        .get("checks")
        .and_then(|v| v.as_array())
        .map(|arr| arr.iter().filter_map(|v| v.as_str().map(String::from)).collect())
        .unwrap_or_else(|| vec!["git_status".to_string(), "debt_scan".to_string()]);
    let files: Vec<String> = args
        .get("files")
        .and_then(|v| v.as_array())
        .map(|arr| arr.iter().filter_map(|v| v.as_str().map(String::from)).collect())
        .unwrap_or_default();

    let mut safe_files = Vec::new();
    for f in &files {
        let sp = safe_path(cfg, &repo, f, false)?;
        safe_files.push(sp.strip_prefix(&repo)?.to_string_lossy().replace('\\', "/"));
    }

    let trusted = load_trusted_checks(store);
    let mut results = Vec::new();
    let mut all_ok = true;

    for chk in checks {
        let res = match chk.as_str() {
            "py_compile" => {
                let py_files: Vec<String> = safe_files
                    .iter()
                    .filter(|f| f.ends_with(".py"))
                    .cloned()
                    .collect();
                if py_files.is_empty() {
                    (true, "(no .py files specified)".to_string())
                } else {
                    let out = Command::new("python3")
                        .args(["-m", "py_compile"])
                        .args(&py_files)
                        .current_dir(&repo)
                        .output()?;
                    let txt = format!(
                        "{}{}",
                        String::from_utf8_lossy(&out.stdout),
                        String::from_utf8_lossy(&out.stderr)
                    );
                    (out.status.success(), truncate_text(txt.trim(), 4000))
                }
            }
            "unittest" => {
                let out = Command::new("python3")
                    .args(["-m", "unittest", "discover"])
                    .current_dir(&repo)
                    .output()?;
                let txt = format!(
                    "{}{}",
                    String::from_utf8_lossy(&out.stdout),
                    String::from_utf8_lossy(&out.stderr)
                );
                (out.status.success(), truncate_text(txt.trim(), 6000))
            }
            "pytest" => match Command::new("pytest").arg("-q").current_dir(&repo).output() {
                Ok(out) => {
                    let txt = format!(
                        "{}{}",
                        String::from_utf8_lossy(&out.stdout),
                        String::from_utf8_lossy(&out.stderr)
                    );
                    (out.status.success(), truncate_text(txt.trim(), 6000))
                }
                Err(e) => (false, format!("pytest unavailable: {e}")),
            },
            "git_status" => {
                let out = Command::new("git")
                    .args(["--no-pager", "status", "--short"])
                    .current_dir(&repo)
                    .output()?;
                let txt = format!(
                    "{}{}",
                    String::from_utf8_lossy(&out.stdout),
                    String::from_utf8_lossy(&out.stderr)
                );
                (out.status.success(), truncate_text(txt.trim(), 4000))
            }
            "git_diff_stat" => {
                let out = Command::new("git")
                    .args(["--no-pager", "diff", "--no-ext-diff", "--stat"])
                    .current_dir(&repo)
                    .output()?;
                let txt = format!(
                    "{}{}",
                    String::from_utf8_lossy(&out.stdout),
                    String::from_utf8_lossy(&out.stderr)
                );
                (out.status.success(), truncate_text(txt.trim(), 4000))
            }
            "debt_scan" => {
                let d = debt_scan(cfg, &json!({ "repo_dir": repo_dir }))?;
                (
                    true,
                    json!({ "total": d["total"], "missing_triggers": d["missing_triggers"] }).to_string(),
                )
            }
            "check_docs" => {
                let audit = audit_pack(cfg, &json!({ "repo_dir": repo_dir }))?;
                let ok = !audit.contains("MISSING_DOC_CODE_PATH");
                (ok, truncate_text(&audit, 4000))
            }
            custom => {
                if let Some(argv) = trusted.get(custom) {
                    if argv.is_empty() {
                        (false, format!("empty trusted check: {custom}"))
                    } else {
                        let safe_extra: Result<Vec<String>> =
                            safe_files.iter().map(|s| sanitize_check_arg(s)).collect();
                        let _ = safe_extra?;
                        let out = Command::new(&argv[0])
                            .args(&argv[1..])
                            .current_dir(&repo)
                            .output()?;
                        let txt = format!(
                            "{}{}",
                            String::from_utf8_lossy(&out.stdout),
                            String::from_utf8_lossy(&out.stderr)
                        );
                        (out.status.success(), truncate_text(txt.trim(), 6000))
                    }
                } else {
                    (false, format!("disallowed check name: {custom}"))
                }
            }
        };
        all_ok = all_ok && res.0;
        results.push(json!({
            "check": chk,
            "ok": res.0,
            "output": res.1,
        }));
    }

    Ok(json!({
        "ok": all_ok,
        "results": results,
    }))
}
