use std::collections::{HashMap, VecDeque};
use std::fs::OpenOptions;
use std::io::Write;
use std::path::{Component, Path, PathBuf};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use anyhow::{bail, Result};
use chrono::Utc;
use regex::Regex;
use serde_json::{json, Value};
use subtle::ConstantTimeEq;

use crate::config::Config;

pub fn ct_eq(a: &str, b: &str) -> bool {
    let ab = a.as_bytes();
    let bb = b.as_bytes();
    ab.len() == bb.len() && bool::from(ab.ct_eq(bb))
}

pub fn is_sensitive_rel(rel_posix: &str, for_write: bool) -> bool {
    let lower = rel_posix.replace('\\', "/").to_ascii_lowercase();
    let parts: Vec<&str> = lower.split('/').filter(|s| !s.is_empty()).collect();
    let Some(name) = parts.last().copied() else {
        return true;
    };

    const SENSITIVE_DIRS: &[&str] = &[".ssh", ".gnupg", ".aws", ".kube"];
    if parts.iter().any(|p| SENSITIVE_DIRS.contains(p)) {
        return true;
    }

    const SENSITIVE_SUFFIXES: &[&str] = &[
        ".git/config",
        ".git/credentials",
        ".config/gh/hosts.yml",
        "hosts.yml",
    ];
    if SENSITIVE_SUFFIXES.iter().any(|s| lower.ends_with(s)) {
        return true;
    }

    // Exact or extension-based secret files (avoids false positives on source files like secret_check.rs).
    if name == ".env" || name.starts_with(".env.") || name.ends_with(".env") || name == ".env~" {
        return true;
    }
    const SENSITIVE_EXTS: &[&str] = &[
        ".pem",
        ".key",
        ".p12",
        ".pfx",
        ".jks",
        ".keystore",
        ".ppk",
        ".ovpn",
        ".kdbx",
        ".tfstate",
        ".tfvars",
        ".sqlite",
        ".sqlite3",
        ".sqlite-wal",
        ".sqlite-shm",
        ".sqlite-journal",
        ".sqlite3-wal",
        ".sqlite3-shm",
        ".sqlite3-journal",
    ];
    if SENSITIVE_EXTS.iter().any(|e| name.ends_with(e)) {
        return true;
    }
    const SENSITIVE_NAMES: &[&str] = &[
        ".netrc",
        ".pypirc",
        ".npmrc",
        "credentials.json",
        "hosts.yml",
        "id_rsa",
        "id_dsa",
        "id_ecdsa",
        "id_ed25519",
        ".htpasswd",
    ];
    if SENSITIVE_NAMES.contains(&name)
        || name.starts_with("id_rsa.")
        || name.starts_with("id_ed25519.")
        || name.starts_with("id_ecdsa.")
        || name.starts_with("id_dsa.")
        || (name.contains("service-account") && name.ends_with(".json"))
        || (name.contains("service_account") && name.ends_with(".json"))
    {
        return true;
    }

    if for_write {
        const WRITE_PROTECTED_DIRS: &[&str] = &[".git", ".ssh", ".gnupg", ".aws", ".kube"];
        if parts.iter().any(|p| WRITE_PROTECTED_DIRS.contains(p)) {
            return true;
        }
        const WRITE_PROTECTED_NAMES: &[&str] = &[".gemini-devkit.json", "trusted_checks.json"];
        if WRITE_PROTECTED_NAMES.contains(&name) {
            return true;
        }
    }

    false
}

pub fn resolve_repo(cfg: &Config, repo_dir: &str) -> Result<PathBuf> {
    let trimmed = repo_dir.trim();
    if trimmed.is_empty() || trimmed == "." {
        return Ok(cfg.allowed_root.clone());
    }
    let raw = PathBuf::from(trimmed);
    let cand = if raw.is_absolute() {
        raw
    } else {
        cfg.allowed_root.join(raw)
    };
    let resolved = cand
        .canonicalize()
        .map_err(|_| anyhow::anyhow!("SECURITY_DENIED: repo_dir does not exist: {trimmed}"))?;
    if !resolved.starts_with(&cfg.allowed_root) {
        bail!("SECURITY_DENIED: repo_dir escapes ALLOWED_ROOT: {trimmed}");
    }
    if !resolved.is_dir() {
        bail!("SECURITY_DENIED: repo_dir is not a directory: {trimmed}");
    }
    Ok(resolved)
}

pub fn safe_path(cfg: &Config, repo: &Path, rel_path: &str, for_write: bool) -> Result<PathBuf> {
    let cleaned = rel_path.trim().replace('\\', "/");
    let cleaned = cleaned.trim_start_matches('/');
    if cleaned.is_empty() || cleaned.contains('\0') {
        bail!("SECURITY_DENIED: unsafe empty path");
    }
    let rel_p = Path::new(cleaned);
    for comp in rel_p.components() {
        match comp {
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                bail!("SECURITY_DENIED: path traversal blocked: {rel_path}");
            }
            _ => {}
        }
    }
    if is_sensitive_rel(cleaned, for_write) {
        bail!("SECURITY_DENIED: access denied to sensitive/protected path: {cleaned}");
    }

    let joined = repo.join(rel_p);
    // Walk upward to canonicalize the nearest existing ancestor to catch symlink escapes even for new files.
    let mut probe = joined.as_path();
    let mut tail: Vec<std::ffi::OsString> = Vec::new();
    while probe.symlink_metadata().is_err() {
        if let Some(name) = probe.file_name() {
            tail.push(name.to_os_string());
        }
        match probe.parent() {
            Some(parent) if !parent.as_os_str().is_empty() => probe = parent,
            _ => bail!("SECURITY_DENIED: invalid path hierarchy: {rel_path}"),
        }
    }

    let base_canon = probe
        .canonicalize()
        .map_err(|_| anyhow::anyhow!("SECURITY_DENIED: cannot canonicalize path: {rel_path}"))?;
    if !base_canon.starts_with(&cfg.allowed_root) || !base_canon.starts_with(repo) {
        bail!("SECURITY_DENIED: symlink escape blocked: {rel_path}");
    }

    let mut final_path = base_canon;
    for part in tail.into_iter().rev() {
        final_path.push(part);
    }
    if !final_path.starts_with(repo) || !final_path.starts_with(&cfg.allowed_root) {
        bail!("SECURITY_DENIED: resolved path escapes repo root: {rel_path}");
    }
    let rel_final = final_path
        .strip_prefix(repo)
        .map_err(|_| anyhow::anyhow!("SECURITY_DENIED: strip_prefix failed"))?
        .to_string_lossy()
        .replace('\\', "/");
    if is_sensitive_rel(&rel_final, for_write) {
        bail!("SECURITY_DENIED: resolved path is sensitive/protected: {rel_final}");
    }
    // Never write into our own state directory even if nested inside ALLOWED_ROOT.
    if for_write && final_path.starts_with(&cfg.state_dir) {
        bail!("SECURITY_DENIED: cannot write inside STATE_DIR");
    }
    Ok(final_path)
}

pub fn sanitize_check_arg(arg: &str) -> Result<String> {
    let re = Regex::new(r"^[A-Za-z0-9_./:\-]{1,160}$").unwrap();
    if !re.is_match(arg) || arg.contains("..") || arg.starts_with('-') {
        bail!("SECURITY_DENIED: unsafe argument: {arg}");
    }
    Ok(arg.to_string())
}

pub struct RateLimiter {
    limit: usize,
    window: Duration,
    buckets: Mutex<HashMap<String, VecDeque<Instant>>>,
}

impl RateLimiter {
    pub fn new(limit_per_min: usize) -> Self {
        Self {
            limit: limit_per_min.max(1),
            window: Duration::from_secs(60),
            buckets: Mutex::new(HashMap::new()),
        }
    }

    pub fn allow(&self, key: &str) -> bool {
        let now = Instant::now();
        let mut map = self.buckets.lock().unwrap_or_else(|e| e.into_inner());
        if map.len() > 2048 {
            map.retain(|_, q| q.back().map(|t| now.duration_since(*t) <= self.window).unwrap_or(false));
        }
        let q = map.entry(key.to_string()).or_default();
        while let Some(&front) = q.front() {
            if now.duration_since(front) > self.window {
                q.pop_front();
            } else {
                break;
            }
        }
        if q.len() >= self.limit {
            return false;
        }
        q.push_back(now);
        true
    }
}

pub struct LoginGuard {
    max_attempts: u32,
    lock_duration: Duration,
    state: Mutex<HashMap<String, (u32, Option<Instant>)>>,
}

impl LoginGuard {
    pub fn new(max_attempts: u32, lock_secs: u64) -> Self {
        Self {
            max_attempts,
            lock_duration: Duration::from_secs(lock_secs),
            state: Mutex::new(HashMap::new()),
        }
    }

    pub fn is_locked(&self, ip: &str) -> bool {
        let now = Instant::now();
        let mut map = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if let Some((_, Some(until))) = map.get(ip) {
            if *until > now {
                return true;
            }
            map.remove(ip);
        }
        false
    }

    pub fn record_failure(&self, ip: &str) {
        let now = Instant::now();
        let mut map = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if map.len() > 2048 {
            map.retain(|_, (_, until)| until.map(|u| u > now).unwrap_or(false));
        }
        let entry = map.entry(ip.to_string()).or_insert((0, None));
        if let Some(until) = entry.1 {
            if until <= now {
                entry.0 = 0;
                entry.1 = None;
            }
        }
        entry.0 += 1;
        if entry.0 >= self.max_attempts {
            entry.1 = Some(now + self.lock_duration);
        }
    }

    pub fn reset(&self, ip: &str) {
        let mut map = self.state.lock().unwrap_or_else(|e| e.into_inner());
        map.remove(ip);
    }
}

pub struct AuditLog {
    path: PathBuf,
    lock: Mutex<()>,
}

impl AuditLog {
    pub fn new(path: PathBuf) -> Self {
        Self {
            path,
            lock: Mutex::new(()),
        }
    }

    pub fn write(&self, mut entry: Value) {
        if let Some(obj) = entry.as_object_mut() {
            obj.insert("ts".to_string(), json!(Utc::now().to_rfc3339()));
        }
        let Ok(line) = serde_json::to_string(&entry) else {
            return;
        };
        let _guard = self.lock.lock().unwrap_or_else(|e| e.into_inner());
        if let Ok(mut fh) = OpenOptions::new().create(true).append(true).open(&self.path) {
            let _ = writeln!(fh, "{line}");
        }
    }
}

pub fn redact_secrets(text: &str) -> String {
    static RULES: std::sync::OnceLock<Vec<(Regex, &'static str)>> = std::sync::OnceLock::new();
    let rules = RULES.get_or_init(|| {
        [
            (r"(?s)-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?-----END [A-Z0-9 ]*PRIVATE KEY-----", "[REDACTED_PRIVATE_KEY]"),
            (r"(?s)-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*", "[REDACTED_PRIVATE_KEY]"),
            (r"\bAIza[0-9A-Za-z_\-]{20,}\b", "[REDACTED_GOOGLE_KEY]"),
            (r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b", "[REDACTED_AWS_KEY]"),
            (r"\b(?:sk|rk)[-_](?:proj[-_]|ant[-_]|live[-_]|test[-_])?[0-9A-Za-z_\-]{20,}\b", "[REDACTED_API_KEY]"),
            (r"\b(?:ghp|gho|ghu|ghs|ghr)_[0-9A-Za-z]{20,}\b", "[REDACTED_GH_TOKEN]"),
            (r"\bgithub_pat_[0-9A-Za-z_]{20,}\b", "[REDACTED_GH_TOKEN]"),
            (r"\bxox[baprs]-[0-9A-Za-z\-]{16,}\b", "[REDACTED_SLACK_TOKEN]"),
            (r"(?i)(Bearer\s+)[A-Za-z0-9._+/=\-]{24,}", "${1}[REDACTED_TOKEN]"),
        ]
        .into_iter()
        .filter_map(|(p, r)| Regex::new(p).ok().map(|re| (re, r)))
        .collect()
    });
    let mut out = text.to_string();
    for (re, rep) in rules {
        out = re.replace_all(&out, *rep).into_owned();
    }
    out
}

fn parse_git_diff_header_paths(rest: &str) -> (String, String) {
    let trimmed = rest.trim();
    if trimmed.starts_with('"') {
        let mut tokens = Vec::new();
        let mut cur = String::new();
        let mut in_q = false;
        let mut esc = false;
        for ch in trimmed.chars() {
            if esc {
                cur.push(ch);
                esc = false;
            } else if ch == '\\' && in_q {
                esc = true;
            } else if ch == '"' {
                in_q = !in_q;
            } else if ch.is_whitespace() && !in_q {
                if !cur.is_empty() {
                    tokens.push(std::mem::take(&mut cur));
                }
            } else {
                cur.push(ch);
            }
        }
        if !cur.is_empty() {
            tokens.push(cur);
        }
        let a = tokens.first().map(|s| s.strip_prefix("a/").unwrap_or(s)).unwrap_or("").to_string();
        let b = tokens.get(1).map(|s| s.strip_prefix("b/").unwrap_or(s)).unwrap_or("").to_string();
        return (a, b);
    }
    if let Some((left, right)) = trimmed.split_once(" b/") {
        let a = left.strip_prefix("a/").unwrap_or(left).to_string();
        return (a, right.to_string());
    }
    let mut parts = trimmed.split_whitespace();
    let a = parts.next().map(|s| s.strip_prefix("a/").unwrap_or(s)).unwrap_or("").to_string();
    let b = parts.next().map(|s| s.strip_prefix("b/").unwrap_or(s)).unwrap_or("").to_string();
    (a, b)
}

pub fn filter_sensitive_diff(diff: &str) -> String {
    let mut out = String::with_capacity(diff.len());
    let mut skip = false;
    for line in diff.lines() {
        if let Some(rest) = line.strip_prefix("diff --git ") {
            let (a, b) = parse_git_diff_header_paths(rest);
            skip = a.is_empty() || b.is_empty() || is_sensitive_rel(&a, false) || is_sensitive_rel(&b, false);
            if skip {
                out.push_str(&format!("diff --git a/{a} b/{b}\n[REDACTED: sensitive file diff omitted]\n"));
                continue;
            }
        }
        if !skip {
            out.push_str(line);
            out.push('\n');
        }
    }
    redact_secrets(&out)
}

pub fn html_escape(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#x27;"),
            _ => out.push(ch),
        }
    }
    out
}

pub fn truncate_text(text: &str, max_chars: usize) -> String {
    if text.chars().count() <= max_chars {
        return text.to_string();
    }
    let prefix: String = text.chars().take(max_chars).collect();
    let total = text.chars().count();
    format!("{prefix}\n... [TRUNCATED at {max_chars}/{total} chars]")
}
