use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use anyhow::{bail, Result};
use chrono::Utc;
use serde_json::{json, Value};
use uuid::Uuid;

use crate::config::Config;
use crate::oauth::OAuthStore;
use crate::security::{resolve_repo, safe_path};

fn apply_hunk(text: &str, hunk: &Value) -> Result<String> {
    if let Some(old) = hunk.get("old").and_then(|v| v.as_str()) {
        if old.is_empty() {
            bail!("hunk 'old' must be non-empty");
        }
        let new = hunk.get("new").and_then(|v| v.as_str()).unwrap_or("");
        let replace_all = hunk.get("replace_all").and_then(|v| v.as_bool()).unwrap_or(false);
        let cnt = text.matches(old).count();
        if cnt == 0 {
            let preview: String = old.chars().take(60).collect();
            bail!("old anchor not found: {preview:?}");
        }
        if cnt > 1 && !replace_all {
            let preview: String = old.chars().take(60).collect();
            bail!("old anchor matched {cnt} times (add context or set replace_all=true): {preview:?}");
        }
        return Ok(if replace_all {
            text.replace(old, new)
        } else {
            text.replacen(old, new, 1)
        });
    }

    if let Some(anchor) = hunk.get("insert_after").and_then(|v| v.as_str()) {
        let new = hunk.get("new").and_then(|v| v.as_str()).unwrap_or("");
        let cnt = text.matches(anchor).count();
        if cnt != 1 {
            bail!("insert_after anchor matched {cnt} times (must be 1)");
        }
        let start = text.find(anchor).unwrap() + anchor.len();
        let sep = if new.is_empty() || anchor.ends_with('\n') || new.starts_with('\n') {
            ""
        } else {
            "\n"
        };
        let mut out = String::with_capacity(text.len() + sep.len() + new.len());
        out.push_str(&text[..start]);
        out.push_str(sep);
        out.push_str(new);
        out.push_str(&text[start..]);
        return Ok(out);
    }

    if let (Some(sa), Some(ea)) = (
        hunk.get("start_anchor").and_then(|v| v.as_str()),
        hunk.get("end_anchor").and_then(|v| v.as_str()),
    ) {
        let new = hunk.get("new").and_then(|v| v.as_str()).unwrap_or("");
        let Some(s_idx) = text.find(sa) else {
            let preview: String = sa.chars().take(60).collect();
            bail!("start_anchor not found: {preview:?}");
        };
        let search_from = s_idx + sa.len();
        let Some(e_rel) = text[search_from..].find(ea) else {
            let preview: String = ea.chars().take(60).collect();
            bail!("end_anchor not found after start_anchor: {preview:?}");
        };
        let end_pos = search_from + e_rel + ea.len();
        let mut out = String::with_capacity(text.len() + new.len());
        out.push_str(&text[..s_idx]);
        out.push_str(new);
        out.push_str(&text[end_pos..]);
        return Ok(out);
    }

    bail!("unsupported hunk format (expected 'old', 'insert_after', or 'start_anchor'+'end_anchor')")
}

fn check_python_syntax(content: &str, filename: &str) -> Result<()> {
    let script = "import ast, sys; ast.parse(sys.stdin.read(), filename=sys.argv[1])";
    let mut child = Command::new("python3")
        .args(["-c", script, filename])
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .map_err(|e| anyhow::anyhow!("python3 syntax check unavailable: {e}"))?;
    if let Some(mut stdin) = child.stdin.take() {
        use std::io::Write;
        stdin.write_all(content.as_bytes())?;
    }
    let out = child.wait_with_output()?;
    if !out.status.success() {
        let err = String::from_utf8_lossy(&out.stderr).trim().to_string();
        bail!("python syntax error: {err}");
    }
    Ok(())
}

struct StagedEdit {
    target: PathBuf,
    rel: String,
    existed: bool,
    orig: String,
    updated: String,
}

pub fn apply_edits(cfg: &Config, store: &OAuthStore, args: &Value) -> Result<Value> {
    if !cfg.enable_write_tool {
        bail!("SECURITY_DENIED: dev_ast_patch is disabled by server policy");
    }
    let repo_dir = args.get("repo_dir").and_then(|v| v.as_str()).unwrap_or("");
    let repo = resolve_repo(cfg, repo_dir)?;
    let dry_run = args.get("dry_run").and_then(|v| v.as_bool()).unwrap_or(false);
    let edits = args
        .get("edits")
        .and_then(|v| v.as_array())
        .ok_or_else(|| anyhow::anyhow!("edits must be a non-empty array"))?;
    if edits.is_empty() {
        bail!("edits must be a non-empty array");
    }
    if edits.len() > 30 {
        bail!("SECURITY_DENIED: maximum 30 edits per call");
    }

    let mut staged: Vec<StagedEdit> = Vec::with_capacity(edits.len());
    let mut errors: Vec<String> = Vec::new();

    for ed in edits {
        let rel_in = ed.get("path").and_then(|v| v.as_str()).unwrap_or("");
        let step = (|| -> Result<StagedEdit> {
            let target = safe_path(cfg, &repo, rel_in, true)?;
            let rel = target
                .strip_prefix(&repo)?
                .to_string_lossy()
                .replace('\\', "/");
            let existed = target.exists();
            let orig = if existed {
                fs::read_to_string(&target)?
            } else {
                String::new()
            };
            let updated = if let Some(content) = ed.get("content").and_then(|v| v.as_str()) {
                content.to_string()
            } else if let Some(hunks) = ed.get("hunks").and_then(|v| v.as_array()) {
                if !existed {
                    bail!("cannot apply hunks to non-existent file: {rel}");
                }
                let mut buf = orig.clone();
                for h in hunks {
                    buf = apply_hunk(&buf, h)?;
                }
                buf
            } else {
                bail!("edit must specify 'content' or 'hunks'");
            };
            if target.extension().and_then(|e| e.to_str()) == Some("py") {
                check_python_syntax(&updated, &rel)?;
            }
            Ok(StagedEdit {
                target,
                rel,
                existed,
                orig,
                updated,
            })
        })();
        match step {
            Ok(s) => staged.push(s),
            Err(e) => errors.push(format!("{rel_in}: {e}")),
        }
    }

    if !errors.is_empty() {
        return Ok(json!({
            "ok": false,
            "dry_run": dry_run,
            "files": [],
            "errors": errors,
        }));
    }

    let tag = format!("{}_{}", Utc::now().format("%Y%m%dT%H%M%SZ"), &Uuid::new_v4().simple().to_string()[..8]);
    let mut results: Vec<Value> = Vec::with_capacity(staged.len());
    for item in staged {
        let mut backup_rel: Option<String> = None;
        if !dry_run {
            if item.existed {
                let bpath = store.backup_dir.join(&tag).join(&item.rel);
                if let Some(parent) = bpath.parent() {
                    fs::create_dir_all(parent)?;
                }
                fs::write(&bpath, item.orig.as_bytes())?;
                backup_rel = bpath
                    .strip_prefix(&store.backup_dir)
                    .ok()
                    .map(|p| p.to_string_lossy().replace('\\', "/"));
            }
            if let Some(parent) = item.target.parent() {
                fs::create_dir_all(parent)?;
            }
            let tmp = atomic_temp_path(&item.target);
            fs::write(&tmp, item.updated.as_bytes())?;
            fs::rename(&tmp, &item.target)?;
        }
        results.push(json!({
            "path": item.rel,
            "existed": item.existed,
            "bytes_before": item.orig.len(),
            "bytes_after": item.updated.len(),
            "backup": backup_rel,
        }));
    }

    Ok(json!({
        "ok": true,
        "dry_run": dry_run,
        "files": results,
        "errors": [],
    }))
}

fn atomic_temp_path(target: &Path) -> PathBuf {
    let fname = target
        .file_name()
        .map(|s| s.to_string_lossy().to_string())
        .unwrap_or_else(|| "file".to_string());
    let nonce = &Uuid::new_v4().simple().to_string()[..8];
    target.with_file_name(format!(".{fname}.gwm_tmp_{nonce}"))
}
