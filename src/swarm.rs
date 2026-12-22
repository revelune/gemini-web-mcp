use std::fs;
use std::path::PathBuf;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use anyhow::{bail, Context, Result};
use chrono::Utc;
use regex::Regex;
use rusqlite::{params, Connection, OptionalExtension};
use serde_json::{json, Value};
use tokio::sync::Notify;
use tokio::task::JoinSet;
use uuid::Uuid;

use crate::config::{Config, SwarmLlmConfig};
use crate::engine;
use crate::oauth::OAuthStore;
use crate::patch;
use crate::security::{resolve_repo, safe_path, truncate_text};

pub struct SwarmStore {
    conn: Mutex<Connection>,
    swarms_dir: PathBuf,
    notify: Notify,
}

#[derive(Clone, Debug)]
struct MemberRow {
    handle: String,
    role: String,
    state: String,
    owned: Vec<String>,
    acceptance: String,
    touched: Vec<String>,
    last_post_id: i64,
}

#[derive(Clone, Debug)]
struct PostRow {
    post_id: i64,
    ts: String,
    sender: String,
    to_list: Vec<String>,
    tag: String,
    message: String,
}

fn valid_swarm_id(raw: &str) -> Result<String> {
    let s = raw.trim();
    let re = Regex::new(r"^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$").unwrap();
    if !re.is_match(s) {
        bail!("invalid swarm_id: use 1-64 chars matching [A-Za-z0-9_-]");
    }
    Ok(s.to_string())
}

fn norm_handle(raw: &str) -> Result<String> {
    let trimmed = raw.trim();
    let with_at = if trimmed.starts_with('@') {
        trimmed.to_string()
    } else {
        format!("@{trimmed}")
    };
    let re = Regex::new(r"^@[A-Za-z0-9][A-Za-z0-9_-]{0,39}$").unwrap();
    if !re.is_match(&with_at) {
        bail!("invalid handle: {raw:?}");
    }
    Ok(with_at)
}

fn norm_rel(raw: &str) -> String {
    raw.trim()
        .replace('\\', "/")
        .trim_start_matches('/')
        .trim_end_matches('/')
        .to_string()
}

fn paths_collide(a: &str, b: &str) -> bool {
    let a = norm_rel(a);
    let b = norm_rel(b);
    !a.is_empty()
        && !b.is_empty()
        && (a == b || a.starts_with(&format!("{b}/")) || b.starts_with(&format!("{a}/")))
}

fn path_in_owned(candidate: &str, owned: &[String]) -> bool {
    let c = norm_rel(candidate);
    if c.is_empty() {
        return false;
    }
    owned.iter().any(|o| {
        let o = norm_rel(o);
        !o.is_empty() && (c == o || c.starts_with(&format!("{o}/")))
    })
}

fn extract_mentions(msg: &str) -> Vec<String> {
    let re = Regex::new(r"@[A-Za-z0-9][A-Za-z0-9_-]{0,39}").unwrap();
    let mut out = Vec::new();
    for m in re.find_iter(msg) {
        let s = m.as_str().to_string();
        if !out.contains(&s) {
            out.push(s);
        }
    }
    out
}

fn extract_json_array(raw_text: &str) -> Result<Vec<Value>> {
    let fence_re = Regex::new(r"(?s)```(?:json)?\s*(\[.*?\])\s*```").unwrap();
    let cand = if let Some(cap) = fence_re.captures(raw_text) {
        cap[1].to_string()
    } else if let (Some(s), Some(e)) = (raw_text.find('['), raw_text.rfind(']')) {
        if e > s {
            raw_text[s..=e].to_string()
        } else {
            bail!("worker response did not contain a JSON array");
        }
    } else {
        bail!("worker response did not contain a JSON array");
    };
    let parsed: Value = serde_json::from_str(&cand).context("invalid JSON array from worker")?;
    let Some(arr) = parsed.as_array() else {
        bail!("worker JSON root must be an array");
    };
    Ok(arr.clone())
}

impl SwarmStore {
    pub fn open(cfg: &Config) -> Result<Self> {
        fs::create_dir_all(&cfg.state_dir)?;
        let swarms_dir = cfg.state_dir.join("swarms");
        fs::create_dir_all(&swarms_dir)?;
        let db_path = cfg.state_dir.join("swarms.sqlite3");
        let conn = Connection::open(&db_path)?;
        conn.execute_batch(
            "PRAGMA journal_mode=WAL;
             PRAGMA busy_timeout=3000;
             CREATE TABLE IF NOT EXISTS swarms (
                 swarm_id TEXT PRIMARY KEY,
                 title TEXT NOT NULL,
                 repo_dir TEXT NOT NULL,
                 status TEXT NOT NULL,
                 contracts_md TEXT NOT NULL DEFAULT '',
                 created_at TEXT NOT NULL,
                 updated_at TEXT NOT NULL,
                 closed_at TEXT
             );
             CREATE TABLE IF NOT EXISTS swarm_members (
                 swarm_id TEXT NOT NULL,
                 handle TEXT NOT NULL,
                 role TEXT NOT NULL,
                 state TEXT NOT NULL,
                 owned_json TEXT NOT NULL,
                 acceptance TEXT NOT NULL DEFAULT '',
                 touched_json TEXT NOT NULL DEFAULT '[]',
                 last_post_id INTEGER NOT NULL DEFAULT 0,
                 PRIMARY KEY(swarm_id, handle)
             );
             CREATE TABLE IF NOT EXISTS swarm_posts (
                 swarm_id TEXT NOT NULL,
                 post_id INTEGER NOT NULL,
                 ts TEXT NOT NULL,
                 sender TEXT NOT NULL,
                 to_json TEXT NOT NULL,
                 tag TEXT NOT NULL,
                 message TEXT NOT NULL,
                 PRIMARY KEY(swarm_id, post_id)
             );",
        )?;
        Ok(Self {
            conn: Mutex::new(conn),
            swarms_dir,
            notify: Notify::new(),
        })
    }

    fn room_dir(&self, swarm_id: &str) -> PathBuf {
        self.swarms_dir.join(swarm_id)
    }

    fn render_board_locked(&self, conn: &Connection, swarm_id: &str) -> Result<PathBuf> {
        let (title, repo_dir, status, updated_at): (String, String, String, String) = conn
            .query_row(
                "SELECT title, repo_dir, status, updated_at FROM swarms WHERE swarm_id = ?1",
                params![swarm_id],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
            )?;

        let mut stmt = conn.prepare(
            "SELECT handle, role, state, owned_json, acceptance, touched_json, last_post_id
             FROM swarm_members WHERE swarm_id = ?1 ORDER BY role, handle",
        )?;
        let members: Vec<MemberRow> = stmt
            .query_map(params![swarm_id], |r| {
                let owned_s: String = r.get(3)?;
                let touched_s: String = r.get(5)?;
                Ok(MemberRow {
                    handle: r.get(0)?,
                    role: r.get(1)?,
                    state: r.get(2)?,
                    owned: serde_json::from_str(&owned_s).unwrap_or_default(),
                    acceptance: r.get(4)?,
                    touched: serde_json::from_str(&touched_s).unwrap_or_default(),
                    last_post_id: r.get(6)?,
                })
            })?
            .flatten()
            .collect();

        let mut p_stmt = conn.prepare(
            "SELECT post_id, ts, sender, to_json, tag, message
             FROM swarm_posts WHERE swarm_id = ?1 ORDER BY post_id ASC",
        )?;
        let posts: Vec<PostRow> = p_stmt
            .query_map(params![swarm_id], |r| {
                let to_s: String = r.get(3)?;
                Ok(PostRow {
                    post_id: r.get(0)?,
                    ts: r.get(1)?,
                    sender: r.get(2)?,
                    to_list: serde_json::from_str(&to_s).unwrap_or_default(),
                    tag: r.get(4)?,
                    message: r.get(5)?,
                })
            })?
            .flatten()
            .collect();

        let mut lines = vec![
            format!("# Swarm Board: {title}"),
            String::new(),
            format!(
                "> Swarm ID: `{swarm_id}` | Repo: `{repo_dir}` | Status: `{status}` | Updated: `{updated_at}`"
            ),
            String::new(),
            "| Member | Role | State | Owned Paths | Touched | Last Post |".to_string(),
            "| :--- | :--- | :--- | :--- | :--- | :--- |".to_string(),
        ];
        for m in &members {
            let owned_s = if m.owned.is_empty() {
                "-".to_string()
            } else {
                m.owned.join(", ")
            };
            let touched_s = if m.touched.is_empty() {
                "-".to_string()
            } else {
                m.touched.join(", ")
            };
            let last_s = if m.last_post_id > 0 {
                format!("#{}", m.last_post_id)
            } else {
                "-".to_string()
            };
            lines.push(format!(
                "| `{}` | {} | **{}** | `{}` | `{}` | `{}` |",
                m.handle, m.role, m.state, owned_s, touched_s, last_s
            ));
        }
        lines.push(String::new());
        lines.push("## Shared Feed".to_string());
        lines.push(String::new());
        for p in posts.iter().rev().take(60).collect::<Vec<_>>().into_iter().rev() {
            let hhmm = p.ts.split('T').nth(1).unwrap_or(&p.ts);
            let hhmm = hhmm.chars().take(8).collect::<String>();
            lines.push(format!(
                "### #{} [{}] `{}` -> `{}` `[{}]`",
                p.post_id,
                hhmm,
                p.sender,
                p.to_list.join(","),
                p.tag
            ));
            lines.push(String::new());
            lines.push(p.message.clone());
            lines.push(String::new());
        }

        let dir = self.room_dir(swarm_id);
        fs::create_dir_all(&dir)?;
        let board_path = dir.join("BOARD.md");
        fs::write(&board_path, lines.join("\n"))?;
        Ok(board_path)
    }

    fn post_locked(
        &self,
        conn: &Connection,
        swarm_id: &str,
        sender: &str,
        to_raw: &[String],
        tag: &str,
        message: &str,
    ) -> Result<Value> {
        let sender_h = norm_handle(sender)?;
        let mut recipients: Vec<String> = Vec::new();
        for item in to_raw {
            let s = item.trim();
            if !s.is_empty() {
                let nh = if s.starts_with('@') {
                    s.to_string()
                } else {
                    format!("@{s}")
                };
                if !recipients.contains(&nh) {
                    recipients.push(nh);
                }
            }
        }
        for m in extract_mentions(message) {
            if !recipients.contains(&m) {
                recipients.push(m);
            }
        }
        if recipients.is_empty() {
            recipients.push("@all".to_string());
        }

        let next_id: i64 = conn
            .query_row(
                "SELECT COALESCE(MAX(post_id), 0) + 1 FROM swarm_posts WHERE swarm_id = ?1",
                params![swarm_id],
                |r| r.get(0),
            )?;
        let ts = Utc::now().to_rfc3339();
        let to_json = serde_json::to_string(&recipients)?;

        conn.execute(
            "INSERT INTO swarm_posts(swarm_id, post_id, ts, sender, to_json, tag, message)
             VALUES(?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            params![swarm_id, next_id, ts, sender_h, to_json, tag, message.trim()],
        )?;
        conn.execute(
            "UPDATE swarms SET updated_at = ?1 WHERE swarm_id = ?2",
            params![ts, swarm_id],
        )?;
        conn.execute(
            "UPDATE swarm_members SET last_post_id = ?1 WHERE swarm_id = ?2 AND handle = ?3",
            params![next_id, swarm_id, sender_h],
        )?;

        match tag {
            "ready-for-review" => {
                conn.execute(
                    "UPDATE swarm_members SET state = 'ready-for-review' WHERE swarm_id = ?1 AND handle = ?2 AND role = 'worker'",
                    params![swarm_id, sender_h],
                )?;
            }
            "blocked" => {
                conn.execute(
                    "UPDATE swarm_members SET state = 'blocked' WHERE swarm_id = ?1 AND handle = ?2",
                    params![swarm_id, sender_h],
                )?;
            }
            "approved" => {
                for rec in &recipients {
                    if rec != "@all" {
                        conn.execute(
                            "UPDATE swarm_members SET state = 'approved' WHERE swarm_id = ?1 AND handle = ?2 AND role = 'worker'",
                            params![swarm_id, rec],
                        )?;
                    }
                }
            }
            "changes-requested" => {
                for rec in &recipients {
                    if rec != "@all" {
                        conn.execute(
                            "UPDATE swarm_members SET state = 'working' WHERE swarm_id = ?1 AND handle = ?2 AND role = 'worker'",
                            params![swarm_id, rec],
                        )?;
                    }
                }
            }
            _ => {}
        }

        self.render_board_locked(conn, swarm_id)?;
        self.notify.notify_waiters();
        Ok(json!({
            "post_id": next_id,
            "ts": ts,
            "from": sender_h,
            "to": recipients,
            "tag": tag,
            "message": message.trim(),
        }))
    }

    pub fn init(&self, cfg: &Config, args: &Value) -> Result<Value> {
        let repo_arg = args.get("repo_dir").and_then(|v| v.as_str()).unwrap_or("");
        let repo = resolve_repo(cfg, repo_arg)?;
        let repo_rel = repo
            .strip_prefix(&cfg.allowed_root)
            .map(|p| p.to_string_lossy().replace('\\', "/"))
            .unwrap_or_default();
        let repo_label = if repo_rel.is_empty() { ".".to_string() } else { repo_rel };

        let title = args
            .get("title")
            .and_then(|v| v.as_str())
            .unwrap_or("Dev Swarm")
            .trim()
            .chars()
            .take(120)
            .collect::<String>();
        let swarm_id = match args.get("swarm_id").and_then(|v| v.as_str()).map(str::trim).filter(|s| !s.is_empty()) {
            Some(custom) => valid_swarm_id(custom)?,
            None => format!(
                "sw_{}_{}",
                Utc::now().format("%Y%m%d_%H%M%S"),
                &Uuid::new_v4().simple().to_string()[..6]
            ),
        };
        let now = Utc::now().to_rfc3339();
        let board_path;
        {
            let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
            let exists: Option<String> = conn
                .query_row(
                    "SELECT swarm_id FROM swarms WHERE swarm_id = ?1",
                    params![swarm_id],
                    |r| r.get(0),
                )
                .optional()?;
            if exists.is_some() {
                bail!("swarm_id already exists: {swarm_id}");
            }
            conn.execute(
                "INSERT INTO swarms(swarm_id, title, repo_dir, status, contracts_md, created_at, updated_at)
                 VALUES(?1, ?2, ?3, 'active', '', ?4, ?4)",
                params![swarm_id, title, repo_label, now],
            )?;
            let coord_desc = "Owns planning, contract freeze, and final close";
            conn.execute(
                "INSERT INTO swarm_members(swarm_id, handle, role, state, owned_json, acceptance)
                 VALUES(?1, '@coordinator', 'coordinator', 'active', '[]', ?2)",
                params![swarm_id, coord_desc],
            )?;
            self.post_locked(
                &conn,
                &swarm_id,
                "@coordinator",
                &["@all".to_string()],
                "init",
                &format!("Swarm initialized for `{repo_label}`: {title}"),
            )?;
            board_path = self.render_board_locked(&conn, &swarm_id)?;
        }
        Ok(json!({
            "ok": true,
            "swarm_id": swarm_id,
            "title": title,
            "repo_dir": repo_label,
            "status": "active",
            "board_path": board_path.display().to_string(),
        }))
    }

    pub fn register(&self, cfg: &Config, args: &Value) -> Result<Value> {
        let swarm_id = valid_swarm_id(args.get("swarm_id").and_then(|v| v.as_str()).unwrap_or(""))?;
        let handle = norm_handle(args.get("handle").and_then(|v| v.as_str()).unwrap_or(""))?;
        let role = args
            .get("role")
            .and_then(|v| v.as_str())
            .unwrap_or("worker")
            .trim()
            .to_ascii_lowercase();
        if !matches!(role.as_str(), "coordinator" | "worker" | "verifier" | "monitor") {
            bail!("role must be one of: coordinator, worker, verifier, monitor");
        }
        let acceptance = args
            .get("acceptance")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .chars()
            .take(500)
            .collect::<String>();
        let owned_raw: Vec<String> = args
            .get("owned_files")
            .and_then(|v| v.as_array())
            .map(|arr| {
                arr.iter()
                    .filter_map(|v| v.as_str())
                    .map(norm_rel)
                    .filter(|s| !s.is_empty())
                    .collect()
            })
            .unwrap_or_default();

        let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        let (repo_label, room_status): (String, String) = conn
            .query_row(
                "SELECT repo_dir, status FROM swarms WHERE swarm_id = ?1",
                params![swarm_id],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?
            .ok_or_else(|| anyhow::anyhow!("swarm not found: {swarm_id}"))?;
        if room_status != "active" {
            bail!("SWARM_CLOSED: `{swarm_id}` is closed; call swarm_new_round to reopen it for a new round");
        }
        let repo = resolve_repo(cfg, &repo_label)?;

        for p in &owned_raw {
            // Validate against Path Jail and sensitive/protected write rules up front.
            let _ = safe_path(cfg, &repo, p, true)?;
        }

        if role == "worker" && !owned_raw.is_empty() {
            let mut stmt = conn.prepare(
                "SELECT handle, owned_json FROM swarm_members WHERE swarm_id = ?1 AND role = 'worker' AND handle != ?2 AND state NOT IN ('approved', 'idle')",
            )?;
            let others: Vec<(String, String)> = stmt
                .query_map(params![swarm_id, handle], |r| Ok((r.get(0)?, r.get(1)?)))?
                .flatten()
                .collect();
            for (other_h, other_json) in others {
                let other_owned: Vec<String> = serde_json::from_str(&other_json).unwrap_or_default();
                for mine in &owned_raw {
                    for theirs in &other_owned {
                        if paths_collide(mine, theirs) {
                            bail!("OWNED_PATH_COLLISION: `{mine}` for `{handle}` collides with `{theirs}` owned by `{other_h}`");
                        }
                    }
                }
            }
        }

        let owned_json = serde_json::to_string(&owned_raw)?;
        let initial_state = if role == "worker" { "working" } else { "active" };
        conn.execute(
            "INSERT INTO swarm_members(swarm_id, handle, role, state, owned_json, acceptance, touched_json)
             VALUES(?1, ?2, ?3, ?4, ?5, ?6, '[]')
             ON CONFLICT(swarm_id, handle) DO UPDATE SET
               role = excluded.role,
               state = excluded.state,
               owned_json = excluded.owned_json,
               acceptance = excluded.acceptance,
               touched_json = '[]'",
            params![swarm_id, handle, role, initial_state, owned_json, acceptance],
        )?;
        self.post_locked(
            &conn,
            &swarm_id,
            "@coordinator",
            &[handle.clone()],
            "register",
            &format!(
                "Registered `{handle}` as **{role}** (owned: `{}`).{}",
                if owned_raw.is_empty() {
                    "-".to_string()
                } else {
                    owned_raw.join(", ")
                },
                if acceptance.is_empty() {
                    String::new()
                } else {
                    format!(" AC: {acceptance}")
                }
            ),
        )?;
        Ok(json!({
            "ok": true,
            "swarm_id": swarm_id,
            "handle": handle,
            "role": role,
            "state": initial_state,
            "owned_files": owned_raw,
        }))
    }

    pub fn freeze_contracts(&self, cfg: &Config, args: &Value) -> Result<Value> {
        let swarm_id = valid_swarm_id(args.get("swarm_id").and_then(|v| v.as_str()).unwrap_or(""))?;
        let files: Vec<String> = args
            .get("files")
            .and_then(|v| v.as_array())
            .map(|arr| arr.iter().filter_map(|v| v.as_str().map(String::from)).collect())
            .unwrap_or_default();
        if files.is_empty() {
            bail!("files must be a non-empty array");
        }
        let extra_notes = args
            .get("notes")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .trim()
            .to_string();

        let repo_label: String = {
            let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
            let (rdir, st): (String, String) = conn.query_row(
                "SELECT repo_dir, status FROM swarms WHERE swarm_id = ?1",
                params![swarm_id],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?
            .ok_or_else(|| anyhow::anyhow!("swarm not found: {swarm_id}"))?;
            if st != "active" {
                bail!("SWARM_CLOSED: `{swarm_id}` is closed; call swarm_new_round first");
            }
            rdir
        };
        let repo = resolve_repo(cfg, &repo_label)?;

        let sig_re = Regex::new(
            r"^\s*(?:pub(?:\([^)]*\))?\s+)?(?:async\s+)?(?:def|class|fn|struct|enum|trait|impl|fun|interface|export\s+(?:default\s+)?(?:async\s+)?(?:function|class|const|interface|type))\s+[A-Za-z_][A-Za-z0-9_]*",
        )
        .unwrap();

        let mut sections = vec![
            format!("# Frozen Contracts (`{swarm_id}`)"),
            format!("> Frozen at `{}`", Utc::now().to_rfc3339()),
            String::new(),
        ];
        if !extra_notes.is_empty() {
            sections.push("## Notes".to_string());
            sections.push(extra_notes);
            sections.push(String::new());
        }
        let mut frozen_count = 0usize;
        for f in files.iter().take(25) {
            let p = safe_path(cfg, &repo, f, false)?;
            if !p.is_file() {
                continue;
            }
            let rel = p.strip_prefix(&repo)?.to_string_lossy().replace('\\', "/");
            let text = fs::read_to_string(&p).unwrap_or_default();
            let sigs: Vec<String> = text
                .lines()
                .enumerate()
                .filter(|(_, line)| sig_re.is_match(line))
                .take(50)
                .map(|(i, line)| format!("L{}: {}", i + 1, line.trim()))
                .collect();
            sections.push(format!("## `{rel}`"));
            if sigs.is_empty() {
                sections.push("(no top-level signatures matched)".to_string());
            } else {
                sections.push("```".to_string());
                sections.extend(sigs);
                sections.push("```".to_string());
            }
            sections.push(String::new());
            frozen_count += 1;
        }
        let contracts_md = truncate_text(&sections.join("\n"), 24_000);
        let dir = self.room_dir(&swarm_id);
        fs::create_dir_all(&dir)?;
        let contracts_path = dir.join("CONTRACTS.md");
        fs::write(&contracts_path, &contracts_md)?;

        let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        conn.execute(
            "UPDATE swarms SET contracts_md = ?1, updated_at = ?2 WHERE swarm_id = ?3",
            params![contracts_md, Utc::now().to_rfc3339(), swarm_id],
        )?;
        self.post_locked(
            &conn,
            &swarm_id,
            "@coordinator",
            &["@all".to_string()],
            "contracts",
            &format!("Frozen Wave 0.5 contracts from {frozen_count} file(s) into `CONTRACTS.md`."),
        )?;
        Ok(json!({
            "ok": true,
            "swarm_id": swarm_id,
            "files_frozen": frozen_count,
            "contracts_path": contracts_path.display().to_string(),
            "contracts_preview": truncate_text(&contracts_md, 4000),
        }))
    }

    pub fn apply_batch(&self, cfg: &Config, oauth_store: &OAuthStore, args: &Value) -> Result<Value> {
        let swarm_id = valid_swarm_id(args.get("swarm_id").and_then(|v| v.as_str()).unwrap_or(""))?;
        let worker = norm_handle(args.get("worker").and_then(|v| v.as_str()).unwrap_or(""))?;
        let dry_run = args.get("dry_run").and_then(|v| v.as_bool()).unwrap_or(false);
        let edits = args
            .get("edits")
            .and_then(|v| v.as_array())
            .ok_or_else(|| anyhow::anyhow!("edits must be a non-empty array"))?;
        if edits.is_empty() {
            bail!("edits must be a non-empty array");
        }

        let (repo_label, role, owned): (String, String, Vec<String>) = {
            let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
            let (repo_label, room_status): (String, String) = conn
                .query_row(
                    "SELECT repo_dir, status FROM swarms WHERE swarm_id = ?1",
                    params![swarm_id],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )
                .optional()?
                .ok_or_else(|| anyhow::anyhow!("swarm not found: {swarm_id}"))?;
            if room_status != "active" {
                bail!("SWARM_CLOSED: `{swarm_id}` is closed; call swarm_new_round first");
            }
            let (role, member_state, owned_json): (String, String, String) = conn
                .query_row(
                    "SELECT role, state, owned_json FROM swarm_members WHERE swarm_id = ?1 AND handle = ?2",
                    params![swarm_id, worker],
                    |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
                )
                .optional()?
                .ok_or_else(|| anyhow::anyhow!("member not registered in swarm `{swarm_id}`: {worker}"))?;
            if role == "worker" && (member_state == "idle" || member_state == "approved") {
                bail!("SECURITY_DENIED: worker `{worker}` is `{member_state}`; re-register it for the active round before applying edits");
            }
            let owned: Vec<String> = serde_json::from_str(&owned_json).unwrap_or_default();
            (repo_label, role, owned)
        };

        if role != "worker" && role != "coordinator" {
            bail!("SECURITY_DENIED: role `{role}` ({worker}) cannot apply edits");
        }
        if role == "worker" {
            if owned.is_empty() {
                bail!("SECURITY_DENIED: worker `{worker}` has no owned_files assigned");
            }
            for ed in edits {
                let p = ed.get("path").and_then(|v| v.as_str()).unwrap_or("");
                if !path_in_owned(p, &owned) {
                    bail!("OWNED_PATH_VIOLATION: `{worker}` attempted to edit `{p}` outside owned `{owned:?}`");
                }
            }
        }

        let res = patch::apply_edits(
            cfg,
            oauth_store,
            &json!({
                "repo_dir": repo_label,
                "edits": edits,
                "dry_run": dry_run,
            }),
        )?;

        if !dry_run && res.get("ok").and_then(|b| b.as_bool()).unwrap_or(false) {
            let new_paths: Vec<String> = res["files"]
                .as_array()
                .map(|arr| {
                    arr.iter()
                        .filter_map(|f| f.get("path").and_then(|v| v.as_str()).map(String::from))
                        .collect()
                })
                .unwrap_or_default();
            let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
            let prev_s: String = conn
                .query_row(
                    "SELECT touched_json FROM swarm_members WHERE swarm_id = ?1 AND handle = ?2",
                    params![swarm_id, worker],
                    |r| r.get(0),
                )
                .unwrap_or_else(|_| "[]".to_string());
            let mut touched: Vec<String> = serde_json::from_str(&prev_s).unwrap_or_default();
            for np in &new_paths {
                if !touched.contains(np) {
                    touched.push(np.clone());
                }
            }
            conn.execute(
                "UPDATE swarm_members SET touched_json = ?1 WHERE swarm_id = ?2 AND handle = ?3",
                params![serde_json::to_string(&touched)?, swarm_id, worker],
            )?;
            self.post_locked(
                &conn,
                &swarm_id,
                &worker,
                &["@verifier".to_string()],
                "ready-for-review",
                &format!("Applied {} file(s): {}", new_paths.len(), new_paths.join(", ")),
            )?;
        }

        Ok(res)
    }

    pub fn post(&self, args: &Value) -> Result<Value> {
        let swarm_id = valid_swarm_id(args.get("swarm_id").and_then(|v| v.as_str()).unwrap_or(""))?;
        let sender = norm_handle(args.get("sender").and_then(|v| v.as_str()).unwrap_or(""))?;
        let tag = args
            .get("tag")
            .and_then(|v| v.as_str())
            .unwrap_or("update")
            .trim()
            .to_ascii_lowercase();
        if !matches!(
            tag.as_str(),
            "update" | "ready-for-review" | "approved" | "changes-requested" | "blocked" | "question"
        ) {
            bail!("invalid tag: {tag}");
        }
        let message = args.get("message").and_then(|v| v.as_str()).unwrap_or("").trim();
        if message.is_empty() {
            bail!("message is required");
        }
        let to_raw: Vec<String> = args
            .get("to")
            .and_then(|v| v.as_array())
            .map(|arr| arr.iter().filter_map(|v| v.as_str().map(String::from)).collect())
            .unwrap_or_default();

        let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        let room_status: Option<String> = conn
            .query_row(
                "SELECT status FROM swarms WHERE swarm_id = ?1",
                params![swarm_id],
                |r| r.get(0),
            )
            .optional()?;
        let Some(room_status) = room_status else {
            bail!("swarm not found: {swarm_id}");
        };
        if room_status != "active" {
            bail!("SWARM_CLOSED: `{swarm_id}` is closed; call swarm_new_round first");
        }

        if tag == "approved" || tag == "changes-requested" {
            let role: Option<String> = conn
                .query_row(
                    "SELECT role FROM swarm_members WHERE swarm_id = ?1 AND handle = ?2",
                    params![swarm_id, sender],
                    |r| r.get(0),
                )
                .optional()?;
            if !matches!(role.as_deref(), Some("verifier" | "coordinator")) {
                bail!("AUTHOR_NEQ_REVIEWER: only a registered `verifier` or `coordinator` may post `{tag}`");
            }
            let targets: Vec<String> = to_raw
                .iter()
                .map(|s| if s.starts_with('@') { s.clone() } else { format!("@{s}") })
                .chain(extract_mentions(message))
                .collect();
            if tag == "approved" && targets.iter().any(|t| t == &sender) {
                bail!("AUTHOR_NEQ_REVIEWER: `{sender}` cannot self-approve");
            }
        }

        self.post_locked(&conn, &swarm_id, &sender, &to_raw, &tag, message)
    }

    pub fn status(&self, args: &Value) -> Result<Value> {
        let swarm_id_opt = args
            .get("swarm_id")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty());

        let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        let Some(raw_id) = swarm_id_opt else {
            let mut stmt = conn.prepare(
                "SELECT swarm_id, title, repo_dir, status, updated_at FROM swarms ORDER BY updated_at DESC LIMIT 20",
            )?;
            let list: Vec<Value> = stmt
                .query_map([], |r| {
                    Ok(json!({
                        "swarm_id": r.get::<_, String>(0)?,
                        "title": r.get::<_, String>(1)?,
                        "repo_dir": r.get::<_, String>(2)?,
                        "status": r.get::<_, String>(3)?,
                        "updated_at": r.get::<_, String>(4)?,
                    }))
                })?
                .flatten()
                .collect();
            return Ok(json!({ "swarms": list }));
        };

        let swarm_id = valid_swarm_id(raw_id)?;
        let (title, repo_dir, status, contracts_md, updated_at): (String, String, String, String, String) = conn
            .query_row(
                "SELECT title, repo_dir, status, contracts_md, updated_at FROM swarms WHERE swarm_id = ?1",
                params![swarm_id],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
            )
            .optional()?
            .ok_or_else(|| anyhow::anyhow!("swarm not found: {swarm_id}"))?;

        let mut stmt = conn.prepare(
            "SELECT handle, role, state, owned_json, acceptance, touched_json, last_post_id
             FROM swarm_members WHERE swarm_id = ?1 ORDER BY role, handle",
        )?;
        let members: Vec<Value> = stmt
            .query_map(params![swarm_id], |r| {
                let owned: Vec<String> = serde_json::from_str(&r.get::<_, String>(3)?).unwrap_or_default();
                let touched: Vec<String> = serde_json::from_str(&r.get::<_, String>(5)?).unwrap_or_default();
                Ok(json!({
                    "handle": r.get::<_, String>(0)?,
                    "role": r.get::<_, String>(1)?,
                    "state": r.get::<_, String>(2)?,
                    "owned_files": owned,
                    "acceptance": r.get::<_, String>(4)?,
                    "touched": touched,
                    "last_post_id": r.get::<_, i64>(6)?,
                }))
            })?
            .flatten()
            .collect();

        let mut p_stmt = conn.prepare(
            "SELECT post_id, ts, sender, to_json, tag, message
             FROM swarm_posts WHERE swarm_id = ?1 ORDER BY post_id DESC LIMIT 20",
        )?;
        let mut posts: Vec<Value> = p_stmt
            .query_map(params![swarm_id], |r| {
                let to_list: Vec<String> = serde_json::from_str(&r.get::<_, String>(3)?).unwrap_or_default();
                Ok(json!({
                    "post_id": r.get::<_, i64>(0)?,
                    "ts": r.get::<_, String>(1)?,
                    "from": r.get::<_, String>(2)?,
                    "to": to_list,
                    "tag": r.get::<_, String>(4)?,
                    "message": r.get::<_, String>(5)?,
                }))
            })?
            .flatten()
            .collect();
        posts.reverse();

        let board_path = self.room_dir(&swarm_id).join("BOARD.md");
        Ok(json!({
            "swarm_id": swarm_id,
            "title": title,
            "repo_dir": repo_dir,
            "status": status,
            "updated_at": updated_at,
            "board_path": board_path.display().to_string(),
            "members": members,
            "contracts_preview": truncate_text(&contracts_md, 4000),
            "recent_posts": posts,
        }))
    }

    pub fn monitor(&self, args: &Value) -> Result<Value> {
        let swarm_id = valid_swarm_id(args.get("swarm_id").and_then(|v| v.as_str()).unwrap_or(""))?;
        let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        let exists: Option<String> = conn
            .query_row(
                "SELECT status FROM swarms WHERE swarm_id = ?1",
                params![swarm_id],
                |r| r.get(0),
            )
            .optional()?;
        let Some(status) = exists else {
            bail!("swarm not found: {swarm_id}");
        };
        let mut stmt = conn.prepare(
            "SELECT handle, state FROM swarm_members WHERE swarm_id = ?1 AND role = 'worker' AND state != 'idle' ORDER BY handle",
        )?;
        let workers: Vec<(String, String)> = stmt
            .query_map(params![swarm_id], |r| Ok((r.get(0)?, r.get(1)?)))?
            .flatten()
            .collect();
        let unapproved: Vec<String> = workers
            .iter()
            .filter(|(_, s)| s != "approved")
            .map(|(h, _)| h.clone())
            .collect();
        let blocked: Vec<String> = workers
            .iter()
            .filter(|(_, s)| s == "blocked")
            .map(|(h, _)| h.clone())
            .collect();
        let total_posts: i64 = conn.query_row(
            "SELECT COUNT(*) FROM swarm_posts WHERE swarm_id = ?1",
            params![swarm_id],
            |r| r.get(0),
        )?;
        Ok(json!({
            "ok": !workers.is_empty() && unapproved.is_empty(),
            "swarm_id": swarm_id,
            "status": status,
            "unapproved_workers": unapproved,
            "blocked_workers": blocked,
            "total_posts": total_posts,
            "board_path": self.room_dir(&swarm_id).join("BOARD.md").display().to_string(),
        }))
    }

    pub fn new_round(&self, args: &Value) -> Result<Value> {
        let swarm_id = valid_swarm_id(args.get("swarm_id").and_then(|v| v.as_str()).unwrap_or(""))?;
        let goal = args
            .get("goal")
            .and_then(|v| v.as_str())
            .unwrap_or("New round started")
            .trim()
            .chars()
            .take(400)
            .collect::<String>();
        let clear_locks = args.get("clear_locks").and_then(|v| v.as_bool()).unwrap_or(true);
        let now = Utc::now().to_rfc3339();
        let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        let exists: Option<String> = conn
            .query_row(
                "SELECT swarm_id FROM swarms WHERE swarm_id = ?1",
                params![swarm_id],
                |r| r.get(0),
            )
            .optional()?;
        if exists.is_none() {
            bail!("swarm not found: {swarm_id}");
        }
        conn.execute(
            "UPDATE swarms SET status = 'active', closed_at = NULL, updated_at = ?1 WHERE swarm_id = ?2",
            params![now, swarm_id],
        )?;
        if clear_locks {
            conn.execute(
                "UPDATE swarm_members SET state = 'idle', owned_json = '[]', touched_json = '[]' WHERE swarm_id = ?1 AND role = 'worker'",
                params![swarm_id],
            )?;
        } else {
            conn.execute(
                "UPDATE swarm_members SET state = 'idle', owned_json = '[]', touched_json = '[]' WHERE swarm_id = ?1 AND role = 'worker' AND state = 'approved'",
                params![swarm_id],
            )?;
        }
        self.post_locked(
            &conn,
            &swarm_id,
            "@coordinator",
            &["@all".to_string()],
            "init",
            &format!("New round started: {goal}"),
        )?;
        Ok(json!({
            "ok": true,
            "swarm_id": swarm_id,
            "status": "active",
            "clear_locks": clear_locks,
            "goal": goal,
        }))
    }

    pub fn close(&self, args: &Value) -> Result<Value> {
        let swarm_id = valid_swarm_id(args.get("swarm_id").and_then(|v| v.as_str()).unwrap_or(""))?;
        let summary = args
            .get("summary")
            .and_then(|v| v.as_str())
            .unwrap_or("Swarm completed and verified.");
        let force = args.get("force").and_then(|v| v.as_bool()).unwrap_or(false);

        let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        let room_status: String = conn
            .query_row(
                "SELECT status FROM swarms WHERE swarm_id = ?1",
                params![swarm_id],
                |r| r.get(0),
            )
            .optional()?
            .ok_or_else(|| anyhow::anyhow!("swarm not found: {swarm_id}"))?;
        if room_status == "closed" {
            bail!("SWARM_CLOSED: `{swarm_id}` is already closed");
        }
        let mut stmt = conn.prepare(
            "SELECT handle, state FROM swarm_members WHERE swarm_id = ?1 AND role = 'worker' AND state != 'idle'",
        )?;
        let unapproved: Vec<String> = stmt
            .query_map(params![swarm_id], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))?
            .flatten()
            .filter(|(_, s)| s != "approved")
            .map(|(h, _)| h)
            .collect();
        if !unapproved.is_empty() && !force {
            bail!(
                "UNAPPROVED_WORKERS: cannot close `{swarm_id}` before verifier approves: {unapproved:?} (or pass force=true)"
            );
        }
        let now = Utc::now().to_rfc3339();
        conn.execute(
            "UPDATE swarms SET status = 'closed', closed_at = ?1, updated_at = ?1 WHERE swarm_id = ?2",
            params![now, swarm_id],
        )?;
        self.post_locked(&conn, &swarm_id, "@coordinator", &["@all".to_string()], "closed", summary)?;
        Ok(json!({
            "ok": true,
            "swarm_id": swarm_id,
            "status": "closed",
            "closed_at": now,
            "forced": force && !unapproved.is_empty(),
        }))
    }

    fn query_updates(
        &self,
        swarm_id: &str,
        since_post_id: i64,
        for_handle: Option<&str>,
    ) -> Result<(String, i64, Vec<Value>, Vec<Value>)> {
        let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        let swarm_status: String = conn
            .query_row(
                "SELECT status FROM swarms WHERE swarm_id = ?1",
                params![swarm_id],
                |r| r.get(0),
            )
            .optional()?
            .ok_or_else(|| anyhow::anyhow!("swarm not found: {swarm_id}"))?;

        let latest_id: i64 = conn.query_row(
            "SELECT COALESCE(MAX(post_id), 0) FROM swarm_posts WHERE swarm_id = ?1",
            params![swarm_id],
            |r| r.get(0),
        )?;

        let mut stmt = conn.prepare(
            "SELECT post_id, ts, sender, to_json, tag, message
             FROM swarm_posts WHERE swarm_id = ?1 AND post_id > ?2 ORDER BY post_id ASC",
        )?;
        let posts: Vec<Value> = stmt
            .query_map(params![swarm_id, since_post_id], |r| {
                let to_list: Vec<String> =
                    serde_json::from_str(&r.get::<_, String>(3)?).unwrap_or_default();
                Ok((
                    r.get::<_, i64>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, String>(2)?,
                    to_list,
                    r.get::<_, String>(4)?,
                    r.get::<_, String>(5)?,
                ))
            })?
            .flatten()
            .filter(|(_, _, sender, to_list, tag, _)| match for_handle {
                None => true,
                Some(h) => {
                    if tag == "closed" {
                        return true;
                    }
                    sender != h && to_list.iter().any(|t| t == h || t == "@all")
                }
            })
            .take(50)
            .map(|(post_id, ts, sender, to_list, tag, message)| {
                json!({
                    "post_id": post_id,
                    "ts": ts,
                    "from": sender,
                    "to": to_list,
                    "tag": tag,
                    "message": message,
                })
            })
            .collect();

        let mut m_stmt = conn.prepare(
            "SELECT handle, role, state, last_post_id FROM swarm_members WHERE swarm_id = ?1 ORDER BY role, handle",
        )?;
        let members: Vec<Value> = m_stmt
            .query_map(params![swarm_id], |r| {
                Ok(json!({
                    "handle": r.get::<_, String>(0)?,
                    "role": r.get::<_, String>(1)?,
                    "state": r.get::<_, String>(2)?,
                    "last_post_id": r.get::<_, i64>(3)?,
                }))
            })?
            .flatten()
            .collect();

        Ok((swarm_status, latest_id, posts, members))
    }

    pub async fn wait_for_update(&self, args: &Value) -> Result<Value> {
        let swarm_id = valid_swarm_id(args.get("swarm_id").and_then(|v| v.as_str()).unwrap_or(""))?;
        let since_post_id = args
            .get("since_post_id")
            .and_then(|v| v.as_i64())
            .unwrap_or(0)
            .max(0);
        let for_handle = match args
            .get("for_handle")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            Some(h) => Some(norm_handle(h)?),
            None => None,
        };
        let timeout_secs = args
            .get("timeout_secs")
            .and_then(|v| v.as_u64())
            .unwrap_or(25)
            .clamp(1, 55);

        let board_path = self.room_dir(&swarm_id).join("BOARD.md").display().to_string();
        let deadline = tokio::time::Instant::now() + Duration::from_secs(timeout_secs);

        loop {
            let notified = self.notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();

            let (swarm_status, latest_id, posts, members) =
                self.query_updates(&swarm_id, since_post_id, for_handle.as_deref())?;
            if !posts.is_empty() || swarm_status == "closed" {
                return Ok(json!({
                    "ok": true,
                    "status": if posts.is_empty() { "closed" } else { "updated" },
                    "swarm_id": swarm_id,
                    "swarm_status": swarm_status,
                    "since_post_id": since_post_id,
                    "latest_post_id": latest_id,
                    "posts": posts,
                    "members": members,
                    "board_path": board_path,
                }));
            }

            if tokio::time::Instant::now() >= deadline {
                return Ok(json!({
                    "ok": true,
                    "status": "pending",
                    "swarm_id": swarm_id,
                    "swarm_status": swarm_status,
                    "since_post_id": since_post_id,
                    "latest_post_id": latest_id,
                    "posts": [],
                    "members": members,
                    "message": "No matching updates before timeout; call swarm_wait_for_update again to keep waiting.",
                    "board_path": board_path,
                }));
            }

            let _ = tokio::time::timeout_at(deadline, notified).await;
        }
    }

    pub async fn dispatch(
        &self,
        cfg: &Config,
        oauth_store: &OAuthStore,
        args: &Value,
        can_verify: bool,
    ) -> Result<Value> {
        let t0 = Instant::now();
        let repo_arg = args.get("repo_dir").and_then(|v| v.as_str()).unwrap_or("");
        let _repo = resolve_repo(cfg, repo_arg)?;
        let dry_run = args.get("dry_run").and_then(|v| v.as_bool()).unwrap_or(false);
        let run_verifier = args.get("run_verifier").and_then(|v| v.as_bool()).unwrap_or(true);
        let workers = args
            .get("workers")
            .and_then(|v| v.as_array())
            .ok_or_else(|| anyhow::anyhow!("workers must be a non-empty array"))?;
        if workers.is_empty() {
            bail!("workers must be a non-empty array");
        }
        let max_w = cfg
            .swarm_llm
            .as_ref()
            .map(|l| l.max_workers)
            .unwrap_or(6);
        if workers.len() > max_w {
            bail!("too many workers ({} > limit {max_w})", workers.len());
        }

        // Reuse existing swarm_id or initialize a fresh one automatically.
        let swarm_id = match args.get("swarm_id").and_then(|v| v.as_str()).map(str::trim).filter(|s| !s.is_empty()) {
            Some(s) => valid_swarm_id(s)?,
            None => {
                let init_res = self.init(
                    cfg,
                    &json!({
                        "repo_dir": repo_arg,
                        "title": args.get("title").and_then(|v| v.as_str()).unwrap_or("API Dispatch Swarm"),
                    }),
                )?;
                init_res["swarm_id"].as_str().unwrap().to_string()
            }
        };

        let contract_targets: Vec<String> = args
            .get("contract_targets")
            .and_then(|v| v.as_array())
            .map(|arr| arr.iter().filter_map(|v| v.as_str().map(String::from)).collect())
            .unwrap_or_default();
        let contracts_md = if !contract_targets.is_empty() {
            let fr = self.freeze_contracts(
                cfg,
                &json!({ "swarm_id": swarm_id, "files": contract_targets }),
            )?;
            fr["contracts_preview"].as_str().unwrap_or("").to_string()
        } else {
            String::new()
        };

        // Pre-register all workers to enforce disjoint owned_files BEFORE calling any LLM.
        let mut prepared: Vec<(String, Vec<String>, String)> = Vec::new();
        for (idx, w) in workers.iter().enumerate() {
            let handle = norm_handle(
                w.get("name")
                    .and_then(|v| v.as_str())
                    .unwrap_or(&format!("worker-{}", idx + 1)),
            )?;
            let owned: Vec<String> = w
                .get("owned_files")
                .and_then(|v| v.as_array())
                .map(|arr| arr.iter().filter_map(|v| v.as_str().map(String::from)).collect())
                .unwrap_or_default();
            if owned.is_empty() {
                bail!("worker `{handle}` must specify non-empty owned_files");
            }
            let instructions = w.get("instructions").and_then(|v| v.as_str()).unwrap_or("");
            self.register(
                cfg,
                &json!({
                    "swarm_id": swarm_id,
                    "handle": handle,
                    "role": "worker",
                    "owned_files": owned,
                    "acceptance": instructions.chars().take(200).collect::<String>(),
                }),
            )?;
            let slice_files: Vec<String> = w
                .get("outline_files")
                .and_then(|v| v.as_array())
                .map(|arr| arr.iter().filter_map(|v| v.as_str().map(String::from)).collect())
                .unwrap_or_default();
            let slices: Vec<String> = w
                .get("slices")
                .and_then(|v| v.as_array())
                .map(|arr| arr.iter().filter_map(|v| v.as_str().map(String::from)).collect())
                .unwrap_or_default();
            let slice_pack = if !slice_files.is_empty() || !slices.is_empty() {
                engine::pack_slices(
                    cfg,
                    &json!({
                        "repo_dir": repo_arg,
                        "files": slice_files,
                        "slices": slices,
                        "max_chars": 20_000,
                    }),
                )
                .unwrap_or_default()
            } else {
                String::new()
            };

            let prompt = format!(
                "## Worker `{handle}`\nOwned files (STRICT — edit nothing else): {owned:?}\n\n## Task\n{instructions}\n\n## Local Context\n{slice_pack}\n\nReturn ONLY a JSON array `[...]` of edits."
            );
            prepared.push((handle, owned, prompt));
        }
        let _ = self.register(
            cfg,
            &json!({ "swarm_id": swarm_id, "handle": "@verifier", "role": "verifier" }),
        );

        let bundle_dir = self.room_dir(&swarm_id).join("bundles");
        fs::create_dir_all(&bundle_dir)?;
        let shared_prefix = format!(
            "You are a focused software engineering worker inside a swarm.\nReturn ONLY a single valid JSON array `[...]` compatible with `dev_ast_patch`: each item has `path` plus either `content` (new/full file) or `hunks` (`old`/`new`, `insert_after`/`new`, or `start_anchor`/`end_anchor`/`new`).\nStay strictly inside your assigned `owned_files`.\n\n## Frozen Contracts\n{contracts_md}"
        );

        let mut staged_bundles = Vec::new();
        for (handle, _, prompt) in &prepared {
            let fname = format!("{}.md", handle.trim_start_matches('@'));
            let p = bundle_dir.join(&fname);
            fs::write(&p, format!("{shared_prefix}\n\n{prompt}"))?;
            staged_bundles.push(p.display().to_string());
        }

        let Some(llm) = cfg.swarm_llm.clone() else {
            return Ok(json!({
                "ok": true,
                "mode": "bundle_staged_no_api_key",
                "swarm_id": swarm_id,
                "message": "No SWARM_API_KEY / GEMINI_API_KEY / ANTHROPIC_API_KEY / DEEPSEEK_API_KEY configured. Worker bundles staged for @antigravity or Gemini Web subagents.",
                "bundles": staged_bundles,
                "board_path": self.room_dir(&swarm_id).join("BOARD.md").display().to_string(),
            }));
        };

        let mut join_set = JoinSet::new();
        for (handle, owned, user_prompt) in prepared {
            let llm_c = llm.clone();
            let sys_c = shared_prefix.clone();
            join_set.spawn(async move {
                let wt0 = Instant::now();
                let res = call_llm(&llm_c, &sys_c, &user_prompt, &llm_c.worker_model).await;
                (handle, owned, res, wt0.elapsed().as_secs_f64())
            });
        }

        let mut worker_reports = Vec::new();
        let mut all_ok = true;
        while let Some(joined) = join_set.join_next().await {
            let (handle, _owned, llm_res, secs) = joined?;
            match llm_res {
                Ok(raw) => match extract_json_array(&raw) {
                    Ok(edits) => {
                        match self.apply_batch(
                            cfg,
                            oauth_store,
                            &json!({
                                "swarm_id": swarm_id,
                                "worker": handle,
                                "edits": edits,
                                "dry_run": dry_run,
                            }),
                        ) {
                            Ok(apply_res) => {
                                let ok = apply_res.get("ok").and_then(|b| b.as_bool()).unwrap_or(false);
                                all_ok = all_ok && ok;
                                worker_reports.push(json!({
                                    "worker": handle,
                                    "ok": ok,
                                    "files": apply_res["files"],
                                    "errors": apply_res["errors"],
                                    "elapsed_sec": (secs * 100.0).round() / 100.0,
                                }));
                            }
                            Err(e) => {
                                all_ok = false;
                                let _ = self.post(&json!({
                                    "swarm_id": swarm_id,
                                    "sender": handle,
                                    "to": ["@coordinator"],
                                    "tag": "blocked",
                                    "message": e.to_string(),
                                }));
                                worker_reports.push(json!({
                                    "worker": handle,
                                    "ok": false,
                                    "error": e.to_string(),
                                }));
                            }
                        }
                    }
                    Err(e) => {
                        all_ok = false;
                        worker_reports.push(json!({
                            "worker": handle,
                            "ok": false,
                            "error": e.to_string(),
                        }));
                    }
                },
                Err(e) => {
                    all_ok = false;
                    worker_reports.push(json!({
                        "worker": handle,
                        "ok": false,
                        "error": e.to_string(),
                    }));
                }
            }
        }

        let verify_out = if can_verify && cfg.enable_verify_tool {
            if let Some(checks) = args.get("verify_checks").and_then(|v| v.as_array()) {
                if !checks.is_empty() && !dry_run {
                    Some(engine::fast_verify(
                        cfg,
                        oauth_store,
                        &json!({ "repo_dir": repo_arg, "checks": checks }),
                    )?)
                } else {
                    None
                }
            } else {
                None
            }
        } else {
            None
        };

        let verifier_report = if run_verifier && all_ok && !dry_run {
            let diff = engine::git_safe_diff(
                cfg,
                &json!({ "repo_dir": repo_arg, "max_chars": 18_000 }),
            )
            .unwrap_or_else(|_| "(diff unavailable)".to_string());
            let v_sys = "You are a cold-start independent code verifier (Author != Reviewer). Review ONLY the frozen contracts, git diff, and check results. Output concise findings. Start your response with EXACTLY `VERDICT: APPROVED` if zero blocking issues exist, or `VERDICT: CHANGES_REQUESTED` otherwise.";
            let v_usr = format!(
                "## Contracts\n{contracts_md}\n\n## Git Diff\n```diff\n{diff}\n```\n\n## Verify Checks\n{}",
                serde_json::to_string_pretty(&verify_out).unwrap_or_default()
            );
            match call_llm(&llm, v_sys, &v_usr, &llm.verifier_model).await {
                Ok(text) => {
                    let approved = text.trim_start().starts_with("VERDICT: APPROVED");
                    let tag = if approved { "approved" } else { "changes-requested" };
                    let targets: Vec<String> = worker_reports
                        .iter()
                        .filter_map(|r| r.get("worker").and_then(|v| v.as_str()).map(String::from))
                        .collect();
                    let _ = self.post(&json!({
                        "swarm_id": swarm_id,
                        "sender": "@verifier",
                        "to": targets,
                        "tag": tag,
                        "message": truncate_text(&text, 3000),
                    }));
                    Some(json!({ "approved": approved, "review": truncate_text(&text, 3000) }))
                }
                Err(e) => Some(json!({ "approved": false, "error": e.to_string() })),
            }
        } else {
            None
        };

        Ok(json!({
            "ok": all_ok,
            "mode": "api_parallel",
            "swarm_id": swarm_id,
            "provider": llm.provider,
            "worker_model": llm.worker_model,
            "verifier_model": llm.verifier_model,
            "dry_run": dry_run,
            "workers": worker_reports,
            "verify": verify_out,
            "verifier": verifier_report,
            "board_path": self.room_dir(&swarm_id).join("BOARD.md").display().to_string(),
            "elapsed_sec": (t0.elapsed().as_secs_f64() * 100.0).round() / 100.0,
        }))
    }
}

async fn call_llm(
    llm: &SwarmLlmConfig,
    system_prompt: &str,
    user_prompt: &str,
    model: &str,
) -> Result<String> {
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(llm.timeout_secs))
        .build()?;
    let base = llm.base_url.trim_end_matches('/');

    if llm.provider == "anthropic" {
        let resp = client
            .post(format!("{base}/v1/messages"))
            .header("x-api-key", &llm.api_key)
            .header("anthropic-version", "2023-06-01")
            .json(&json!({
                "model": model,
                "max_tokens": 8192,
                "temperature": 0.1,
                "system": system_prompt,
                "messages": [{ "role": "user", "content": user_prompt }],
            }))
            .send()
            .await?;
        if !resp.status().is_success() {
            let st = resp.status();
            let body = resp.text().await.unwrap_or_default();
            bail!("Anthropic API HTTP {st}: {}", truncate_text(&body, 300));
        }
        let data: Value = resp.json().await?;
        let text = data["content"]
            .as_array()
            .map(|arr| {
                arr.iter()
                    .filter(|b| b["type"].as_str() == Some("text"))
                    .filter_map(|b| b["text"].as_str())
                    .collect::<Vec<_>>()
                    .join("")
            })
            .unwrap_or_default();
        return Ok(text);
    }

    let resp = client
        .post(format!("{base}/chat/completions"))
        .bearer_auth(&llm.api_key)
        .json(&json!({
            "model": model,
            "temperature": 0.1,
            "messages": [
                { "role": "system", "content": system_prompt },
                { "role": "user", "content": user_prompt },
            ],
        }))
        .send()
        .await?;
    if !resp.status().is_success() {
        let st = resp.status();
        let body = resp.text().await.unwrap_or_default();
        bail!("OpenAI-compat API HTTP {st}: {}", truncate_text(&body, 300));
    }
    let data: Value = resp.json().await?;
    Ok(data["choices"][0]["message"]["content"]
        .as_str()
        .unwrap_or("")
        .to_string())
}
