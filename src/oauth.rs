use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::sync::Mutex;

use anyhow::{bail, Context, Result};
use argon2::password_hash::rand_core::OsRng;
use argon2::password_hash::{PasswordHash, PasswordHasher, PasswordVerifier, SaltString};
use argon2::Argon2;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use chrono::Utc;
use rand::RngCore;
use rusqlite::{params, Connection, OptionalExtension};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use url::Url;

use crate::config::Config;
use crate::security::ct_eq;

pub struct OAuthStore {
    conn: Mutex<Connection>,
    passcode_hash: Option<String>,
    pub backup_dir: PathBuf,
    pub state_dir: PathBuf,
}

#[derive(Clone, Debug)]
pub struct ClientRecord {
    pub client_id: String,
    pub client_secret_hash: Option<String>,
    pub client_name: String,
    pub redirect_uris: Vec<String>,
    pub auth_method: String,
}

#[derive(Serialize, Deserialize)]
pub struct CsrfPayload {
    pub client_id: String,
    pub redirect_uri: String,
    pub code_challenge: String,
    pub scope: String,
    pub state: String,
}

fn rand_token(bytes: usize) -> String {
    let mut buf = vec![0u8; bytes];
    rand::thread_rng().fill_bytes(&mut buf);
    URL_SAFE_NO_PAD.encode(buf)
}

pub fn sha256_hex(input: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(input.as_bytes());
    hex::encode(hasher.finalize())
}

pub fn verify_pkce_s256(verifier: &str, challenge: &str) -> bool {
    let len = verifier.len();
    if !(43..=128).contains(&len) || !verifier.is_ascii() {
        return false;
    }
    let mut hasher = Sha256::new();
    hasher.update(verifier.as_bytes());
    let computed = URL_SAFE_NO_PAD.encode(hasher.finalize());
    ct_eq(&computed, challenge)
}

impl OAuthStore {
    pub fn open(cfg: &Config) -> Result<Self> {
        fs::create_dir_all(&cfg.state_dir)
            .with_context(|| format!("Failed to create STATE_DIR {}", cfg.state_dir.display()))?;
        let _ = fs::set_permissions(&cfg.state_dir, fs::Permissions::from_mode(0o700));
        let backup_dir = cfg.state_dir.join("backups");
        fs::create_dir_all(&backup_dir)?;

        let db_path = cfg.state_dir.join("state.sqlite3");
        let conn = Connection::open(&db_path)?;
        conn.execute_batch(
            "PRAGMA journal_mode=WAL;
             PRAGMA busy_timeout=3000;
             CREATE TABLE IF NOT EXISTS clients (
                 client_id TEXT PRIMARY KEY,
                 client_secret_hash TEXT,
                 client_name TEXT NOT NULL,
                 redirect_uris_json TEXT NOT NULL,
                 auth_method TEXT NOT NULL,
                 created_at INTEGER NOT NULL
             );
             CREATE TABLE IF NOT EXISTS csrf_tokens (
                 token_hash TEXT PRIMARY KEY,
                 payload_json TEXT NOT NULL,
                 expires_at INTEGER NOT NULL
             );
             CREATE TABLE IF NOT EXISTS auth_codes (
                 code_hash TEXT PRIMARY KEY,
                 client_id TEXT NOT NULL,
                 redirect_uri TEXT NOT NULL,
                 code_challenge TEXT NOT NULL,
                 scope TEXT NOT NULL,
                 expires_at INTEGER NOT NULL,
                 used INTEGER NOT NULL DEFAULT 0
             );
             CREATE TABLE IF NOT EXISTS tokens (
                 token_hash TEXT PRIMARY KEY,
                 kind TEXT NOT NULL,
                 client_id TEXT NOT NULL,
                 scope TEXT NOT NULL,
                 expires_at INTEGER NOT NULL,
                 revoked INTEGER NOT NULL DEFAULT 0
             );",
        )?;

        let passcode_hash = if let Some(ref phc) = cfg.owner_passcode_hash {
            // Validate PHC format at startup.
            PasswordHash::new(phc).map_err(|e| anyhow::anyhow!("Invalid OWNER_PASSCODE_HASH: {e}"))?;
            Some(phc.clone())
        } else if let Some(ref plain) = cfg.owner_passcode {
            let salt = SaltString::generate(&mut OsRng);
            let hash = Argon2::default()
                .hash_password(plain.as_bytes(), &salt)
                .map_err(|e| anyhow::anyhow!("Argon2 hash failed: {e}"))?
                .to_string();
            Some(hash)
        } else {
            None
        };

        Ok(Self {
            conn: Mutex::new(conn),
            passcode_hash,
            backup_dir,
            state_dir: cfg.state_dir.clone(),
        })
    }

    pub fn verify_passcode(&self, candidate: &str) -> bool {
        let Some(ref stored) = self.passcode_hash else {
            return false;
        };
        let Ok(parsed) = PasswordHash::new(stored) else {
            return false;
        };
        Argon2::default()
            .verify_password(candidate.as_bytes(), &parsed)
            .is_ok()
    }

    pub fn validate_redirect_uri(cfg: &Config, raw: &str) -> bool {
        let Ok(u) = Url::parse(raw) else {
            return false;
        };
        if u.fragment().is_some() || u.host_str().is_none() || !u.username().is_empty() || u.password().is_some() {
            return false;
        }
        match u.scheme() {
            "https" => true,
            "http" if cfg.allow_localhost_redirect => {
                matches!(u.host_str(), Some("127.0.0.1" | "localhost" | "::1"))
            }
            _ => false,
        }
    }

    pub fn register_client(&self, cfg: &Config, body: &Value) -> Result<Value> {
        let uris: Vec<String> = body
            .get("redirect_uris")
            .and_then(|v| v.as_array())
            .ok_or_else(|| anyhow::anyhow!("redirect_uris must be a non-empty array"))?
            .iter()
            .filter_map(|v| v.as_str().map(String::from))
            .collect();
        if uris.is_empty() || !uris.iter().all(|u| Self::validate_redirect_uri(cfg, u)) {
            bail!("redirect_uris must be valid https:// URLs (localhost http:// only when ALLOW_LOCALHOST_REDIRECT=true)");
        }

        let auth_method = match body.get("token_endpoint_auth_method").and_then(|v| v.as_str()) {
            Some("client_secret_post") => "client_secret_post",
            Some("client_secret_basic") => "client_secret_basic",
            _ => "none",
        };
        let client_name = body
            .get("client_name")
            .and_then(|v| v.as_str())
            .unwrap_or("MCP Client")
            .chars()
            .take(120)
            .collect::<String>();

        let client_id = format!("mcp_{}", rand_token(18));
        let (client_secret, secret_hash) = if auth_method != "none" {
            let s = format!("mcs_{}", rand_token(28));
            let h = sha256_hex(&s);
            (Some(s), Some(h))
        } else {
            (None, None)
        };
        let now = Utc::now().timestamp();
        let uris_json = serde_json::to_string(&uris)?;

        {
            let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
            conn.execute(
                "INSERT INTO clients(client_id, client_secret_hash, client_name, redirect_uris_json, auth_method, created_at)
                 VALUES(?1, ?2, ?3, ?4, ?5, ?6)",
                params![client_id, secret_hash, client_name, uris_json, auth_method, now],
            )?;
        }

        let mut resp = json!({
            "client_id": client_id,
            "client_id_issued_at": now,
            "client_name": client_name,
            "redirect_uris": uris,
            "grant_types": ["authorization_code", "refresh_token"],
            "response_types": ["code"],
            "token_endpoint_auth_method": auth_method,
        });
        if let Some(sec) = client_secret {
            resp["client_secret"] = json!(sec);
            resp["client_secret_expires_at"] = json!(0);
        }
        Ok(resp)
    }

    pub fn get_client(&self, client_id: &str) -> Result<Option<ClientRecord>> {
        let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        let row = conn
            .query_row(
                "SELECT client_id, client_secret_hash, client_name, redirect_uris_json, auth_method
                 FROM clients WHERE client_id = ?1",
                params![client_id],
                |r| {
                    Ok((
                        r.get::<_, String>(0)?,
                        r.get::<_, Option<String>>(1)?,
                        r.get::<_, String>(2)?,
                        r.get::<_, String>(3)?,
                        r.get::<_, String>(4)?,
                    ))
                },
            )
            .optional()?;
        let Some((id, secret_hash, name, uris_json, auth_method)) = row else {
            return Ok(None);
        };
        let redirect_uris: Vec<String> = serde_json::from_str(&uris_json).unwrap_or_default();
        Ok(Some(ClientRecord {
            client_id: id,
            client_secret_hash: secret_hash,
            client_name: name,
            redirect_uris,
            auth_method,
        }))
    }

    pub fn create_csrf(&self, payload: &CsrfPayload) -> Result<String> {
        let tok = rand_token(24);
        let now = Utc::now().timestamp();
        let raw_json = serde_json::to_string(payload)?;
        let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        conn.execute("DELETE FROM csrf_tokens WHERE expires_at < ?1", params![now])?;
        conn.execute(
            "INSERT INTO csrf_tokens(token_hash, payload_json, expires_at) VALUES(?1, ?2, ?3)",
            params![sha256_hex(&tok), raw_json, now + 600],
        )?;
        Ok(tok)
    }

    pub fn consume_csrf(&self, tok: &str) -> Result<Option<CsrfPayload>> {
        let now = Utc::now().timestamp();
        let th = sha256_hex(tok);
        let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        let row: Option<(String, i64)> = conn
            .query_row(
                "SELECT payload_json, expires_at FROM csrf_tokens WHERE token_hash = ?1",
                params![th],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;
        conn.execute("DELETE FROM csrf_tokens WHERE token_hash = ?1", params![th])?;
        let Some((payload_json, expires_at)) = row else {
            return Ok(None);
        };
        if expires_at < now {
            return Ok(None);
        }
        Ok(serde_json::from_str(&payload_json).ok())
    }

    pub fn issue_code(
        &self,
        client_id: &str,
        redirect_uri: &str,
        code_challenge: &str,
        scope: &str,
    ) -> Result<String> {
        let code = rand_token(32);
        let now = Utc::now().timestamp();
        let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        conn.execute(
            "INSERT INTO auth_codes(code_hash, client_id, redirect_uri, code_challenge, scope, expires_at, used)
             VALUES(?1, ?2, ?3, ?4, ?5, ?6, 0)",
            params![sha256_hex(&code), client_id, redirect_uri, code_challenge, scope, now + 120],
        )?;
        Ok(code)
    }

    fn verify_client_secret(client: &ClientRecord, supplied: Option<&str>) -> bool {
        if client.auth_method == "none" {
            return true;
        }
        match (supplied, client.client_secret_hash.as_deref()) {
            (Some(sec), Some(expected_hash)) => ct_eq(&sha256_hex(sec), expected_hash),
            _ => false,
        }
    }

    fn mint_tokens_locked(&self, conn: &Connection, cfg: &Config, client_id: &str, scope: &str) -> Result<Value> {
        let now = Utc::now().timestamp();
        let access = format!("gwm_at_{}", rand_token(32));
        let refresh = format!("gwm_rt_{}", rand_token(32));
        conn.execute(
            "INSERT INTO tokens(token_hash, kind, client_id, scope, expires_at, revoked) VALUES(?1, 'access', ?2, ?3, ?4, 0)",
            params![sha256_hex(&access), client_id, scope, now + cfg.access_token_ttl_secs],
        )?;
        conn.execute(
            "INSERT INTO tokens(token_hash, kind, client_id, scope, expires_at, revoked) VALUES(?1, 'refresh', ?2, ?3, ?4, 0)",
            params![sha256_hex(&refresh), client_id, scope, now + cfg.refresh_token_ttl_secs],
        )?;
        Ok(json!({
            "access_token": access,
            "refresh_token": refresh,
            "token_type": "Bearer",
            "expires_in": cfg.access_token_ttl_secs,
            "scope": scope,
        }))
    }

    pub fn exchange_code(
        &self,
        cfg: &Config,
        code: &str,
        client_id: &str,
        redirect_uri: &str,
        verifier: &str,
        client_secret: Option<&str>,
    ) -> Result<Value> {
        let client = self
            .get_client(client_id)?
            .ok_or_else(|| anyhow::anyhow!("invalid_client"))?;
        if !Self::verify_client_secret(&client, client_secret) {
            bail!("invalid_client");
        }
        let now = Utc::now().timestamp();
        let ch = sha256_hex(code);
        let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        let row: Option<(String, String, String, String, i64, i64)> = conn
            .query_row(
                "SELECT client_id, redirect_uri, code_challenge, scope, expires_at, used
                 FROM auth_codes WHERE code_hash = ?1",
                params![ch],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?)),
            )
            .optional()?;
        let Some((c_id, r_uri, challenge, scope, exp, used)) = row else {
            bail!("invalid_grant");
        };
        if used != 0 || exp < now || c_id != client_id || r_uri != redirect_uri {
            bail!("invalid_grant");
        }
        let changed = conn.execute(
            "UPDATE auth_codes SET used = 1 WHERE code_hash = ?1 AND used = 0 AND expires_at >= ?2",
            params![ch, now],
        )?;
        if changed != 1 {
            bail!("invalid_grant");
        }
        if !verify_pkce_s256(verifier, &challenge) {
            bail!("invalid_grant");
        }
        self.mint_tokens_locked(&conn, cfg, client_id, &scope)
    }

    pub fn refresh_token(
        &self,
        cfg: &Config,
        refresh: &str,
        client_id: Option<&str>,
        client_secret: Option<&str>,
    ) -> Result<Value> {
        let now = Utc::now().timestamp();
        let rh = sha256_hex(refresh);
        let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        let row: Option<(String, String, i64, i64)> = conn
            .query_row(
                "SELECT client_id, scope, expires_at, revoked FROM tokens WHERE token_hash = ?1 AND kind = 'refresh'",
                params![rh],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
            )
            .optional()?;
        let Some((stored_client_id, scope, exp, revoked)) = row else {
            bail!("invalid_grant");
        };
        if revoked != 0 || exp < now {
            bail!("invalid_grant");
        }
        if let Some(req_cid) = client_id {
            if !req_cid.is_empty() && req_cid != stored_client_id {
                bail!("invalid_grant");
            }
        }
        let client_row: Option<(String, Option<String>, String, String, String)> = conn
            .query_row(
                "SELECT client_id, client_secret_hash, client_name, redirect_uris_json, auth_method FROM clients WHERE client_id = ?1",
                params![stored_client_id],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
            )
            .optional()?;
        let Some((cid, secret_hash, cname, uris_json, auth_method)) = client_row else {
            bail!("invalid_client");
        };
        let client = ClientRecord {
            client_id: cid,
            client_secret_hash: secret_hash,
            client_name: cname,
            redirect_uris: serde_json::from_str(&uris_json).unwrap_or_default(),
            auth_method,
        };
        if !Self::verify_client_secret(&client, client_secret) {
            bail!("invalid_client");
        }
        let changed = conn.execute(
            "UPDATE tokens SET revoked = 1 WHERE token_hash = ?1 AND kind = 'refresh' AND revoked = 0 AND expires_at >= ?2",
            params![rh, now],
        )?;
        if changed != 1 {
            bail!("invalid_grant");
        }
        let _ = conn.execute("DELETE FROM auth_codes WHERE expires_at < ?1", params![now - 3600]);
        let _ = conn.execute("DELETE FROM tokens WHERE expires_at < ?1", params![now - 86400]);
        self.mint_tokens_locked(&conn, cfg, &stored_client_id, &scope)
    }

    pub fn verify_bearer(&self, cfg: &Config, token: &str) -> Option<(String, String)> {
        if token.is_empty() {
            return None;
        }
        if let Some(ref static_tok) = cfg.static_bearer_token {
            if ct_eq(token, static_tok) {
                return Some(("static_bearer".to_string(), cfg.allowed_scopes.join(" ")));
            }
        }
        let now = Utc::now().timestamp();
        let th = sha256_hex(token);
        let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        let (client_id, scope, exp, revoked): (String, String, i64, i64) = conn
            .query_row(
                "SELECT client_id, scope, expires_at, revoked FROM tokens WHERE token_hash = ?1 AND kind = 'access'",
                params![th],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
            )
            .ok()?;
        if revoked != 0 || exp < now {
            return None;
        }
        Some((client_id, scope))
    }

    pub fn revoke(&self, token: &str) {
        if token.is_empty() {
            return;
        }
        let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        let _ = conn.execute(
            "UPDATE tokens SET revoked = 1 WHERE token_hash = ?1",
            params![sha256_hex(token)],
        );
    }

    pub fn sanitize_scope(&self, cfg: &Config, requested: &str) -> String {
        let req: Vec<String> = requested
            .split_whitespace()
            .filter(|s| cfg.allowed_scopes.iter().any(|a| a == s))
            .map(String::from)
            .collect();
        if req.is_empty() {
            cfg.allowed_scopes.join(" ")
        } else {
            req.join(" ")
        }
    }
}
