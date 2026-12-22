use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};

use axum::body::Bytes;
use axum::extract::{ConnectInfo, Path, Query, State};
use axum::http::{header, HeaderMap, HeaderValue, StatusCode};
use axum::response::{Html, IntoResponse, Response};
use axum::Json;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use chrono::Utc;
use rand::RngCore;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

use crate::{client_ip, extract_bearer, parse_kv_body, security_headers, AppState};

const COOKIE_NAME: &str = "gwm_ui_sid";
const SESSION_TTL_SECS: i64 = 12 * 3600;
const MAX_UI_SESSIONS: usize = 128;

fn hash_sid(tok: &str) -> String {
    hex::encode(Sha256::digest(tok.as_bytes()))
}

pub(crate) struct UiSessionStore {
    sessions: Mutex<HashMap<String, i64>>,
}

impl UiSessionStore {
    pub(crate) fn new() -> Self {
        Self {
            sessions: Mutex::new(HashMap::new()),
        }
    }

    pub(crate) fn create(&self) -> String {
        let mut buf = [0u8; 32];
        rand::thread_rng().fill_bytes(&mut buf);
        let tok = URL_SAFE_NO_PAD.encode(buf);
        let now = Utc::now().timestamp();
        let mut map = self.sessions.lock().unwrap_or_else(|e| e.into_inner());
        map.retain(|_, exp| *exp > now);
        if map.len() >= MAX_UI_SESSIONS {
            if let Some(oldest) = map.iter().min_by_key(|(_, exp)| **exp).map(|(k, _)| k.clone()) {
                map.remove(&oldest);
            }
        }
        map.insert(hash_sid(&tok), now + SESSION_TTL_SECS);
        tok
    }

    pub(crate) fn verify(&self, tok: &str) -> bool {
        if tok.is_empty() {
            return false;
        }
        let now = Utc::now().timestamp();
        let h = hash_sid(tok);
        let mut map = self.sessions.lock().unwrap_or_else(|e| e.into_inner());
        match map.get(&h).copied() {
            Some(exp) if exp > now => true,
            Some(_) => {
                map.remove(&h);
                false
            }
            None => false,
        }
    }

    pub(crate) fn revoke(&self, tok: &str) {
        if !tok.is_empty() {
            let mut map = self.sessions.lock().unwrap_or_else(|e| e.into_inner());
            map.remove(&hash_sid(tok));
        }
    }
}

fn extract_cookie<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
    let raw = headers.get(header::COOKIE)?.to_str().ok()?;
    for part in raw.split(';') {
        let trimmed = part.trim();
        if let Some((k, v)) = trimmed.split_once('=') {
            if k.trim() == name {
                return Some(v.trim());
            }
        }
    }
    None
}

#[derive(Clone, PartialEq, Eq)]
enum AuthMethod {
    Bearer { subject: String, scope: String },
    Cookie,
}

fn has_scope(scope_str: &str, needed: &str) -> bool {
    scope_str.split_whitespace().any(|s| s == needed)
}

fn authenticate(st: &AppState, headers: &HeaderMap) -> Option<AuthMethod> {
    if let Some(tok) = extract_bearer(headers) {
        if let Some((subject, scope)) = st.store.verify_bearer(&st.cfg, tok) {
            return Some(AuthMethod::Bearer { subject, scope });
        }
    }
    if let Some(sid) = extract_cookie(headers, COOKIE_NAME) {
        if st.ui_sessions.verify(sid) {
            return Some(AuthMethod::Cookie);
        }
    }
    None
}

fn is_authenticated(st: &AppState, headers: &HeaderMap) -> bool {
    authenticate(st, headers).is_some()
}

fn check_read_auth(st: &AppState, headers: &HeaderMap) -> Result<AuthMethod, Response> {
    let Some(method) = authenticate(st, headers) else {
        return Err(security_headers(
            (StatusCode::UNAUTHORIZED, Json(json!({ "error": "unauthorized" }))).into_response(),
        ));
    };
    if let AuthMethod::Bearer { ref scope, .. } = method {
        if !has_scope(scope, "mcp:read") {
            return Err(security_headers(
                (StatusCode::FORBIDDEN, Json(json!({ "error": "insufficient_scope", "required": "mcp:read" }))).into_response(),
            ));
        }
    }
    Ok(method)
}

fn check_write_auth(st: &AppState, headers: &HeaderMap) -> Result<AuthMethod, Response> {
    let Some(method) = authenticate(st, headers) else {
        return Err(security_headers(
            (StatusCode::UNAUTHORIZED, Json(json!({ "error": "unauthorized" }))).into_response(),
        ));
    };
    match method {
        AuthMethod::Bearer { ref scope, .. } => {
            if !has_scope(scope, "mcp:write") {
                return Err(security_headers(
                    (StatusCode::FORBIDDEN, Json(json!({ "error": "insufficient_scope", "required": "mcp:write" }))).into_response(),
                ));
            }
        }
        AuthMethod::Cookie => {
            if headers
                .get("x-requested-with")
                .and_then(|v| v.to_str().ok())
                != Some("fetch")
            {
                return Err(security_headers(
                    (StatusCode::FORBIDDEN, Json(json!({ "error": "missing_csrf_header" }))).into_response(),
                ));
            }
        }
    }
    Ok(method)
}

fn cookie_header(st: &AppState, value: &str, max_age: i64) -> Option<HeaderValue> {
    let secure = if st.cfg.public_base_url.starts_with("https://") {
        "; Secure"
    } else {
        ""
    };
    let s = format!(
        "{COOKIE_NAME}={value}; HttpOnly; SameSite=Strict; Path=/; Max-Age={max_age}{secure}"
    );
    HeaderValue::from_str(&s).ok()
}

fn html_with_csp(status: StatusCode, body: &'static str, allow_connect: bool) -> Response {
    let mut resp = (status, Html(body)).into_response();
    let csp = if allow_connect {
        "default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; connect-src 'self'"
    } else {
        "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'"
    };
    resp.headers_mut()
        .insert(header::CONTENT_SECURITY_POLICY, HeaderValue::from_static(csp));
    security_headers(resp)
}

pub(crate) async fn ui_swarms_page(
    State(st): State<Arc<AppState>>,
    headers: HeaderMap,
) -> Response {
    if !is_authenticated(&st, &headers) {
        return html_with_csp(StatusCode::OK, LOGIN_HTML, false);
    }
    html_with_csp(StatusCode::OK, SWARM_BOARD_HTML, true)
}

pub(crate) async fn ui_login_post(
    State(st): State<Arc<AppState>>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let ip = client_ip(&st.cfg, &headers, Some(addr));
    if st.login_guard.is_locked(&ip) {
        return security_headers(
            (
                StatusCode::TOO_MANY_REQUESTS,
                Json(json!({ "error": "temporarily_locked" })),
            )
                .into_response(),
        );
    }
    let form = parse_kv_body(&headers, &body);
    let passcode = form.get("passcode").map(String::as_str).unwrap_or("");
    if !st.store.verify_passcode(passcode) {
        st.login_guard.record_failure(&ip);
        st.audit.write(json!({ "event": "ui_login_failed", "ip": ip }));
        return html_with_csp(StatusCode::FORBIDDEN, LOGIN_ERROR_HTML, false);
    }
    st.login_guard.reset(&ip);
    let sid = st.ui_sessions.create();
    st.audit.write(json!({ "event": "ui_login_ok", "ip": ip }));
    let mut resp = (
        StatusCode::SEE_OTHER,
        [(header::LOCATION, HeaderValue::from_static("/ui/swarms"))],
    )
        .into_response();
    if let Some(hv) = cookie_header(&st, &sid, SESSION_TTL_SECS) {
        resp.headers_mut().insert(header::SET_COOKIE, hv);
    }
    security_headers(resp)
}

pub(crate) async fn ui_logout_post(
    State(st): State<Arc<AppState>>,
    headers: HeaderMap,
) -> Response {
    if let Some(sid) = extract_cookie(&headers, COOKIE_NAME) {
        st.ui_sessions.revoke(sid);
    }
    let mut resp = (
        StatusCode::SEE_OTHER,
        [(header::LOCATION, HeaderValue::from_static("/ui/swarms"))],
    )
        .into_response();
    if let Some(hv) = cookie_header(&st, "", 0) {
        resp.headers_mut().insert(header::SET_COOKIE, hv);
    }
    security_headers(resp)
}

pub(crate) async fn api_swarms_list(
    State(st): State<Arc<AppState>>,
    headers: HeaderMap,
) -> Response {
    if let Err(resp) = check_read_auth(&st, &headers) {
        return resp;
    }
    match st.swarm.status(&json!({})) {
        Ok(val) => security_headers((StatusCode::OK, Json(val)).into_response()),
        Err(e) => security_headers(
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({ "error": e.to_string() })),
            )
                .into_response(),
        ),
    }
}

pub(crate) async fn api_swarm_detail(
    State(st): State<Arc<AppState>>,
    Path(swarm_id): Path<String>,
    headers: HeaderMap,
) -> Response {
    if let Err(resp) = check_read_auth(&st, &headers) {
        return resp;
    }
    match st.swarm.status(&json!({ "swarm_id": swarm_id })) {
        Ok(val) => security_headers((StatusCode::OK, Json(val)).into_response()),
        Err(e) => security_headers(
            (StatusCode::BAD_REQUEST, Json(json!({ "error": e.to_string() }))).into_response(),
        ),
    }
}

pub(crate) async fn api_swarm_post(
    State(st): State<Arc<AppState>>,
    Path(swarm_id): Path<String>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let auth_method = match check_write_auth(&st, &headers) {
        Ok(m) => m,
        Err(resp) => return resp,
    };
    let Ok(payload) = serde_json::from_slice::<Value>(&body) else {
        return security_headers(
            (StatusCode::BAD_REQUEST, Json(json!({ "error": "invalid_json" }))).into_response(),
        );
    };
    let message = payload.get("message").and_then(|v| v.as_str()).unwrap_or("").trim();
    if message.is_empty() {
        return security_headers(
            (StatusCode::BAD_REQUEST, Json(json!({ "error": "message_required" }))).into_response(),
        );
    }
    let is_bearer = matches!(auth_method, AuthMethod::Bearer { .. });
    let raw_tag = payload.get("tag").and_then(|v| v.as_str()).unwrap_or("update");
    let tag = if is_bearer {
        raw_tag
    } else {
        match raw_tag {
            "question" | "update" | "blocked" => raw_tag,
            _ => "update",
        }
    };
    let sender = if is_bearer {
        payload
            .get("sender")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("@owner")
    } else {
        "@owner"
    };
    let to_arr: Vec<String> = payload
        .get("to")
        .and_then(|v| v.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|v| v.as_str().map(str::trim).filter(|s| !s.is_empty()).map(String::from))
                .collect()
        })
        .filter(|v: &Vec<String>| !v.is_empty())
        .unwrap_or_else(|| vec!["@all".to_string()]);

    match st.swarm.post(&json!({
        "swarm_id": swarm_id,
        "sender": sender,
        "to": to_arr,
        "tag": tag,
        "message": message,
    })) {
        Ok(val) => security_headers((StatusCode::OK, Json(val)).into_response()),
        Err(e) => security_headers(
            (StatusCode::BAD_REQUEST, Json(json!({ "error": e.to_string() }))).into_response(),
        ),
    }
}

pub(crate) async fn api_swarm_wait(
    State(st): State<Arc<AppState>>,
    Path(swarm_id): Path<String>,
    Query(params): Query<HashMap<String, String>>,
    headers: HeaderMap,
) -> Response {
    if let Err(resp) = check_read_auth(&st, &headers) {
        return resp;
    }
    let since_post_id = params
        .get("since_post_id")
        .and_then(|s| s.parse::<i64>().ok())
        .unwrap_or(0);
    let timeout_secs = params
        .get("timeout_secs")
        .and_then(|s| s.parse::<u64>().ok())
        .unwrap_or(25);
    let for_handle = params.get("for_handle").cloned().unwrap_or_default();
    match st
        .swarm
        .wait_for_update(&json!({
            "swarm_id": swarm_id,
            "since_post_id": since_post_id,
            "for_handle": for_handle,
            "timeout_secs": timeout_secs,
        }))
        .await
    {
        Ok(val) => security_headers((StatusCode::OK, Json(val)).into_response()),
        Err(e) => security_headers(
            (StatusCode::BAD_REQUEST, Json(json!({ "error": e.to_string() }))).into_response(),
        ),
    }
}

pub(crate) async fn api_swarm_init(
    State(st): State<Arc<AppState>>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    if let Err(resp) = check_write_auth(&st, &headers) {
        return resp;
    }
    let Ok(payload) = serde_json::from_slice::<Value>(&body) else {
        return security_headers(
            (StatusCode::BAD_REQUEST, Json(json!({ "error": "invalid_json" }))).into_response(),
        );
    };
    match st.swarm.init(&st.cfg, &payload) {
        Ok(val) => security_headers((StatusCode::OK, Json(val)).into_response()),
        Err(e) => security_headers(
            (StatusCode::BAD_REQUEST, Json(json!({ "error": e.to_string() }))).into_response(),
        ),
    }
}

pub(crate) async fn api_swarm_register(
    State(st): State<Arc<AppState>>,
    Path(swarm_id): Path<String>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    if let Err(resp) = check_write_auth(&st, &headers) {
        return resp;
    }
    let Ok(mut payload) = serde_json::from_slice::<Value>(&body) else {
        return security_headers(
            (StatusCode::BAD_REQUEST, Json(json!({ "error": "invalid_json" }))).into_response(),
        );
    };
    let Some(obj) = payload.as_object_mut() else {
        return security_headers(
            (StatusCode::BAD_REQUEST, Json(json!({ "error": "expected_json_object" }))).into_response(),
        );
    };
    obj.insert("swarm_id".to_string(), json!(swarm_id));
    match st.swarm.register(&st.cfg, &payload) {
        Ok(val) => security_headers((StatusCode::OK, Json(val)).into_response()),
        Err(e) => security_headers(
            (StatusCode::BAD_REQUEST, Json(json!({ "error": e.to_string() }))).into_response(),
        ),
    }
}

pub(crate) async fn api_swarm_new_round(
    State(st): State<Arc<AppState>>,
    Path(swarm_id): Path<String>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    if let Err(resp) = check_write_auth(&st, &headers) {
        return resp;
    }
    let mut payload = if body.is_empty() {
        json!({})
    } else {
        match serde_json::from_slice::<Value>(&body) {
            Ok(v) if v.is_object() => v,
            _ => return security_headers((StatusCode::BAD_REQUEST, Json(json!({ "error": "invalid_json" }))).into_response()),
        }
    };
    if let Some(obj) = payload.as_object_mut() {
        obj.insert("swarm_id".to_string(), json!(swarm_id));
    }
    st.audit.write(json!({ "event": "swarm_new_round", "swarm_id": swarm_id }));
    match st.swarm.new_round(&payload) {
        Ok(val) => security_headers((StatusCode::OK, Json(val)).into_response()),
        Err(e) => security_headers(
            (StatusCode::BAD_REQUEST, Json(json!({ "error": e.to_string() }))).into_response(),
        ),
    }
}

pub(crate) async fn api_swarm_close(
    State(st): State<Arc<AppState>>,
    Path(swarm_id): Path<String>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    if let Err(resp) = check_write_auth(&st, &headers) {
        return resp;
    }
    let mut payload = if body.is_empty() {
        json!({})
    } else {
        match serde_json::from_slice::<Value>(&body) {
            Ok(v) if v.is_object() => v,
            _ => return security_headers((StatusCode::BAD_REQUEST, Json(json!({ "error": "invalid_json" }))).into_response()),
        }
    };
    if let Some(obj) = payload.as_object_mut() {
        obj.insert("swarm_id".to_string(), json!(swarm_id));
    }
    st.audit.write(json!({ "event": "swarm_close", "swarm_id": swarm_id }));
    match st.swarm.close(&payload) {
        Ok(val) => security_headers((StatusCode::OK, Json(val)).into_response()),
        Err(e) => security_headers(
            (StatusCode::BAD_REQUEST, Json(json!({ "error": e.to_string() }))).into_response(),
        ),
    }
}

const LOGIN_HTML: &str = r#"<!doctype html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1,viewport-fit=cover">
<title>Swarm Command Center · gemini-web-mcp</title>
<style>
:root{
  --bg:#0b0f17;--surface:#111827;--surface2:#162032;--border:#1f2a3d;
  --text:#e5ecf6;--muted:#94a3b8;--accent:#38bdf8;--accent2:#0284c7;
  --ok:#34d399;--warn:#fbbf24;--danger:#fb7185;
}
*{box-sizing:border-box}
html,body{height:100%;margin:0}
body{
  font-family:system-ui,-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,sans-serif;
  background:radial-gradient(circle at 20% 0%,#132038 0%,var(--bg) 58%);
  color:var(--text);display:flex;align-items:center;justify-content:center;
  padding:20px;min-height:100dvh;
}
.card{
  width:100%;max-width:420px;background:var(--surface);border:1px solid var(--border);
  border-radius:16px;padding:28px 24px;box-shadow:0 24px 60px rgba(0,0,0,.45);
}
.brand{display:flex;align-items:center;gap:10px;margin-bottom:8px}
.dot{width:10px;height:10px;border-radius:50%;background:var(--accent);box-shadow:0 0 12px var(--accent)}
h1{margin:0;font-size:20px;font-weight:700;letter-spacing:-.01em}
.sub{color:var(--muted);font-size:13px;line-height:1.55;margin:0 0 20px}
label{display:block;font-size:12px;font-weight:600;color:var(--muted);margin-bottom:6px;text-transform:uppercase;letter-spacing:.04em}
input[type=password]{
  width:100%;padding:12px 14px;border:1px solid var(--border);border-radius:10px;
  font-size:16px;background:var(--surface2);color:var(--text);outline:none;
  transition:border-color .15s,box-shadow .15s;
}
input[type=password]:focus{border-color:var(--accent);box-shadow:0 0 0 3px rgba(56,189,248,.18)}
button{
  margin-top:16px;width:100%;padding:12px 16px;border:0;border-radius:10px;
  background:linear-gradient(135deg,var(--accent),var(--accent2));color:#06121f;
  font-size:15px;font-weight:700;cursor:pointer;transition:filter .15s,transform .08s;
}
button:hover{filter:brightness(1.08)}
button:active{transform:translateY(1px)}
.foot{margin-top:16px;font-size:12px;color:var(--muted);text-align:center}
</style>
</head>
<body>
<main class="card">
  <div class="brand"><span class="dot"></span><h1>Swarm Command Center</h1></div>
  <p class="sub">输入 <code>OWNER_PASSCODE</code> 进入实时多智能体群聊看板。会话通过 HttpOnly Cookie 隔离保护。</p>
  <form method="POST" action="/ui/login">
    <label for="passcode">Owner Passcode</label>
    <input id="passcode" name="passcode" type="password" required autofocus autocomplete="current-password" placeholder="输入访问口令">
    <button type="submit">进入群聊看板</button>
  </form>
  <div class="foot">gemini-web-mcp · Local-First Multi-Agent Swarm</div>
</main>
</body>
</html>"#;

const LOGIN_ERROR_HTML: &str = r#"<!doctype html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1,viewport-fit=cover">
<title>口令错误 · Swarm Command Center</title>
<style>
:root{--bg:#0b0f17;--surface:#111827;--border:#1f2a3d;--text:#e5ecf6;--muted:#94a3b8;--danger:#fb7185;--accent:#38bdf8}
*{box-sizing:border-box}
body{
  margin:0;min-height:100dvh;display:flex;align-items:center;justify-content:center;padding:20px;
  font-family:system-ui,-apple-system,sans-serif;background:var(--bg);color:var(--text);
}
.card{
  width:100%;max-width:420px;background:var(--surface);border:1px solid rgba(251,113,133,.4);
  border-radius:16px;padding:26px 24px;box-shadow:0 24px 60px rgba(0,0,0,.45);
}
h1{margin:0 0 8px;font-size:19px;color:var(--danger)}
p{margin:0 0 18px;font-size:13.5px;color:var(--muted);line-height:1.55}
a{
  display:inline-block;padding:10px 16px;border-radius:10px;background:var(--accent);
  color:#06121f;text-decoration:none;font-size:14px;font-weight:700;
}
</style>
</head>
<body>
<main class="card">
  <h1>口令验证失败</h1>
  <p>Owner Passcode 不正确或已触发防爆破锁定，请确认后重试。</p>
  <a href="/ui/swarms">返回重新登录</a>
</main>
</body>
</html>"#;

const SWARM_BOARD_HTML: &str = r##"<!doctype html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1,viewport-fit=cover">
<title>Swarm Command Center · gemini-web-mcp</title>
<style>
:root{
  --bg:#0b0f17;--surface:#111827;--surface2:#162032;--surface3:#1b2840;
  --border:#223047;--text:#e5ecf6;--muted:#94a3b8;
  --accent:#38bdf8;--accent-dim:rgba(56,189,248,.14);
  --ok:#34d399;--ok-dim:rgba(52,211,153,.14);
  --warn:#fbbf24;--warn-dim:rgba(251,191,36,.14);
  --danger:#fb7185;--danger-dim:rgba(251,113,133,.14);
  --purple:#c084fc;--purple-dim:rgba(192,132,252,.14);
  --mono:ui-monospace,SFMono-Regular,Menlo,Monaco,Consolas,monospace;
}
*{box-sizing:border-box}
html,body{margin:0;padding:0;height:100dvh;overflow:hidden;background:var(--bg);color:var(--text);font-family:system-ui,-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,sans-serif}
button,input,select,textarea{font-family:inherit;color:inherit}
.app{display:grid;grid-template-columns:276px 1fr;height:100dvh;width:100%}
.sidebar{
  background:var(--surface);border-right:1px solid var(--border);
  display:flex;flex-direction:column;min-height:0;overflow:hidden;
}
.sb-head{
  padding:14px 14px 12px;border-bottom:1px solid var(--border);
  display:flex;align-items:center;justify-content:space-between;gap:8px;
}
.brand{display:flex;align-items:center;gap:8px;font-weight:700;font-size:14px;letter-spacing:-.01em}
.brand-dot{width:8px;height:8px;border-radius:50%;background:var(--accent);box-shadow:0 0 10px var(--accent)}
.sb-tools{padding:10px 12px;border-bottom:1px solid var(--border);display:flex;gap:8px}
.btn{
  border:1px solid var(--border);background:var(--surface2);color:var(--text);
  border-radius:8px;padding:7px 11px;font-size:12.5px;font-weight:600;cursor:pointer;
  display:inline-flex;align-items:center;justify-content:center;gap:5px;white-space:nowrap;
  transition:background .12s,border-color .12s,transform .08s;
}
.btn:hover{background:var(--surface3);border-color:#33486b}
.btn:active{transform:translateY(1px)}
.btn:disabled{opacity:.48;cursor:not-allowed}
.btn-primary{background:var(--accent);border-color:var(--accent);color:#06121f}
.btn-primary:hover{background:#7dd3fc;border-color:#7dd3fc}
.btn-ok{background:var(--ok-dim);border-color:rgba(52,211,153,.38);color:var(--ok)}
.btn-ok:hover{background:rgba(52,211,153,.22)}
.btn-danger{background:var(--danger-dim);border-color:rgba(251,113,133,.38);color:var(--danger)}
.btn-danger:hover{background:rgba(251,113,133,.22)}
.btn-sm{padding:5px 9px;font-size:12px}
.rooms{flex:1;overflow-y:auto;padding:8px}
.room-item{
  width:100%;text-align:left;background:transparent;border:1px solid transparent;
  border-radius:10px;padding:10px 11px;margin-bottom:6px;cursor:pointer;display:block;
  transition:background .12s,border-color .12s;
}
.room-item:hover{background:var(--surface2)}
.room-item.active{background:var(--accent-dim);border-color:rgba(56,189,248,.42)}
.room-top{display:flex;align-items:center;justify-content:space-between;gap:6px;margin-bottom:4px}
.room-id{font-family:var(--mono);font-size:12.5px;font-weight:700;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.room-title{font-size:12px;color:var(--muted);overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.room-meta{font-size:11px;color:#64748b;margin-top:4px;font-family:var(--mono);overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.pill{
  display:inline-flex;align-items:center;gap:5px;padding:2px 8px;border-radius:999px;
  font-size:11px;font-weight:700;letter-spacing:.02em;text-transform:uppercase;
}
.pill-active{background:var(--ok-dim);color:var(--ok)}
.pill-closed{background:rgba(148,163,184,.16);color:var(--muted)}
.pill-live{background:var(--accent-dim);color:var(--accent)}
.pill-warn{background:var(--warn-dim);color:var(--warn)}
.pill-danger{background:var(--danger-dim);color:var(--danger)}
.pill-purple{background:var(--purple-dim);color:var(--purple)}
.live-dot{width:6px;height:6px;border-radius:50%;background:currentColor}
.sb-foot{
  padding:10px 12px;border-top:1px solid var(--border);display:flex;
  align-items:center;justify-content:space-between;gap:8px;font-size:12px;color:var(--muted);
}
.main{display:flex;flex-direction:column;min-width:0;min-height:0;overflow:hidden}
.topbar{
  padding:12px 16px;background:var(--surface);border-bottom:1px solid var(--border);
  display:flex;align-items:center;justify-content:space-between;gap:12px;flex-wrap:wrap;
}
.top-left{display:flex;align-items:center;gap:10px;min-width:0;flex:1}
.menu-btn{display:none}
.room-heading{min-width:0}
.room-heading h2{margin:0;font-size:15px;font-weight:700;display:flex;align-items:center;gap:8px;flex-wrap:wrap}
.room-sub{font-size:12px;color:var(--muted);font-family:var(--mono);margin-top:2px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.top-actions{display:flex;align-items:center;gap:7px;flex-wrap:wrap}
.members-bar{
  padding:9px 16px;background:rgba(17,24,39,.72);border-bottom:1px solid var(--border);
  display:flex;align-items:center;gap:8px;overflow-x:auto;scrollbar-width:thin;
}
.member-chip{
  flex:0 0 auto;background:var(--surface2);border:1px solid var(--border);border-radius:10px;
  padding:6px 10px;cursor:pointer;display:flex;align-items:center;gap:8px;font-size:12px;
  transition:border-color .12s,background .12s;
}
.member-chip:hover{border-color:var(--accent);background:var(--surface3)}
.m-handle{font-family:var(--mono);font-weight:700;color:var(--text)}
.m-role{font-size:10.5px;color:var(--muted)}
.m-files{font-size:10.5px;color:#64748b;font-family:var(--mono);max-width:140px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.state-dot{width:7px;height:7px;border-radius:50%;flex:0 0 auto}
.st-approved{background:var(--ok)}
.st-ready-for-review{background:var(--warn)}
.st-changes-requested,.st-blocked{background:var(--danger)}
.st-working,.st-registered{background:var(--accent)}
.st-idle{background:#64748b}
.filter-bar{
  padding:8px 16px;background:var(--bg);border-bottom:1px solid var(--border);
  display:flex;align-items:center;gap:8px;flex-wrap:wrap;
}
.filter-chips{display:flex;gap:5px;flex-wrap:wrap}
.f-chip{
  border:1px solid var(--border);background:var(--surface);color:var(--muted);
  border-radius:999px;padding:4px 10px;font-size:11.5px;font-weight:600;cursor:pointer;
}
.f-chip.active{background:var(--accent-dim);border-color:rgba(56,189,248,.48);color:var(--accent)}
.search-in{
  margin-left:auto;min-width:180px;max-width:260px;flex:1;padding:6px 10px;
  border-radius:8px;border:1px solid var(--border);background:var(--surface);
  font-size:13px;outline:none;
}
.search-in:focus{border-color:var(--accent)}
.workspace-body{flex:1;min-height:0;display:flex;overflow:hidden;position:relative}
.timeline{
  flex:1;overflow-y:auto;padding:16px 18px 20px;display:flex;flex-direction:column;gap:10px;
  scroll-behavior:smooth;
}
.empty-state{
  margin:auto;text-align:center;color:var(--muted);max-width:360px;padding:24px;
  border:1px dashed var(--border);border-radius:14px;background:rgba(17,24,39,.5);
}
.empty-state h3{margin:0 0 6px;font-size:15px;color:var(--text)}
.empty-state p{margin:0;font-size:13px;line-height:1.55}
.msg-card{
  background:var(--surface);border:1px solid var(--border);border-radius:12px;
  padding:11px 13px;border-left:3px solid var(--border);
}
.msg-card.tag-approved{border-left-color:var(--ok)}
.msg-card.tag-ready-for-review{border-left-color:var(--warn)}
.msg-card.tag-changes-requested,.msg-card.tag-blocked{border-left-color:var(--danger)}
.msg-card.tag-register,.msg-card.tag-system{border-left-color:var(--purple)}
.msg-card.tag-question{border-left-color:var(--accent)}
.msg-head{
  display:flex;align-items:center;justify-content:space-between;gap:8px;
  margin-bottom:7px;flex-wrap:wrap;font-size:12px;
}
.msg-who{display:flex;align-items:center;gap:6px;flex-wrap:wrap}
.msg-from{font-family:var(--mono);font-weight:700;color:var(--text)}
.msg-arrow{color:#64748b}
.msg-to{font-family:var(--mono);color:var(--accent);font-size:11.5px}
.msg-meta{display:flex;align-items:center;gap:8px;color:#64748b;font-family:var(--mono);font-size:11px}
.msg-body{font-size:13.5px;line-height:1.6;white-space:pre-wrap;word-break:break-word;color:#dbe4f0}
.msg-body .mention{
  font-family:var(--mono);font-size:12.5px;padding:1px 5px;border-radius:5px;
  background:var(--accent-dim);color:var(--accent);font-weight:600;
}
.msg-body code.inline-code{
  font-family:var(--mono);font-size:12px;padding:1px 5px;border-radius:5px;
  background:var(--surface2);border:1px solid var(--border);color:#f8fafc;
}
.msg-body pre.code-block{
  margin:8px 0;padding:10px 12px;border-radius:8px;background:#070b12;
  border:1px solid var(--border);overflow-x:auto;font-family:var(--mono);font-size:12px;line-height:1.5;
}
.contracts-drawer{
  width:340px;max-width:45vw;background:var(--surface);border-left:1px solid var(--border);
  display:none;flex-direction:column;min-height:0;
}
.contracts-drawer.open{display:flex}
.drawer-head{
  padding:11px 14px;border-bottom:1px solid var(--border);display:flex;
  align-items:center;justify-content:space-between;font-size:13px;font-weight:700;
}
.drawer-body{
  flex:1;overflow-y:auto;padding:12px 14px;margin:0;font-family:var(--mono);
  font-size:12px;line-height:1.55;white-space:pre-wrap;color:#cbd5e1;
}
.composer{
  padding:10px 16px calc(12px + env(safe-area-inset-bottom));
  background:var(--surface);border-top:1px solid var(--border);
}
.comp-row{display:flex;gap:8px;margin-bottom:8px;flex-wrap:wrap}
.comp-in,.comp-sel{
  background:var(--surface2);border:1px solid var(--border);border-radius:8px;
  padding:7px 10px;font-size:13px;outline:none;
}
.comp-in{flex:1;min-width:140px;font-family:var(--mono)}
.comp-in:focus,.comp-sel:focus,.comp-ta:focus{border-color:var(--accent)}
.comp-box{display:flex;gap:8px;align-items:flex-end}
.comp-ta{
  flex:1;min-height:44px;max-height:140px;resize:vertical;padding:10px 12px;
  border-radius:10px;border:1px solid var(--border);background:var(--surface2);
  font-size:14px;line-height:1.45;outline:none;
}
.comp-hint{margin-top:5px;font-size:11px;color:#64748b;display:flex;justify-content:space-between;gap:8px}
dialog{
  padding:0;border:1px solid var(--border);border-radius:14px;background:var(--surface);
  color:var(--text);width:min(480px,92vw);box-shadow:0 24px 64px rgba(0,0,0,.6);
}
dialog::backdrop{background:rgba(4,7,14,.72);backdrop-filter:blur(3px)}
.dlg-head{
  padding:14px 18px;border-bottom:1px solid var(--border);display:flex;
  align-items:center;justify-content:space-between;font-weight:700;font-size:15px;
}
.dlg-body{padding:16px 18px;display:flex;flex-direction:column;gap:12px}
.field label{display:block;font-size:12px;font-weight:600;color:var(--muted);margin-bottom:5px}
.field input,.field select,.field textarea{
  width:100%;padding:9px 11px;border-radius:8px;border:1px solid var(--border);
  background:var(--surface2);font-size:14px;outline:none;
}
.field input:focus,.field select:focus,.field textarea:focus{border-color:var(--accent)}
.field-row{display:grid;grid-template-columns:1fr 1fr;gap:10px}
.check-row{display:flex;align-items:center;gap:8px;font-size:13px;color:var(--text)}
.check-row input{width:auto}
.dlg-foot{
  padding:12px 18px;border-top:1px solid var(--border);display:flex;
  justify-content:flex-end;gap:8px;
}
.toast-wrap{
  position:fixed;right:16px;bottom:16px;z-index:90;display:flex;flex-direction:column;gap:8px;
  pointer-events:none;
}
.toast{
  pointer-events:auto;background:var(--surface3);border:1px solid var(--border);
  color:var(--text);padding:10px 14px;border-radius:10px;font-size:13px;
  box-shadow:0 12px 28px rgba(0,0,0,.45);max-width:340px;
}
.toast.ok{border-color:rgba(52,211,153,.5);color:var(--ok)}
.toast.err{border-color:rgba(251,113,133,.55);color:var(--danger)}
.backdrop{display:none}
@media (max-width:860px){
  .app{grid-template-columns:1fr}
  .sidebar{
    position:fixed;inset:0 auto 0 0;width:min(300px,84vw);z-index:50;
    transform:translateX(-100%);transition:transform .2s ease;
  }
  .sidebar.open{transform:translateX(0)}
  .backdrop.open{display:block;position:fixed;inset:0;background:rgba(0,0,0,.55);z-index:40}
  .menu-btn{display:inline-flex}
  .contracts-drawer{position:fixed;inset:0 0 0 auto;width:min(360px,90vw);max-width:none;z-index:45}
  .comp-in,.comp-sel,.comp-ta,.search-in,.field input,.field select,.field textarea{font-size:16px}
  .field-row{grid-template-columns:1fr}
}
</style>
</head>
<body>
<div class="backdrop" id="backdrop"></div>
<div class="app">
  <aside class="sidebar" id="sidebar">
    <div class="sb-head">
      <div class="brand"><span class="brand-dot"></span><span>Swarm Command</span></div>
      <span class="pill pill-live" id="connPill"><span class="live-dot"></span><span id="connText">LIVE</span></span>
    </div>
    <div class="sb-tools">
      <button class="btn btn-primary" id="btnNewRoom" type="button">+ 新建群聊室</button>
      <button class="btn" id="btnRefresh" type="button">刷新</button>
    </div>
    <div class="rooms" id="roomList"></div>
    <div class="sb-foot">
      <span id="roomCount">0 个房间</span>
      <form method="POST" action="/ui/logout">
        <button class="btn btn-sm" type="submit">退出</button>
      </form>
    </div>
  </aside>

  <section class="main">
    <header class="topbar">
      <div class="top-left">
        <button class="btn menu-btn" id="btnMenu" type="button">☰</button>
        <div class="room-heading">
          <h2>
            <span id="roomTitle">请选择或新建群聊室</span>
            <span class="pill pill-closed" id="roomStatusPill" hidden>idle</span>
          </h2>
          <div class="room-sub" id="roomSub">支持按项目常驻复用、@handle 自动唤醒 agy 与动态定义新成员</div>
        </div>
      </div>
      <div class="top-actions">
        <button class="btn btn-sm" id="btnDefineAgent" type="button" disabled>+ 定义新成员</button>
        <button class="btn btn-sm btn-ok" id="btnNewRound" type="button" disabled>开启新一轮</button>
        <button class="btn btn-sm" id="btnContracts" type="button" disabled>契约</button>
        <button class="btn btn-sm btn-danger" id="btnCloseRoom" type="button" disabled>结案关房</button>
      </div>
    </header>

    <div class="members-bar" id="membersBar"></div>

    <div class="filter-bar">
      <div class="filter-chips" id="tagFilters">
        <button class="f-chip active" data-tag="all" type="button">全部</button>
        <button class="f-chip" data-tag="update" type="button">update</button>
        <button class="f-chip" data-tag="question" type="button">question</button>
        <button class="f-chip" data-tag="ready-for-review" type="button">ready-for-review</button>
        <button class="f-chip" data-tag="approved" type="button">approved</button>
        <button class="f-chip" data-tag="changes-requested" type="button">changes-requested</button>
        <button class="f-chip" data-tag="blocked" type="button">blocked</button>
        <button class="f-chip" data-tag="register" type="button">register</button>
      </div>
      <input class="search-in" id="searchInput" type="search" placeholder="筛选消息 / @成员...">
    </div>

    <div class="workspace-body">
      <main class="timeline" id="timeline">
        <div class="empty-state">
          <h3>欢迎来到 Swarm Command Center</h3>
          <p>在左侧选择已有项目群聊室，或点击「+ 新建群聊室」启动一个新的多智能体协作房间。</p>
        </div>
      </main>
      <aside class="contracts-drawer" id="contractsDrawer">
        <div class="drawer-head">
          <span>CONTRACTS.md 预览</span>
          <button class="btn btn-sm" id="btnCloseContracts" type="button">关闭</button>
        </div>
        <pre class="drawer-body" id="contractsBody">暂无冻结契约</pre>
      </aside>
    </div>

    <footer class="composer">
      <div class="comp-row">
        <input class="comp-in" id="toInput" type="text" value="@all" placeholder="@all 或 @coder_a, @verifier">
        <select class="comp-sel" id="tagSelect" aria-label="消息标签">
          <option value="update">update</option>
          <option value="question">question</option>
          <option value="blocked">blocked</option>
        </select>
      </div>
      <div class="comp-box">
        <textarea class="comp-ta" id="msgInput" rows="2" placeholder="输入消息... 点击上方成员卡片可快速 @，支持 /define @handle role=worker agent=default"></textarea>
        <button class="btn btn-primary" id="btnSend" type="button" disabled>发送</button>
      </div>
      <div class="comp-hint">
        <span>Ctrl / Cmd + Enter 快速发送 · Cookie 会话强制校验 CSRF</span>
        <span id="postStats">0 条消息</span>
      </div>
    </footer>
  </section>
</div>

<dialog id="dlgNewRoom">
  <form id="formNewRoom">
    <div class="dlg-head">
      <span>新建群聊室</span>
      <button class="btn btn-sm" type="button" data-close="dlgNewRoom">关闭</button>
    </div>
    <div class="dlg-body">
      <div class="field">
        <label for="nrId">Swarm ID（留空自动生成）</label>
        <input id="nrId" type="text" placeholder="例如 proj-gemini-web-mcp">
      </div>
      <div class="field">
        <label for="nrTitle">房间标题</label>
        <input id="nrTitle" type="text" required placeholder="例如 安全加固与 agy 唤醒改造">
      </div>
      <div class="field">
        <label for="nrRepo">项目目录（相对 ALLOWED_ROOT，可留空）</label>
        <input id="nrRepo" type="text" placeholder="例如 . 或 apps/web">
      </div>
    </div>
    <div class="dlg-foot">
      <button class="btn" type="button" data-close="dlgNewRoom">取消</button>
      <button class="btn btn-primary" type="submit">创建房间</button>
    </div>
  </form>
</dialog>

<dialog id="dlgDefineAgent">
  <form id="formDefineAgent">
    <div class="dlg-head">
      <span>定义 / 注册新成员（自动通知 agy Bridge）</span>
      <button class="btn btn-sm" type="button" data-close="dlgDefineAgent">关闭</button>
    </div>
    <div class="dlg-body">
      <div class="field-row">
        <div class="field">
          <label for="daHandle">成员 Handle</label>
          <input id="daHandle" type="text" required placeholder="@ui_dev">
        </div>
        <div class="field">
          <label for="daRole">角色</label>
          <select id="daRole">
            <option value="worker">worker</option>
            <option value="verifier">verifier</option>
            <option value="coordinator">coordinator</option>
          </select>
        </div>
      </div>
      <div class="field-row">
        <div class="field">
          <label for="daAgyAgent">agy Agent 名称</label>
          <input id="daAgyAgent" type="text" value="default" placeholder="default / frontend / security">
        </div>
        <div class="field">
          <label for="daOwned">负责文件（逗号分隔，可留空）</label>
          <input id="daOwned" type="text" placeholder="src/swarm_ui.rs, README.md">
        </div>
      </div>
      <div class="field">
        <label for="daAcceptance">职责与验收标准</label>
        <textarea id="daAcceptance" rows="2" placeholder="例如 负责前端深色主题重构，确保通过安全与语法校验"></textarea>
      </div>
      <label class="check-row">
        <input id="daColdStart" type="checkbox">
        <span>强制冷启动（不复用历史 agy conversation，适合审查者 @verifier）</span>
      </label>
    </div>
    <div class="dlg-foot">
      <button class="btn" type="button" data-close="dlgDefineAgent">取消</button>
      <button class="btn btn-primary" type="submit">注册成员</button>
    </div>
  </form>
</dialog>

<div class="toast-wrap" id="toastWrap"></div>

<script>
(function () {
  "use strict";

  const state = {
    rooms: [],
    currentId: null,
    detail: null,
    postsById: new Map(),
    postOrder: [],
    lastPostId: 0,
    filterTag: "all",
    searchQuery: "",
    pollGen: 0,
    abortCtrl: null
  };

  const $ = (id) => document.getElementById(id);
  const el = {
    sidebar: $("sidebar"),
    backdrop: $("backdrop"),
    connPill: $("connPill"),
    connText: $("connText"),
    roomList: $("roomList"),
    roomCount: $("roomCount"),
    roomTitle: $("roomTitle"),
    roomStatusPill: $("roomStatusPill"),
    roomSub: $("roomSub"),
    membersBar: $("membersBar"),
    timeline: $("timeline"),
    contractsDrawer: $("contractsDrawer"),
    contractsBody: $("contractsBody"),
    tagFilters: $("tagFilters"),
    searchInput: $("searchInput"),
    toInput: $("toInput"),
    tagSelect: $("tagSelect"),
    msgInput: $("msgInput"),
    postStats: $("postStats"),
    btnMenu: $("btnMenu"),
    btnNewRoom: $("btnNewRoom"),
    btnRefresh: $("btnRefresh"),
    btnDefineAgent: $("btnDefineAgent"),
    btnNewRound: $("btnNewRound"),
    btnContracts: $("btnContracts"),
    btnCloseContracts: $("btnCloseContracts"),
    btnCloseRoom: $("btnCloseRoom"),
    btnSend: $("btnSend"),
    dlgNewRoom: $("dlgNewRoom"),
    formNewRoom: $("formNewRoom"),
    dlgDefineAgent: $("dlgDefineAgent"),
    formDefineAgent: $("formDefineAgent"),
    toastWrap: $("toastWrap")
  };

  function toast(text, kind) {
    const node = document.createElement("div");
    node.className = "toast" + (kind ? " " + kind : "");
    node.textContent = text;
    el.toastWrap.appendChild(node);
    setTimeout(() => node.remove(), 3400);
  }

  function setConn(mode, label) {
    el.connPill.className = "pill " + (mode === "ok" ? "pill-live" : mode === "warn" ? "pill-warn" : "pill-danger");
    el.connText.textContent = label;
  }

  async function api(url, opts) {
    const o = Object.assign({ credentials: "same-origin", headers: {} }, opts || {});
    if (o.method && o.method !== "GET") {
      o.headers["X-Requested-With"] = "fetch";
      if (!o.headers["Content-Type"]) {
        o.headers["Content-Type"] = "application/json";
      }
    }
    const resp = await fetch(url, o);
    if (resp.status === 401) {
      window.location.href = "/ui/swarms";
      throw new Error("unauthorized");
    }
    const data = await resp.json().catch(() => ({}));
    if (!resp.ok) {
      throw new Error(data.error || ("HTTP " + resp.status));
    }
    return data;
  }

  function clearNode(node) {
    while (node.firstChild) node.removeChild(node.firstChild);
  }

  function renderRooms() {
    clearNode(el.roomList);
    el.roomCount.textContent = state.rooms.length + " 个房间";
    if (!state.rooms.length) {
      const p = document.createElement("div");
      p.className = "empty-state";
      const t = document.createElement("p");
      t.textContent = "暂无群聊室，点击上方「+ 新建群聊室」开始。";
      p.appendChild(t);
      el.roomList.appendChild(p);
      return;
    }
    for (const r of state.rooms) {
      const btn = document.createElement("button");
      btn.type = "button";
      btn.className = "room-item" + (r.swarm_id === state.currentId ? " active" : "");
      btn.addEventListener("click", () => {
        selectRoom(r.swarm_id);
        closeMobileSidebar();
      });

      const top = document.createElement("div");
      top.className = "room-top";
      const idSpan = document.createElement("span");
      idSpan.className = "room-id";
      idSpan.textContent = r.swarm_id;
      const st = document.createElement("span");
      st.className = "pill " + (r.status === "active" ? "pill-active" : "pill-closed");
      st.textContent = r.status || "active";
      top.append(idSpan, st);

      const title = document.createElement("div");
      title.className = "room-title";
      title.textContent = r.title || "(未命名)";

      const meta = document.createElement("div");
      meta.className = "room-meta";
      meta.textContent = (r.repo_dir || ".") + " · " + (r.updated_at || "").replace("T", " ").slice(0, 16);

      btn.append(top, title, meta);
      el.roomList.appendChild(btn);
    }
  }

  function addMention(handle) {
    const cur = el.toInput.value.trim();
    if (!cur || cur === "@all") {
      el.toInput.value = handle;
      return;
    }
    const parts = cur.split(/[\s,]+/).filter(Boolean);
    if (!parts.includes(handle)) {
      parts.push(handle);
      el.toInput.value = parts.join(", ");
    }
    el.msgInput.focus();
  }

  function renderMembers(members) {
    clearNode(el.membersBar);
    if (!members || !members.length) {
      const span = document.createElement("span");
      span.className = "m-role";
      span.textContent = "尚无成员注册 — 点击右上角「+ 定义新成员」或启动 swarm_bridge.py 自动注册";
      el.membersBar.appendChild(span);
      return;
    }
    for (const m of members) {
      const chip = document.createElement("button");
      chip.type = "button";
      chip.className = "member-chip";
      chip.title = (m.acceptance || "点击 @ 该成员");
      chip.addEventListener("click", () => addMention(m.handle));

      const dot = document.createElement("span");
      dot.className = "state-dot st-" + String(m.state || "registered").replace(/[^a-z0-9-]/g, "");
      const h = document.createElement("span");
      h.className = "m-handle";
      h.textContent = m.handle;
      const r = document.createElement("span");
      r.className = "m-role";
      r.textContent = m.role + "·" + m.state;
      chip.append(dot, h, r);

      if (Array.isArray(m.owned_files) && m.owned_files.length) {
        const f = document.createElement("span");
        f.className = "m-files";
        f.textContent = m.owned_files.join(", ");
        chip.appendChild(f);
      }
      el.membersBar.appendChild(chip);
    }
  }

  function appendRichLine(parent, text) {
    const tokenRe = /(`[^`]+`|@[A-Za-z0-9_.-]+)/g;
    let last = 0;
    let match;
    while ((match = tokenRe.exec(text)) !== null) {
      if (match.index > last) {
        parent.appendChild(document.createTextNode(text.slice(last, match.index)));
      }
      const tok = match[0];
      if (tok.startsWith("`") && tok.endsWith("`") && tok.length >= 2) {
        const code = document.createElement("code");
        code.className = "inline-code";
        code.textContent = tok.slice(1, -1);
        parent.appendChild(code);
      } else {
        const sp = document.createElement("span");
        sp.className = "mention";
        sp.textContent = tok;
        parent.appendChild(sp);
      }
      last = tokenRe.lastIndex;
    }
    if (last < text.length) {
      parent.appendChild(document.createTextNode(text.slice(last)));
    }
  }

  function renderMessageBody(container, text) {
    const raw = String(text || "");
    const parts = raw.split(/```/);
    for (let i = 0; i < parts.length; i++) {
      if (i % 2 === 1) {
        const pre = document.createElement("pre");
        pre.className = "code-block";
        const code = parts[i].replace(/^[a-zA-Z0-9_-]*\n/, "");
        pre.textContent = code.replace(/\n$/, "");
        container.appendChild(pre);
      } else if (parts[i]) {
        appendRichLine(container, parts[i]);
      }
    }
  }

  function tagPillClass(tag) {
    if (tag === "approved") return "pill-active";
    if (tag === "ready-for-review") return "pill-warn";
    if (tag === "changes-requested" || tag === "blocked") return "pill-danger";
    if (tag === "register" || tag === "system") return "pill-purple";
    return "pill-live";
  }

  function matchesFilter(post) {
    if (state.filterTag !== "all" && post.tag !== state.filterTag) return false;
    if (!state.searchQuery) return true;
    const q = state.searchQuery.toLowerCase();
    const hay = [
      post.from || "",
      (post.to || []).join(" "),
      post.tag || "",
      post.message || ""
    ].join(" ").toLowerCase();
    return hay.includes(q);
  }

  function buildPostCard(p) {
    const card = document.createElement("article");
    const safeTag = String(p.tag || "update").replace(/[^a-z0-9-]/g, "");
    card.className = "msg-card tag-" + safeTag;
    card.dataset.postId = String(p.post_id);

    const head = document.createElement("div");
    head.className = "msg-head";
    const who = document.createElement("div");
    who.className = "msg-who";
    const from = document.createElement("span");
    from.className = "msg-from";
    from.textContent = p.from || "@unknown";
    const arrow = document.createElement("span");
    arrow.className = "msg-arrow";
    arrow.textContent = "→";
    const to = document.createElement("span");
    to.className = "msg-to";
    to.textContent = Array.isArray(p.to) ? p.to.join(", ") : "@all";
    const tagPill = document.createElement("span");
    tagPill.className = "pill " + tagPillClass(safeTag);
    tagPill.textContent = safeTag;
    who.append(from, arrow, to, tagPill);

    const meta = document.createElement("div");
    meta.className = "msg-meta";
    meta.textContent = "#" + p.post_id + " · " + String(p.ts || "").replace("T", " ").slice(0, 19);
    head.append(who, meta);

    const body = document.createElement("div");
    body.className = "msg-body";
    renderMessageBody(body, p.message);

    card.append(head, body);
    return card;
  }

  function isNearBottom() {
    const t = el.timeline;
    return (t.scrollHeight - t.scrollTop - t.clientHeight) < 84;
  }

  function syncTimeline(rebuild) {
    const stick = isNearBottom();
    if (rebuild) {
      clearNode(el.timeline);
      let shown = 0;
      for (const id of state.postOrder) {
        const p = state.postsById.get(id);
        if (p && matchesFilter(p)) {
          el.timeline.appendChild(buildPostCard(p));
          shown++;
        }
      }
      if (!shown) {
        const empty = document.createElement("div");
        empty.className = "empty-state";
        const p = document.createElement("p");
        p.textContent = state.postOrder.length ? "当前筛选条件下暂无匹配消息。" : "房间已就绪，发一条消息或 @ 成员唤醒协作。";
        empty.appendChild(p);
        el.timeline.appendChild(empty);
      }
    }
    el.postStats.textContent = state.postOrder.length + " 条消息";
    if (stick || rebuild) {
      el.timeline.scrollTop = el.timeline.scrollHeight;
    }
  }

  function mergePosts(posts) {
    if (!Array.isArray(posts) || !posts.length) return false;
    const stick = isNearBottom();
    let added = 0;
    const hadEmpty = el.timeline.querySelector(".empty-state");
    for (const p of posts) {
      const id = Number(p.post_id || 0);
      if (!id || state.postsById.has(id)) continue;
      state.postsById.set(id, p);
      state.postOrder.push(id);
      if (id > state.lastPostId) state.lastPostId = id;
      added++;
      if (matchesFilter(p)) {
        if (hadEmpty) clearNode(el.timeline);
        el.timeline.appendChild(buildPostCard(p));
      }
    }
    if (added > 0) {
      el.postStats.textContent = state.postOrder.length + " 条消息";
      if (stick) el.timeline.scrollTop = el.timeline.scrollHeight;
    }
    return added > 0;
  }

  function applyDetail(d, resetPosts) {
    state.detail = d;
    el.roomTitle.textContent = d.title || d.swarm_id;
    el.roomStatusPill.hidden = false;
    el.roomStatusPill.className = "pill " + (d.status === "active" ? "pill-active" : "pill-closed");
    el.roomStatusPill.textContent = d.status || "active";
    el.roomSub.textContent = d.swarm_id + " · " + (d.repo_dir || ".");
    el.contractsBody.textContent = (d.contracts_preview && d.contracts_preview.trim()) ? d.contracts_preview : "暂无冻结契约（可通过 swarm_freeze_contracts 写入）";

    const hasRoom = Boolean(d.swarm_id);
    const isActive = d.status === "active";
    el.btnDefineAgent.disabled = !hasRoom || !isActive;
    el.btnNewRound.disabled = !hasRoom;
    el.btnContracts.disabled = !hasRoom;
    el.btnCloseRoom.disabled = !hasRoom || !isActive;
    el.btnSend.disabled = !hasRoom || !isActive;

    renderMembers(d.members || []);
    if (resetPosts) {
      state.postsById.clear();
      state.postOrder = [];
      state.lastPostId = 0;
      for (const p of (d.recent_posts || [])) {
        const id = Number(p.post_id || 0);
        if (id) {
          state.postsById.set(id, p);
          state.postOrder.push(id);
          if (id > state.lastPostId) state.lastPostId = id;
        }
      }
      syncTimeline(true);
    } else {
      mergePosts(d.recent_posts || []);
    }
  }

  async function loadRooms(autoSelect) {
    try {
      const data = await api("/api/swarms");
      state.rooms = data.swarms || [];
      renderRooms();
      if (autoSelect && !state.currentId && state.rooms.length) {
        await selectRoom(state.rooms[0].swarm_id);
      }
    } catch (e) {
      setConn("err", "离线");
      toast("加载房间列表失败: " + e.message, "err");
    }
  }

  async function refreshCurrent(resetPosts) {
    if (!state.currentId) return;
    const d = await api("/api/swarms/" + encodeURIComponent(state.currentId));
    applyDetail(d, Boolean(resetPosts));
  }

  function stopPolling() {
    state.pollGen++;
    if (state.abortCtrl) {
      state.abortCtrl.abort();
      state.abortCtrl = null;
    }
  }

  async function startLongPoll(roomId) {
    stopPolling();
    const gen = state.pollGen;
    let backoff = 1000;
    while (gen === state.pollGen && state.currentId === roomId) {
      const ctrl = new AbortController();
      state.abortCtrl = ctrl;
      try {
        setConn("ok", "LIVE");
        const url = "/api/swarms/" + encodeURIComponent(roomId) +
          "/wait?since_post_id=" + encodeURIComponent(state.lastPostId) + "&timeout_secs=25";
        const res = await api(url, { signal: ctrl.signal });
        if (gen !== state.pollGen) return;
        backoff = 1000;
        const updates = res.posts || res.updates || [];
        if (updates.length) {
          mergePosts(updates);
          await refreshCurrent(false);
          await loadRooms(false);
        }
      } catch (e) {
        if (gen !== state.pollGen || e.name === "AbortError") return;
        setConn("warn", "重连中");
        await new Promise((r) => setTimeout(r, backoff));
        backoff = Math.min(backoff * 2, 10000);
      }
    }
  }

  async function selectRoom(roomId) {
    if (!roomId) return;
    state.currentId = roomId;
    renderRooms();
    try {
      await refreshCurrent(true);
      startLongPoll(roomId);
    } catch (e) {
      toast("打开房间失败: " + e.message, "err");
    }
  }

  async function sendMessage() {
    if (!state.currentId) return;
    const msg = el.msgInput.value.trim();
    if (!msg) return;
    const toList = el.toInput.value.split(/[\s,]+/).map((s) => s.trim()).filter(Boolean);
    el.btnSend.disabled = true;
    try {
      await api("/api/swarms/" + encodeURIComponent(state.currentId) + "/post", {
        method: "POST",
        body: JSON.stringify({
          to: toList.length ? toList : ["@all"],
          tag: el.tagSelect.value,
          message: msg
        })
      });
      el.msgInput.value = "";
      await refreshCurrent(false);
    } catch (e) {
      toast("发送失败: " + e.message, "err");
    } finally {
      el.btnSend.disabled = !(state.detail && state.detail.status === "active");
    }
  }

  function closeMobileSidebar() {
    el.sidebar.classList.remove("open");
    el.backdrop.classList.remove("open");
  }

  el.btnMenu.addEventListener("click", () => {
    el.sidebar.classList.toggle("open");
    el.backdrop.classList.toggle("open");
  });
  el.backdrop.addEventListener("click", closeMobileSidebar);

  el.btnRefresh.addEventListener("click", async () => {
    await loadRooms(false);
    await refreshCurrent(false);
    toast("已同步最新状态", "ok");
  });

  el.btnContracts.addEventListener("click", () => {
    el.contractsDrawer.classList.toggle("open");
  });
  el.btnCloseContracts.addEventListener("click", () => {
    el.contractsDrawer.classList.remove("open");
  });

  el.btnSend.addEventListener("click", sendMessage);
  el.msgInput.addEventListener("keydown", (e) => {
    if ((e.ctrlKey || e.metaKey) && e.key === "Enter") {
      e.preventDefault();
      sendMessage();
    }
  });

  el.tagFilters.addEventListener("click", (e) => {
    const btn = e.target.closest(".f-chip");
    if (!btn) return;
    state.filterTag = btn.dataset.tag || "all";
    for (const c of el.tagFilters.querySelectorAll(".f-chip")) {
      c.classList.toggle("active", c === btn);
    }
    syncTimeline(true);
  });

  el.searchInput.addEventListener("input", () => {
    state.searchQuery = el.searchInput.value.trim();
    syncTimeline(true);
  });

  el.btnNewRoom.addEventListener("click", () => el.dlgNewRoom.showModal());
  el.btnDefineAgent.addEventListener("click", () => el.dlgDefineAgent.showModal());

  document.addEventListener("click", (e) => {
    const closeId = e.target && e.target.dataset && e.target.dataset.close;
    if (closeId) {
      const dlg = $(closeId);
      if (dlg && dlg.open) dlg.close();
    }
  });

  el.formNewRoom.addEventListener("submit", async (e) => {
    e.preventDefault();
    const payload = {
      title: $("nrTitle").value.trim(),
      repo_dir: $("nrRepo").value.trim()
    };
    const customId = $("nrId").value.trim();
    if (customId) payload.swarm_id = customId;
    try {
      const res = await api("/api/swarms/init", { method: "POST", body: JSON.stringify(payload) });
      el.dlgNewRoom.close();
      el.formNewRoom.reset();
      toast("群聊室已创建: " + res.swarm_id, "ok");
      await loadRooms(false);
      await selectRoom(res.swarm_id);
      closeMobileSidebar();
    } catch (err) {
      toast("创建失败: " + err.message, "err");
    }
  });

  el.formDefineAgent.addEventListener("submit", async (e) => {
    e.preventDefault();
    if (!state.currentId) return;
    let handle = $("daHandle").value.trim();
    if (!handle.startsWith("@")) handle = "@" + handle;
    const role = $("daRole").value;
    const agyAgent = $("daAgyAgent").value.trim() || "default";
    const coldStart = $("daColdStart").checked;
    const owned = $("daOwned").value.split(",").map((s) => s.trim()).filter(Boolean);
    const note = $("daAcceptance").value.trim();
    const metaTag = "agy_agent=" + agyAgent + " cold_start=" + (coldStart ? "true" : "false");
    const acceptance = note ? (metaTag + " | " + note) : metaTag;
    try {
      await api("/api/swarms/" + encodeURIComponent(state.currentId) + "/register", {
        method: "POST",
        body: JSON.stringify({
          handle: handle,
          role: role,
          owned_files: owned,
          acceptance: acceptance
        })
      });
      el.dlgDefineAgent.close();
      el.formDefineAgent.reset();
      $("daAgyAgent").value = "default";
      toast("已注册成员 " + handle + "，Bridge 将自动接管唤醒", "ok");
      await refreshCurrent(false);
    } catch (err) {
      toast("注册失败: " + err.message, "err");
    }
  });

  el.btnNewRound.addEventListener("click", async () => {
    if (!state.currentId) return;
    const note = window.prompt("输入新一轮任务说明（可留空）：", "");
    if (note === null) return;
    try {
      await api("/api/swarms/" + encodeURIComponent(state.currentId) + "/new-round", {
        method: "POST",
        body: JSON.stringify({ goal: note.trim() || "New round started" })
      });
      toast("已开启新一轮，历史文件锁已释放", "ok");
      await loadRooms(false);
      await refreshCurrent(false);
    } catch (err) {
      toast("开启新一轮失败: " + err.message, "err");
    }
  });

  el.btnCloseRoom.addEventListener("click", async () => {
    if (!state.currentId) return;
    if (!window.confirm("确认结案关闭当前群聊室？（所有活跃 worker 须先通过 @verifier 审批）")) return;
    try {
      await api("/api/swarms/" + encodeURIComponent(state.currentId) + "/close", {
        method: "POST",
        body: JSON.stringify({ summary: "Closed from Swarm Command Center" })
      });
      toast("群聊室已结案关闭", "ok");
      await loadRooms(false);
      await refreshCurrent(false);
    } catch (err) {
      toast("关房被拒绝: " + err.message, "err");
    }
  });

  loadRooms(true);
})();
</script>
</body>
</html>"##;
