use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};

use axum::body::Bytes;
use axum::extract::{ConnectInfo, Path, State};
use axum::http::{header, HeaderMap, HeaderValue, StatusCode};
use axum::response::{Html, IntoResponse, Response};
use axum::Json;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use chrono::Utc;
use rand::RngCore;
use serde_json::{json, Value};

use crate::{client_ip, extract_bearer, parse_kv_body, security_headers, AppState};

const COOKIE_NAME: &str = "gwm_ui_sid";
const SESSION_TTL_SECS: i64 = 12 * 3600;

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
        map.insert(tok.clone(), now + SESSION_TTL_SECS);
        tok
    }

    pub(crate) fn verify(&self, tok: &str) -> bool {
        if tok.is_empty() {
            return false;
        }
        let now = Utc::now().timestamp();
        let mut map = self.sessions.lock().unwrap_or_else(|e| e.into_inner());
        match map.get(tok).copied() {
            Some(exp) if exp > now => true,
            Some(_) => {
                map.remove(tok);
                false
            }
            None => false,
        }
    }

    pub(crate) fn revoke(&self, tok: &str) {
        if !tok.is_empty() {
            let mut map = self.sessions.lock().unwrap_or_else(|e| e.into_inner());
            map.remove(tok);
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

fn is_authenticated(st: &AppState, headers: &HeaderMap) -> bool {
    if let Some(tok) = extract_bearer(headers) {
        if st.store.verify_bearer(&st.cfg, tok).is_some() {
            return true;
        }
    }
    if let Some(sid) = extract_cookie(headers, COOKIE_NAME) {
        if st.ui_sessions.verify(sid) {
            return true;
        }
    }
    false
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
    addr: Option<ConnectInfo<SocketAddr>>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let ip = client_ip(&headers, addr.map(|ConnectInfo(a)| a));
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
    if !is_authenticated(&st, &headers) {
        return security_headers(
            (StatusCode::UNAUTHORIZED, Json(json!({ "error": "unauthorized" }))).into_response(),
        );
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
    if !is_authenticated(&st, &headers) {
        return security_headers(
            (StatusCode::UNAUTHORIZED, Json(json!({ "error": "unauthorized" }))).into_response(),
        );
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
    if !is_authenticated(&st, &headers) {
        return security_headers(
            (StatusCode::UNAUTHORIZED, Json(json!({ "error": "unauthorized" }))).into_response(),
        );
    }
    // Require explicit X-Requested-With header for cookie-authenticated writes to block cross-site form CSRF.
    if extract_bearer(&headers).is_none()
        && headers
            .get("x-requested-with")
            .and_then(|v| v.to_str().ok())
            != Some("fetch")
    {
        return security_headers(
            (StatusCode::FORBIDDEN, Json(json!({ "error": "missing_csrf_header" }))).into_response(),
        );
    }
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
    let tag = match payload.get("tag").and_then(|v| v.as_str()).unwrap_or("update") {
        "question" => "question",
        _ => "update",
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
        "sender": "@owner",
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

const LOGIN_HTML: &str = r#"<!doctype html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1,viewport-fit=cover">
<title>Swarm 群聊看板 · gemini-web-mcp</title>
<style>
*{box-sizing:border-box}
body{font-family:system-ui,-apple-system,sans-serif;max-width:460px;margin:48px auto;padding:0 16px;background:#f7f5ef;color:#111}
.card{background:#fff;border:2px solid #111;padding:24px;box-shadow:5px 5px 0 #111}
h2{margin-top:0;margin-bottom:10px}
p{margin:0 0 14px;color:#444;font-size:14px;line-height:1.5}
code{background:#f0ece1;padding:2px 5px;font-size:13px}
input,button{width:100%;box-sizing:border-box;padding:11px;margin-top:12px;font-size:16px;border:2px solid #111;background:#fff;color:#111;border-radius:0}
input:focus{outline:none;background:#fffdf7}
button{background:#111;color:#fff;cursor:pointer;font-weight:600}
button:active{transform:translate(1px,1px)}
@media(max-width:480px){body{margin:28px auto}}
</style>
</head>
<body>
<div class="card">
<h2>Swarm 群聊看板</h2>
<p>请输入 <code>OWNER_PASSCODE</code> 以进入 <code>gemini-web-mcp</code> 实时群蜂协作频道。</p>
<form method="POST" action="/ui/login">
<label>主人口令：<input type="password" name="passcode" required autofocus autocomplete="current-password"></label>
<button type="submit">进入群聊</button>
</form>
</div>
</body>
</html>"#;

const LOGIN_ERROR_HTML: &str = r#"<!doctype html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1,viewport-fit=cover">
<title>口令错误 · gemini-web-mcp</title>
<style>
*{box-sizing:border-box}
body{font-family:system-ui,-apple-system,sans-serif;max-width:460px;margin:48px auto;padding:0 16px;background:#f7f5ef;color:#111}
.card{background:#fff;border:2px solid #111;padding:24px;box-shadow:5px 5px 0 #111}
h2{margin-top:0}
code{background:#f0ece1;padding:2px 5px;font-size:13px}
a{display:inline-block;margin-top:12px;padding:10px 16px;background:#111;color:#fff;text-decoration:none;font-weight:600;border:2px solid #111}
</style>
</head>
<body>
<div class="card">
<h2>主人口令错误</h2>
<p>请检查 <code>OWNER_PASSCODE</code> 后重新登录。</p>
<a href="/ui/swarms">返回登录</a>
</div>
</body>
</html>"#;

const SWARM_BOARD_HTML: &str = r##"<!doctype html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1,viewport-fit=cover">
<title>Swarm 群聊看板 · gemini-web-mcp</title>
<style>
:root{
  --paper:#f7f5ef;
  --card:#ffffff;
  --tint:#f0ece1;
  --ink:#111111;
  --muted:#555555;
  --border:2px solid #111111;
  --shadow:4px 4px 0 #111111;
  --shadow-sm:2px 2px 0 #111111;
}
*{box-sizing:border-box}
html,body{margin:0;padding:0;height:100%;background:var(--paper);color:var(--ink);font-family:system-ui,-apple-system,sans-serif;overflow:hidden}
body{display:flex;height:100vh;height:100dvh;width:100%}

/* Sidebar */
aside{width:288px;min-width:250px;background:var(--card);border-right:var(--border);display:flex;flex-direction:column;z-index:40}
.side-head{padding:14px 16px;border-bottom:var(--border);background:var(--paper);display:flex;align-items:center;justify-content:space-between;gap:8px}
.side-head h1{margin:0;font-size:16px;font-weight:800;letter-spacing:-.2px}
.side-actions{display:flex;align-items:center;gap:6px}
.btn{padding:6px 10px;border:var(--border);background:var(--card);color:var(--ink);font-size:12px;font-weight:600;cursor:pointer;box-shadow:var(--shadow-sm);line-height:1.2;white-space:nowrap}
.btn:hover{background:var(--tint)}
.btn:active{transform:translate(1px,1px);box-shadow:1px 1px 0 #111}
.btn-dark{background:var(--ink);color:#fff}
.btn-dark:hover{background:#2b2b2b}
.btn-close-drawer{display:none}
#room-list{flex:1;overflow-y:auto;-webkit-overflow-scrolling:touch;padding:12px;display:flex;flex-direction:column;gap:10px}
.room-item{padding:11px 12px;border:var(--border);background:var(--card);text-align:left;color:var(--ink);cursor:pointer;display:flex;flex-direction:column;gap:5px;box-shadow:var(--shadow-sm);width:100%}
.room-item:hover{background:var(--paper)}
.room-item.active{background:var(--tint);box-shadow:var(--shadow)}
.room-title{font-size:13.5px;font-weight:700;white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
.room-meta{display:flex;align-items:center;gap:6px;font-size:11.5px;color:var(--muted);font-family:ui-monospace,SFMono-Regular,monospace}
.dot{width:8px;height:8px;border:1.5px solid #111;display:inline-block;flex-shrink:0}
.dot.active{background:#10b981}
.dot.closed{background:#cbd5e1}

/* Backdrop for mobile drawer */
#backdrop{display:none;position:fixed;inset:0;background:rgba(17,17,17,.45);z-index:30}
#backdrop.open{display:block}

/* Main Area */
main{flex:1;display:flex;flex-direction:column;min-width:0;height:100%;overflow:hidden}
header{padding:12px 18px;border-bottom:var(--border);background:var(--card);display:flex;align-items:center;justify-content:space-between;gap:10px;flex-shrink:0}
.head-left{display:flex;align-items:center;gap:10px;min-width:0;flex:1}
.btn-menu{display:none;padding:7px 10px;font-size:13px}
.head-title{display:flex;flex-direction:column;gap:2px;min-width:0}
#cur-title{font-size:16px;font-weight:800;margin:0;white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
#cur-sub{font-size:11.5px;color:var(--muted);font-family:ui-monospace,SFMono-Regular,monospace;white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
.head-actions{display:flex;align-items:center;gap:8px;flex-shrink:0}
.pill{font-size:11px;padding:4px 8px;background:var(--tint);border:1.5px solid #111;color:var(--ink);font-weight:600;white-space:nowrap}

/* Members & Contracts Drawer */
.drawer{border-bottom:var(--border);background:var(--tint);padding:12px 18px;display:none;max-height:38vh;overflow-y:auto;-webkit-overflow-scrolling:touch;flex-shrink:0}
.drawer.open{display:block}
.members-grid{display:flex;flex-wrap:wrap;gap:8px;margin-bottom:10px}
.m-card{padding:8px 10px;background:var(--card);border:var(--border);box-shadow:var(--shadow-sm);font-size:12px;max-width:100%}
.m-handle{font-family:ui-monospace,SFMono-Regular,monospace;font-weight:700}
.m-files{color:var(--muted);font-family:ui-monospace,SFMono-Regular,monospace;font-size:11px;margin-top:3px;word-break:break-all}
pre.contracts{margin:0;padding:10px;background:var(--card);border:var(--border);font-size:11.5px;color:var(--ink);white-space:pre-wrap;word-break:break-word;overflow-x:auto;font-family:ui-monospace,SFMono-Regular,monospace}

/* Feed */
#feed{flex:1;overflow-y:auto;-webkit-overflow-scrolling:touch;padding:16px 18px;display:flex;flex-direction:column;gap:14px}
.msg{display:flex;gap:10px;max-width:860px;width:100%}
.avatar{width:34px;height:34px;border:var(--border);box-shadow:var(--shadow-sm);display:grid;place-items:center;font-weight:800;font-size:12px;flex-shrink:0;font-family:ui-monospace,SFMono-Regular,monospace}
.bubble{flex:1;background:var(--card);border:var(--border);box-shadow:var(--shadow);padding:11px 14px;min-width:0}
.msg-head{display:flex;align-items:center;gap:6px;flex-wrap:wrap;margin-bottom:6px;font-size:12px}
.sender{font-family:ui-monospace,SFMono-Regular,monospace;font-weight:800}
.arrow{color:var(--muted);font-family:ui-monospace,SFMono-Regular,monospace;font-size:11.5px;word-break:break-all}
.tag{font-size:11px;padding:1px 6px;border:1.5px solid #111;font-family:ui-monospace,SFMono-Regular,monospace;font-weight:700;background:var(--tint);color:var(--ink)}
.tag.approved{background:#d1fae5;color:#065f46}
.tag.ready-for-review{background:#e0f2fe;color:#075985}
.tag.changes-requested,.tag.blocked{background:#ffe4e6;color:#9f1239}
.tag.init,.tag.contracts,.tag.closed{background:#fef3c7;color:#92400e}
.ts{margin-left:auto;color:var(--muted);font-size:11px;font-family:ui-monospace,SFMono-Regular,monospace;white-space:nowrap}
.body{font-size:14px;line-height:1.6;white-space:pre-wrap;word-break:break-word;color:var(--ink)}

/* Composer */
.composer{padding:12px 18px calc(12px + env(safe-area-inset-bottom));border-top:var(--border);background:var(--card);display:flex;gap:8px;align-items:center;flex-shrink:0}
.composer-meta{display:flex;gap:8px;flex-shrink:0}
.composer-input-row{display:flex;gap:8px;flex:1;min-width:0}
.composer select,.composer input{padding:9px 10px;border:var(--border);background:var(--paper);color:var(--ink);font-size:14px;border-radius:0;min-height:40px}
.composer input{flex:1;min-width:0;background:var(--card)}
.composer input:focus,.composer select:focus{outline:none;background:#fffdf7}
.composer button{padding:9px 18px;border:var(--border);background:var(--ink);color:#fff;font-size:14px;font-weight:700;cursor:pointer;box-shadow:var(--shadow-sm);min-height:40px;white-space:nowrap}
.composer button:active{transform:translate(1px,1px)}
.composer button:disabled{opacity:.5;cursor:not-allowed}
.empty{margin:auto;color:var(--muted);font-size:14px;padding:16px;text-align:center}

/* Mobile Responsive */
@media(max-width:768px){
  aside{position:fixed;inset:0 auto 0 0;width:min(85vw,310px);transform:translateX(-100%);transition:transform .2s ease;box-shadow:none}
  aside.open{transform:translateX(0);box-shadow:6px 0 0 #111}
  .btn-close-drawer{display:inline-block}
  .btn-menu{display:inline-block}
  header{padding:10px 12px;gap:8px}
  #cur-title{font-size:15px}
  .pill{display:none}
  .head-actions{gap:6px}
  .drawer{padding:10px 12px}
  #feed{padding:12px;gap:12px}
  .avatar{width:28px;height:28px;font-size:11px}
  .bubble{padding:10px 12px;box-shadow:3px 3px 0 #111}
  .ts{margin-left:0}
  .composer{flex-direction:column;align-items:stretch;padding:10px 12px calc(10px + env(safe-area-inset-bottom));gap:8px}
  .composer-meta{width:100%}
  .composer-meta select{flex:1;min-width:0;font-size:14px;min-height:40px}
  .composer input{font-size:16px;min-height:44px}
  .composer button{min-height:44px;padding:0 16px}
}
</style>
</head>
<body>
<div id="backdrop"></div>
<aside id="sidebar">
  <div class="side-head">
    <h1>Swarm 群聊</h1>
    <div class="side-actions">
      <button class="btn" id="btn-refresh" type="button">刷新</button>
      <form method="post" action="/ui/logout" style="margin:0"><button class="btn" type="submit">退出</button></form>
      <button class="btn btn-close-drawer" id="btn-close-drawer" type="button" aria-label="关闭列表">✕</button>
    </div>
  </div>
  <div id="room-list"></div>
</aside>
<main>
  <header>
    <div class="head-left">
      <button class="btn btn-menu" id="btn-menu" type="button" aria-label="打开房间列表">☰ 房间</button>
      <div class="head-title">
        <h2 id="cur-title">请选择群聊房间</h2>
        <div id="cur-sub"></div>
      </div>
    </div>
    <div class="head-actions">
      <span class="pill" id="live-pill">每 2 秒同步</span>
      <button class="btn" id="btn-pause" type="button">暂停</button>
      <button class="btn" id="btn-drawer" type="button">契约</button>
    </div>
  </header>
  <section class="drawer" id="drawer">
    <div class="members-grid" id="members-grid"></div>
    <pre class="contracts" id="contracts-box"></pre>
  </section>
  <section id="feed"><div class="empty">暂无选中房间</div></section>
  <form class="composer" id="composer">
    <div class="composer-meta">
      <select id="sel-to" title="发送对象"><option value="@all">@all</option></select>
      <select id="sel-tag" title="标签"><option value="update">update</option><option value="question">question</option></select>
    </div>
    <div class="composer-input-row">
      <input id="inp-msg" type="text" placeholder="以 @owner 身份在群里发言..." autocomplete="off">
      <button id="btn-send" type="submit">发送</button>
    </div>
  </form>
</main>
<script>
let rooms = [];
let curId = "";
let paused = false;
let lastPostId = 0;

function paletteFor(handle) {
  if (handle === "@coordinator") return {bg:"#fef3c7", fg:"#92400e"};
  if (handle === "@verifier") return {bg:"#d1fae5", fg:"#065f46"};
  if (handle === "@owner") return {bg:"#ffe4e6", fg:"#9f1239"};
  if (handle === "@antigravity") return {bg:"#ede9fe", fg:"#5b21b6"};
  return {bg:"#e0f2fe", fg:"#075985"};
}

function fmtTime(iso) {
  try {
    const d = new Date(iso);
    if (!isNaN(d.getTime())) return d.toLocaleTimeString([], {hour:"2-digit",minute:"2-digit",second:"2-digit"});
  } catch (_) {}
  return (iso || "").slice(11, 19);
}

function setSidebarOpen(open) {
  document.getElementById("sidebar").classList.toggle("open", open);
  document.getElementById("backdrop").classList.toggle("open", open);
}

function renderRooms() {
  const box = document.getElementById("room-list");
  box.textContent = "";
  if (!rooms.length) {
    const d = document.createElement("div");
    d.className = "empty";
    d.textContent = "还没有群蜂房间";
    box.appendChild(d);
    return;
  }
  for (const r of rooms) {
    const btn = document.createElement("button");
    btn.type = "button";
    btn.className = "room-item" + (r.swarm_id === curId ? " active" : "");
    btn.onclick = () => selectRoom(r.swarm_id);

    const t = document.createElement("div");
    t.className = "room-title";
    t.textContent = r.title || r.swarm_id;

    const m = document.createElement("div");
    m.className = "room-meta";
    const dot = document.createElement("span");
    dot.className = "dot " + (r.status === "active" ? "active" : "closed");
    const txt = document.createElement("span");
    txt.textContent = (r.repo_dir || ".") + " · " + r.status;
    m.append(dot, txt);

    btn.append(t, m);
    box.appendChild(btn);
  }
}

function renderDetail(data) {
  document.getElementById("cur-title").textContent = data.title || data.swarm_id;
  document.getElementById("cur-sub").textContent = (data.repo_dir || ".") + " · " + data.status + " · " + (data.recent_posts || []).length + " 条消息";

  const mg = document.getElementById("members-grid");
  mg.textContent = "";
  const sel = document.getElementById("sel-to");
  const prevTo = sel.value || "@all";
  sel.textContent = "";
  const optAll = document.createElement("option");
  optAll.value = "@all";
  optAll.textContent = "@all";
  sel.appendChild(optAll);

  for (const m of (data.members || [])) {
    const pal = paletteFor(m.handle);
    const card = document.createElement("div");
    card.className = "m-card";
    const h = document.createElement("div");
    h.className = "m-handle";
    h.style.color = pal.fg;
    h.textContent = m.handle + " (" + m.role + " · " + m.state + ")";
    const f = document.createElement("div");
    f.className = "m-files";
    f.textContent = (m.owned_files && m.owned_files.length) ? m.owned_files.join(", ") : "-";
    card.append(h, f);
    mg.appendChild(card);

    const opt = document.createElement("option");
    opt.value = m.handle;
    opt.textContent = m.handle;
    sel.appendChild(opt);
  }
  sel.value = Array.from(sel.options).some(o => o.value === prevTo) ? prevTo : "@all";

  document.getElementById("contracts-box").textContent = data.contracts_preview || "(尚未冻结契约)";

  const feed = document.getElementById("feed");
  const posts = data.recent_posts || [];
  const newestId = posts.length ? posts[posts.length - 1].post_id : 0;
  const shouldScroll = newestId !== lastPostId;
  lastPostId = newestId;

  feed.textContent = "";
  if (!posts.length) {
    const e = document.createElement("div");
    e.className = "empty";
    e.textContent = "房间里还没有消息";
    feed.appendChild(e);
  } else {
    for (const p of posts) {
      const pal = paletteFor(p.from);
      const row = document.createElement("div");
      row.className = "msg";

      const av = document.createElement("div");
      av.className = "avatar";
      av.style.background = pal.bg;
      av.style.color = pal.fg;
      av.textContent = (p.from || "?").replace(/^@/, "").slice(0, 2).toUpperCase();

      const bub = document.createElement("div");
      bub.className = "bubble";

      const head = document.createElement("div");
      head.className = "msg-head";
      const snd = document.createElement("span");
      snd.className = "sender";
      snd.style.color = pal.fg;
      snd.textContent = p.from;
      const arr = document.createElement("span");
      arr.className = "arrow";
      arr.textContent = "→ " + ((p.to || []).join(", ") || "@all");
      const tag = document.createElement("span");
      tag.className = "tag " + (p.tag || "");
      tag.textContent = p.tag || "update";
      const ts = document.createElement("span");
      ts.className = "ts";
      ts.textContent = "#" + p.post_id + " · " + fmtTime(p.ts);
      head.append(snd, arr, tag, ts);

      const body = document.createElement("div");
      body.className = "body";
      body.textContent = p.message || "";

      bub.append(head, body);
      row.append(av, bub);
      feed.appendChild(row);
    }
  }
  if (shouldScroll) feed.scrollTop = feed.scrollHeight;
}

async function fetchRooms() {
  const res = await fetch("/api/swarms");
  if (res.status === 401) { window.location.reload(); return; }
  const data = await res.json();
  rooms = data.swarms || [];
  if (!curId && rooms.length) curId = rooms[0].swarm_id;
  renderRooms();
}

async function fetchDetail() {
  if (!curId) return;
  const res = await fetch("/api/swarms/" + encodeURIComponent(curId));
  if (res.status === 401) { window.location.reload(); return; }
  if (!res.ok) return;
  renderDetail(await res.json());
}

async function selectRoom(id) {
  curId = id;
  lastPostId = 0;
  setSidebarOpen(false);
  renderRooms();
  await fetchDetail();
}

async function tick() {
  await fetchRooms();
  await fetchDetail();
}

document.getElementById("btn-menu").onclick = () => setSidebarOpen(true);
document.getElementById("btn-close-drawer").onclick = () => setSidebarOpen(false);
document.getElementById("backdrop").onclick = () => setSidebarOpen(false);
document.getElementById("btn-refresh").onclick = () => tick();
document.getElementById("btn-drawer").onclick = () => document.getElementById("drawer").classList.toggle("open");
document.getElementById("btn-pause").onclick = (e) => {
  paused = !paused;
  e.target.textContent = paused ? "恢复" : "暂停";
  document.getElementById("live-pill").textContent = paused ? "已暂停" : "每 2 秒同步";
};

document.getElementById("composer").onsubmit = async (e) => {
  e.preventDefault();
  if (!curId) return;
  const inp = document.getElementById("inp-msg");
  const msg = inp.value.trim();
  if (!msg) return;
  const btn = document.getElementById("btn-send");
  btn.disabled = true;
  try {
    const res = await fetch("/api/swarms/" + encodeURIComponent(curId) + "/post", {
      method: "POST",
      headers: {"Content-Type": "application/json", "X-Requested-With": "fetch"},
      body: JSON.stringify({
        to: [document.getElementById("sel-to").value || "@all"],
        tag: document.getElementById("sel-tag").value || "update",
        message: msg
      })
    });
    if (res.ok) {
      inp.value = "";
      await fetchDetail();
    }
  } finally {
    btn.disabled = false;
  }
};

tick();
setInterval(() => { if (!paused) tick(); }, 2000);
</script>
</body>
</html>"##;
