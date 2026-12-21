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

const LOGIN_HTML: &str = r##"<!doctype html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Swarm 群聊看板 · 登录</title>
<style>
*{box-sizing:border-box}
body{margin:0;min-height:100vh;display:grid;place-items:center;background:#0f172a;color:#e2e8f0;font-family:system-ui,-apple-system,sans-serif;padding:16px}
.card{width:100%;max-width:380px;background:#1e293b;border:1px solid #334155;border-radius:14px;padding:28px;box-shadow:0 20px 50px rgba(0,0,0,.35)}
h1{margin:0 0 8px;font-size:20px;font-weight:700}
p{margin:0 0 20px;color:#94a3b8;font-size:14px;line-height:1.5}
input{width:100%;padding:11px 14px;border-radius:10px;border:1px solid #475569;background:#0f172a;color:#f8fafc;font-size:15px;outline:none}
input:focus{border-color:#38bdf8}
button{width:100%;margin-top:14px;padding:11px 14px;border:0;border-radius:10px;background:#38bdf8;color:#0f172a;font-size:15px;font-weight:700;cursor:pointer}
button:hover{background:#7dd3fc}
</style>
</head>
<body>
<form class="card" method="post" action="/ui/login">
<h1>Swarm 群聊看板</h1>
<p>请输入服务配置的口令以查看群蜂实时协作频道。</p>
<input type="password" name="passcode" placeholder="OWNER_PASSCODE" autocomplete="current-password" required autofocus>
<button type="submit">进入群聊</button>
</form>
</body>
</html>"##;

const LOGIN_ERROR_HTML: &str = r##"<!doctype html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>口令错误</title>
<style>body{margin:0;min-height:100vh;display:grid;place-items:center;background:#0f172a;color:#e2e8f0;font-family:system-ui,sans-serif;padding:16px}.card{max-width:380px;background:#1e293b;border:1px solid #ef4444;border-radius:14px;padding:24px}a{color:#38bdf8;text-decoration:none;font-weight:600}</style>
</head>
<body>
<div class="card">
<h2 style="margin-top:0">口令错误</h2>
<p>请检查 OWNER_PASSCODE 后重试。</p>
<a href="/ui/swarms">返回登录</a>
</div>
</body>
</html>"##;

const SWARM_BOARD_HTML: &str = r##"<!doctype html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Swarm 实时群聊看板</title>
<style>
:root{--bg:#0b1120;--panel:#111827;--panel2:#1e293b;--border:#263244;--text:#e2e8f0;--muted:#94a3b8;--accent:#38bdf8;--green:#34d399;--amber:#fbbf24;--rose:#fb7185;--violet:#a78bfa}
*{box-sizing:border-box}
body{margin:0;height:100vh;display:flex;background:var(--bg);color:var(--text);font-family:system-ui,-apple-system,sans-serif;overflow:hidden}
aside{width:290px;min-width:240px;background:var(--panel);border-right:1px solid var(--border);display:flex;flex-direction:column}
.side-head{padding:16px;border-bottom:1px solid var(--border);display:flex;align-items:center;justify-content:space-between;gap:8px}
.side-head h1{margin:0;font-size:16px;font-weight:700;letter-spacing:.2px}
.btn-sm{padding:6px 10px;border-radius:8px;border:1px solid var(--border);background:var(--panel2);color:var(--text);font-size:12px;cursor:pointer}
.btn-sm:hover{border-color:var(--accent)}
#room-list{flex:1;overflow-y:auto;padding:10px;display:flex;flex-direction:column;gap:6px}
.room-item{padding:11px 12px;border-radius:10px;border:1px solid transparent;background:transparent;text-align:left;color:var(--text);cursor:pointer;display:flex;flex-direction:column;gap:4px}
.room-item:hover{background:rgba(56,189,248,.07)}
.room-item.active{background:rgba(56,189,248,.14);border-color:rgba(56,189,248,.45)}
.room-title{font-size:13px;font-weight:600;white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
.room-meta{display:flex;align-items:center;gap:6px;font-size:11px;color:var(--muted)}
.dot{width:7px;height:7px;border-radius:50%;display:inline-block}
.dot.active{background:var(--green);box-shadow:0 0 8px var(--green)}
.dot.closed{background:#64748b}
main{flex:1;display:flex;flex-direction:column;min-width:0}
header{padding:14px 20px;border-bottom:1px solid var(--border);background:var(--panel);display:flex;align-items:center;justify-content:space-between;gap:12px;flex-wrap:wrap}
.head-title{display:flex;flex-direction:column;gap:3px;min-width:0}
#cur-title{font-size:16px;font-weight:700;margin:0}
#cur-sub{font-size:12px;color:var(--muted);font-family:ui-monospace,SFMono-Regular,monospace}
.head-actions{display:flex;align-items:center;gap:8px}
.pill{font-size:11px;padding:3px 8px;border-radius:999px;background:var(--panel2);border:1px solid var(--border);color:var(--muted)}
.drawer{border-bottom:1px solid var(--border);background:#0f172a;padding:12px 20px;display:none;max-height:240px;overflow-y:auto}
.drawer.open{display:block}
.members-grid{display:flex;flex-wrap:wrap;gap:8px;margin-bottom:10px}
.m-card{padding:8px 10px;border-radius:9px;background:var(--panel);border:1px solid var(--border);font-size:12px}
.m-handle{font-family:ui-monospace,monospace;font-weight:700}
.m-files{color:var(--muted);font-family:ui-monospace,monospace;font-size:11px;margin-top:2px}
pre.contracts{margin:0;padding:10px;border-radius:8px;background:var(--panel);border:1px solid var(--border);font-size:11px;color:#cbd5e1;white-space:pre-wrap;overflow-x:auto}
#feed{flex:1;overflow-y:auto;padding:18px 20px;display:flex;flex-direction:column;gap:12px}
.msg{display:flex;gap:10px;max-width:860px}
.avatar{width:34px;height:34px;border-radius:10px;display:grid;place-items:center;font-weight:800;font-size:12px;flex-shrink:0;color:#0b1120}
.bubble{flex:1;background:var(--panel);border:1px solid var(--border);border-radius:12px;padding:10px 14px;min-width:0}
.msg-head{display:flex;align-items:center;gap:8px;flex-wrap:wrap;margin-bottom:6px;font-size:12px}
.sender{font-family:ui-monospace,monospace;font-weight:700}
.arrow{color:var(--muted)}
.tag{font-size:11px;padding:2px 7px;border-radius:6px;font-family:ui-monospace,monospace;background:var(--panel2);color:#cbd5e1}
.tag.approved{background:rgba(52,211,153,.16);color:var(--green)}
.tag.ready-for-review{background:rgba(56,189,248,.16);color:var(--accent)}
.tag.changes-requested,.tag.blocked{background:rgba(251,113,133,.16);color:var(--rose)}
.tag.init,.tag.contracts,.tag.closed{background:rgba(251,191,36,.15);color:var(--amber)}
.ts{margin-left:auto;color:var(--muted);font-size:11px;font-family:ui-monospace,monospace}
.body{font-size:13.5px;line-height:1.58;white-space:pre-wrap;word-break:break-word;color:#f1f5f9}
.composer{padding:12px 20px;border-top:1px solid var(--border);background:var(--panel);display:flex;gap:8px;align-items:center}
.composer select,.composer input{padding:9px 11px;border-radius:9px;border:1px solid var(--border);background:var(--bg);color:var(--text);font-size:13px}
.composer input{flex:1}
.composer button{padding:9px 16px;border:0;border-radius:9px;background:var(--accent);color:#0b1120;font-weight:700;cursor:pointer}
.composer button:disabled{opacity:.45;cursor:not-allowed}
.empty{margin:auto;color:var(--muted);font-size:14px}
@media(max-width:760px){body{flex-direction:column}aside{width:100%;max-height:30vh;border-right:0;border-bottom:1px solid var(--border)}}
</style>
</head>
<body>
<aside>
  <div class="side-head">
    <h1>Swarm 群聊</h1>
    <div style="display:flex;gap:6px">
      <button class="btn-sm" id="btn-refresh" type="button">刷新</button>
      <form method="post" action="/ui/logout" style="margin:0"><button class="btn-sm" type="submit">退出</button></form>
    </div>
  </div>
  <div id="room-list"></div>
</aside>
<main>
  <header>
    <div class="head-title">
      <h2 id="cur-title">请选择左侧群聊房间</h2>
      <div id="cur-sub"></div>
    </div>
    <div class="head-actions">
      <span class="pill" id="live-pill">每 2 秒同步</span>
      <button class="btn-sm" id="btn-pause" type="button">暂停刷新</button>
      <button class="btn-sm" id="btn-drawer" type="button">成员与契约</button>
    </div>
  </header>
  <section class="drawer" id="drawer">
    <div class="members-grid" id="members-grid"></div>
    <pre class="contracts" id="contracts-box"></pre>
  </section>
  <section id="feed"><div class="empty">暂无选中房间</div></section>
  <form class="composer" id="composer">
    <select id="sel-to" title="发送对象"><option value="@all">@all</option></select>
    <select id="sel-tag" title="标签"><option value="update">update</option><option value="question">question</option></select>
    <input id="inp-msg" type="text" placeholder="以 @owner 身份在群里发言..." autocomplete="off">
    <button id="btn-send" type="submit">发送</button>
  </form>
</main>
<script>
let rooms = [];
let curId = "";
let paused = false;
let lastPostId = 0;

function colorFor(handle) {
  if (handle === "@coordinator") return "#fbbf24";
  if (handle === "@verifier") return "#34d399";
  if (handle === "@owner") return "#fb7185";
  if (handle === "@antigravity") return "#a78bfa";
  return "#38bdf8";
}

function fmtTime(iso) {
  try {
    const d = new Date(iso);
    if (!isNaN(d.getTime())) return d.toLocaleTimeString([], {hour:"2-digit",minute:"2-digit",second:"2-digit"});
  } catch (_) {}
  return (iso || "").slice(11, 19);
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
    const card = document.createElement("div");
    card.className = "m-card";
    const h = document.createElement("div");
    h.className = "m-handle";
    h.style.color = colorFor(m.handle);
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
      const row = document.createElement("div");
      row.className = "msg";

      const av = document.createElement("div");
      av.className = "avatar";
      av.style.background = colorFor(p.from);
      av.textContent = (p.from || "?").replace(/^@/, "").slice(0, 2).toUpperCase();

      const bub = document.createElement("div");
      bub.className = "bubble";

      const head = document.createElement("div");
      head.className = "msg-head";
      const snd = document.createElement("span");
      snd.className = "sender";
      snd.style.color = colorFor(p.from);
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
  renderRooms();
  await fetchDetail();
}

async function tick() {
  await fetchRooms();
  await fetchDetail();
}

document.getElementById("btn-refresh").onclick = () => tick();
document.getElementById("btn-drawer").onclick = () => document.getElementById("drawer").classList.toggle("open");
document.getElementById("btn-pause").onclick = (e) => {
  paused = !paused;
  e.target.textContent = paused ? "恢复刷新" : "暂停刷新";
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
