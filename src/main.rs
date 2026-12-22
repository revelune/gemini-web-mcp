mod config;
mod engine;
mod mcp;
mod oauth;
mod patch;
mod security;
mod swarm;
mod swarm_ui;

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Instant;

use axum::body::Bytes;
use axum::extract::{ConnectInfo, Query, State};
use axum::http::{header, HeaderMap, HeaderValue, StatusCode};
use axum::response::{Html, IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use base64::engine::general_purpose::STANDARD as B64_STD;
use base64::Engine;
use serde_json::{json, Value};
use tower_http::limit::RequestBodyLimitLayer;
use url::form_urlencoded;
use uuid::Uuid;

use crate::config::Config;
use crate::oauth::{CsrfPayload, OAuthStore};
use crate::security::{html_escape, AuditLog, LoginGuard, RateLimiter};
use crate::swarm::SwarmStore;
use crate::swarm_ui::UiSessionStore;

pub(crate) struct AppState {
    pub(crate) cfg: Arc<Config>,
    pub(crate) store: Arc<OAuthStore>,
    pub(crate) swarm: Arc<SwarmStore>,
    pub(crate) ui_sessions: UiSessionStore,
    pub(crate) limiter: RateLimiter,
    pub(crate) login_guard: LoginGuard,
    pub(crate) audit: AuditLog,
}

pub(crate) fn security_headers(mut resp: Response) -> Response {
    let h = resp.headers_mut();
    h.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    h.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    h.insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    h.insert(header::REFERRER_POLICY, HeaderValue::from_static("no-referrer"));
    resp
}

pub(crate) fn client_ip(cfg: &Config, headers: &HeaderMap, addr: Option<SocketAddr>) -> String {
    let from_loopback = addr.map(|a| a.ip().is_loopback()).unwrap_or(false);
    if cfg.trust_proxy_headers && from_loopback {
        if let Some(cf) = headers
            .get("cf-connecting-ip")
            .and_then(|v| v.to_str().ok())
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            if let Ok(parsed) = cf.parse::<std::net::IpAddr>() {
                return parsed.to_string();
            }
        }
    }
    addr.map(|a| a.ip().to_string())
        .unwrap_or_else(|| "unknown".to_string())
}

pub(crate) fn extract_bearer(headers: &HeaderMap) -> Option<&str> {
    let raw = headers.get(header::AUTHORIZATION)?.to_str().ok()?;
    let rest = raw.strip_prefix("Bearer ").or_else(|| raw.strip_prefix("bearer "))?;
    Some(rest.trim())
}

fn parse_basic_auth(headers: &HeaderMap) -> (Option<String>, Option<String>) {
    let Some(raw) = headers.get(header::AUTHORIZATION).and_then(|v| v.to_str().ok()) else {
        return (None, None);
    };
    let Some(b64) = raw.strip_prefix("Basic ").or_else(|| raw.strip_prefix("basic ")) else {
        return (None, None);
    };
    let Ok(bytes) = B64_STD.decode(b64.trim()) else {
        return (None, None);
    };
    let Ok(decoded) = String::from_utf8(bytes) else {
        return (None, None);
    };
    if let Some((u, p)) = decoded.split_once(':') {
        let dec_u = form_urlencoded::parse(format!("k={u}").as_bytes())
            .next()
            .map(|(_, v)| v.to_string());
        let dec_p = form_urlencoded::parse(format!("k={p}").as_bytes())
            .next()
            .map(|(_, v)| v.to_string());
        (dec_u, dec_p)
    } else {
        (None, None)
    }
}

pub(crate) fn parse_kv_body(headers: &HeaderMap, body: &Bytes) -> HashMap<String, String> {
    let ctype = headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    if ctype.contains("application/json") {
        if let Ok(Value::Object(map)) = serde_json::from_slice::<Value>(body) {
            return map
                .into_iter()
                .filter_map(|(k, v)| v.as_str().map(|s| (k, s.to_string())))
                .collect();
        }
    }
    form_urlencoded::parse(body)
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .collect()
}

async fn healthz() -> Response {
    security_headers((StatusCode::OK, Json(json!({ "ok": true, "service": "gemini-web-mcp" }))).into_response())
}

async fn protected_resource_metadata(State(st): State<Arc<AppState>>) -> Response {
    security_headers(
        (
            StatusCode::OK,
            Json(json!({
                "resource": st.cfg.resource_url(),
                "authorization_servers": [st.cfg.public_base_url],
                "bearer_methods_supported": ["header"],
                "scopes_supported": st.cfg.allowed_scopes,
            })),
        )
            .into_response(),
    )
}

async fn auth_server_metadata(State(st): State<Arc<AppState>>) -> Response {
    let base = &st.cfg.public_base_url;
    security_headers(
        (
            StatusCode::OK,
            Json(json!({
                "issuer": base,
                "authorization_endpoint": format!("{base}/authorize"),
                "token_endpoint": format!("{base}/token"),
                "registration_endpoint": format!("{base}/register"),
                "revocation_endpoint": format!("{base}/revoke"),
                "response_types_supported": ["code"],
                "grant_types_supported": ["authorization_code", "refresh_token"],
                "code_challenge_methods_supported": ["S256"],
                "token_endpoint_auth_methods_supported": ["none", "client_secret_post", "client_secret_basic"],
                "scopes_supported": st.cfg.allowed_scopes,
            })),
        )
            .into_response(),
    )
}

async fn register_client(
    State(st): State<Arc<AppState>>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> Response {
    let ip = client_ip(&st.cfg, &headers, Some(addr));
    if !st.limiter.allow(&format!("reg:{ip}")) {
        return security_headers((StatusCode::TOO_MANY_REQUESTS, Json(json!({ "error": "rate_limit_exceeded" }))).into_response());
    }
    match st.store.register_client(&st.cfg, &body) {
        Ok(reg) => {
            st.audit.write(json!({ "event": "oauth_client_registered", "ip": ip, "client_id": reg["client_id"] }));
            security_headers((StatusCode::CREATED, Json(reg)).into_response())
        }
        Err(e) => security_headers(
            (
                StatusCode::BAD_REQUEST,
                Json(json!({ "error": "invalid_client_metadata", "error_description": e.to_string() })),
            )
                .into_response(),
        ),
    }
}

async fn authorize_get(
    State(st): State<Arc<AppState>>,
    Query(qs): Query<HashMap<String, String>>,
) -> Response {
    let client_id = qs.get("client_id").map(String::as_str).unwrap_or("");
    let redirect_uri = qs.get("redirect_uri").map(String::as_str).unwrap_or("");
    let code_challenge = qs.get("code_challenge").map(String::as_str).unwrap_or("");
    let method = qs.get("code_challenge_method").map(String::as_str).unwrap_or("");
    let response_type = qs.get("response_type").map(String::as_str).unwrap_or("");
    let state = qs.get("state").cloned().unwrap_or_default();
    let scope = st.store.sanitize_scope(&st.cfg, qs.get("scope").map(String::as_str).unwrap_or(""));

    let Ok(Some(client)) = st.store.get_client(client_id) else {
        return security_headers((StatusCode::BAD_REQUEST, Json(json!({ "error": "invalid_client" }))).into_response());
    };
    if !client.redirect_uris.iter().any(|u| u == redirect_uri)
        || response_type != "code"
        || method != "S256"
        || code_challenge.is_empty()
    {
        return security_headers((StatusCode::BAD_REQUEST, Json(json!({ "error": "invalid_request" }))).into_response());
    }

    let payload = CsrfPayload {
        client_id: client.client_id,
        redirect_uri: redirect_uri.to_string(),
        code_challenge: code_challenge.to_string(),
        scope: scope.clone(),
        state,
    };
    let Ok(csrf) = st.store.create_csrf(&payload) else {
        return security_headers((StatusCode::INTERNAL_SERVER_ERROR, Json(json!({ "error": "server_error" }))).into_response());
    };

    let csp = "default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; form-action 'self'";

    let page = format!(
        r#"<!doctype html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Authorize gemini-web-mcp</title>
<style>
body{{font-family:system-ui,-apple-system,sans-serif;max-width:460px;margin:48px auto;padding:0 16px;background:#f7f5ef;color:#111}}
.card{{background:#fff;border:2px solid #111;padding:24px;box-shadow:5px 5px 0 #111}}
h2{{margin-top:0}}
code{{background:#f0ece1;padding:2px 5px;word-break:break-all;font-size:13px}}
input,button{{width:100%;box-sizing:border-box;padding:11px;margin-top:12px;font-size:15px;border:2px solid #111}}
button{{background:#111;color:#fff;cursor:pointer;font-weight:600}}
button:disabled{{opacity:.6;cursor:wait}}
</style>
</head>
<body>
<div class="card">
<h2>授权接入 gemini-web-mcp</h2>
<p>客户端：<strong>{}</strong></p>
<p>回调地址：<code>{}</code></p>
<p>权限范围：<code>{}</code></p>
<form method="POST" action="/authorize" onsubmit="var b=this.querySelector('button');if(b){{b.disabled=true;b.textContent='正在跳转回客户端...';}}">
<input type="hidden" name="csrf" value="{}">
<label>主人口令：<input type="password" name="passcode" required autofocus autocomplete="current-password"></label>
<button type="submit">确认授权</button>
</form>
</div>
</body>
</html>"#,
        html_escape(&client.client_name),
        html_escape(redirect_uri),
        html_escape(&scope),
        html_escape(&csrf),
    );
    let mut resp = Html(page).into_response();
    if let Ok(hv) = HeaderValue::from_str(&csp) {
        resp.headers_mut().insert(header::CONTENT_SECURITY_POLICY, hv);
    }
    security_headers(resp)
}

async fn authorize_post(
    State(st): State<Arc<AppState>>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let ip = client_ip(&st.cfg, &headers, Some(addr));
    if st.login_guard.is_locked(&ip) {
        return security_headers((StatusCode::TOO_MANY_REQUESTS, Json(json!({ "error": "temporarily_locked" }))).into_response());
    }
    let form = parse_kv_body(&headers, &body);
    let csrf = form.get("csrf").map(String::as_str).unwrap_or("");
    let passcode = form.get("passcode").map(String::as_str).unwrap_or("");
    let Ok(Some(payload)) = st.store.consume_csrf(csrf) else {
        let mut resp = (
            StatusCode::BAD_REQUEST,
            Html(
                r#"<!doctype html><html lang="zh-CN"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>授权会话已失效</title><style>body{font-family:system-ui,sans-serif;max-width:460px;margin:48px auto;padding:0 16px;background:#f7f5ef;color:#111}.card{background:#fff;border:2px solid #111;padding:24px;box-shadow:5px 5px 0 #111}</style></head><body><div class="card"><h2>授权页面已提交或已过期</h2><p>请关闭此页，回到 Gemini 重新点击连接并输入口令（避免双击或刷新提交页）。</p></div></body></html>"#,
            ),
        )
            .into_response();
        resp.headers_mut().insert(
            header::CONTENT_SECURITY_POLICY,
            HeaderValue::from_static("default-src 'none'; style-src 'unsafe-inline'"),
        );
        return security_headers(resp);
    };
    if !st.store.verify_passcode(passcode) {
        st.login_guard.record_failure(&ip);
        st.audit.write(json!({ "event": "oauth_login_failed", "ip": ip }));
        return security_headers((StatusCode::FORBIDDEN, "Invalid passcode").into_response());
    }
    st.login_guard.reset(&ip);
    let Ok(code) = st.store.issue_code(
        &payload.client_id,
        &payload.redirect_uri,
        &payload.code_challenge,
        &payload.scope,
    ) else {
        return security_headers((StatusCode::INTERNAL_SERVER_ERROR, Json(json!({ "error": "server_error" }))).into_response());
    };
    let mut serializer = form_urlencoded::Serializer::new(String::new());
    serializer.append_pair("code", &code);
    if !payload.state.is_empty() {
        serializer.append_pair("state", &payload.state);
    }
    let sep = if payload.redirect_uri.contains('?') { '&' } else { '?' };
    let location = format!("{}{sep}{}", payload.redirect_uri, serializer.finish());
    let loc_html = html_escape(&location);
    let loc_js = serde_json::to_string(&location)
        .unwrap_or_else(|_| "\"\"".to_string())
        .replace("</", "<\\/");
    st.audit.write(json!({ "event": "oauth_code_issued", "ip": ip, "client_id": payload.client_id }));
    // Return a 200 HTML redirect bridge instead of a 302/303 to avoid Chromium CSP3
    // `form-action` blocking multi-hop cross-origin OAuth redirects and to replace
    // the POST entry in browser history so Back/Reload cannot trigger `invalid_csrf`.
    let bridge = format!(
        r#"<!doctype html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta http-equiv="refresh" content="0;url={loc_html}">
<title>授权成功，正在返回...</title>
<style>
body{{font-family:system-ui,-apple-system,sans-serif;max-width:460px;margin:48px auto;padding:0 16px;background:#f7f5ef;color:#111}}
.card{{background:#fff;border:2px solid #111;padding:24px;box-shadow:5px 5px 0 #111}}
a{{display:inline-block;margin-top:12px;padding:10px 16px;background:#111;color:#fff;text-decoration:none;font-weight:600}}
</style>
</head>
<body>
<div class="card">
<h2>授权成功</h2>
<p>正在自动返回客户端完成绑定…</p>
<a href="{loc_html}">如果未自动跳转，请点击这里返回</a>
</div>
<script>window.location.replace({loc_js});</script>
</body>
</html>"#
    );
    let mut resp = Html(bridge).into_response();
    resp.headers_mut().insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static("default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'"),
    );
    security_headers(resp)
}

async fn token_endpoint(
    State(st): State<Arc<AppState>>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let ip = client_ip(&st.cfg, &headers, Some(addr));
    if !st.limiter.allow(&format!("tok:{ip}")) {
        return security_headers((StatusCode::TOO_MANY_REQUESTS, Json(json!({ "error": "rate_limit_exceeded" }))).into_response());
    }
    let data = parse_kv_body(&headers, &body);
    let (bu, bp) = parse_basic_auth(&headers);
    let client_id = data
        .get("client_id")
        .map(String::as_str)
        .filter(|s| !s.is_empty())
        .or(bu.as_deref())
        .unwrap_or("");
    let client_secret = data
        .get("client_secret")
        .map(String::as_str)
        .filter(|s| !s.is_empty())
        .or(bp.as_deref());
    let grant = data.get("grant_type").map(String::as_str).unwrap_or("");

    let result = match grant {
        "authorization_code" => st.store.exchange_code(
            &st.cfg,
            data.get("code").map(String::as_str).unwrap_or(""),
            client_id,
            data.get("redirect_uri").map(String::as_str).unwrap_or(""),
            data.get("code_verifier").map(String::as_str).unwrap_or(""),
            client_secret,
        ),
        "refresh_token" => st.store.refresh_token(
            &st.cfg,
            data.get("refresh_token").map(String::as_str).unwrap_or(""),
            if client_id.is_empty() { None } else { Some(client_id) },
            client_secret,
        ),
        _ => return security_headers((StatusCode::BAD_REQUEST, Json(json!({ "error": "unsupported_grant_type" }))).into_response()),
    };

    match result {
        Ok(tok) => {
            st.audit.write(json!({ "event": "oauth_token_issued", "ip": ip, "grant": grant }));
            security_headers((StatusCode::OK, Json(tok)).into_response())
        }
        Err(e) => security_headers((StatusCode::BAD_REQUEST, Json(json!({ "error": e.to_string() }))).into_response()),
    }
}

async fn revoke_endpoint(
    State(st): State<Arc<AppState>>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let data = parse_kv_body(&headers, &body);
    if let Some(tok) = data.get("token") {
        st.store.revoke(tok);
    }
    security_headers((StatusCode::OK, Json(json!({ "ok": true }))).into_response())
}

async fn mcp_options() -> Response {
    let mut resp = (StatusCode::NO_CONTENT, "").into_response();
    let h = resp.headers_mut();
    h.insert(
        header::ACCESS_CONTROL_ALLOW_METHODS,
        HeaderValue::from_static("GET, POST, DELETE, OPTIONS"),
    );
    h.insert(
        header::ACCESS_CONTROL_ALLOW_HEADERS,
        HeaderValue::from_static("Authorization, Content-Type, Accept, Mcp-Session-Id, MCP-Protocol-Version"),
    );
    security_headers(resp)
}

async fn mcp_get() -> Response {
    let mut resp = (StatusCode::METHOD_NOT_ALLOWED, "Method Not Allowed").into_response();
    resp.headers_mut()
        .insert(header::ALLOW, HeaderValue::from_static("POST, DELETE, OPTIONS"));
    security_headers(resp)
}

async fn mcp_delete() -> Response {
    security_headers((StatusCode::NO_CONTENT, "").into_response())
}

async fn mcp_post(
    State(st): State<Arc<AppState>>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let ip = client_ip(&st.cfg, &headers, Some(addr));
    if !st.limiter.allow(&format!("ip:{ip}")) {
        return security_headers((StatusCode::TOO_MANY_REQUESTS, Json(json!({ "error": "rate_limit_exceeded" }))).into_response());
    }
    let Some((subject, scope)) = extract_bearer(&headers).and_then(|tok| st.store.verify_bearer(&st.cfg, tok)) else {
        let mut resp = (StatusCode::UNAUTHORIZED, Json(json!({ "error": "unauthorized" }))).into_response();
        let www = format!(
            "Bearer realm=\"gemini-web-mcp\", resource_metadata=\"{}\"",
            st.cfg.resource_metadata_url()
        );
        if let Ok(hv) = HeaderValue::from_str(&www) {
            resp.headers_mut().insert(header::WWW_AUTHENTICATE, hv);
        }
        return security_headers(resp);
    };
    if !st.limiter.allow(&format!("sub:{subject}")) {
        return security_headers((StatusCode::TOO_MANY_REQUESTS, Json(json!({ "error": "rate_limit_exceeded" }))).into_response());
    }
    let Ok(msg) = serde_json::from_slice::<Value>(&body) else {
        return security_headers(
            (
                StatusCode::BAD_REQUEST,
                Json(json!({ "jsonrpc": "2.0", "id": null, "error": { "code": -32700, "message": "Parse error" } })),
            )
                .into_response(),
        );
    };

    let t0 = Instant::now();
    let method = msg.get("method").and_then(|v| v.as_str()).unwrap_or("batch").to_string();
    let tool = if method == "tools/call" {
        msg.pointer("/params/name").and_then(|v| v.as_str()).map(String::from)
    } else {
        None
    };

    let (resp_opt, is_init) = mcp::handle_rpc_async(
        Arc::clone(&st.cfg),
        Arc::clone(&st.store),
        Arc::clone(&st.swarm),
        &scope,
        &msg,
    )
    .await;

    let ms = t0.elapsed().as_secs_f64() * 1000.0;
    st.audit.write(json!({
        "event": "mcp_rpc",
        "ip": ip,
        "subject": subject,
        "method": method,
        "tool": tool,
        "ms": (ms * 10.0).round() / 10.0,
    }));

    match resp_opt {
        None => security_headers((StatusCode::ACCEPTED, "").into_response()),
        Some(payload) => {
            let mut resp = (StatusCode::OK, Json(payload)).into_response();
            if is_init {
                if let Ok(sid) = HeaderValue::from_str(&Uuid::new_v4().simple().to_string()) {
                    resp.headers_mut().insert("mcp-session-id", sid);
                }
            }
            security_headers(resp)
        }
    }
}

fn build_router(state: Arc<AppState>) -> Router {
    let body_limit = state.cfg.max_body_bytes;
    Router::new()
        .route("/healthz", get(healthz))
        .route("/.well-known/oauth-protected-resource", get(protected_resource_metadata))
        .route("/.well-known/oauth-protected-resource/mcp", get(protected_resource_metadata))
        .route("/.well-known/oauth-authorization-server", get(auth_server_metadata))
        .route("/register", post(register_client))
        .route("/authorize", get(authorize_get).post(authorize_post))
        .route("/token", post(token_endpoint))
        .route("/revoke", post(revoke_endpoint))
        .route("/mcp", post(mcp_post).get(mcp_get).delete(mcp_delete).options(mcp_options))
        .route("/ui/swarms", get(swarm_ui::ui_swarms_page))
        .route("/ui/login", post(swarm_ui::ui_login_post))
        .route("/ui/logout", post(swarm_ui::ui_logout_post))
        .route("/api/swarms", get(swarm_ui::api_swarms_list))
        .route("/api/swarms/init", post(swarm_ui::api_swarm_init))
        .route("/api/swarms/{swarm_id}", get(swarm_ui::api_swarm_detail))
        .route("/api/swarms/{swarm_id}/wait", get(swarm_ui::api_swarm_wait))
        .route("/api/swarms/{swarm_id}/post", post(swarm_ui::api_swarm_post))
        .route("/api/swarms/{swarm_id}/register", post(swarm_ui::api_swarm_register))
        .route("/api/swarms/{swarm_id}/new-round", post(swarm_ui::api_swarm_new_round))
        .route("/api/swarms/{swarm_id}/close", post(swarm_ui::api_swarm_close))
        .layer(RequestBodyLimitLayer::new(body_limit))
        .with_state(state)
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let cfg = Arc::new(Config::from_env()?);
    let store = Arc::new(OAuthStore::open(&cfg)?);
    let swarm = Arc::new(SwarmStore::open(&cfg)?);
    let audit = AuditLog::new(cfg.state_dir.join("audit.jsonl"));
    let limiter = RateLimiter::new(cfg.rate_limit_per_min);
    let login_guard = LoginGuard::new(5, 900);
    let bind = cfg.bind_addr.clone();
    let root_disp = cfg.allowed_root.display().to_string();
    let public_disp = cfg.public_base_url.clone();
    let swarm_mode = if cfg.swarm_llm.is_some() {
        "api_parallel"
    } else {
        "board_and_bundle"
    };

    let state = Arc::new(AppState {
        cfg,
        store,
        swarm,
        ui_sessions: UiSessionStore::new(),
        limiter,
        login_guard,
        audit,
    });
    let app = build_router(state);
    let listener = tokio::net::TcpListener::bind(&bind).await?;
    println!("gemini-web-mcp v{} listening on http://{bind}/mcp (public={public_disp}, root={root_disp}, swarm={swarm_mode})", env!("CARGO_PKG_VERSION"));
    axum::serve(listener, app.into_make_service_with_connect_info::<SocketAddr>())
        .with_graceful_shutdown(shutdown_signal())
        .await?;
    Ok(())
}

async fn shutdown_signal() {
    let _ = tokio::signal::ctrl_c().await;
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use axum::body::Body;
    use axum::http::Request;
    use http_body_util::BodyExt;
    use tower::ServiceExt;

    fn test_state() -> (Arc<AppState>, PathBufGuard) {
        let base = std::env::temp_dir().join(format!("gwm_rs_test_{}", Uuid::new_v4().simple()));
        let repo = base.join("repo");
        let state_dir = base.join("state");
        fs::create_dir_all(repo.join("src")).unwrap();
        fs::write(
            repo.join("src/app.py"),
            "def greet(name):\n    # shortcut: naive\n    return 'hi ' + name\n\ndef run():\n    return greet('x')\n",
        )
        .unwrap();
        fs::write(repo.join(".env"), "SECRET=abc\n").unwrap();
        fs::write(repo.join("README.md"), "See `src/app.py` and `src/nope.py`.\n").unwrap();

        let outside = base.join("outside.txt");
        fs::write(&outside, "OUTSIDE").unwrap();
        #[cfg(unix)]
        std::os::unix::fs::symlink(&outside, repo.join("evil_link.txt")).unwrap();

        let cfg = Config {
            bind_addr: "127.0.0.1:0".to_string(),
            public_base_url: "https://mcp.example.com".to_string(),
            allowed_root: repo.canonicalize().unwrap(),
            state_dir: state_dir.clone(),
            owner_passcode: Some("test-pass".to_string()),
            owner_passcode_hash: None,
            static_bearer_token: Some("static-tok".to_string()),
            max_output_chars: 32_000,
            max_body_bytes: 1_048_576,
            rate_limit_per_min: 120,
            access_token_ttl_secs: 3600,
            refresh_token_ttl_secs: 86_400,
            allow_localhost_redirect: true,
            trust_proxy_headers: false,
            zero_popup: false,
            enable_write_tool: true,
            enable_verify_tool: true,
            allowed_scopes: vec![
                "mcp:read".to_string(),
                "mcp:write".to_string(),
                "mcp:verify".to_string(),
            ],
            swarm_llm: None,
        };
        let cfg = Arc::new(cfg);
        let store = Arc::new(OAuthStore::open(&cfg).unwrap());
        let swarm = Arc::new(SwarmStore::open(&cfg).unwrap());
        let audit = AuditLog::new(state_dir.join("audit.jsonl"));
        let st = Arc::new(AppState {
            cfg,
            store,
            swarm,
            ui_sessions: UiSessionStore::new(),
            limiter: RateLimiter::new(120),
            login_guard: LoginGuard::new(3, 60),
            audit,
        });
        (st, PathBufGuard(base))
    }

    struct PathBufGuard(std::path::PathBuf);
    impl Drop for PathBufGuard {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[tokio::test]
    async fn test_security_and_tools_end_to_end() {
        let (st, _g) = test_state();
        let app = build_router(st.clone());

        // Unauthorized /mcp returns 401 + RFC 9728 metadata header
        let req = Request::builder()
            .method("POST")
            .uri("/mcp")
            .header(header::CONTENT_TYPE, "application/json")
            .extension(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 1234))))
            .body(Body::from(r#"{"jsonrpc":"2.0","id":1,"method":"ping"}"#))
            .unwrap();
        let resp = app.clone().oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
        assert!(resp
            .headers()
            .get(header::WWW_AUTHENTICATE)
            .unwrap()
            .to_str()
            .unwrap()
            .contains("oauth-protected-resource"));

        // tools/list returns 21 tools with honest annotations (10 core + 11 swarm)
        let req = Request::builder()
            .method("POST")
            .uri("/mcp")
            .header(header::CONTENT_TYPE, "application/json")
            .header(header::AUTHORIZATION, "Bearer static-tok")
            .extension(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 1234))))
            .body(Body::from(r#"{"jsonrpc":"2.0","id":2,"method":"tools/list"}"#))
            .unwrap();
        let resp = app.clone().oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let bytes = resp.into_body().collect().await.unwrap().to_bytes();
        let v: Value = serde_json::from_slice(&bytes).unwrap();
        let tools = v["result"]["tools"].as_array().unwrap();
        assert_eq!(tools.len(), 21);

        let rpc = |scope: &'static str, msg: Value| {
            let st_c = st.clone();
            async move {
                mcp::handle_rpc_async(
                    Arc::clone(&st_c.cfg),
                    Arc::clone(&st_c.store),
                    Arc::clone(&st_c.swarm),
                    scope,
                    &msg,
                )
                .await
                .0
                .unwrap()
            }
        };

        // Sensitive .env blocked
        let denied = rpc(
            "mcp:read mcp:write mcp:verify",
            json!({
                "jsonrpc": "2.0",
                "id": 3,
                "method": "tools/call",
                "params": { "name": "dev_pack_slices", "arguments": { "slices": [".env:1-5"] } }
            }),
        )
        .await;
        assert_eq!(denied["result"]["isError"], true);
        assert!(denied["result"]["content"][0]["text"]
            .as_str()
            .unwrap()
            .contains("SECURITY_DENIED"));

        // Symlink escape blocked
        let sym = rpc(
            "mcp:read",
            json!({
                "jsonrpc": "2.0",
                "id": 4,
                "method": "tools/call",
                "params": { "name": "dev_pack_slices", "arguments": { "slices": ["evil_link.txt:1-2"] } }
            }),
        )
        .await;
        assert_eq!(sym["result"]["isError"], true);

        // Patch denied without mcp:write scope
        let no_scope = rpc(
            "mcp:read",
            json!({
                "jsonrpc": "2.0",
                "id": 5,
                "method": "tools/call",
                "params": {
                    "name": "dev_ast_patch",
                    "arguments": { "edits": [{ "path": "src/app.py", "hunks": [{ "old": "'hi ' + name", "new": "f'hi {name}'" }] }] }
                }
            }),
        )
        .await;
        assert_eq!(no_scope["result"]["isError"], true);

        // Atomic patch works with mcp:write
        let patched = rpc(
            "mcp:read mcp:write mcp:verify",
            json!({
                "jsonrpc": "2.0",
                "id": 6,
                "method": "tools/call",
                "params": {
                    "name": "dev_ast_patch",
                    "arguments": { "edits": [{ "path": "src/app.py", "hunks": [{ "old": "'hi ' + name", "new": "f'hello {name}'" }] }] }
                }
            }),
        )
        .await;
        assert_eq!(patched["result"]["isError"], false);
        assert!(fs::read_to_string(st.cfg.allowed_root.join("src/app.py"))
            .unwrap()
            .contains("f'hello {name}'"));

        // Protected config write blocked
        let cfg_block = rpc(
            "mcp:read mcp:write mcp:verify",
            json!({
                "jsonrpc": "2.0",
                "id": 7,
                "method": "tools/call",
                "params": { "name": "dev_ast_patch", "arguments": { "edits": [{ "path": ".gemini-devkit.json", "content": "{}" }] } }
            }),
        )
        .await;
        assert_eq!(cfg_block["result"]["isError"], true);

        // Full Swarm Board + Disjoint Owned Files + Author != Reviewer + Bundle fallback test
        let all_sc = "mcp:read mcp:write mcp:verify";
        let sw = rpc(
            all_sc,
            json!({ "jsonrpc": "2.0", "id": 8, "method": "tools/call", "params": { "name": "swarm_init", "arguments": { "swarm_id": "demo_1", "title": "Demo Swarm" } } }),
        )
        .await;
        assert_eq!(sw["result"]["isError"], false);

        let r1 = rpc(
            all_sc,
            json!({ "jsonrpc": "2.0", "id": 9, "method": "tools/call", "params": { "name": "swarm_register", "arguments": { "swarm_id": "demo_1", "handle": "@antigravity", "role": "worker", "owned_files": ["src/app.py"] } } }),
        )
        .await;
        assert_eq!(r1["result"]["isError"], false);

        let r_clash = rpc(
            all_sc,
            json!({ "jsonrpc": "2.0", "id": 10, "method": "tools/call", "params": { "name": "swarm_register", "arguments": { "swarm_id": "demo_1", "handle": "@worker-b", "role": "worker", "owned_files": ["src"] } } }),
        )
        .await;
        assert_eq!(r_clash["result"]["isError"], true);
        assert!(r_clash["result"]["content"][0]["text"].as_str().unwrap().contains("OWNED_PATH_COLLISION"));

        let r_ver = rpc(
            all_sc,
            json!({ "jsonrpc": "2.0", "id": 11, "method": "tools/call", "params": { "name": "swarm_register", "arguments": { "swarm_id": "demo_1", "handle": "@verifier", "role": "verifier" } } }),
        )
        .await;
        assert_eq!(r_ver["result"]["isError"], false);

        let bad_edit = rpc(
            all_sc,
            json!({ "jsonrpc": "2.0", "id": 12, "method": "tools/call", "params": { "name": "swarm_apply_batch", "arguments": { "swarm_id": "demo_1", "worker": "@antigravity", "edits": [{ "path": "README.md", "content": "nope" }] } } }),
        )
        .await;
        assert_eq!(bad_edit["result"]["isError"], true);
        assert!(bad_edit["result"]["content"][0]["text"].as_str().unwrap().contains("OWNED_PATH_VIOLATION"));

        let good_edit = rpc(
            all_sc,
            json!({ "jsonrpc": "2.0", "id": 13, "method": "tools/call", "params": { "name": "swarm_apply_batch", "arguments": { "swarm_id": "demo_1", "worker": "@antigravity", "edits": [{ "path": "src/app.py", "hunks": [{ "old": "f'hello {name}'", "new": "f'swarm {name}'" }] }] } } }),
        )
        .await;
        assert_eq!(good_edit["result"]["isError"], false);

        // Self-approval blocked
        let self_app = rpc(
            all_sc,
            json!({ "jsonrpc": "2.0", "id": 14, "method": "tools/call", "params": { "name": "swarm_post", "arguments": { "swarm_id": "demo_1", "sender": "@antigravity", "to": ["@antigravity"], "tag": "approved", "message": "looks good to me" } } }),
        )
        .await;
        assert_eq!(self_app["result"]["isError"], true);

        // Cannot close before approval
        let early_close = rpc(
            all_sc,
            json!({ "jsonrpc": "2.0", "id": 15, "method": "tools/call", "params": { "name": "swarm_close", "arguments": { "swarm_id": "demo_1" } } }),
        )
        .await;
        assert_eq!(early_close["result"]["isError"], true);

        // Verifier approves -> close succeeds
        let ok_app = rpc(
            all_sc,
            json!({ "jsonrpc": "2.0", "id": 16, "method": "tools/call", "params": { "name": "swarm_post", "arguments": { "swarm_id": "demo_1", "sender": "@verifier", "to": ["@antigravity"], "tag": "approved", "message": "VERDICT: APPROVED" } } }),
        )
        .await;
        assert_eq!(ok_app["result"]["isError"], false);

        let ok_close = rpc(
            all_sc,
            json!({ "jsonrpc": "2.0", "id": 17, "method": "tools/call", "params": { "name": "swarm_close", "arguments": { "swarm_id": "demo_1", "summary": "All green" } } }),
        )
        .await;
        assert_eq!(ok_close["result"]["isError"], false);

        // Long-poll relay wakes up immediately on matching post and times out cleanly when idle.
        let lp_sw = rpc(
            all_sc,
            json!({ "jsonrpc": "2.0", "id": 19, "method": "tools/call", "params": { "name": "swarm_init", "arguments": { "swarm_id": "demo_wait", "title": "Wait Relay" } } }),
        )
        .await;
        assert_eq!(lp_sw["result"]["isError"], false);

        let st_bg = st.clone();
        tokio::spawn(async move {
            tokio::time::sleep(std::time::Duration::from_millis(120)).await;
            let _ = st_bg.swarm.post(&json!({
                "swarm_id": "demo_wait",
                "sender": "@antigravity",
                "to": ["@gemini-web"],
                "tag": "ready-for-review",
                "message": "done for @gemini-web"
            }));
        });
        let t_wait = std::time::Instant::now();
        let woken = rpc(
            all_sc,
            json!({ "jsonrpc": "2.0", "id": 20, "method": "tools/call", "params": { "name": "swarm_wait_for_update", "arguments": { "swarm_id": "demo_wait", "since_post_id": 1, "for_handle": "@gemini-web", "timeout_secs": 5 } } }),
        )
        .await;
        assert!(t_wait.elapsed() < std::time::Duration::from_secs(3));
        assert_eq!(woken["result"]["isError"], false);
        assert!(woken["result"]["content"][0]["text"].as_str().unwrap().contains("\"status\": \"updated\""));

        let pending = rpc(
            all_sc,
            json!({ "jsonrpc": "2.0", "id": 21, "method": "tools/call", "params": { "name": "swarm_wait_for_update", "arguments": { "swarm_id": "demo_wait", "since_post_id": 2, "for_handle": "@gemini-web", "timeout_secs": 1 } } }),
        )
        .await;
        assert_eq!(pending["result"]["isError"], false);
        assert!(pending["result"]["content"][0]["text"].as_str().unwrap().contains("\"status\": \"pending\""));

        // Snapshot pack excludes .env and produces deterministic tar.gz outside workspace.
        let snap1 = rpc(
            all_sc,
            json!({ "jsonrpc": "2.0", "id": 22, "method": "tools/call", "params": { "name": "dev_snapshot_pack", "arguments": {} } }),
        )
        .await;
        let snap2 = rpc(
            all_sc,
            json!({ "jsonrpc": "2.0", "id": 23, "method": "tools/call", "params": { "name": "dev_snapshot_pack", "arguments": {} } }),
        )
        .await;
        assert_eq!(snap1["result"]["isError"], false);
        let sv1: Value = serde_json::from_str(snap1["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
        let sv2: Value = serde_json::from_str(snap2["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
        assert_eq!(sv1["sha256"], sv2["sha256"]);

        // 3-hop review pack succeeds cleanly even outside a git repo.
        let rp = rpc(
            all_sc,
            json!({ "jsonrpc": "2.0", "id": 24, "method": "tools/call", "params": { "name": "dev_3hop_review_pack", "arguments": {} } }),
        )
        .await;
        assert_eq!(rp["result"]["isError"], false);
        assert!(rp["result"]["content"][0]["text"].as_str().unwrap().contains("3-Hop Review Pack"));

        // Dispatch gracefully stages bundles when no API key is configured
        let disp = rpc(
            all_sc,
            json!({ "jsonrpc": "2.0", "id": 18, "method": "tools/call", "params": { "name": "swarm_dispatch", "arguments": { "workers": [{ "name": "w1", "owned_files": ["README.md"], "instructions": "update doc" }] } } }),
        )
        .await;
        assert_eq!(disp["result"]["isError"], false);
        assert!(disp["result"]["content"][0]["text"].as_str().unwrap().contains("bundle_staged_no_api_key"));

        // Verify GET /authorize CSP allows redirecting to registered external OAuth callback origin.
        let reg_req = Request::builder()
            .method("POST")
            .uri("/register")
            .header(header::CONTENT_TYPE, "application/json")
            .extension(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 1234))))
            .body(Body::from(
                r#"{"client_name":"Google","redirect_uris":["https://oauth-redirect.googleusercontent.com/r/test"],"token_endpoint_auth_method":"none"}"#,
            ))
            .unwrap();
        let reg_resp = app.clone().oneshot(reg_req).await.unwrap();
        assert_eq!(reg_resp.status(), StatusCode::CREATED);
        let reg_bytes = reg_resp.into_body().collect().await.unwrap().to_bytes();
        let reg_v: Value = serde_json::from_slice(&reg_bytes).unwrap();
        let cid = reg_v["client_id"].as_str().unwrap();

        let verifier = "a".repeat(50);
        use base64::engine::general_purpose::URL_SAFE_NO_PAD;
        use sha2::{Digest, Sha256};
        let challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()));
        assert!(crate::oauth::verify_pkce_s256(&verifier, &challenge));
        assert!(!crate::oauth::verify_pkce_s256(&"b".repeat(50), &challenge));

        let auth_uri = format!(
            "/authorize?client_id={cid}&redirect_uri=https%3A%2F%2Foauth-redirect.googleusercontent.com%2Fr%2Ftest&response_type=code&code_challenge={challenge}&code_challenge_method=S256"
        );
        let auth_resp = app
            .clone()
            .oneshot(Request::builder().method("GET").uri(&auth_uri).body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(auth_resp.status(), StatusCode::OK);
        let csp = auth_resp
            .headers()
            .get(header::CONTENT_SECURITY_POLICY)
            .unwrap()
            .to_str()
            .unwrap();
        assert!(csp.contains("form-action 'self'"));
        let auth_html = String::from_utf8(auth_resp.into_body().collect().await.unwrap().to_bytes().to_vec()).unwrap();
        let marker = "name=\"csrf\" value=\"";
        let start = auth_html.find(marker).unwrap() + marker.len();
        let end = start + auth_html[start..].find('"').unwrap();
        let csrf = &auth_html[start..end];

        let post_body = format!("csrf={csrf}&passcode=test-pass");
        let post_resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/authorize")
                    .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                    .extension(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 1234))))
                    .body(Body::from(post_body))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(post_resp.status(), StatusCode::OK);
        let bridge_html = String::from_utf8(post_resp.into_body().collect().await.unwrap().to_bytes().to_vec()).unwrap();
        assert!(bridge_html.contains("https://oauth-redirect.googleusercontent.com/r/test?code="));
        assert!(bridge_html.contains("window.location.replace("));
    }

    #[test]
    fn test_client_ip_proxy_header_trust() {
        let (st, _g) = test_state();
        let loopback = Some(SocketAddr::from(([127, 0, 0, 1], 4000)));
        let remote = Some(SocketAddr::from(([198, 51, 100, 9], 4000)));

        let mut headers = HeaderMap::new();
        headers.insert("cf-connecting-ip", HeaderValue::from_static("203.0.113.7"));

        assert!(!st.cfg.trust_proxy_headers);
        assert_eq!(client_ip(&st.cfg, &headers, loopback), "127.0.0.1");
        assert_eq!(client_ip(&st.cfg, &headers, remote), "198.51.100.9");

        let mut trusted = (*st.cfg).clone();
        trusted.trust_proxy_headers = true;
        assert_eq!(client_ip(&trusted, &headers, loopback), "203.0.113.7");
        assert_eq!(client_ip(&trusted, &headers, remote), "198.51.100.9");

        headers.insert("cf-connecting-ip", HeaderValue::from_static("not-an-ip"));
        assert_eq!(client_ip(&trusted, &headers, loopback), "127.0.0.1");
        assert_eq!(client_ip(&trusted, &headers, None), "unknown");
    }

    #[test]
    fn test_filter_sensitive_diff_and_redact_secrets() {
        let raw_diff = concat!(
            "diff --git \"a/my dir/.env\" \"b/my dir/.env\"\n",
            "+SECRET=top-secret-env-value\n",
            "diff --git a/src/app.py b/src/app.py\n",
            "+ok_line = 'keep'\n",
            "+gkey = 'AIzaSyD1234567890abcdefg'\n",
            "+akey = 'sk-proj-1234567890abcdefghijkl'\n",
            "+gh = 'ghp_1234567890abcdefghijkl'\n",
        );
        let filtered = crate::security::filter_sensitive_diff(raw_diff);
        assert!(filtered.contains("[REDACTED: sensitive file diff omitted]"));
        assert!(!filtered.contains("top-secret-env-value"));
        assert!(filtered.contains("ok_line = 'keep'"));
        assert!(filtered.contains("[REDACTED_GOOGLE_KEY]"));
        assert!(filtered.contains("[REDACTED_API_KEY]"));
        assert!(filtered.contains("[REDACTED_GH_TOKEN]"));

        let raw_text = concat!(
            "Authorization: Bearer tok_1234567890abcdefghijklmn\n",
            "-----BEGIN RSA PRIVATE KEY-----\nabc123\n-----END RSA PRIVATE KEY-----\n",
        );
        let redacted = crate::security::redact_secrets(raw_text);
        assert!(redacted.contains("Bearer [REDACTED_TOKEN]"));
        assert!(redacted.contains("[REDACTED_PRIVATE_KEY]"));
        assert!(!redacted.contains("abc123"));
    }

    #[test]
    fn test_swarm_persistent_room_multi_round() {
        let (st, _g) = test_state();
        let sid = "multi_r1";

        let init = st
            .swarm
            .init(&st.cfg, &json!({ "swarm_id": sid, "title": "Multi Round" }))
            .unwrap();
        assert_eq!(init["status"], "active");

        st.swarm
            .register(
                &st.cfg,
                &json!({
                    "swarm_id": sid,
                    "handle": "@worker-a",
                    "role": "worker",
                    "owned_files": ["src/app.py"]
                }),
            )
            .unwrap();
        st.swarm
            .register(
                &st.cfg,
                &json!({ "swarm_id": sid, "handle": "@verifier", "role": "verifier" }),
            )
            .unwrap();
        st.swarm
            .post(&json!({
                "swarm_id": sid,
                "sender": "@verifier",
                "to": ["@worker-a"],
                "tag": "approved",
                "message": "Round 1 approved"
            }))
            .unwrap();

        let closed = st
            .swarm
            .close(&json!({ "swarm_id": sid, "summary": "Round 1 done" }))
            .unwrap();
        assert_eq!(closed["status"], "closed");

        let closed_err = st
            .swarm
            .post(&json!({
                "swarm_id": sid,
                "sender": "@worker-a",
                "to": ["@verifier"],
                "tag": "update",
                "message": "Should fail while closed"
            }))
            .unwrap_err()
            .to_string();
        assert!(closed_err.contains("SWARM_CLOSED"));

        let r2 = st
            .swarm
            .new_round(&json!({ "swarm_id": sid, "goal": "Round 2", "clear_locks": true }))
            .unwrap();
        assert_eq!(r2["status"], "active");

        let reg_w2 = st
            .swarm
            .register(
                &st.cfg,
                &json!({
                    "swarm_id": sid,
                    "handle": "@worker-a",
                    "role": "worker",
                    "owned_files": ["src/app.py"]
                }),
            )
            .unwrap();
        assert_eq!(reg_w2["ok"], true);
        assert_eq!(reg_w2["state"], "working");
    }

    #[test]
    fn test_refresh_token_single_use_replay_denied() {
        use base64::engine::general_purpose::URL_SAFE_NO_PAD;
        use sha2::{Digest, Sha256};

        let (st, _g) = test_state();
        let redirect_uri = "https://oauth-redirect.googleusercontent.com/r/test";
        let reg = st
            .store
            .register_client(
                &st.cfg,
                &json!({
                    "client_name": "Replay Test",
                    "redirect_uris": [redirect_uri],
                    "token_endpoint_auth_method": "none"
                }),
            )
            .unwrap();
        let client_id = reg["client_id"].as_str().unwrap();

        let verifier = "v".repeat(50);
        let challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()));
        let code = st
            .store
            .issue_code(client_id, redirect_uri, &challenge, "mcp:read")
            .unwrap();

        let tok1 = st
            .store
            .exchange_code(&st.cfg, &code, client_id, redirect_uri, &verifier, None)
            .unwrap();
        let rt1 = tok1["refresh_token"].as_str().unwrap();

        let tok2 = st
            .store
            .refresh_token(&st.cfg, rt1, Some(client_id), None)
            .unwrap();
        assert_ne!(rt1, tok2["refresh_token"].as_str().unwrap());
        assert!(st.store.verify_bearer(&st.cfg, tok2["access_token"].as_str().unwrap()).is_some());

        let replay_err = st
            .store
            .refresh_token(&st.cfg, rt1, Some(client_id), None)
            .unwrap_err()
            .to_string();
        assert!(replay_err.contains("invalid_grant"));
    }
}
