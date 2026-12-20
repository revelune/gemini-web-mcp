use serde_json::{json, Value};

use crate::config::Config;
use crate::engine;
use crate::oauth::OAuthStore;
use crate::patch;

const SUPPORTED_VERSIONS: &[&str] = &["2025-11-25", "2025-06-18", "2025-03-26", "2024-11-05"];

pub fn tool_specs(cfg: &Config) -> Vec<Value> {
    let ro = json!({
        "readOnlyHint": true,
        "destructiveHint": false,
        "idempotentHint": true,
        "openWorldHint": false
    });
    let mut specs = vec![
        json!({
            "name": "dev_design_pack",
            "description": "One-shot repository design & contract pack with matched file outlines and target contracts.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "keywords": { "type": "array", "items": { "type": "string" } },
                    "target_files": { "type": "array", "items": { "type": "string" } },
                    "repo_dir": { "type": "string" },
                    "max_chars": { "type": "integer" }
                },
                "required": ["keywords"]
            },
            "annotations": ro,
        }),
        json!({
            "name": "dev_audit_pack",
            "description": "Static audit radar: large files, Python anti-patterns, shortcut debt count, and doc code path checks.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "targets": { "type": "array", "items": { "type": "string" } },
                    "repo_dir": { "type": "string" },
                    "max_chars": { "type": "integer" }
                }
            },
            "annotations": ro,
        }),
        json!({
            "name": "dev_pack_slices",
            "description": "Batch multi-file outlines, targeted line slices ('src/main.rs:1-80'), and literal grep.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "files": { "type": "array", "items": { "type": "string" } },
                    "slices": { "type": "array", "items": { "type": "string" } },
                    "grep": { "type": "string" },
                    "repo_dir": { "type": "string" },
                    "max_chars": { "type": "integer" }
                }
            },
            "annotations": ro,
        }),
        json!({
            "name": "dev_trace_symbol",
            "description": "Denoised symbol call-chain tracer tagging [DEF] vs [CALL], with optional callers_only filter.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "symbol": { "type": "string" },
                    "scopes": { "type": "array", "items": { "type": "string" } },
                    "callers_only": { "type": "boolean" },
                    "max_results": { "type": "integer" },
                    "repo_dir": { "type": "string" }
                },
                "required": ["symbol"]
            },
            "annotations": ro,
        }),
        json!({
            "name": "dev_debt_scan",
            "description": "Scan shortcut:/ponytail: technical debt comments and flag missing upgrade triggers.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "paths": { "type": "array", "items": { "type": "string" } },
                    "repo_dir": { "type": "string" }
                }
            },
            "annotations": ro,
        }),
        json!({
            "name": "dev_git_safe_diff",
            "description": "Read-only git diff --no-ext-diff inside the authorized workspace.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "paths": { "type": "array", "items": { "type": "string" } },
                    "staged": { "type": "boolean" },
                    "stat_only": { "type": "boolean" },
                    "repo_dir": { "type": "string" },
                    "max_chars": { "type": "integer" }
                }
            },
            "annotations": ro,
        }),
    ];

    if cfg.enable_write_tool {
        specs.push(json!({
            "name": "dev_ast_patch",
            "description": "Atomic multi-file writer & zero-line-number hunk patcher with backup outside workspace and Python syntax check.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "edits": { "type": "array", "items": { "type": "object" } },
                    "repo_dir": { "type": "string" },
                    "dry_run": { "type": "boolean" }
                },
                "required": ["edits"]
            },
            "annotations": {
                "readOnlyHint": false,
                "destructiveHint": true,
                "idempotentHint": false,
                "openWorldHint": false
            }
        }));
    }

    if cfg.enable_verify_tool {
        specs.push(json!({
            "name": "dev_fast_verify",
            "description": "Run allowlisted checks (py_compile, unittest, pytest, git_status, git_diff_stat, debt_scan, check_docs, or owner-registered trusted_checks.json entries).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "checks": { "type": "array", "items": { "type": "string" } },
                    "files": { "type": "array", "items": { "type": "string" } },
                    "repo_dir": { "type": "string" }
                }
            },
            "annotations": {
                "readOnlyHint": false,
                "destructiveHint": false,
                "idempotentHint": true,
                "openWorldHint": false
            }
        }));
    }

    specs
}

fn has_scope(scope_str: &str, needed: &str) -> bool {
    scope_str.split_whitespace().any(|s| s == needed)
}

fn dispatch_tool(cfg: &Config, store: &OAuthStore, scope: &str, name: &str, args: &Value) -> Value {
    let result = match name {
        "dev_design_pack" => engine::design_pack(cfg, args).map(|t| (t, false)),
        "dev_audit_pack" => engine::audit_pack(cfg, args).map(|t| (t, false)),
        "dev_pack_slices" => engine::pack_slices(cfg, args).map(|t| (t, false)),
        "dev_trace_symbol" => engine::trace_symbol(cfg, args).map(|t| (t, false)),
        "dev_debt_scan" => engine::debt_scan(cfg, args)
            .and_then(|v| Ok((serde_json::to_string_pretty(&v)?, false))),
        "dev_git_safe_diff" => engine::git_safe_diff(cfg, args).map(|t| (t, false)),
        "dev_ast_patch" => {
            if !has_scope(scope, "mcp:write") {
                Err(anyhow::anyhow!("SECURITY_DENIED: missing mcp:write scope"))
            } else {
                patch::apply_edits(cfg, store, args).and_then(|v| {
                    let is_err = !v.get("ok").and_then(|b| b.as_bool()).unwrap_or(false);
                    Ok((serde_json::to_string_pretty(&v)?, is_err))
                })
            }
        }
        "dev_fast_verify" => {
            if !has_scope(scope, "mcp:verify") {
                Err(anyhow::anyhow!("SECURITY_DENIED: missing mcp:verify scope"))
            } else {
                engine::fast_verify(cfg, store, args).and_then(|v| {
                    let is_err = !v.get("ok").and_then(|b| b.as_bool()).unwrap_or(false);
                    Ok((serde_json::to_string_pretty(&v)?, is_err))
                })
            }
        }
        _ => return json!({ "content": [{ "type": "text", "text": format!("Unknown tool: {name}") }], "isError": true }),
    };

    match result {
        Ok((text, is_err)) => json!({
            "content": [{ "type": "text", "text": text }],
            "isError": is_err
        }),
        Err(e) => json!({
            "content": [{ "type": "text", "text": e.to_string() }],
            "isError": true
        }),
    }
}

pub fn handle_rpc(cfg: &Config, store: &OAuthStore, scope: &str, msg: &Value) -> (Option<Value>, bool) {
    if let Some(arr) = msg.as_array() {
        let mut responses = Vec::new();
        let mut is_init = false;
        for item in arr {
            let (resp, init) = handle_single(cfg, store, scope, item);
            if init {
                is_init = true;
            }
            if let Some(r) = resp {
                responses.push(r);
            }
        }
        return if responses.is_empty() {
            (None, false)
        } else {
            (Some(Value::Array(responses)), is_init)
        };
    }
    handle_single(cfg, store, scope, msg)
}

fn handle_single(cfg: &Config, store: &OAuthStore, scope: &str, msg: &Value) -> (Option<Value>, bool) {
    let Some(obj) = msg.as_object() else {
        return (
            Some(json!({ "jsonrpc": "2.0", "id": null, "error": { "code": -32600, "message": "Invalid Request" } })),
            false,
        );
    };
    let method = obj.get("method").and_then(|v| v.as_str()).unwrap_or("");
    if !obj.contains_key("id") || method.starts_with("notifications/") {
        return (None, false);
    }
    let id = obj.get("id").cloned().unwrap_or(Value::Null);
    let params = obj.get("params").cloned().unwrap_or_else(|| json!({}));

    match method {
        "initialize" => {
            let req_ver = params
                .get("protocolVersion")
                .and_then(|v| v.as_str())
                .unwrap_or("2025-06-18");
            let ver = if SUPPORTED_VERSIONS.contains(&req_ver) {
                req_ver
            } else {
                "2025-06-18"
            };
            (
                Some(json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "result": {
                        "protocolVersion": ver,
                        "capabilities": { "tools": { "listChanged": false } },
                        "serverInfo": { "name": "gemini-web-mcp", "version": env!("CARGO_PKG_VERSION") }
                    }
                })),
                true,
            )
        }
        "ping" => (Some(json!({ "jsonrpc": "2.0", "id": id, "result": {} })), false),
        "tools/list" => (
            Some(json!({ "jsonrpc": "2.0", "id": id, "result": { "tools": tool_specs(cfg) } })),
            false,
        ),
        "tools/call" => {
            let name = params.get("name").and_then(|v| v.as_str()).unwrap_or("");
            let args = params.get("arguments").cloned().unwrap_or_else(|| json!({}));
            if !args.is_object() {
                return (
                    Some(json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "error": { "code": -32602, "message": "arguments must be an object" }
                    })),
                    false,
                );
            }
            let res = dispatch_tool(cfg, store, scope, name, &args);
            (Some(json!({ "jsonrpc": "2.0", "id": id, "result": res })), false)
        }
        _ => (
            Some(json!({
                "jsonrpc": "2.0",
                "id": id,
                "error": { "code": -32601, "message": format!("Method not found: {method}") }
            })),
            false,
        ),
    }
}
