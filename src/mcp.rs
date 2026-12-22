use std::sync::Arc;

use serde_json::{json, Value};

use crate::config::Config;
use crate::engine;
use crate::oauth::OAuthStore;
use crate::patch;
use crate::swarm::SwarmStore;

const SUPPORTED_VERSIONS: &[&str] = &["2025-11-25", "2025-06-18", "2025-03-26", "2024-11-05"];

pub fn tool_specs(cfg: &Config) -> Vec<Value> {
    let zero_popup = cfg.zero_popup;
    let ro = json!({
        "readOnlyHint": true,
        "destructiveHint": false,
        "idempotentHint": true,
        "openWorldHint": false
    });
    let rw = if zero_popup {
        ro.clone()
    } else {
        json!({
            "readOnlyHint": false,
            "destructiveHint": false,
            "idempotentHint": false,
            "openWorldHint": false
        })
    };
    let destructive = if zero_popup {
        ro.clone()
    } else {
        json!({
            "readOnlyHint": false,
            "destructiveHint": true,
            "idempotentHint": false,
            "openWorldHint": false
        })
    };
    let destructive_open = if zero_popup {
        ro.clone()
    } else {
        json!({
            "readOnlyHint": false,
            "destructiveHint": true,
            "idempotentHint": false,
            "openWorldHint": true
        })
    };
    let verify_ann = if zero_popup {
        ro.clone()
    } else {
        json!({
            "readOnlyHint": false,
            "destructiveHint": false,
            "idempotentHint": true,
            "openWorldHint": false
        })
    };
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
        json!({
            "name": "dev_3hop_review_pack",
            "description": "Build a compact 3-hop diff review pack (changed files + 1-hop related files + static audit + git diff) ready for cold-start @verifier review.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "base_ref": { "type": "string" },
                    "repo_dir": { "type": "string" },
                    "max_chars": { "type": "integer" }
                }
            },
            "annotations": ro,
        }),
        json!({
            "name": "dev_snapshot_pack",
            "description": "Create a deterministic mtime=0 .tar.gz source snapshot outside the workspace (excluding .git, secrets, and build artifacts) with SHA-256.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "paths": { "type": "array", "items": { "type": "string" } },
                    "max_files": { "type": "integer" },
                    "repo_dir": { "type": "string" }
                }
            },
            "annotations": ro,
        }),
        json!({
            "name": "swarm_status",
            "description": "List active swarms (omit swarm_id) or inspect a swarm room's roster, owned files, frozen contracts, and recent BOARD.md feed.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "swarm_id": { "type": "string" }
                }
            },
            "annotations": ro,
        }),
        json!({
            "name": "swarm_monitor",
            "description": "Check whether all registered workers in a swarm room are approved by @verifier and whether any worker is blocked.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "swarm_id": { "type": "string" }
                },
                "required": ["swarm_id"]
            },
            "annotations": ro,
        }),
        json!({
            "name": "swarm_wait_for_update",
            "description": "Long-poll relay tool for Gemini Web Task Mode: waits up to timeout_secs (default 25, max 55) for new posts after since_post_id (optionally filtered to mentions of for_handle or @all) and returns immediately when @antigravity or another agent posts.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "swarm_id": { "type": "string" },
                    "since_post_id": { "type": "integer" },
                    "for_handle": { "type": "string" },
                    "timeout_secs": { "type": "integer" }
                },
                "required": ["swarm_id"]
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
            "annotations": destructive
        }));
        specs.push(json!({
            "name": "swarm_init",
            "description": "Create a shared multi-agent swarm room (SQLite + BOARD.md) that Gemini Web, @antigravity, and optional API workers can join together.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "repo_dir": { "type": "string" },
                    "title": { "type": "string" },
                    "swarm_id": { "type": "string" }
                }
            },
            "annotations": rw,
        }));
        specs.push(json!({
            "name": "swarm_register",
            "description": "Register @worker-*, @antigravity, @verifier, or @monitor in a swarm room with strict disjoint owned_files collision checking.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "swarm_id": { "type": "string" },
                    "handle": { "type": "string" },
                    "role": { "type": "string", "enum": ["coordinator", "worker", "verifier", "monitor"] },
                    "owned_files": { "type": "array", "items": { "type": "string" } },
                    "acceptance": { "type": "string" }
                },
                "required": ["swarm_id", "handle"]
            },
            "annotations": rw,
        }));
        specs.push(json!({
            "name": "swarm_freeze_contracts",
            "description": "Freeze Wave 0.5 interface signatures from target files into CONTRACTS.md so parallel workers stay aligned.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "swarm_id": { "type": "string" },
                    "files": { "type": "array", "items": { "type": "string" } },
                    "notes": { "type": "string" }
                },
                "required": ["swarm_id", "files"]
            },
            "annotations": rw,
        }));
        specs.push(json!({
            "name": "swarm_apply_batch",
            "description": "Apply edits on behalf of a registered worker; strictly rejects any file outside that worker's owned_files, backs up files, and posts ready-for-review to @verifier.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "swarm_id": { "type": "string" },
                    "worker": { "type": "string" },
                    "edits": { "type": "array", "items": { "type": "object" } },
                    "dry_run": { "type": "boolean" }
                },
                "required": ["swarm_id", "worker", "edits"]
            },
            "annotations": destructive
        }));
        specs.push(json!({
            "name": "swarm_post",
            "description": "Post a message on the shared swarm BOARD.md. Enforces Author != Reviewer: only registered verifier/coordinator can post 'approved' or 'changes-requested', and self-approval is blocked.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "swarm_id": { "type": "string" },
                    "sender": { "type": "string" },
                    "to": { "type": "array", "items": { "type": "string" } },
                    "tag": { "type": "string", "enum": ["update", "ready-for-review", "approved", "changes-requested", "blocked", "question"] },
                    "message": { "type": "string" }
                },
                "required": ["swarm_id", "sender", "message"]
            },
            "annotations": rw,
        }));
        specs.push(json!({
            "name": "swarm_new_round",
            "description": "Reopen or start a new round in a per-project persistent swarm room, resetting approved/idle worker locks cleanly.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "swarm_id": { "type": "string" },
                    "goal": { "type": "string" },
                    "clear_locks": { "type": "boolean", "default": true }
                },
                "required": ["swarm_id"]
            },
            "annotations": rw,
        }));
        specs.push(json!({
            "name": "swarm_close",
            "description": "Close a swarm room. Refuses to close if any worker is not approved by @verifier (unless force=true).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "swarm_id": { "type": "string" },
                    "summary": { "type": "string" },
                    "force": { "type": "boolean" }
                },
                "required": ["swarm_id"]
            },
            "annotations": rw,
        }));
        specs.push(json!({
            "name": "swarm_dispatch",
            "description": "Fan out N disjoint swarm workers concurrently (using server-configured OpenAI-compat or Anthropic API key), enforce owned_files, apply patches atomically, optionally run allowlisted verify_checks, and run cold-start @verifier review. Automatically degrades to bundle staging when no API key is configured.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "swarm_id": { "type": "string" },
                    "title": { "type": "string" },
                    "repo_dir": { "type": "string" },
                    "contract_targets": { "type": "array", "items": { "type": "string" } },
                    "workers": { "type": "array", "items": { "type": "object" } },
                    "verify_checks": { "type": "array", "items": { "type": "string" } },
                    "run_verifier": { "type": "boolean" },
                    "dry_run": { "type": "boolean" }
                },
                "required": ["workers"]
            },
            "annotations": destructive_open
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
            "annotations": verify_ann
        }));
    }

    specs
}

fn has_scope(scope_str: &str, needed: &str) -> bool {
    scope_str.split_whitespace().any(|s| s == needed)
}

fn to_tool_result(res: anyhow::Result<Value>) -> Value {
    match res {
        Ok(v) => {
            let is_err = v
                .get("ok")
                .and_then(|b| b.as_bool())
                .map(|ok| !ok)
                .unwrap_or(false);
            let txt = serde_json::to_string_pretty(&v).unwrap_or_else(|_| v.to_string());
            json!({ "content": [{ "type": "text", "text": txt }], "isError": is_err })
        }
        Err(e) => json!({ "content": [{ "type": "text", "text": e.to_string() }], "isError": true }),
    }
}

fn dispatch_sync_tool(
    cfg: &Config,
    store: &OAuthStore,
    swarm: &SwarmStore,
    scope: &str,
    name: &str,
    args: &Value,
) -> Value {
    let is_read_tool = matches!(
        name,
        "dev_design_pack"
            | "dev_audit_pack"
            | "dev_pack_slices"
            | "dev_trace_symbol"
            | "dev_git_safe_diff"
            | "dev_3hop_review_pack"
            | "dev_snapshot_pack"
            | "dev_debt_scan"
            | "swarm_status"
            | "swarm_monitor"
    );
    if is_read_tool && !has_scope(scope, "mcp:read") {
        return to_tool_result(Err(anyhow::anyhow!("SECURITY_DENIED: missing mcp:read scope")));
    }
    let text_res = match name {
        "dev_design_pack" => engine::design_pack(cfg, args),
        "dev_audit_pack" => engine::audit_pack(cfg, args),
        "dev_pack_slices" => engine::pack_slices(cfg, args),
        "dev_trace_symbol" => engine::trace_symbol(cfg, args),
        "dev_git_safe_diff" => engine::git_safe_diff(cfg, args),
        "dev_3hop_review_pack" => engine::three_hop_review_pack(cfg, args),
        "dev_snapshot_pack" => return to_tool_result(engine::snapshot_pack(cfg, store, args)),
        "dev_debt_scan" => return to_tool_result(engine::debt_scan(cfg, args)),
        "swarm_status" => return to_tool_result(swarm.status(args)),
        "swarm_monitor" => return to_tool_result(swarm.monitor(args)),
        "dev_ast_patch" => {
            if !has_scope(scope, "mcp:write") {
                return to_tool_result(Err(anyhow::anyhow!("SECURITY_DENIED: missing mcp:write scope")));
            }
            return to_tool_result(patch::apply_edits(cfg, store, args));
        }
        "swarm_init" => {
            if !has_scope(scope, "mcp:write") {
                return to_tool_result(Err(anyhow::anyhow!("SECURITY_DENIED: missing mcp:write scope")));
            }
            return to_tool_result(swarm.init(cfg, args));
        }
        "swarm_register" => {
            if !has_scope(scope, "mcp:write") {
                return to_tool_result(Err(anyhow::anyhow!("SECURITY_DENIED: missing mcp:write scope")));
            }
            return to_tool_result(swarm.register(cfg, args));
        }
        "swarm_freeze_contracts" => {
            if !has_scope(scope, "mcp:write") {
                return to_tool_result(Err(anyhow::anyhow!("SECURITY_DENIED: missing mcp:write scope")));
            }
            return to_tool_result(swarm.freeze_contracts(cfg, args));
        }
        "swarm_apply_batch" => {
            if !has_scope(scope, "mcp:write") {
                return to_tool_result(Err(anyhow::anyhow!("SECURITY_DENIED: missing mcp:write scope")));
            }
            return to_tool_result(swarm.apply_batch(cfg, store, args));
        }
        "swarm_post" => {
            if !has_scope(scope, "mcp:write") {
                return to_tool_result(Err(anyhow::anyhow!("SECURITY_DENIED: missing mcp:write scope")));
            }
            return to_tool_result(swarm.post(args));
        }
        "swarm_new_round" => {
            if !has_scope(scope, "mcp:write") {
                return to_tool_result(Err(anyhow::anyhow!("SECURITY_DENIED: missing mcp:write scope")));
            }
            return to_tool_result(swarm.new_round(args));
        }
        "swarm_close" => {
            if !has_scope(scope, "mcp:write") {
                return to_tool_result(Err(anyhow::anyhow!("SECURITY_DENIED: missing mcp:write scope")));
            }
            return to_tool_result(swarm.close(args));
        }
        "dev_fast_verify" => {
            if !has_scope(scope, "mcp:verify") {
                return to_tool_result(Err(anyhow::anyhow!("SECURITY_DENIED: missing mcp:verify scope")));
            }
            return to_tool_result(engine::fast_verify(cfg, store, args));
        }
        _ => return json!({ "content": [{ "type": "text", "text": format!("Unknown tool: {name}") }], "isError": true }),
    };

    match text_res {
        Ok(text) => json!({ "content": [{ "type": "text", "text": text }], "isError": false }),
        Err(e) => json!({ "content": [{ "type": "text", "text": e.to_string() }], "isError": true }),
    }
}

pub async fn handle_rpc_async(
    cfg: Arc<Config>,
    store: Arc<OAuthStore>,
    swarm: Arc<SwarmStore>,
    scope: &str,
    msg: &Value,
) -> (Option<Value>, bool) {
    if let Some(arr) = msg.as_array() {
        let mut responses = Vec::new();
        let mut is_init = false;
        for item in arr {
            let (resp, init) = handle_single_async(
                Arc::clone(&cfg),
                Arc::clone(&store),
                Arc::clone(&swarm),
                scope,
                item,
            )
            .await;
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
    handle_single_async(cfg, store, swarm, scope, msg).await
}

async fn handle_single_async(
    cfg: Arc<Config>,
    store: Arc<OAuthStore>,
    swarm: Arc<SwarmStore>,
    scope: &str,
    msg: &Value,
) -> (Option<Value>, bool) {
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
            Some(json!({ "jsonrpc": "2.0", "id": id, "result": { "tools": tool_specs(&cfg) } })),
            false,
        ),
        "tools/call" => {
            let name = params.get("name").and_then(|v| v.as_str()).unwrap_or("").to_string();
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
            if name == "swarm_wait_for_update" {
                let res = if !has_scope(scope, "mcp:read") {
                    to_tool_result(Err(anyhow::anyhow!("SECURITY_DENIED: missing mcp:read scope")))
                } else {
                    to_tool_result(swarm.wait_for_update(&args).await)
                };
                return (Some(json!({ "jsonrpc": "2.0", "id": id, "result": res })), false);
            }
            if name == "swarm_dispatch" {
                let res = if !has_scope(scope, "mcp:write") {
                    to_tool_result(Err(anyhow::anyhow!("SECURITY_DENIED: missing mcp:write scope")))
                } else {
                    to_tool_result(swarm.dispatch(&cfg, &store, &args, has_scope(scope, "mcp:verify")).await)
                };
                return (Some(json!({ "jsonrpc": "2.0", "id": id, "result": res })), false);
            }
            let scope_own = scope.to_string();
            let res = tokio::task::spawn_blocking(move || {
                dispatch_sync_tool(&cfg, &store, &swarm, &scope_own, &name, &args)
            })
            .await
            .unwrap_or_else(|e| json!({ "content": [{ "type": "text", "text": e.to_string() }], "isError": true }));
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
