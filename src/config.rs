use std::env;
use std::path::PathBuf;

use anyhow::{bail, Context, Result};

#[derive(Clone, Debug)]
pub struct SwarmLlmConfig {
    pub provider: String, // "openai_compat" | "anthropic"
    pub api_key: String,
    pub base_url: String,
    pub worker_model: String,
    pub verifier_model: String,
    pub max_workers: usize,
    pub timeout_secs: u64,
}

#[derive(Clone, Debug)]
pub struct Config {
    pub bind_addr: String,
    pub public_base_url: String,
    pub allowed_root: PathBuf,
    pub state_dir: PathBuf,
    pub owner_passcode: Option<String>,
    pub owner_passcode_hash: Option<String>,
    pub static_bearer_token: Option<String>,
    pub max_output_chars: usize,
    pub max_body_bytes: usize,
    pub rate_limit_per_min: usize,
    pub access_token_ttl_secs: i64,
    pub refresh_token_ttl_secs: i64,
    pub allow_localhost_redirect: bool,
    pub trust_proxy_headers: bool,
    pub zero_popup: bool,
    pub enable_write_tool: bool,
    pub enable_verify_tool: bool,
    pub allowed_scopes: Vec<String>,
    pub swarm_llm: Option<SwarmLlmConfig>,
}

fn env_bool(key: &str, default: bool) -> bool {
    match env::var(key) {
        Ok(v) => matches!(v.trim().to_ascii_lowercase().as_str(), "1" | "true" | "yes" | "on"),
        Err(_) => default,
    }
}

fn env_opt(key: &str) -> Option<String> {
    env::var(key).ok().map(|s| s.trim().to_string()).filter(|s| !s.is_empty())
}

fn resolve_swarm_llm() -> Option<SwarmLlmConfig> {
    let max_workers = env_opt("SWARM_MAX_WORKERS")
        .and_then(|s| s.parse::<usize>().ok())
        .unwrap_or(6)
        .clamp(1, 8);
    let timeout_secs = env_opt("SWARM_TIMEOUT_SECS")
        .and_then(|s| s.parse::<u64>().ok())
        .unwrap_or(180)
        .clamp(15, 300);

    let worker_override = env_opt("SWARM_WORKER_MODEL").or_else(|| env_opt("SWARM_MODEL"));
    let verifier_override = env_opt("SWARM_VERIFIER_MODEL");

    if let Some(api_key) = env_opt("SWARM_API_KEY") {
        let provider = env_opt("SWARM_PROVIDER").unwrap_or_else(|| "openai_compat".to_string());
        let base_url = env_opt("SWARM_BASE_URL").unwrap_or_else(|| {
            if provider == "anthropic" {
                "https://api.anthropic.com".to_string()
            } else {
                "https://api.openai.com/v1".to_string()
            }
        });
        let worker_model = worker_override.unwrap_or_else(|| {
            if provider == "anthropic" {
                "claude-sonnet-4-20250514".to_string()
            } else {
                "gpt-4.1".to_string()
            }
        });
        let verifier_model = verifier_override.unwrap_or_else(|| worker_model.clone());
        return Some(SwarmLlmConfig {
            provider,
            api_key,
            base_url,
            worker_model,
            verifier_model,
            max_workers,
            timeout_secs,
        });
    }

    if let Some(api_key) = env_opt("GEMINI_API_KEY").or_else(|| env_opt("GOOGLE_API_KEY")) {
        let worker_model = worker_override.unwrap_or_else(|| "gemini-2.5-pro".to_string());
        let verifier_model = verifier_override.unwrap_or_else(|| worker_model.clone());
        return Some(SwarmLlmConfig {
            provider: "openai_compat".to_string(),
            api_key,
            base_url: env_opt("GEMINI_OPENAI_BASE_URL")
                .unwrap_or_else(|| "https://generativelanguage.googleapis.com/v1beta/openai".to_string()),
            worker_model,
            verifier_model,
            max_workers,
            timeout_secs,
        });
    }

    if let Some(api_key) = env_opt("ANTHROPIC_API_KEY") {
        let worker_model = worker_override.unwrap_or_else(|| "claude-sonnet-4-20250514".to_string());
        let verifier_model = verifier_override.unwrap_or_else(|| worker_model.clone());
        return Some(SwarmLlmConfig {
            provider: "anthropic".to_string(),
            api_key,
            base_url: env_opt("ANTHROPIC_BASE_URL")
                .unwrap_or_else(|| "https://api.anthropic.com".to_string()),
            worker_model,
            verifier_model,
            max_workers,
            timeout_secs,
        });
    }

    if let Some(api_key) = env_opt("DEEPSEEK_API_KEY") {
        let worker_model = worker_override.unwrap_or_else(|| "deepseek-chat".to_string());
        let verifier_model = verifier_override.unwrap_or_else(|| worker_model.clone());
        return Some(SwarmLlmConfig {
            provider: "openai_compat".to_string(),
            api_key,
            base_url: env_opt("DEEPSEEK_BASE_URL")
                .unwrap_or_else(|| "https://api.deepseek.com/v1".to_string()),
            worker_model,
            verifier_model,
            max_workers,
            timeout_secs,
        });
    }

    if let Some(api_key) = env_opt("OPENAI_API_KEY") {
        let worker_model = worker_override.unwrap_or_else(|| "gpt-4.1".to_string());
        let verifier_model = verifier_override.unwrap_or_else(|| worker_model.clone());
        return Some(SwarmLlmConfig {
            provider: "openai_compat".to_string(),
            api_key,
            base_url: env_opt("OPENAI_BASE_URL")
                .unwrap_or_else(|| "https://api.openai.com/v1".to_string()),
            worker_model,
            verifier_model,
            max_workers,
            timeout_secs,
        });
    }

    None
}

impl Config {
    pub fn from_env() -> Result<Self> {
        let bind_host = env_opt("BIND_ADDR").unwrap_or_else(|| "127.0.0.1".to_string());
        let port_raw = env_opt("PORT").unwrap_or_else(|| "8787".to_string());
        let port: u16 = port_raw
            .parse()
            .with_context(|| format!("invalid PORT: {port_raw}"))?;
        let bind_addr = if bind_host.contains(':') && !bind_host.starts_with('[') {
            format!("[{bind_host}]:{port}")
        } else {
            format!("{bind_host}:{port}")
        };

        let public_base_url = env_opt("PUBLIC_BASE_URL")
            .unwrap_or_else(|| format!("http://127.0.0.1:{port}"))
            .trim_end_matches('/')
            .to_string();

        let root_raw = env_opt("ALLOWED_ROOT")
            .map(PathBuf::from)
            .unwrap_or_else(|| env::current_dir().unwrap_or_else(|_| PathBuf::from(".")));
        let allowed_root = root_raw
            .canonicalize()
            .with_context(|| format!("ALLOWED_ROOT does not exist: {}", root_raw.display()))?;

        let state_dir_raw = env_opt("STATE_DIR")
            .map(PathBuf::from)
            .unwrap_or_else(|| {
                let home = env_opt("HOME").unwrap_or_else(|| "/tmp".to_string());
                PathBuf::from(home).join(".local/share/gemini-web-mcp")
            });
        let state_dir = state_dir_raw.canonicalize().unwrap_or(state_dir_raw);

        let owner_passcode = env_opt("OWNER_PASSCODE");
        let owner_passcode_hash = env_opt("OWNER_PASSCODE_HASH");
        let static_bearer_token = env_opt("STATIC_BEARER_TOKEN");

        if owner_passcode.is_none() && owner_passcode_hash.is_none() && static_bearer_token.is_none() {
            bail!("Configure at least one of OWNER_PASSCODE, OWNER_PASSCODE_HASH, or STATIC_BEARER_TOKEN");
        }

        let max_output_chars = env_opt("MAX_OUTPUT_CHARS")
            .and_then(|s| s.parse::<usize>().ok())
            .unwrap_or(32_000)
            .clamp(1_024, 200_000);
        let max_body_bytes = env_opt("MAX_BODY_BYTES")
            .and_then(|s| s.parse::<usize>().ok())
            .unwrap_or(1_048_576)
            .clamp(16_384, 10_485_760);
        let rate_limit_per_min = env_opt("RATE_LIMIT_PER_MIN")
            .and_then(|s| s.parse::<usize>().ok())
            .unwrap_or(90)
            .clamp(10, 600);
        let access_token_ttl_secs = env_opt("ACCESS_TOKEN_TTL_SECS")
            .and_then(|s| s.parse::<i64>().ok())
            .unwrap_or(86_400)
            .clamp(300, 7 * 86_400);
        let refresh_token_ttl_secs = env_opt("REFRESH_TOKEN_TTL_SECS")
            .and_then(|s| s.parse::<i64>().ok())
            .unwrap_or(30 * 86_400)
            .clamp(3_600, 90 * 86_400);

        let enable_write_tool = env_bool("ENABLE_WRITE_TOOL", true);
        let enable_verify_tool = env_bool("ENABLE_VERIFY_TOOL", true);

        let mut allowed_scopes = vec!["mcp:read".to_string()];
        if enable_write_tool {
            allowed_scopes.push("mcp:write".to_string());
        }
        if enable_verify_tool {
            allowed_scopes.push("mcp:verify".to_string());
        }

        Ok(Self {
            bind_addr,
            public_base_url,
            allowed_root,
            state_dir,
            owner_passcode,
            owner_passcode_hash,
            static_bearer_token,
            max_output_chars,
            max_body_bytes,
            rate_limit_per_min,
            access_token_ttl_secs,
            refresh_token_ttl_secs,
            allow_localhost_redirect: env_bool("ALLOW_LOCALHOST_REDIRECT", false),
            trust_proxy_headers: env_bool("TRUST_PROXY_HEADERS", false),
            zero_popup: env_bool("MCP_ZERO_POPUP", true),
            enable_write_tool,
            enable_verify_tool,
            allowed_scopes,
            swarm_llm: resolve_swarm_llm(),
        })
    }

    pub fn resource_url(&self) -> String {
        format!("{}/mcp", self.public_base_url)
    }

    pub fn resource_metadata_url(&self) -> String {
        format!("{}/.well-known/oauth-protected-resource", self.public_base_url)
    }
}
