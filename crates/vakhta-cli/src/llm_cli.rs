use std::io::{self, BufRead, IsTerminal, Read, Write};
use std::os::unix::io::AsRawFd;

use clap::{Args, Subcommand};
use reqwest::Method;
use serde_json::{Value, json};

use crate::llm_shim::{
    format_llm_budgets_styled, format_llm_routes_styled, parse_budget_report_value,
    parse_public_routes_value,
};
use crate::{CliError, VakhtaClient, send_json_request_with_headers, use_color};

#[derive(Debug, Args)]
pub(crate) struct LoginArgs {
    /// Provider route name (for example `anthropic`, `openrouter`, `openai-codex`, `ollama`).
    pub(crate) provider: Option<String>,

    /// Provider plugin kind when using a custom route name (defaults to `provider`).
    #[arg(long)]
    pub(crate) plugin: Option<String>,

    /// Account label for multi-credential fallback/overflow (for example `primary`, `overflow-1`).
    #[arg(long)]
    pub(crate) label: Option<String>,

    /// Authentication method ID supported by the provider plugin (`api_key`, `bearer_token`, `none`).
    #[arg(long)]
    pub(crate) auth_kind: Option<String>,

    /// Read credential secret from standard input (avoids shell history exposure).
    #[arg(long)]
    pub(crate) api_key_stdin: bool,

    /// Reference an OpenBao KV v2 secret (`mount/path#field`) instead of storing a secret directly.
    #[arg(long)]
    pub(crate) openbao_kv: Option<String>,

    /// Override upstream base URL (for example `http://10.77.0.20:11434` for Ollama).
    #[arg(long)]
    pub(crate) base_url: Option<String>,

    /// Credential priority (lower number is tried first; higher numbers act as overflow accounts).
    #[arg(long)]
    pub(crate) priority: Option<i32>,

    /// Optional provider-level spend ceiling in USD.
    #[arg(long)]
    pub(crate) budget_usd: Option<f64>,

    /// Optional provider-level request quota ceiling.
    #[arg(long)]
    pub(crate) max_requests: Option<u64>,

    /// Optional rolling accounting window in seconds.
    #[arg(long)]
    pub(crate) window_secs: Option<u64>,

    /// Optional per-credential spend ceiling in USD.
    #[arg(long)]
    pub(crate) credential_budget_usd: Option<f64>,

    /// Optional per-credential request quota ceiling.
    #[arg(long)]
    pub(crate) credential_max_requests: Option<u64>,

    /// Model availability for workers: `all` (default) or comma-separated model IDs.
    #[arg(long)]
    pub(crate) models: Option<String>,

    /// Skip live upstream model discovery during login.
    #[arg(long)]
    pub(crate) skip_discover: bool,

    /// Disable interactive prompts (fail if required fields are omitted).
    #[arg(long)]
    pub(crate) non_interactive: bool,

    /// Output raw JSON response instead of formatted summary.
    #[arg(long)]
    pub(crate) json: bool,
}

#[derive(Debug, Subcommand)]
pub(crate) enum LlmCommands {
    /// List registered provider plugins and dynamically configured providers.
    Providers {
        #[arg(long)]
        json: bool,
    },
    /// Log into a provider or add an overflow/fallback credential account.
    Login(LoginArgs),
    /// List credential accounts, priority, cooldown state, and spend for a provider.
    Credentials {
        provider: String,
        #[arg(long)]
        json: bool,
    },
    /// Remove a credential account from a provider.
    RemoveCredential {
        provider: String,
        credential: String,
    },
    /// Remove a provider and all of its credentials/models from PostgreSQL.
    Remove { provider: String },
    /// List, refresh, or select available worker models for a provider.
    Models {
        provider: String,
        /// Probe upstream immediately to refresh the provider's model catalog.
        #[arg(long)]
        refresh: bool,
        /// Allow all discovered models for workers (default mode).
        #[arg(long, conflicts_with = "select")]
        all: bool,
        /// Restrict workers to a comma-separated list of model IDs.
        #[arg(long, value_delimiter = ',')]
        select: Option<Vec<String>>,
        #[arg(long)]
        json: bool,
    },
    /// Configure spend and request budgets on a provider, credential account, or model.
    Budget {
        provider: String,
        #[arg(long)]
        budget_usd: Option<f64>,
        #[arg(long)]
        max_requests: Option<u64>,
        #[arg(long)]
        window_secs: Option<u64>,
        /// Apply budget to a specific credential ID or label instead of the whole provider.
        #[arg(long, conflicts_with = "model")]
        credential: Option<String>,
        /// Apply budget to a specific model ID instead of the whole provider.
        #[arg(long, conflicts_with = "credential")]
        model: Option<String>,
        /// Clear provider-level budget ceilings.
        #[arg(long)]
        clear: bool,
        #[arg(long)]
        json: bool,
    },
    /// List active brokered LLM routes advertised to runners.
    Routes {
        #[arg(long)]
        json: bool,
    },
    /// Inspect per-provider, per-credential, and per-model LLM budgets and spend.
    Budgets {
        #[arg(long)]
        json: bool,
    },
}

struct NoEchoGuard {
    fd: i32,
    original: libc::termios,
}

impl NoEchoGuard {
    fn acquire(fd: i32) -> Option<Self> {
        let mut termios = unsafe { std::mem::zeroed::<libc::termios>() };
        if unsafe { libc::tcgetattr(fd, &mut termios) } != 0 {
            return None;
        }
        let original = termios;
        termios.c_lflag &= !libc::ECHO;
        if unsafe { libc::tcsetattr(fd, libc::TCSANOW, &termios) } != 0 {
            return None;
        }
        Some(Self { fd, original })
    }
}

impl Drop for NoEchoGuard {
    fn drop(&mut self) {
        let _ = unsafe { libc::tcsetattr(self.fd, libc::TCSANOW, &self.original) };
    }
}

fn prompt_line(prompt: &str) -> Result<String, CliError> {
    eprint!("{prompt}");
    io::stderr().flush()?;
    let mut buf = String::new();
    io::stdin().lock().read_line(&mut buf)?;
    Ok(buf.trim().to_string())
}

fn prompt_secret(prompt: &str) -> Result<String, CliError> {
    eprint!("{prompt}");
    io::stderr().flush()?;
    let stdin = io::stdin();
    let _guard = if stdin.is_terminal() {
        NoEchoGuard::acquire(stdin.as_raw_fd())
    } else {
        None
    };
    let mut buf = String::new();
    stdin.lock().read_line(&mut buf)?;
    if stdin.is_terminal() {
        eprintln!();
    }
    Ok(buf.trim().to_string())
}

fn parse_openbao_ref(raw: &str) -> Result<Value, CliError> {
    let (mount_path, field) = raw.split_once('#').ok_or_else(|| {
        CliError::InvalidArg("expected --openbao-kv format '<mount>/<path>#<field>'".into())
    })?;
    let (mount, path) = mount_path.split_once('/').ok_or_else(|| {
        CliError::InvalidArg("expected --openbao-kv format '<mount>/<path>#<field>'".into())
    })?;
    if mount.is_empty() || path.is_empty() || field.is_empty() {
        return Err(CliError::InvalidArg(
            "expected non-empty mount, path, and field in --openbao-kv".into(),
        ));
    }
    Ok(json!({ "mount": mount, "path": path, "field": field }))
}

pub(crate) fn parse_model_selection_input(raw: &str, available_ids: &[String]) -> Vec<String> {
    let mut out = Vec::new();
    for token in raw.split(',') {
        let trimmed = token.trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Ok(idx) = trimmed.parse::<usize>() {
            if idx >= 1 && idx <= available_ids.len() {
                let id = available_ids[idx - 1].clone();
                if !out.contains(&id) {
                    out.push(id);
                }
                continue;
            }
        }
        if !out.iter().any(|s| s == trimmed) {
            out.push(trimmed.to_string());
        }
    }
    out
}

pub(crate) async fn run_login(
    client: &VakhtaClient,
    args: LoginArgs,
    auth_headers: &[(&'static str, String)],
) -> Result<(), CliError> {
    let interactive = !args.non_interactive && io::stdin().is_terminal() && !args.api_key_stdin;

    let catalog = send_json_request_with_headers(
        client,
        Method::GET,
        "/v1/llm/providers",
        None,
        auth_headers,
    )
    .await?;
    let plugins = catalog["plugins"].as_array().cloned().unwrap_or_default();

    let provider_name = match args.provider {
        Some(name) if !name.trim().is_empty() => name.trim().to_string(),
        _ if interactive && !plugins.is_empty() => {
            eprintln!("Available provider plugins:");
            for (idx, p) in plugins.iter().enumerate() {
                let kind = p["kind"].as_str().unwrap_or("?");
                let display = p["display_name"].as_str().unwrap_or(kind);
                eprintln!("  {}. {} ({})", idx + 1, kind, display);
            }
            let choice = prompt_line("Select provider [1]: ")?;
            if choice.is_empty() {
                plugins[0]["kind"]
                    .as_str()
                    .unwrap_or("anthropic")
                    .to_string()
            } else if let Ok(n) = choice.parse::<usize>() {
                plugins
                    .get(n.saturating_sub(1))
                    .and_then(|p| p["kind"].as_str())
                    .ok_or_else(|| CliError::InvalidArg(format!("invalid selection '{choice}'")))?
                    .to_string()
            } else {
                choice
            }
        }
        _ => {
            return Err(CliError::InvalidArg(
                "provider name is required in non-interactive mode (for example `vakhta login anthropic`)"
                    .into(),
            ));
        }
    };

    let plugin_kind = args.plugin.clone().unwrap_or_else(|| provider_name.clone());
    let plugin_meta = plugins
        .iter()
        .find(|p| p["kind"].as_str() == Some(plugin_kind.as_str()));

    let auth_methods = plugin_meta
        .and_then(|p| p["auth_methods"].as_array())
        .cloned()
        .unwrap_or_default();

    let auth_kind = if let Some(ref explicit) = args.auth_kind {
        explicit.clone()
    } else if interactive && auth_methods.len() > 1 {
        eprintln!("Authentication methods for {plugin_kind}:");
        for (idx, m) in auth_methods.iter().enumerate() {
            let id = m["id"].as_str().unwrap_or("?");
            let label = m["label"].as_str().unwrap_or(id);
            eprintln!("  {}. {} — {}", idx + 1, id, label);
        }
        let choice = prompt_line("Select auth method [1]: ")?;
        if choice.is_empty() {
            auth_methods[0]["id"]
                .as_str()
                .unwrap_or("api_key")
                .to_string()
        } else if let Ok(n) = choice.parse::<usize>() {
            auth_methods
                .get(n.saturating_sub(1))
                .and_then(|m| m["id"].as_str())
                .ok_or_else(|| CliError::InvalidArg(format!("invalid auth selection '{choice}'")))?
                .to_string()
        } else {
            choice
        }
    } else {
        auth_methods
            .first()
            .and_then(|m| m["id"].as_str())
            .unwrap_or("api_key")
            .to_string()
    };

    let selected_method = auth_methods
        .iter()
        .find(|m| m["id"].as_str() == Some(auth_kind.as_str()));
    let requires_secret = selected_method
        .and_then(|m| m["requires_secret"].as_bool())
        .unwrap_or(auth_kind != "none");

    let openbao_kv = args
        .openbao_kv
        .as_deref()
        .map(parse_openbao_ref)
        .transpose()?;

    let secret = if openbao_kv.is_some() || !requires_secret {
        None
    } else if args.api_key_stdin {
        let mut raw = String::new();
        io::stdin().read_to_string(&mut raw)?;
        let trimmed = raw.trim().to_string();
        if trimmed.is_empty() {
            return Err(CliError::InvalidArg(
                "stdin contained no credential secret".into(),
            ));
        }
        Some(trimmed)
    } else if interactive {
        let hint = selected_method
            .and_then(|m| m["prompt_hint"].as_str())
            .unwrap_or("Enter API key or token");
        let val = prompt_secret(&format!("{hint}: "))?;
        if val.is_empty() {
            return Err(CliError::InvalidArg(
                "credential secret cannot be empty".into(),
            ));
        }
        Some(val)
    } else {
        return Err(CliError::InvalidArg(
            "secret required: pass --api-key-stdin, --openbao-kv, or run interactively on a TTY"
                .into(),
        ));
    };

    let upstream_base_url = if let Some(ref u) = args.base_url {
        Some(u.clone())
    } else if interactive && matches!(plugin_kind.as_str(), "ollama" | "openai-compat") {
        let default_url = plugin_meta
            .and_then(|p| p["default_base_url"].as_str())
            .unwrap_or("http://127.0.0.1:11434");
        let entered = prompt_line(&format!("Upstream base URL [{default_url}]: "))?;
        if entered.is_empty() {
            None
        } else {
            Some(entered)
        }
    } else {
        None
    };

    let mut body = serde_json::Map::new();
    body.insert("plugin_kind".to_string(), json!(plugin_kind));
    body.insert("auth_kind".to_string(), json!(auth_kind));
    body.insert("discover_models".to_string(), json!(!args.skip_discover));
    if let Some(ref url) = upstream_base_url {
        body.insert("upstream_base_url".to_string(), json!(url));
    }
    if let Some(ref label) = args.label {
        body.insert("label".to_string(), json!(label));
    }
    if let Some(ref sec) = secret {
        body.insert("secret".to_string(), json!(sec));
    }
    if let Some(ref bao) = openbao_kv {
        body.insert("openbao_kv".to_string(), bao.clone());
    }
    if let Some(prio) = args.priority {
        body.insert("priority".to_string(), json!(prio));
    }
    if let Some(b) = args.budget_usd {
        body.insert("budget_usd".to_string(), json!(b));
    }
    if let Some(m) = args.max_requests {
        body.insert("max_requests".to_string(), json!(m));
    }
    if let Some(w) = args.window_secs {
        body.insert("window_secs".to_string(), json!(w));
    }
    if let Some(cb) = args.credential_budget_usd {
        body.insert("credential_budget_usd".to_string(), json!(cb));
    }
    if let Some(cm) = args.credential_max_requests {
        body.insert("credential_max_requests".to_string(), json!(cm));
    }
    if let Some(ref models_arg) = args.models {
        let trimmed = models_arg.trim();
        if trimmed.eq_ignore_ascii_case("all") {
            body.insert("model_selection_mode".to_string(), json!("all"));
        } else {
            let selected: Vec<String> = trimmed
                .split(',')
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string)
                .collect();
            body.insert("model_selection_mode".to_string(), json!("selected"));
            body.insert("selected_models".to_string(), json!(selected));
        }
    }

    let mut resp = send_json_request_with_headers(
        client,
        Method::POST,
        &format!("/v1/llm/providers/{provider_name}/login"),
        Some(Value::Object(body)),
        auth_headers,
    )
    .await?;

    // Interactive model selection prompt (defaults to ALL models on Enter).
    if interactive && args.models.is_none() {
        let models = resp["models"].as_array().cloned().unwrap_or_default();
        if !models.is_empty() {
            eprintln!(
                "\nDiscovered {} model(s) for {provider_name} (source={}):",
                models.len(),
                resp["discovery_source"].as_str().unwrap_or("?")
            );
            let mut ids = Vec::with_capacity(models.len());
            for (idx, m) in models.iter().enumerate() {
                let id = m["id"].as_str().unwrap_or("?");
                let tier = m["tier"].as_str().unwrap_or("balanced");
                let enabled = m["enabled"].as_bool().unwrap_or(true);
                let mark = if enabled { "✓" } else { " " };
                eprintln!("  {:>2}. [{mark}] {id} ({tier})", idx + 1);
                ids.push(id.to_string());
            }
            let choice = prompt_line(
                "Models available to workers [Enter = keep all, or comma-separated numbers/IDs]: ",
            )?;
            if !choice.is_empty() && !choice.eq_ignore_ascii_case("all") {
                let selected = parse_model_selection_input(&choice, &ids);
                if !selected.is_empty() {
                    let updated = send_json_request_with_headers(
                        client,
                        Method::PUT,
                        &format!("/v1/llm/providers/{provider_name}/models"),
                        Some(json!({
                            "mode": "selected",
                            "selected_models": selected,
                        })),
                        auth_headers,
                    )
                    .await?;
                    resp["models"] = updated["models"].clone();
                    resp["provider"]["model_selection_mode"] = json!("selected");
                }
            }
        }
    }

    if args.json {
        println!("{}", serde_json::to_string_pretty(&resp)?);
    } else {
        let cred = &resp["credential"];
        let prov = &resp["provider"];
        println!(
            "Logged into {} (plugin={}, account={}, priority={}, secret={}, models={}, mode={})",
            prov["name"].as_str().unwrap_or(&provider_name),
            prov["plugin_kind"].as_str().unwrap_or(&plugin_kind),
            cred["label"].as_str().unwrap_or("default"),
            cred["priority"].as_i64().unwrap_or(0),
            cred["secret_hint"].as_str().unwrap_or("none"),
            resp["models"].as_array().map(Vec::len).unwrap_or(0),
            prov["model_selection_mode"].as_str().unwrap_or("all"),
        );
        if let Some(warn) = resp["discovery_warning"].as_str() {
            eprintln!("warning: {warn}");
        }
    }
    Ok(())
}

pub(crate) async fn run_llm_command(
    client: &VakhtaClient,
    action: LlmCommands,
    auth_headers: &[(&'static str, String)],
) -> Result<(), CliError> {
    match action {
        LlmCommands::Providers { json: as_json } => {
            let val = send_json_request_with_headers(
                client,
                Method::GET,
                "/v1/llm/providers",
                None,
                auth_headers,
            )
            .await?;
            if as_json {
                println!("{}", serde_json::to_string_pretty(&val)?);
            } else {
                println!("Registered provider plugins:");
                for p in val["plugins"].as_array().into_iter().flatten() {
                    println!(
                        "  • {:<14} {} ({})",
                        p["kind"].as_str().unwrap_or("?"),
                        p["display_name"].as_str().unwrap_or(""),
                        p["default_base_url"].as_str().unwrap_or("")
                    );
                }
                let configured = val["providers"].as_array().cloned().unwrap_or_default();
                println!("\nActive dynamic providers ({}):", configured.len());
                if configured.is_empty() {
                    println!("  (none — run `vakhta login <provider>` to configure one)");
                } else {
                    for p in configured {
                        println!(
                            "  ● {:<14} plugin={}  creds={}/{}  models={}/{} ({})  url={}",
                            p["name"].as_str().unwrap_or("?"),
                            p["plugin_kind"].as_str().unwrap_or("?"),
                            p["active_credential_count"].as_u64().unwrap_or(0),
                            p["credential_count"].as_u64().unwrap_or(0),
                            p["enabled_models"].as_u64().unwrap_or(0),
                            p["total_models"].as_u64().unwrap_or(0),
                            p["model_selection_mode"].as_str().unwrap_or("all"),
                            p["upstream_base_url"].as_str().unwrap_or(""),
                        );
                    }
                }
            }
        }
        LlmCommands::Login(args) => run_login(client, args, auth_headers).await?,
        LlmCommands::Credentials {
            provider,
            json: as_json,
        } => {
            let val = send_json_request_with_headers(
                client,
                Method::GET,
                &format!("/v1/llm/providers/{provider}/credentials"),
                None,
                auth_headers,
            )
            .await?;
            if as_json {
                println!("{}", serde_json::to_string_pretty(&val)?);
            } else {
                let creds = val.as_array().cloned().unwrap_or_default();
                if creds.is_empty() {
                    println!("No credentials configured for {provider}.");
                } else {
                    for c in creds {
                        let status = if !c["enabled"].as_bool().unwrap_or(true) {
                            "disabled"
                        } else if c["in_cooldown"].as_bool().unwrap_or(false) {
                            "cooldown"
                        } else if c["exhausted"].as_bool().unwrap_or(false) {
                            "exhausted"
                        } else {
                            "ready"
                        };
                        println!(
                            "  ● {:<14} id={}  prio={}  auth={}  secret={}  spent=${:.4}  req={}  [{}]",
                            c["label"].as_str().unwrap_or("?"),
                            c["id"].as_str().unwrap_or("?"),
                            c["priority"].as_i64().unwrap_or(0),
                            c["auth_kind"].as_str().unwrap_or("?"),
                            c["secret_hint"].as_str().unwrap_or("none"),
                            c["spent_usd"].as_f64().unwrap_or(0.0),
                            c["requests"].as_u64().unwrap_or(0),
                            status,
                        );
                        if let Some(err) = c["last_error"].as_str() {
                            println!("      last_error: {err}");
                        }
                    }
                }
            }
        }
        LlmCommands::RemoveCredential {
            provider,
            credential,
        } => {
            let val = send_json_request_with_headers(
                client,
                Method::DELETE,
                &format!("/v1/llm/providers/{provider}/credentials/{credential}"),
                None,
                auth_headers,
            )
            .await?;
            println!("{}", serde_json::to_string_pretty(&val)?);
        }
        LlmCommands::Remove { provider } => {
            let val = send_json_request_with_headers(
                client,
                Method::DELETE,
                &format!("/v1/llm/providers/{provider}"),
                None,
                auth_headers,
            )
            .await?;
            println!("{}", serde_json::to_string_pretty(&val)?);
        }
        LlmCommands::Models {
            provider,
            refresh,
            all,
            select,
            json: as_json,
        } => {
            let val = if refresh {
                send_json_request_with_headers(
                    client,
                    Method::POST,
                    &format!("/v1/llm/providers/{provider}/models/refresh"),
                    None,
                    auth_headers,
                )
                .await?
            } else if all {
                send_json_request_with_headers(
                    client,
                    Method::PUT,
                    &format!("/v1/llm/providers/{provider}/models"),
                    Some(json!({ "mode": "all" })),
                    auth_headers,
                )
                .await?
            } else if let Some(selected) = select {
                send_json_request_with_headers(
                    client,
                    Method::PUT,
                    &format!("/v1/llm/providers/{provider}/models"),
                    Some(json!({ "mode": "selected", "selected_models": selected })),
                    auth_headers,
                )
                .await?
            } else {
                send_json_request_with_headers(
                    client,
                    Method::GET,
                    &format!("/v1/llm/providers/{provider}/models"),
                    None,
                    auth_headers,
                )
                .await?
            };

            if as_json {
                println!("{}", serde_json::to_string_pretty(&val)?);
            } else {
                println!(
                    "Models for {} (mode={}):",
                    val["provider"].as_str().unwrap_or(&provider),
                    val["model_selection_mode"].as_str().unwrap_or("all")
                );
                for m in val["models"].as_array().into_iter().flatten() {
                    let mark = if m["enabled"].as_bool().unwrap_or(false) {
                        "✓"
                    } else {
                        " "
                    };
                    let price = match (
                        m["input_cost_per_mtok_usd"].as_f64(),
                        m["output_cost_per_mtok_usd"].as_f64(),
                    ) {
                        (Some(i), Some(o)) => format!("${i:.2}/${o:.2}/M"),
                        _ => "-".to_string(),
                    };
                    println!(
                        "  [{mark}] {:<32} {:<10} {}",
                        m["id"].as_str().unwrap_or("?"),
                        m["tier"].as_str().unwrap_or("?"),
                        price,
                    );
                }
            }
        }
        LlmCommands::Budget {
            provider,
            budget_usd,
            max_requests,
            window_secs,
            credential,
            model,
            clear,
            json: as_json,
        } => {
            let val = if let Some(cred_id) = credential {
                send_json_request_with_headers(
                    client,
                    Method::PATCH,
                    &format!("/v1/llm/providers/{provider}/credentials/{cred_id}"),
                    Some(json!({
                        "budget_usd": budget_usd,
                        "max_requests": max_requests,
                        "window_secs": window_secs,
                    })),
                    auth_headers,
                )
                .await?
            } else if let Some(model_id) = model {
                send_json_request_with_headers(
                    client,
                    Method::PUT,
                    &format!("/v1/llm/providers/{provider}/models"),
                    Some(json!({
                        "model_budgets": [{
                            "model_id": model_id,
                            "budget_usd": budget_usd,
                            "max_requests": max_requests,
                        }]
                    })),
                    auth_headers,
                )
                .await?
            } else {
                send_json_request_with_headers(
                    client,
                    Method::PATCH,
                    &format!("/v1/llm/providers/{provider}/budget"),
                    Some(json!({
                        "budget_usd": budget_usd,
                        "max_requests": max_requests,
                        "window_secs": window_secs,
                        "clear_budget": clear,
                    })),
                    auth_headers,
                )
                .await?
            };
            if as_json {
                println!("{}", serde_json::to_string_pretty(&val)?);
            } else {
                println!("Updated LLM budget for {provider}.");
            }
        }
        LlmCommands::Routes { json: as_json } => {
            let val = send_json_request_with_headers(
                client,
                Method::GET,
                "/v1/llm/routes",
                None,
                auth_headers,
            )
            .await?;
            if as_json {
                println!("{}", serde_json::to_string_pretty(&val)?);
            } else {
                let routes = parse_public_routes_value(&val)?;
                print!("{}", format_llm_routes_styled(&routes, use_color()));
            }
        }
        LlmCommands::Budgets { json: as_json } => {
            let val = send_json_request_with_headers(
                client,
                Method::GET,
                "/v1/llm/budgets",
                None,
                auth_headers,
            )
            .await?;
            if as_json {
                println!("{}", serde_json::to_string_pretty(&val)?);
            } else {
                let report = parse_budget_report_value(&val)?;
                print!("{}", format_llm_budgets_styled(&report, use_color()));
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_model_selection_by_index_and_name() {
        let avail = vec![
            "claude-haiku-4-5".to_string(),
            "claude-sonnet-4-5".to_string(),
            "claude-opus-4-6".to_string(),
        ];
        assert_eq!(
            parse_model_selection_input("1, 3, custom-model, 1", &avail),
            vec![
                "claude-haiku-4-5".to_string(),
                "claude-opus-4-6".to_string(),
                "custom-model".to_string(),
            ]
        );
    }
}
