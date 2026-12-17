mod llm;
mod terminal;
mod tools;
mod ui;

use std::env;
use std::io::{self, IsTerminal, Read as _, Write as _};
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use clap::{Parser, Subcommand};
use tokio::sync::mpsc;
use vakhta_client::{
    ClientConnectionConfig, PublicLlmRoute, VakhtaClient, build_auth_headers, fetch_public_routes,
    format_llm_routes_styled,
};

use crate::llm::{ActiveModel, ChatMessage, estimate_context_tokens, select_model, stream_turn};
use crate::terminal::{KeyEvent, RawTerminalGuard, sanitize_terminal_text, spawn_stdin_reader};
use crate::tools::{check_python_setup, execute_tool, find_python_executable, run_shell_command};
use crate::ui::{
    ConnectionState, DraftEditor, OMP_VERSION_TAG, StatusBarState, TerminalUi,
    format_context_window, format_cwd,
};

const MAX_TOOL_ROUNDS: usize = 12;

#[derive(Debug, Parser)]
#[command(
    name = "omp",
    version = "0.1.0 (vakhta-rust)",
    about = "Fast native vakhta coding agent client",
    disable_version_flag = true
)]
struct Cli {
    /// Print version information and exit.
    #[arg(short = 'v', short_alias = 'V', long = "version")]
    version: bool,

    /// Non-interactive print mode: send a single prompt and exit.
    #[arg(short = 'p', long = "print")]
    print_mode: bool,

    /// Preferred model or route/model selector (e.g. `claude-opus-4-6` or `openai/gpt-5.4`).
    #[arg(short = 'm', long = "model")]
    model: Option<String>,

    /// Accepted for CLI parity with upstream omp.
    #[arg(long = "allow-home", hide = true)]
    allow_home: bool,

    /// Accepted for CLI parity with upstream omp.
    #[arg(long = "no-session", hide = true)]
    no_session: bool,

    /// Accepted for CLI parity with upstream omp.
    #[arg(short = 'e', long = "extension", hide = true)]
    extension: Vec<String>,

    /// Accepted for CLI parity with upstream omp.
    #[arg(long = "prepaint", hide = true)]
    prepaint: Option<String>,

    /// Base HTTP or HTTPS URL of the vakhta control plane.
    #[arg(long, env = "VAKHTA_SERVER_URL")]
    server: Option<String>,

    /// Path to a PEM CA certificate bundle trusted for HTTPS connections.
    #[arg(long, env = "VAKHTA_TLS_CA")]
    tls_ca: Option<PathBuf>,

    /// Path to a PEM client certificate chain presented for mTLS authentication.
    #[arg(long, env = "VAKHTA_TLS_CERT")]
    tls_cert: Option<PathBuf>,

    /// Path to a PEM client private key paired with `--tls-cert`.
    #[arg(long, env = "VAKHTA_TLS_KEY")]
    tls_key: Option<PathBuf>,

    /// Optional SPIFFE identity URI attached via `X-SPIFFE-ID`.
    #[arg(long, env = "VAKHTA_SPIFFE_ID")]
    spiffe_id: Option<String>,

    /// Optional short-lived step-up grant token attached via `X-Step-Up-Token`.
    #[arg(long, env = "VAKHTA_STEP_UP_TOKEN")]
    step_up_token: Option<String>,

    /// Optional vakhta session ID attached to LLM gateway requests.
    #[arg(long, env = "VAKHTA_SESSION_ID")]
    session_id: Option<String>,

    #[command(subcommand)]
    command: Option<Commands>,

    /// Optional initial prompt words.
    #[arg(trailing_var_arg = true)]
    prompt: Vec<String>,
}

#[derive(Debug, Subcommand)]
enum Commands {
    /// Inspect or verify local tool integrations (e.g. `omp setup python --check`).
    Setup {
        #[command(subcommand)]
        target: SetupTarget,
    },
}

#[derive(Debug, Subcommand)]
enum SetupTarget {
    /// Verify local Python 3 availability for tool execution.
    Python {
        /// Check that Python 3 is installed and runnable.
        #[arg(long)]
        check: bool,
    },
}

#[derive(Clone)]
struct GatewayContext {
    server_url: String,
    spiffe_id: Option<String>,
    session_id: Option<String>,
    client: Option<VakhtaClient>,
    auth_headers: Vec<(&'static str, String)>,
    init_error: Option<String>,
}

impl GatewayContext {
    fn from_cli(cli: &Cli) -> Self {
        let server_url = cli
            .server
            .clone()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| "https://10.78.0.1:8443".to_string());
        let auth_headers =
            build_auth_headers(cli.spiffe_id.as_deref(), cli.step_up_token.as_deref());

        let has_creds = cli.tls_cert.is_some()
            || cli.tls_key.is_some()
            || cli.spiffe_id.is_some()
            || server_url.starts_with("http://");

        if !has_creds {
            return Self {
                server_url,
                spiffe_id: cli.spiffe_id.clone(),
                session_id: cli.session_id.clone(),
                client: None,
                auth_headers,
                init_error: Some(
                    "not connected to vakhtad (no SPIFFE mTLS credentials)".to_string(),
                ),
            };
        }

        let cfg = ClientConnectionConfig {
            server: server_url.clone(),
            tls_ca: cli.tls_ca.clone(),
            tls_cert: cli.tls_cert.clone(),
            tls_key: cli.tls_key.clone(),
        };
        match VakhtaClient::connect(&cfg) {
            Ok(client) => Self {
                server_url,
                spiffe_id: cli.spiffe_id.clone(),
                session_id: cli.session_id.clone(),
                client: Some(client),
                auth_headers,
                init_error: None,
            },
            Err(err) => Self {
                server_url,
                spiffe_id: cli.spiffe_id.clone(),
                session_id: cli.session_id.clone(),
                client: None,
                auth_headers,
                init_error: Some(err.to_string()),
            },
        }
    }

    async fn fetch_routes(&self) -> Result<Vec<PublicLlmRoute>, String> {
        let Some(ref client) = self.client else {
            return Err(self
                .init_error
                .clone()
                .unwrap_or_else(|| "vakhtad client not configured".to_string()));
        };
        match fetch_public_routes(client, &self.auth_headers).await {
            Ok(Some(routes)) => Ok(routes),
            Ok(None) => Ok(Vec::new()),
            Err(err) => Err(err.to_string()),
        }
    }
}

enum BgEvent {
    RoutesLoaded(Result<Vec<PublicLlmRoute>, String>),
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> ExitCode {
    let cli = Cli::parse();

    if cli.version {
        println!("omp {OMP_VERSION_TAG} (vakhta-rust)");
        return ExitCode::SUCCESS;
    }

    if let Some(Commands::Setup {
        target: SetupTarget::Python { check: _ },
    }) = cli.command
    {
        return match check_python_setup().await {
            Ok(msg) => {
                print!("{msg}");
                ExitCode::SUCCESS
            }
            Err(err) => {
                eprintln!("{err}");
                ExitCode::FAILURE
            }
        };
    }

    let gateway = GatewayContext::from_cli(&cli);
    let initial_prompt = if !cli.prompt.is_empty() {
        Some(cli.prompt.join(" "))
    } else if cli.print_mode || !io::stdin().is_terminal() {
        let mut piped = String::new();
        let _ = io::stdin().read_to_string(&mut piped);
        let trimmed = piped.trim().to_string();
        if trimmed.is_empty() {
            None
        } else {
            Some(trimmed)
        }
    } else {
        None
    };

    if cli.print_mode || (!io::stdin().is_terminal() && initial_prompt.is_some()) {
        let Some(prompt) = initial_prompt else {
            eprintln!("error: no prompt provided in print mode");
            return ExitCode::FAILURE;
        };
        return run_non_interactive(&gateway, cli.model.as_deref(), &prompt).await;
    }

    if !io::stdin().is_terminal() || !io::stdout().is_terminal() {
        eprintln!(
            "omp: interactive mode requires a TTY (pass -p <prompt> for non-interactive use)"
        );
        return ExitCode::FAILURE;
    }

    match run_interactive(&gateway, cli.model.as_deref(), initial_prompt).await {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("omp: {err}");
            ExitCode::FAILURE
        }
    }
}

async fn run_non_interactive(
    gateway: &GatewayContext,
    requested_model: Option<&str>,
    prompt: &str,
) -> ExitCode {
    let routes = match gateway.fetch_routes().await {
        Ok(r) => r,
        Err(err) => {
            eprintln!(
                "omp: failed to fetch LLM routes from {}: {err}",
                gateway.server_url
            );
            return ExitCode::FAILURE;
        }
    };
    let Some(model) = select_model(&routes, requested_model) else {
        eprintln!(
            "omp: no brokered LLM routes configured on {}",
            gateway.server_url
        );
        return ExitCode::FAILURE;
    };
    let mut messages = vec![ChatMessage::User(prompt.to_string())];
    match run_agent_loop(gateway, &model, &mut messages, false).await {
        Ok(_) => {
            println!();
            ExitCode::SUCCESS
        }
        Err(err) => {
            eprintln!("omp: {err}");
            ExitCode::FAILURE
        }
    }
}

async fn run_interactive(
    gateway: &GatewayContext,
    requested_model: Option<&str>,
    initial_prompt: Option<String>,
) -> io::Result<()> {
    let mut raw_guard = RawTerminalGuard::enter()?;
    let stdin_paused = Arc::new(AtomicBool::new(false));
    let mut key_rx = spawn_stdin_reader(Arc::clone(&stdin_paused));

    let mut status = StatusBarState {
        model_label: requested_model
            .map(sanitize_terminal_text)
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "default".to_string()),
        cwd_label: format_cwd(),
        context_percent: 1,
        context_window_label: "256K".to_string(),
        connection: if gateway.client.is_some() {
            ConnectionState::Connecting
        } else {
            ConnectionState::Offline(
                gateway
                    .init_error
                    .clone()
                    .unwrap_or_else(|| "offline".to_string()),
            )
        },
    };
    let mut editor = DraftEditor::default();
    let mut ui = TerminalUi::new();

    // Paint the full ready screen IMMEDIATELY before any network I/O!
    ui.paint_initial_screen(&status, &editor)?;

    let (bg_tx, mut bg_rx) = mpsc::unbounded_channel::<BgEvent>();
    if gateway.client.is_some() {
        let gw_clone = gateway.clone();
        let tx = bg_tx.clone();
        tokio::spawn(async move {
            let res = gw_clone.fetch_routes().await;
            let _ = tx.send(BgEvent::RoutesLoaded(res));
        });
    }

    let mut routes: Vec<PublicLlmRoute> = Vec::new();
    let mut active_model: Option<ActiveModel> = None;
    let mut messages: Vec<ChatMessage> = Vec::new();
    let requested_owned = requested_model.map(str::to_string);

    if let Some(prompt) = initial_prompt {
        editor.insert_str(&prompt);
        ui.redraw_composer(&editor)?;
    }

    loop {
        tokio::select! {
            biased;
            Some(bg) = bg_rx.recv() => {
                match bg {
                    BgEvent::RoutesLoaded(Ok(loaded)) => {
                        routes = loaded;
                        active_model = select_model(&routes, requested_owned.as_deref());
                        if let Some(ref model) = active_model {
                            status.model_label = sanitize_terminal_text(&model.model_id);
                            status.context_window_label = format_context_window(model.context_window);
                            status.connection = ConnectionState::Connected;
                        } else {
                            status.model_label = "no-models".to_string();
                            status.connection = ConnectionState::Connected;
                        }
                        status.cwd_label = format_cwd();
                        let _ = ui.refresh_status_above_composer(&status, &editor);
                    }
                    BgEvent::RoutesLoaded(Err(err)) => {
                        status.connection = ConnectionState::Offline(err);
                        let _ = ui.refresh_status_above_composer(&status, &editor);
                    }
                }
            }
            maybe_key = key_rx.recv() => {
                let Some(key) = maybe_key else {
                    break;
                };
                match key {
                    KeyEvent::Eof => {
                        break;
                    }
                    KeyEvent::CtrlD => {
                        if editor.is_empty() {
                            break;
                        }
                        editor.delete();
                        ui.redraw_composer(&editor)?;
                    }
                    KeyEvent::CtrlC => {
                        if editor.is_empty() {
                            break;
                        }
                        editor.clear();
                        ui.redraw_composer(&editor)?;
                    }
                    KeyEvent::Char(ch) => {
                        editor.insert_char(ch);
                        ui.redraw_composer(&editor)?;
                    }
                    KeyEvent::Paste(text) => {
                        editor.insert_str(&text);
                        ui.redraw_composer(&editor)?;
                    }
                    KeyEvent::Backspace => {
                        editor.backspace();
                        ui.redraw_composer(&editor)?;
                    }
                    KeyEvent::Delete => {
                        editor.delete();
                        ui.redraw_composer(&editor)?;
                    }
                    KeyEvent::Left => {
                        editor.move_left();
                        ui.redraw_composer(&editor)?;
                    }
                    KeyEvent::Right => {
                        editor.move_right();
                        ui.redraw_composer(&editor)?;
                    }
                    KeyEvent::Up => {
                        editor.history_prev();
                        ui.redraw_composer(&editor)?;
                    }
                    KeyEvent::Down => {
                        editor.history_next();
                        ui.redraw_composer(&editor)?;
                    }
                    KeyEvent::Home | KeyEvent::CtrlA => {
                        editor.move_home();
                        ui.redraw_composer(&editor)?;
                    }
                    KeyEvent::End | KeyEvent::CtrlE => {
                        editor.move_end();
                        ui.redraw_composer(&editor)?;
                    }
                    KeyEvent::CtrlU => {
                        editor.clear_to_start();
                        ui.redraw_composer(&editor)?;
                    }
                    KeyEvent::CtrlK => {
                        editor.clear_to_end();
                        ui.redraw_composer(&editor)?;
                    }
                    KeyEvent::CtrlW => {
                        editor.delete_prev_word();
                        ui.redraw_composer(&editor)?;
                    }
                    KeyEvent::CtrlL => {
                        status.cwd_label = format_cwd();
                        ui.paint_initial_screen(&status, &editor)?;
                    }
                    KeyEvent::Tab => {}
                    KeyEvent::Enter => {
                        let line = editor.submit();
                        let trimmed = line.trim();
                        if trimmed.is_empty() {
                            ui.redraw_composer(&editor)?;
                            continue;
                        }

                        // Move to a fresh output line cleanly.
                        {
                            let mut out = io::stdout().lock();
                            write!(out, "\r\n")?;
                            out.flush()?;
                        }

                        // Exit commands
                        if matches!(trimmed, "/exit" | "/quit" | "exit" | "quit") {
                            break;
                        }

                        // Suspend raw mode while executing commands or streaming output.
                        stdin_paused.store(true, Ordering::SeqCst);
                        raw_guard.suspend();

                        let mut clear_screen = false;
                        if let Some(cmd) = trimmed.strip_prefix("!!") {
                            handle_bang_command(cmd.trim(), false, &mut messages).await;
                        } else if let Some(cmd) = trimmed.strip_prefix('!') {
                            handle_bang_command(cmd.trim(), true, &mut messages).await;
                        } else if trimmed.starts_with('/') {
                            clear_screen = handle_slash_command(
                                trimmed,
                                gateway,
                                &mut routes,
                                &mut active_model,
                                &mut status,
                                &mut messages,
                            )
                            .await;
                        } else {
                            handle_user_prompt(
                                trimmed,
                                gateway,
                                &mut routes,
                                &mut active_model,
                                &mut status,
                                &mut messages,
                            )
                            .await;
                        }

                        // Update context usage % and cwd.
                        status.cwd_label = format_cwd();
                        update_context_percent(&mut status, active_model.as_ref(), &messages, None);

                        raw_guard.resume()?;
                        stdin_paused.store(false, Ordering::SeqCst);

                        if clear_screen {
                            ui.paint_initial_screen(&status, &editor)?;
                        } else {
                            ui.paint_prompt_block(&status, &editor)?;
                        }
                    }
                }
            }
        }
    }

    drop(raw_guard);
    println!();
    Ok(())
}

async fn handle_bang_command(cmd: &str, attach_to_context: bool, messages: &mut Vec<ChatMessage>) {
    if cmd.is_empty() {
        return;
    }
    let prefix = if attach_to_context { "!" } else { "!!" };
    println!("\x1b[2m$ {cmd}\x1b[0m");
    let (out, is_err) = run_shell_command(cmd, 60).await;
    if !out.is_empty() {
        print!("{out}");
        if !out.ends_with('\n') {
            println!();
        }
    }
    if attach_to_context {
        let status_note = if is_err { " (error)" } else { "" };
        messages.push(ChatMessage::User(format!(
            "Shell command `{cmd}`{status_note} output:\n```\n{out}\n```"
        )));
    } else {
        let _ = prefix;
    }
}

async fn handle_slash_command(
    input: &str,
    gateway: &GatewayContext,
    routes: &mut Vec<PublicLlmRoute>,
    active_model: &mut Option<ActiveModel>,
    status: &mut StatusBarState,
    messages: &mut Vec<ChatMessage>,
) -> bool {
    let mut parts = input.splitn(2, char::is_whitespace);
    let cmd = parts.next().unwrap_or("");
    let rest = parts.next().unwrap_or("").trim();

    match cmd {
        "/help" => {
            println!("\x1b[1momp commands\x1b[0m");
            println!(
                "  \x1b[36m/models\x1b[0m          List brokered vakhta LLM routes and models"
            );
            println!(
                "  \x1b[36m/model <name>\x1b[0m    Switch active model (exact ID, route/id, or substring)"
            );
            println!(
                "  \x1b[36m/status\x1b[0m          Show control-plane, model, and Python status"
            );
            println!(
                "  \x1b[36m/vakhta <args>\x1b[0m   Run vakhta CLI inline (e.g. /vakhta sessions)"
            );
            println!("  \x1b[36m/clear\x1b[0m           Clear conversation history and repaint");
            println!(
                "  \x1b[36m!<cmd>\x1b[0m           Run bash command and add output to context"
            );
            println!(
                "  \x1b[36m!!<cmd>\x1b[0m          Run bash command without adding to context"
            );
            println!(
                "  \x1b[36m/exit\x1b[0m            Exit omp (or press Ctrl+D on empty prompt)"
            );
            false
        }
        "/clear" => {
            messages.clear();
            status.context_percent = 1;
            true
        }
        "/models" => {
            match gateway.fetch_routes().await {
                Ok(live) => {
                    *routes = live;
                    if active_model.is_none() {
                        *active_model = select_model(routes, None);
                        if let Some(ref m) = active_model {
                            status.model_label = sanitize_terminal_text(&m.model_id);
                            status.context_window_label = format_context_window(m.context_window);
                        }
                    }
                    status.connection = ConnectionState::Connected;
                    print!("{}", format_llm_routes_styled(routes, true));
                }
                Err(err) => {
                    status.connection = ConnectionState::Offline(err.clone());
                    println!(
                        "\x1b[33mFailed to query {}: {err}\x1b[0m",
                        gateway.server_url
                    );
                }
            }
            false
        }
        "/model" => {
            if rest.is_empty() {
                if let Some(ref m) = active_model {
                    println!(
                        "Active model: \x1b[36m{}/{}\x1b[0m (protocol={}, context={})",
                        m.route,
                        m.model_id,
                        m.protocol,
                        format_context_window(m.context_window)
                    );
                } else {
                    println!("No active model selected. Run `/models` to list brokered routes.");
                }
                return false;
            }
            if routes.is_empty() {
                if let Ok(live) = gateway.fetch_routes().await {
                    *routes = live;
                    status.connection = ConnectionState::Connected;
                }
            }
            if let Some(picked) = select_model(routes, Some(rest)) {
                status.model_label = sanitize_terminal_text(&picked.model_id);
                status.context_window_label = format_context_window(picked.context_window);
                println!(
                    "Switched model to \x1b[36m{}/{}\x1b[0m ({})",
                    picked.route, picked.model_id, picked.protocol
                );
                *active_model = Some(picked);
            } else {
                println!(
                    "\x1b[33mNo brokered route matched '{rest}'. Run `/models` to see available models.\x1b[0m"
                );
            }
            false
        }
        "/status" => {
            println!("Control plane: {}", gateway.server_url);
            if let Some(ref spiffe) = gateway.spiffe_id {
                println!("SPIFFE ID:     {spiffe}");
            }
            match &status.connection {
                ConnectionState::Connected => println!("Connection:    \x1b[32mconnected\x1b[0m"),
                ConnectionState::Connecting => {
                    println!("Connection:    \x1b[33mconnecting...\x1b[0m")
                }
                ConnectionState::Offline(reason) => {
                    println!("Connection:    \x1b[33moffline ({reason})\x1b[0m");
                }
            }
            if let Some(ref m) = active_model {
                println!(
                    "Active model:  {}/{} ({}, {})",
                    m.route,
                    m.model_id,
                    m.protocol,
                    format_context_window(m.context_window)
                );
            } else {
                println!("Active model:  none");
            }
            let py = find_python_executable()
                .map(|p| p.display().to_string())
                .unwrap_or_else(|| "not found".to_string());
            println!("Python:        {py}");
            println!("Messages:      {}", messages.len());
            false
        }
        "/vakhta" => {
            let vakhta_bin = env::var("VAKHTA_BIN").unwrap_or_else(|_| "vakhta".to_string());
            let full_cmd = if rest.is_empty() {
                format!("{vakhta_bin} --help")
            } else {
                format!("{vakhta_bin} {rest}")
            };
            let (out, _) = run_shell_command(&full_cmd, 30).await;
            if !out.is_empty() {
                print!("{out}");
                if !out.ends_with('\n') {
                    println!();
                }
            }
            false
        }
        other => {
            println!(
                "\x1b[33mUnknown command '{other}'. Type `/help` for available commands.\x1b[0m"
            );
            false
        }
    }
}

async fn handle_user_prompt(
    prompt: &str,
    gateway: &GatewayContext,
    routes: &mut Vec<PublicLlmRoute>,
    active_model: &mut Option<ActiveModel>,
    status: &mut StatusBarState,
    messages: &mut Vec<ChatMessage>,
) {
    if active_model.is_none() {
        match gateway.fetch_routes().await {
            Ok(live) => {
                *routes = live;
                *active_model = select_model(routes, None);
                status.connection = ConnectionState::Connected;
                if let Some(ref m) = active_model {
                    status.model_label = sanitize_terminal_text(&m.model_id);
                    status.context_window_label = format_context_window(m.context_window);
                }
            }
            Err(err) => {
                status.connection = ConnectionState::Offline(err.clone());
                println!(
                    "\x1b[33mCannot reach vakhta LLM gateway ({}): {err}\x1b[0m",
                    gateway.server_url
                );
                println!("\x1b[2mLocal commands (`!cmd`, `/status`, `/help`) work offline.\x1b[0m");
                return;
            }
        }
    }

    let Some(model) = active_model.clone() else {
        println!(
            "\x1b[33mNo brokered LLM models are configured on {}.\x1b[0m",
            gateway.server_url
        );
        println!("\x1b[2mConfigure a provider with `vakhta login` or run `!cmd` locally.\x1b[0m");
        return;
    };

    messages.push(ChatMessage::User(prompt.to_string()));
    match run_agent_loop(gateway, &model, messages, true).await {
        Ok(reported_tokens) => {
            update_context_percent(status, Some(&model), messages, reported_tokens);
        }
        Err(err) => {
            println!("\x1b[31merror: {err}\x1b[0m");
        }
    }
}

async fn run_agent_loop(
    gateway: &GatewayContext,
    model: &ActiveModel,
    messages: &mut Vec<ChatMessage>,
    interactive: bool,
) -> Result<Option<u64>, String> {
    let Some(ref client) = gateway.client else {
        return Err(gateway
            .init_error
            .clone()
            .unwrap_or_else(|| "vakhtad client not configured".to_string()));
    };

    let mut latest_tokens: Option<u64> = None;

    for _round in 0..MAX_TOOL_ROUNDS {
        let mut printed_any = false;
        let turn = stream_turn(
            client,
            &gateway.auth_headers,
            gateway.session_id.as_deref(),
            model,
            messages,
            |delta| {
                printed_any = true;
                let mut out = io::stdout().lock();
                let _ = out.write_all(delta.as_bytes());
                let _ = out.flush();
            },
        )
        .await?;

        if printed_any && !turn.text.ends_with('\n') {
            println!();
        }
        if let Some(in_tok) = turn.input_tokens {
            latest_tokens = Some(in_tok + turn.output_tokens.unwrap_or(0));
        }

        let tool_calls = turn.tool_calls.clone();
        messages.push(ChatMessage::Assistant {
            text: turn.text,
            tool_calls: tool_calls.clone(),
        });

        if tool_calls.is_empty() {
            return Ok(latest_tokens);
        }

        for tc in tool_calls {
            if interactive {
                let preview = summarize_tool_call(&tc.name, &tc.arguments);
                println!("\x1b[2m[tool: {}] {preview}\x1b[0m", tc.name);
            }
            let (result_text, is_error) = execute_tool(&tc.name, &tc.arguments).await;
            if interactive {
                let first_line = result_text.lines().next().unwrap_or("(no output)");
                let color = if is_error { "\x1b[33m" } else { "\x1b[2m" };
                println!("{color}  -> {}\x1b[0m", sanitize_terminal_text(first_line));
            }
            messages.push(ChatMessage::ToolResult {
                call_id: tc.id,
                tool_name: tc.name,
                content: result_text,
                is_error,
            });
        }
    }

    Ok(latest_tokens)
}

fn summarize_tool_call(name: &str, args: &serde_json::Value) -> String {
    let raw = match name {
        "bash" => args.get("command").and_then(|v| v.as_str()).unwrap_or(""),
        "read" | "write" | "edit" => args.get("path").and_then(|v| v.as_str()).unwrap_or(""),
        "python" => args
            .get("code")
            .and_then(|v| v.as_str())
            .and_then(|s| s.lines().next())
            .unwrap_or(""),
        _ => "",
    };
    let clean = sanitize_terminal_text(raw);
    if clean.chars().count() > 72 {
        let mut s: String = clean.chars().take(69).collect();
        s.push_str("...");
        s
    } else {
        clean
    }
}

fn update_context_percent(
    status: &mut StatusBarState,
    model: Option<&ActiveModel>,
    messages: &[ChatMessage],
    reported_tokens: Option<u64>,
) {
    let window = u64::from(model.and_then(|m| m.context_window).unwrap_or(256_000)).max(1);
    let tokens = reported_tokens.unwrap_or_else(|| estimate_context_tokens(messages));
    let pct = ((tokens.saturating_mul(100)) / window).clamp(1, 100) as u8;
    status.context_percent = pct;
}
