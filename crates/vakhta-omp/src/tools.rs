use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::Duration;

use serde_json::{Value, json};
use tokio::process::Command;

const MAX_TOOL_OUTPUT_BYTES: usize = 24 * 1024;
const DEFAULT_CMD_TIMEOUT_SECS: u64 = 30;

#[derive(Debug, Clone)]
pub struct ToolDefinition {
    pub name: &'static str,
    pub description: &'static str,
    pub parameters: Value,
}

#[must_use]
pub fn builtin_tool_definitions() -> Vec<ToolDefinition> {
    vec![
        ToolDefinition {
            name: "bash",
            description: "Execute a shell command in the local Linux environment and return stdout, stderr, and exit code.",
            parameters: json!({
                "type": "object",
                "properties": {
                    "command": {
                        "type": "string",
                        "description": "Shell command to execute via bash -c."
                    },
                    "timeout_secs": {
                        "type": "integer",
                        "description": "Optional timeout in seconds (default 30, max 120)."
                    }
                },
                "required": ["command"]
            }),
        },
        ToolDefinition {
            name: "python",
            description: "Run Python 3 code using the local python3 interpreter and return stdout/stderr.",
            parameters: json!({
                "type": "object",
                "properties": {
                    "code": {
                        "type": "string",
                        "description": "Python 3 source code to execute."
                    }
                },
                "required": ["code"]
            }),
        },
        ToolDefinition {
            name: "read",
            description: "Read a UTF-8 text file from disk, optionally bounded by 1-based offset and limit lines.",
            parameters: json!({
                "type": "object",
                "properties": {
                    "path": { "type": "string", "description": "File path to read." },
                    "offset": { "type": "integer", "description": "Optional 1-based starting line number." },
                    "limit": { "type": "integer", "description": "Optional maximum number of lines to return." }
                },
                "required": ["path"]
            }),
        },
        ToolDefinition {
            name: "write",
            description: "Write UTF-8 text content to a file, creating parent directories if needed.",
            parameters: json!({
                "type": "object",
                "properties": {
                    "path": { "type": "string", "description": "Destination file path." },
                    "content": { "type": "string", "description": "Full text content to write." }
                },
                "required": ["path", "content"]
            }),
        },
        ToolDefinition {
            name: "edit",
            description: "Replace an exact substring in an existing file.",
            parameters: json!({
                "type": "object",
                "properties": {
                    "path": { "type": "string", "description": "File path to modify." },
                    "old_text": { "type": "string", "description": "Exact existing text to replace." },
                    "new_text": { "type": "string", "description": "Replacement text." }
                },
                "required": ["path", "old_text", "new_text"]
            }),
        },
    ]
}

#[must_use]
pub fn anthropic_tools_json() -> Value {
    Value::Array(
        builtin_tool_definitions()
            .into_iter()
            .map(|t| {
                json!({
                    "name": t.name,
                    "description": t.description,
                    "input_schema": t.parameters,
                })
            })
            .collect(),
    )
}

#[must_use]
pub fn openai_chat_tools_json() -> Value {
    Value::Array(
        builtin_tool_definitions()
            .into_iter()
            .map(|t| {
                json!({
                    "type": "function",
                    "function": {
                        "name": t.name,
                        "description": t.description,
                        "parameters": t.parameters,
                    }
                })
            })
            .collect(),
    )
}

#[must_use]
pub fn openai_responses_tools_json() -> Value {
    Value::Array(
        builtin_tool_definitions()
            .into_iter()
            .map(|t| {
                json!({
                    "type": "function",
                    "name": t.name,
                    "description": t.description,
                    "parameters": t.parameters,
                })
            })
            .collect(),
    )
}

#[must_use]
pub fn gemini_tools_json() -> Value {
    json!([{
        "functionDeclarations": builtin_tool_definitions()
            .into_iter()
            .map(|t| {
                json!({
                    "name": t.name,
                    "description": t.description,
                    "parameters": t.parameters,
                })
            })
            .collect::<Vec<_>>()
    }])
}

/// Locates `python3` or `python` on `PATH` or at `/opt/vakhta/bin/python3`.
#[must_use]
pub fn find_python_executable() -> Option<PathBuf> {
    if let Ok(path_var) = env::var("PATH") {
        for dir in env::split_paths(&path_var) {
            for candidate in ["python3", "python"] {
                let full = dir.join(candidate);
                if is_executable_file(&full) {
                    return Some(full);
                }
            }
        }
    }
    let fallback = PathBuf::from("/opt/vakhta/bin/python3");
    if is_executable_file(&fallback) {
        return Some(fallback);
    }
    None
}

fn is_executable_file(path: &Path) -> bool {
    use std::os::unix::fs::PermissionsExt as _;
    fs::metadata(path)
        .map(|m| m.is_file() && (m.permissions().mode() & 0o111) != 0)
        .unwrap_or(false)
}

/// Implements `omp setup python --check`.
pub async fn check_python_setup() -> Result<String, String> {
    let Some(python_path) = find_python_executable() else {
        return Err(
            "Python executable not found on PATH. Install Python 3.8+ or add python3 to PATH."
                .to_string(),
        );
    };
    let output = Command::new(&python_path)
        .arg("--version")
        .stdin(Stdio::null())
        .output()
        .await
        .map_err(|err| format!("failed to run {}: {err}", python_path.display()))?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(format!(
            "{} --version exited with {}: {}",
            python_path.display(),
            output.status,
            stderr.trim()
        ));
    }

    let version_raw = if !output.stdout.is_empty() {
        String::from_utf8_lossy(&output.stdout).trim().to_string()
    } else {
        String::from_utf8_lossy(&output.stderr).trim().to_string()
    };

    Ok(format!(
        "Python: {} ({version_raw})\n\n✓ Python execution is ready\n",
        python_path.display()
    ))
}

/// Executes a local tool call requested by the LLM.
pub async fn execute_tool(name: &str, args: &Value) -> (String, bool) {
    match name {
        "bash" => {
            let Some(command) = args.get("command").and_then(Value::as_str) else {
                return ("error: missing required 'command' string".to_string(), true);
            };
            let timeout_secs = args
                .get("timeout_secs")
                .and_then(Value::as_u64)
                .unwrap_or(DEFAULT_CMD_TIMEOUT_SECS)
                .clamp(1, 120);
            run_shell_command(command, timeout_secs).await
        }
        "python" => {
            let Some(code) = args.get("code").and_then(Value::as_str) else {
                return ("error: missing required 'code' string".to_string(), true);
            };
            let Some(python) = find_python_executable() else {
                return (
                    "error: python3 executable not found on PATH".to_string(),
                    true,
                );
            };
            run_process(&python, &["-c", code], DEFAULT_CMD_TIMEOUT_SECS).await
        }
        "read" => {
            let Some(path) = args.get("path").and_then(Value::as_str) else {
                return ("error: missing required 'path' string".to_string(), true);
            };
            let offset = args
                .get("offset")
                .and_then(Value::as_u64)
                .map(|n| n.saturating_sub(1) as usize)
                .unwrap_or(0);
            let limit = args
                .get("limit")
                .and_then(Value::as_u64)
                .map(|n| n as usize)
                .unwrap_or(400);
            match fs::read_to_string(path) {
                Ok(content) => {
                    let lines: Vec<&str> = content.lines().collect();
                    let end = (offset + limit).min(lines.len());
                    if offset >= lines.len() {
                        return (String::new(), false);
                    }
                    let mut out = String::new();
                    for (idx, line) in lines[offset..end].iter().enumerate() {
                        use std::fmt::Write as _;
                        let _ = writeln!(out, "{:>5}| {line}", offset + idx + 1);
                    }
                    (truncate_output(out), false)
                }
                Err(err) => (format!("error reading {path}: {err}"), true),
            }
        }
        "write" => {
            let Some(path) = args.get("path").and_then(Value::as_str) else {
                return ("error: missing required 'path' string".to_string(), true);
            };
            let Some(content) = args.get("content").and_then(Value::as_str) else {
                return ("error: missing required 'content' string".to_string(), true);
            };
            let p = Path::new(path);
            if let Some(parent) = p.parent().filter(|parent| !parent.as_os_str().is_empty()) {
                if let Err(err) = fs::create_dir_all(parent) {
                    return (
                        format!("error creating directory {}: {err}", parent.display()),
                        true,
                    );
                }
            }
            match fs::write(p, content) {
                Ok(()) => (format!("wrote {} bytes to {path}", content.len()), false),
                Err(err) => (format!("error writing {path}: {err}"), true),
            }
        }
        "edit" => {
            let Some(path) = args.get("path").and_then(Value::as_str) else {
                return ("error: missing required 'path' string".to_string(), true);
            };
            let Some(old_text) = args.get("old_text").and_then(Value::as_str) else {
                return (
                    "error: missing required 'old_text' string".to_string(),
                    true,
                );
            };
            let Some(new_text) = args.get("new_text").and_then(Value::as_str) else {
                return (
                    "error: missing required 'new_text' string".to_string(),
                    true,
                );
            };
            match fs::read_to_string(path) {
                Ok(content) => {
                    let count = content.matches(old_text).count();
                    if count == 0 {
                        return (format!("error: old_text not found in {path}"), true);
                    }
                    if count > 1 {
                        return (
                            format!(
                                "error: old_text matched {count} locations in {path}; provide more context"
                            ),
                            true,
                        );
                    }
                    let updated = content.replacen(old_text, new_text, 1);
                    match fs::write(path, updated) {
                        Ok(()) => (format!("updated {path}"), false),
                        Err(err) => (format!("error writing {path}: {err}"), true),
                    }
                }
                Err(err) => (format!("error reading {path}: {err}"), true),
            }
        }
        other => (format!("error: unknown tool '{other}'"), true),
    }
}

pub async fn run_shell_command(command: &str, timeout_secs: u64) -> (String, bool) {
    let shell = if Path::new("/opt/vakhta/bin/bash").exists() {
        Path::new("/opt/vakhta/bin/bash")
    } else if Path::new("/bin/bash").exists() {
        Path::new("/bin/bash")
    } else {
        Path::new("/bin/sh")
    };
    run_process(shell, &["-c", command], timeout_secs).await
}

async fn run_process(program: &Path, args: &[&str], timeout_secs: u64) -> (String, bool) {
    let mut cmd = Command::new(program);
    cmd.args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);

    let fut = cmd.output();
    match tokio::time::timeout(Duration::from_secs(timeout_secs), fut).await {
        Ok(Ok(output)) => {
            let mut combined = String::new();
            if !output.stdout.is_empty() {
                combined.push_str(&String::from_utf8_lossy(&output.stdout));
            }
            if !output.stderr.is_empty() {
                if !combined.is_empty() && !combined.ends_with('\n') {
                    combined.push('\n');
                }
                combined.push_str(&String::from_utf8_lossy(&output.stderr));
            }
            let code = output.status.code().unwrap_or(-1);
            if !output.status.success() {
                if !combined.is_empty() && !combined.ends_with('\n') {
                    combined.push('\n');
                }
                combined.push_str(&format!("[exit status {code}]"));
            }
            (truncate_output(combined), !output.status.success())
        }
        Ok(Err(err)) => (
            format!("error executing {}: {err}", program.display()),
            true,
        ),
        Err(_) => (
            format!("error: command timed out after {timeout_secs}s"),
            true,
        ),
    }
}

fn truncate_output(text: String) -> String {
    if text.len() <= MAX_TOOL_OUTPUT_BYTES {
        return text;
    }
    let mut cut = MAX_TOOL_OUTPUT_BYTES;
    while cut > 0 && !text.is_char_boundary(cut) {
        cut -= 1;
    }
    let mut truncated = text[..cut].to_string();
    truncated.push_str("\n...[output truncated]");
    truncated
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn read_write_edit_tools_round_trip() {
        let dir =
            std::env::temp_dir().join(format!("vakhta-omp-tools-test-{}", std::process::id()));
        let _ = fs::create_dir_all(&dir);
        let file = dir.join("sample.txt");
        let path_str = file.to_string_lossy().into_owned();

        let (msg, is_err) = execute_tool(
            "write",
            &json!({ "path": path_str, "content": "alpha\nbeta\ngamma\n" }),
        )
        .await;
        assert!(!is_err, "{msg}");

        let (edited, is_err) = execute_tool(
            "edit",
            &json!({ "path": path_str, "old_text": "beta", "new_text": "BETA" }),
        )
        .await;
        assert!(!is_err, "{edited}");

        let (read_out, is_err) = execute_tool(
            "read",
            &json!({ "path": path_str, "offset": 1, "limit": 10 }),
        )
        .await;
        assert!(!is_err, "{read_out}");
        assert!(read_out.contains("BETA"));

        let _ = fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn bash_tool_runs_command() {
        let (out, is_err) = execute_tool("bash", &json!({ "command": "echo hello-omp" })).await;
        assert!(!is_err, "{out}");
        assert_eq!(out.trim(), "hello-omp");
    }
}
