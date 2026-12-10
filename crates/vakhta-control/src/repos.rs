use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Component, Path, PathBuf};
use std::process::Stdio;
use std::sync::atomic::{AtomicU64, Ordering};

use base64::Engine;
use base64::engine::general_purpose::STANDARD as B64;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use thiserror::Error;
use tokio::process::Command;

use crate::openbao::{OpenBaoClient, OpenBaoError};

/// Default OpenBao KV v2 mount storing git SSH identities and runtime secrets.
pub const DEFAULT_OPENBAO_KV_MOUNT: &str = "secret";
/// Maximum compressed tarball size returned by `POST /v1/repos/resolve` (50 MiB).
pub const MAX_REPO_ARCHIVE_BYTES: usize = 50 * 1024 * 1024;

static WORKDIR_SEQ: AtomicU64 = AtomicU64::new(1);

#[derive(Debug, Error)]
pub enum RepoBrokerError {
    #[error("invalid repository request: {0}")]
    BadRequest(String),
    #[error("OpenBao repository identity unavailable: {0}")]
    OpenBaoUnavailable(String),
    #[error("git repository resolution failed: {0}")]
    GitFailed(String),
    #[error("repository archive exceeds {MAX_REPO_ARCHIVE_BYTES} byte limit ({0} bytes)")]
    ArchiveTooLarge(usize),
    #[error("I/O error: {0}")]
    Io(String),
}

impl From<OpenBaoError> for RepoBrokerError {
    fn from(err: OpenBaoError) -> Self {
        Self::OpenBaoUnavailable(err.to_string())
    }
}

/// Supported git forge hosts backed by SSH identities in OpenBao.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum GitForgeProvider {
    GitHub,
    SourceHut,
}

impl GitForgeProvider {
    #[must_use]
    pub const fn host(self) -> &'static str {
        match self {
            Self::GitHub => "github.com",
            Self::SourceHut => "git.sr.ht",
        }
    }

    #[must_use]
    pub const fn openbao_path(self) -> &'static str {
        match self {
            Self::GitHub => "git/github",
            Self::SourceHut => "git/sourcehut",
        }
    }

    #[must_use]
    pub const fn all() -> [Self; 2] {
        [Self::GitHub, Self::SourceHut]
    }
}

/// Normalized repository locator parsed from user/agent input.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedRepoLocator {
    pub provider: GitForgeProvider,
    pub repo_path: String,
}

impl ParsedRepoLocator {
    /// Parse a GitHub or SourceHut repository locator in HTTPS, SSH, or `host/path` form.
    pub fn parse(raw: &str) -> Result<Self, RepoBrokerError> {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Err(RepoBrokerError::BadRequest(
                "repo must not be empty".to_string(),
            ));
        }
        if trimmed.starts_with('-') || trimmed.chars().any(char::is_whitespace) {
            return Err(RepoBrokerError::BadRequest(format!(
                "invalid repo locator: {trimmed}"
            )));
        }

        let (host, rest) = if let Some(after) = trimmed.strip_prefix("https://") {
            after.split_once('/').ok_or_else(|| {
                RepoBrokerError::BadRequest(format!("missing repository path in {trimmed}"))
            })?
        } else if let Some(after) = trimmed.strip_prefix("ssh://") {
            let without_user = after.split_once('@').map_or(after, |(_, h)| h);
            without_user.split_once('/').ok_or_else(|| {
                RepoBrokerError::BadRequest(format!("missing repository path in {trimmed}"))
            })?
        } else if let Some(after) = trimmed.strip_prefix("git@") {
            after.split_once(':').ok_or_else(|| {
                RepoBrokerError::BadRequest(format!("missing ':' in SSH locator {trimmed}"))
            })?
        } else {
            trimmed.split_once('/').ok_or_else(|| {
                RepoBrokerError::BadRequest(format!(
                    "expected host/owner/repo (github.com/... or git.sr.ht/~user/repo): {trimmed}"
                ))
            })?
        };

        let host_lc = host.to_ascii_lowercase();
        let provider = match host_lc.as_str() {
            "github.com" => GitForgeProvider::GitHub,
            "git.sr.ht" | "sr.ht" => GitForgeProvider::SourceHut,
            _ => {
                return Err(RepoBrokerError::BadRequest(format!(
                    "unsupported git host '{host}'; allowed hosts: github.com, git.sr.ht"
                )));
            }
        };

        let cleaned_path = rest
            .trim_matches('/')
            .strip_suffix(".git")
            .unwrap_or_else(|| rest.trim_matches('/'));
        let parts: Vec<&str> = cleaned_path.split('/').collect();
        if parts.len() != 2 || parts[0].is_empty() || parts[1].is_empty() {
            return Err(RepoBrokerError::BadRequest(format!(
                "expected owner/repo path for {}, got '{cleaned_path}'",
                provider.host()
            )));
        }
        for (idx, seg) in parts.iter().enumerate() {
            if *seg == "." || *seg == ".." || seg.starts_with('-') {
                return Err(RepoBrokerError::BadRequest(format!(
                    "invalid path segment '{seg}' in repo locator"
                )));
            }
            if provider == GitForgeProvider::SourceHut && idx == 0 && !seg.starts_with('~') {
                return Err(RepoBrokerError::BadRequest(format!(
                    "SourceHut owner must start with '~' (for example git.sr.ht/~user/repo), got '{seg}'"
                )));
            }
            let valid = seg
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.' | '~'));
            if !valid {
                return Err(RepoBrokerError::BadRequest(format!(
                    "disallowed character in repo segment '{seg}'"
                )));
            }
        }

        Ok(Self {
            provider,
            repo_path: format!("{}/{}", parts[0], parts[1]),
        })
    }

    #[must_use]
    pub fn ssh_url(&self, ssh_user: &str) -> String {
        match self.provider {
            GitForgeProvider::GitHub => format!("{ssh_user}@github.com:{}.git", self.repo_path),
            GitForgeProvider::SourceHut => format!("{ssh_user}@git.sr.ht:{}", self.repo_path),
        }
    }
}

pub fn validate_git_ref(raw: &str) -> Result<String, RepoBrokerError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(RepoBrokerError::BadRequest(
            "git ref must not be empty when specified".to_string(),
        ));
    }
    if trimmed.starts_with('-')
        || trimmed.contains("..")
        || trimmed.contains('\0')
        || trimmed.chars().any(char::is_whitespace)
    {
        return Err(RepoBrokerError::BadRequest(format!(
            "invalid git ref '{trimmed}'"
        )));
    }
    let valid = trimmed
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '/' | '-' | '_' | '.'));
    if !valid {
        return Err(RepoBrokerError::BadRequest(format!(
            "disallowed character in git ref '{trimmed}'"
        )));
    }
    Ok(trimmed.to_string())
}

pub fn validate_subpath(raw: &str) -> Result<PathBuf, RepoBrokerError> {
    let trimmed = raw.trim().trim_matches('/');
    if trimmed.is_empty() {
        return Err(RepoBrokerError::BadRequest(
            "subpath must not be empty when specified".to_string(),
        ));
    }
    let path = Path::new(trimmed);
    let mut normalized = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::Normal(seg) => normalized.push(seg),
            _ => {
                return Err(RepoBrokerError::BadRequest(format!(
                    "subpath must be a clean relative path: '{raw}'"
                )));
            }
        }
    }
    if normalized.as_os_str().is_empty() {
        return Err(RepoBrokerError::BadRequest(format!(
            "subpath must not be empty: '{raw}'"
        )));
    }
    Ok(normalized)
}

fn is_hex_commit_sha(ref_name: &str) -> bool {
    ref_name.len() == 40 && ref_name.bytes().all(|b| b.is_ascii_hexdigit())
}

/// Request payload for `POST /v1/repos/resolve`.
#[derive(Debug, Clone, Deserialize)]
pub struct RepoResolveRequest {
    pub repo: String,
    #[serde(default, alias = "ref")]
    pub ref_name: Option<String>,
    #[serde(default)]
    pub subpath: Option<String>,
}

/// Resolved repository archive returned to runners / `psi`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RepoResolveResponse {
    pub host: String,
    pub repo: String,
    pub ssh_url: String,
    pub openbao_path: String,
    pub resolved_ref: String,
    pub commit_sha: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subpath: Option<String>,
    pub file_count: usize,
    pub archive_bytes: usize,
    pub archive_tar_gz_b64: String,
}

/// Public summary of a configured OpenBao git SSH identity (never exposes key material).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RepoProviderStatus {
    pub host: String,
    pub openbao_path: String,
    pub configured: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ssh_user: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub account: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

struct EphemeralWorkdir {
    path: PathBuf,
    key_path: PathBuf,
}

impl EphemeralWorkdir {
    fn new() -> Result<Self, RepoBrokerError> {
        let seq = WORKDIR_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!("vakhta-repo-{}-{}", std::process::id(), seq));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).map_err(|e| RepoBrokerError::Io(e.to_string()))?;
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700))
            .map_err(|e| RepoBrokerError::Io(e.to_string()))?;
        let key_path = dir.join("id_ssh");
        Ok(Self {
            path: dir,
            key_path,
        })
    }

    fn write_ssh_key(&self, private_key_pem: &str) -> Result<(), RepoBrokerError> {
        let mut normalized = private_key_pem.trim_end().to_string();
        normalized.push('\n');
        fs::write(&self.key_path, normalized.as_bytes())
            .map_err(|e| RepoBrokerError::Io(e.to_string()))?;
        fs::set_permissions(&self.key_path, fs::Permissions::from_mode(0o600))
            .map_err(|e| RepoBrokerError::Io(e.to_string()))?;
        Ok(())
    }
}

impl Drop for EphemeralWorkdir {
    fn drop(&mut self) {
        if let Ok(meta) = fs::metadata(&self.key_path) {
            let zeros = vec![0u8; meta.len() as usize];
            let _ = fs::write(&self.key_path, zeros);
        }
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn count_files_excluding_git(root: &Path) -> usize {
    let mut total = 0usize;
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let Ok(entries) = fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let name = entry.file_name();
            if name == ".git" {
                continue;
            }
            let Ok(ft) = entry.file_type() else {
                continue;
            };
            if ft.is_dir() {
                stack.push(entry.path());
            } else {
                total += 1;
            }
        }
    }
    total
}

async fn run_cmd(
    program: &str,
    args: &[&str],
    cwd: Option<&Path>,
    envs: &[(&str, &str)],
) -> Result<Vec<u8>, RepoBrokerError> {
    let mut cmd = Command::new(program);
    cmd.args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    if let Some(dir) = cwd {
        cmd.current_dir(dir);
    }
    for (k, v) in envs {
        cmd.env(k, v);
    }
    let output = cmd
        .output()
        .await
        .map_err(|e| RepoBrokerError::GitFailed(format!("failed to spawn {program}: {e}")))?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        let trimmed = stderr.trim();
        return Err(RepoBrokerError::GitFailed(format!(
            "{program} exited with {}: {}",
            output.status,
            if trimmed.is_empty() {
                "no stderr"
            } else {
                trimmed
            }
        )));
    }
    Ok(output.stdout)
}

/// Inspect which git forge SSH identities are populated in OpenBao.
pub async fn list_configured_providers(
    openbao: &OpenBaoClient,
    token: &str,
    kv_mount: &str,
) -> Vec<RepoProviderStatus> {
    let mut results = Vec::new();
    for provider in GitForgeProvider::all() {
        let openbao_path = format!("{}/{}", kv_mount.trim_matches('/'), provider.openbao_path());
        match openbao
            .read_kv_v2_data(token, kv_mount, provider.openbao_path())
            .await
        {
            Ok(map) => {
                let has_key = map
                    .get("ssh_private_key")
                    .and_then(Value::as_str)
                    .is_some_and(|s| !s.trim().is_empty());
                let ssh_user = map
                    .get("user")
                    .and_then(Value::as_str)
                    .map(ToString::to_string)
                    .or_else(|| Some("git".to_string()));
                let account = map
                    .get("account")
                    .and_then(Value::as_str)
                    .map(ToString::to_string);
                results.push(RepoProviderStatus {
                    host: provider.host().to_string(),
                    openbao_path,
                    configured: has_key,
                    ssh_user,
                    account,
                    error: if has_key {
                        None
                    } else {
                        Some("secret exists but ssh_private_key field is empty".to_string())
                    },
                });
            }
            Err(err) => {
                results.push(RepoProviderStatus {
                    host: provider.host().to_string(),
                    openbao_path,
                    configured: false,
                    ssh_user: None,
                    account: None,
                    error: Some(err.to_string()),
                });
            }
        }
    }
    results
}

/// Resolve a GitHub or SourceHut repository using an SSH identity fetched on demand from OpenBao.
pub async fn resolve_repository_via_openbao(
    openbao: &OpenBaoClient,
    token: &str,
    kv_mount: &str,
    req: &RepoResolveRequest,
) -> Result<RepoResolveResponse, RepoBrokerError> {
    let locator = ParsedRepoLocator::parse(&req.repo)?;
    let validated_ref = match req.ref_name.as_deref() {
        Some(r) if !r.trim().is_empty() => Some(validate_git_ref(r)?),
        _ => None,
    };
    let validated_subpath = match req.subpath.as_deref() {
        Some(sp) if !sp.trim().is_empty() => Some(validate_subpath(sp)?),
        _ => None,
    };

    let kv_path = locator.provider.openbao_path();
    let secret_map = openbao.read_kv_v2_data(token, kv_mount, kv_path).await?;
    let ssh_private_key = secret_map
        .get("ssh_private_key")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            RepoBrokerError::OpenBaoUnavailable(format!(
                "OpenBao secret {kv_mount}/{kv_path} missing non-empty 'ssh_private_key' field"
            ))
        })?;
    let ssh_user = secret_map
        .get("user")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("git");
    if !ssh_user
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
    {
        return Err(RepoBrokerError::OpenBaoUnavailable(format!(
            "invalid ssh user '{ssh_user}' in OpenBao secret"
        )));
    }

    let ssh_url = locator.ssh_url(ssh_user);
    let workdir = EphemeralWorkdir::new()?;
    workdir.write_ssh_key(ssh_private_key)?;

    let known_hosts = workdir.path.join("known_hosts");
    if let Some(kh) = secret_map.get("known_hosts").and_then(Value::as_str) {
        if !kh.trim().is_empty() {
            let _ = fs::write(&known_hosts, kh.as_bytes());
        }
    }
    let ssh_cmd = format!(
        "ssh -i {} -o IdentitiesOnly=yes -o BatchMode=yes -o StrictHostKeyChecking=accept-new -o UserKnownHostsFile={} -o ConnectTimeout=15",
        workdir.key_path.display(),
        known_hosts.display()
    );
    let git_envs = [
        ("GIT_SSH_COMMAND", ssh_cmd.as_str()),
        ("GIT_TERMINAL_PROMPT", "0"),
    ];

    let checkout_dir = workdir.path.join("checkout");
    let checkout_str = checkout_dir.to_string_lossy().into_owned();

    match validated_ref.as_deref() {
        Some(r) if is_hex_commit_sha(r) => {
            fs::create_dir_all(&checkout_dir).map_err(|e| RepoBrokerError::Io(e.to_string()))?;
            run_cmd("git", &["init", "-q"], Some(&checkout_dir), &git_envs).await?;
            run_cmd(
                "git",
                &["remote", "add", "origin", &ssh_url],
                Some(&checkout_dir),
                &git_envs,
            )
            .await?;
            run_cmd(
                "git",
                &["fetch", "--depth", "1", "origin", r],
                Some(&checkout_dir),
                &git_envs,
            )
            .await?;
            run_cmd(
                "git",
                &["checkout", "-q", "FETCH_HEAD"],
                Some(&checkout_dir),
                &git_envs,
            )
            .await?;
        }
        Some(r) => {
            run_cmd(
                "git",
                &[
                    "clone",
                    "--depth",
                    "1",
                    "--no-tags",
                    "--single-branch",
                    "--branch",
                    r,
                    "--",
                    &ssh_url,
                    &checkout_str,
                ],
                None,
                &git_envs,
            )
            .await?;
        }
        None => {
            run_cmd(
                "git",
                &[
                    "clone",
                    "--depth",
                    "1",
                    "--no-tags",
                    "--single-branch",
                    "--",
                    &ssh_url,
                    &checkout_str,
                ],
                None,
                &git_envs,
            )
            .await?;
        }
    }

    let commit_sha = String::from_utf8_lossy(
        &run_cmd(
            "git",
            &["rev-parse", "HEAD"],
            Some(&checkout_dir),
            &git_envs,
        )
        .await?,
    )
    .trim()
    .to_string();

    let resolved_ref = if let Some(ref r) = validated_ref {
        r.clone()
    } else {
        run_cmd(
            "git",
            &["symbolic-ref", "--short", "HEAD"],
            Some(&checkout_dir),
            &git_envs,
        )
        .await
        .ok()
        .map(|b| String::from_utf8_lossy(&b).trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| commit_sha.clone())
    };

    let archive_root = if let Some(ref sp) = validated_subpath {
        let candidate = checkout_dir.join(sp);
        if !candidate.exists() {
            return Err(RepoBrokerError::BadRequest(format!(
                "subpath '{}' not found in {}",
                sp.display(),
                locator.repo_path
            )));
        }
        candidate
    } else {
        checkout_dir.clone()
    };

    let file_count = if archive_root.is_dir() {
        count_files_excluding_git(&archive_root)
    } else {
        1
    };

    let archive_bytes = if archive_root.is_dir() {
        let root_str = archive_root.to_string_lossy().into_owned();
        run_cmd(
            "tar",
            &["-czf", "-", "--exclude=.git", "-C", &root_str, "."],
            None,
            &[],
        )
        .await?
    } else {
        let parent = archive_root
            .parent()
            .unwrap_or(&checkout_dir)
            .to_string_lossy()
            .into_owned();
        let file_name = archive_root
            .file_name()
            .map(|f| f.to_string_lossy().into_owned())
            .ok_or_else(|| RepoBrokerError::BadRequest("invalid subpath filename".to_string()))?;
        run_cmd("tar", &["-czf", "-", "-C", &parent, &file_name], None, &[]).await?
    };

    if archive_bytes.len() > MAX_REPO_ARCHIVE_BYTES {
        return Err(RepoBrokerError::ArchiveTooLarge(archive_bytes.len()));
    }

    Ok(RepoResolveResponse {
        host: locator.provider.host().to_string(),
        repo: locator.repo_path,
        ssh_url,
        openbao_path: format!("{}/{kv_path}", kv_mount.trim_matches('/')),
        resolved_ref,
        commit_sha,
        subpath: validated_subpath.map(|p| p.to_string_lossy().into_owned()),
        file_count,
        archive_bytes: archive_bytes.len(),
        archive_tar_gz_b64: B64.encode(&archive_bytes),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_github_and_sourcehut_locators_and_rejects_unsafe_inputs() {
        let gh = ParsedRepoLocator::parse("github.com/johnrichardrinehart/vakhta").unwrap();
        assert_eq!(gh.provider, GitForgeProvider::GitHub);
        assert_eq!(gh.repo_path, "johnrichardrinehart/vakhta");
        assert_eq!(
            gh.ssh_url("git"),
            "git@github.com:johnrichardrinehart/vakhta.git"
        );

        let gh_ssh =
            ParsedRepoLocator::parse("git@github.com:johnrichardrinehart/vakhta.git").unwrap();
        assert_eq!(gh_ssh, gh);

        let srht = ParsedRepoLocator::parse("https://git.sr.ht/~fuzzybear3965/demo").unwrap();
        assert_eq!(srht.provider, GitForgeProvider::SourceHut);
        assert_eq!(srht.repo_path, "~fuzzybear3965/demo");
        assert_eq!(srht.ssh_url("git"), "git@git.sr.ht:~fuzzybear3965/demo");

        let srht_ssh = ParsedRepoLocator::parse("git@git.sr.ht:~fuzzybear3965/demo").unwrap();
        assert_eq!(srht_ssh, srht);

        assert!(ParsedRepoLocator::parse("git.sr.ht/fuzzybear3965/demo").is_err());
        assert!(ParsedRepoLocator::parse("gitlab.com/user/repo").is_err());
        assert!(ParsedRepoLocator::parse("github.com/../etc").is_err());
        assert!(ParsedRepoLocator::parse("-u/evil/repo").is_err());
        assert!(validate_git_ref("--upload-pack=evil").is_err());
        assert!(validate_git_ref("main..evil").is_err());
        assert_eq!(
            validate_git_ref("feat/openbao-repos").unwrap(),
            "feat/openbao-repos"
        );
        assert!(validate_subpath("../secret").is_err());
        assert_eq!(
            validate_subpath("crates/vakhta-control").unwrap(),
            PathBuf::from("crates/vakhta-control")
        );
    }
}
