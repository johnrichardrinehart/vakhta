use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::sync::Mutex;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use serde_json::Value;
use tokio::sync::{Notify, oneshot};
use vakhta_core::session::{HostId, SemanticDelta, SessionId, SessionState, SessionStatus};

fn default_runner_tenancy() -> String {
    "fleet".to_string()
}

fn default_isolation_tier() -> String {
    "host_process".to_string()
}

/// Live runner metadata tracked in the in-memory runner pool.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RunnerInfo {
    pub host_id: HostId,
    pub capabilities: Vec<String>,
    pub lease_ttl_ms: u64,
    pub registered_at_ms: u64,
    pub last_seen_ms: u64,
    pub max_concurrency: usize,
    pub active_sessions: BTreeSet<SessionId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner_spiffe_id: Option<String>,
    #[serde(default = "default_runner_tenancy")]
    pub tenancy: String,
    #[serde(default = "default_isolation_tier")]
    pub isolation_tier: String,
    #[serde(default)]
    pub allow_collaborators: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub attestation_kind: Option<String>,
}

/// Public runner view returned by `GET /v1/runners`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RunnerView {
    pub host_id: HostId,
    pub capabilities: Vec<String>,
    pub lease_ttl_ms: u64,
    pub registered_at_ms: u64,
    pub last_seen_ms: u64,
    pub max_concurrency: usize,
    pub active_sessions: BTreeSet<SessionId>,
    pub alive: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner_spiffe_id: Option<String>,
    #[serde(default = "default_runner_tenancy")]
    pub tenancy: String,
    #[serde(default = "default_isolation_tier")]
    pub isolation_tier: String,
    #[serde(default)]
    pub allow_collaborators: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub attestation_kind: Option<String>,
    #[serde(default)]
    pub auto_renew_cert: bool,
}

/// Pending steering prompt waiting for consumption by an owning or claiming runner.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PendingSteer {
    pub session_id: SessionId,
    pub request_id: String,
    pub prompt: String,
}

/// Pending remote PTY RPC targeting a specific registered runner host.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PendingPtyOp {
    pub op_id: String,
    pub session_id: SessionId,
    pub epoch: u64,
    pub request: Value,
}

/// Work item returned by `POST /v1/runners/poll`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum RunnerWorkItem {
    PtyOp {
        op_id: String,
        session_id: SessionId,
        epoch: u64,
        request: Value,
    },
    Steer {
        session_id: SessionId,
        epoch: u64,
        request_id: String,
        prompt: String,
        checkpoint_cas_digest: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        recommended_model: Option<Value>,
    },
}

/// Result of atomically dequeuing work for a runner, including any session claim transition.
#[derive(Debug, Clone)]
pub struct ClaimedWork {
    pub work: RunnerWorkItem,
    pub claim_delta: Option<SemanticDelta>,
    pub claimed_session: Option<SessionState>,
}

struct UnassignedPtyOp {
    op_id: String,
    session_id: SessionId,
    request: Value,
    claim_tx: Option<oneshot::Sender<HostId>>,
}

struct PtyWaiter {
    host_id: Option<HostId>,
    tx: oneshot::Sender<Result<Value, String>>,
}

#[derive(Default)]
struct RunnerPoolState {
    runners: BTreeMap<HostId, RunnerInfo>,
    pending_steers: VecDeque<PendingSteer>,
    in_flight_steers: BTreeMap<SessionId, usize>,
    pending_pty_ops: BTreeMap<HostId, VecDeque<PendingPtyOp>>,
    unassigned_pty_ops: VecDeque<UnassignedPtyOp>,
    pty_waiters: BTreeMap<String, PtyWaiter>,
    next_op_seq: u64,
}

impl RunnerPoolState {
    fn alloc_op_id(&mut self) -> String {
        self.next_op_seq = self.next_op_seq.saturating_add(1);
        format!("pty-op-{}", self.next_op_seq)
    }

    fn is_alive(runner: &RunnerInfo, now_ms: u64) -> bool {
        now_ms.saturating_sub(runner.last_seen_ms) <= runner.lease_ttl_ms
    }
}

/// In-memory pool of live runner hosts, pending steering prompts, and remote PTY RPC waiters.
#[derive(Default)]
pub struct RunnerPool {
    state: Mutex<RunnerPoolState>,
    notify: Notify,
    drain_notify: Notify,
}

impl RunnerPool {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Return whether a remote runner steering turn is currently in flight for `session_id`.
    #[must_use]
    pub fn is_steer_in_flight(&self, session_id: &SessionId) -> bool {
        let guard = self.state.lock().expect("runner pool lock poisoned");
        guard.in_flight_steers.get(session_id).copied().unwrap_or(0) > 0
    }

    /// Record completion of an in-flight steering turn and wake any driver-takeover drain waiters.
    pub fn mark_steer_finished(&self, session_id: &SessionId) {
        let mut guard = self.state.lock().expect("runner pool lock poisoned");
        if let Some(count) = guard.in_flight_steers.get_mut(session_id) {
            if *count <= 1 {
                guard.in_flight_steers.remove(session_id);
            } else {
                *count -= 1;
            }
        }
        drop(guard);
        self.drain_notify.notify_waiters();
    }

    /// Wait up to `timeout` for any in-flight remote steering turn on `session_id` to finish.
    /// Returns `true` when drained cleanly, or `false` if the timeout elapsed.
    pub async fn wait_for_steer_drain(&self, session_id: &SessionId, timeout: Duration) -> bool {
        let deadline = tokio::time::Instant::now() + timeout;
        loop {
            let notified = self.drain_notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            if !self.is_steer_in_flight(session_id) {
                return true;
            }
            let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
            if remaining.is_zero() {
                return false;
            }
            if tokio::time::timeout(remaining, notified).await.is_err() {
                return !self.is_steer_in_flight(session_id);
            }
        }
    }

    /// Register or re-register a fleet runner host with default tenancy/isolation metadata.
    pub fn register(
        &self,
        host_id: HostId,
        capabilities: Vec<String>,
        lease_ttl_ms: u64,
        max_concurrency: usize,
        now_ms: u64,
    ) -> RunnerInfo {
        self.register_with_tenancy(
            host_id,
            capabilities,
            lease_ttl_ms,
            max_concurrency,
            None,
            "fleet".to_string(),
            "host_process".to_string(),
            false,
            None,
            now_ms,
        )
    }

    /// Register or re-register a runner host with explicit tenancy, personal owner binding,
    /// isolation tier, and collaborator opt-in flags.
    #[allow(clippy::too_many_arguments)]
    pub fn register_with_tenancy(
        &self,
        host_id: HostId,
        capabilities: Vec<String>,
        lease_ttl_ms: u64,
        max_concurrency: usize,
        owner_spiffe_id: Option<String>,
        tenancy: String,
        isolation_tier: String,
        allow_collaborators: bool,
        attestation_kind: Option<String>,
        now_ms: u64,
    ) -> RunnerInfo {
        let info = RunnerInfo {
            host_id: host_id.clone(),
            capabilities,
            lease_ttl_ms,
            registered_at_ms: now_ms,
            last_seen_ms: now_ms,
            max_concurrency,
            active_sessions: BTreeSet::new(),
            owner_spiffe_id,
            tenancy,
            isolation_tier,
            allow_collaborators,
            attestation_kind,
        };
        {
            let mut guard = self.state.lock().expect("runner pool lock poisoned");
            guard.runners.insert(host_id, info.clone());
        }
        self.notify.notify_waiters();
        info
    }

    /// Look up live metadata for a single registered runner host.
    #[must_use]
    pub fn get(&self, host_id: &HostId) -> Option<RunnerInfo> {
        let guard = self.state.lock().expect("runner pool lock poisoned");
        guard.runners.get(host_id).cloned()
    }

    /// Refresh a runner's lease and reported active sessions. Returns `false` if not registered.
    pub fn heartbeat(
        &self,
        host_id: &HostId,
        active_sessions: BTreeSet<SessionId>,
        now_ms: u64,
    ) -> bool {
        let mut guard = self.state.lock().expect("runner pool lock poisoned");
        let Some(runner) = guard.runners.get_mut(host_id) else {
            return false;
        };
        runner.last_seen_ms = now_ms;
        runner.active_sessions = active_sessions;
        true
    }

    /// Refresh a registered runner's `last_seen_ms` without replacing its `active_sessions`.
    pub fn touch_runner(&self, host_id: &HostId, now_ms: u64) -> bool {
        let mut guard = self.state.lock().expect("runner pool lock poisoned");
        let Some(runner) = guard.runners.get_mut(host_id) else {
            return false;
        };
        runner.last_seen_ms = now_ms;
        true
    }

    /// Detach `session_id` from `old_host` during forced migration, cancelling stale PTY ops on
    /// `old_host` while preserving pending steering intents for the new target host.
    pub fn retire_session_from_host(&self, session_id: &SessionId, old_host: &HostId) {
        {
            let mut guard = self.state.lock().expect("runner pool lock poisoned");
            if let Some(runner) = guard.runners.get_mut(old_host) {
                runner.active_sessions.remove(session_id);
            }
            let mut dead_op_ids = Vec::new();
            if let Some(queue) = guard.pending_pty_ops.get_mut(old_host) {
                queue.retain(|op| {
                    if &op.session_id == session_id {
                        dead_op_ids.push(op.op_id.clone());
                        false
                    } else {
                        true
                    }
                });
                if queue.is_empty() {
                    guard.pending_pty_ops.remove(old_host);
                }
            }
            for op_id in dead_op_ids {
                if let Some(waiter) = guard.pty_waiters.remove(&op_id) {
                    let _ = waiter.tx.send(Err(format!(
                        "session {session_id} was migrated away from host {old_host}"
                    )));
                }
            }
        }
        self.notify.notify_waiters();
    }

    /// Remove all queued work, active session references, and inflight PTY waiters for `session_id`.
    pub fn remove_session(&self, session_id: &SessionId) {
        let mut guard = self.state.lock().expect("runner pool lock poisoned");
        guard
            .pending_steers
            .retain(|steer| &steer.session_id != session_id);
        for runner in guard.runners.values_mut() {
            runner.active_sessions.remove(session_id);
        }
        let mut dead_op_ids = Vec::new();
        guard.unassigned_pty_ops.retain(|op| {
            if &op.session_id == session_id {
                dead_op_ids.push(op.op_id.clone());
                false
            } else {
                true
            }
        });
        for queue in guard.pending_pty_ops.values_mut() {
            queue.retain(|op| {
                if &op.session_id == session_id {
                    dead_op_ids.push(op.op_id.clone());
                    false
                } else {
                    true
                }
            });
        }
        for op_id in dead_op_ids {
            if let Some(waiter) = guard.pty_waiters.remove(&op_id) {
                let _ = waiter
                    .tx
                    .send(Err(format!("session {session_id} was deleted")));
            }
        }
    }

    /// Return all registered runners with computed liveness at `now_ms`.
    #[must_use]
    pub fn list(&self, now_ms: u64) -> Vec<RunnerView> {
        let guard = self.state.lock().expect("runner pool lock poisoned");
        guard
            .runners
            .values()
            .map(|runner| RunnerView {
                host_id: runner.host_id.clone(),
                capabilities: runner.capabilities.clone(),
                lease_ttl_ms: runner.lease_ttl_ms,
                registered_at_ms: runner.registered_at_ms,
                last_seen_ms: runner.last_seen_ms,
                max_concurrency: runner.max_concurrency,
                active_sessions: runner.active_sessions.clone(),
                alive: RunnerPoolState::is_alive(runner, now_ms),
                owner_spiffe_id: runner.owner_spiffe_id.clone(),
                tenancy: runner.tenancy.clone(),
                isolation_tier: runner.isolation_tier.clone(),
                allow_collaborators: runner.allow_collaborators,
                attestation_kind: runner.attestation_kind.clone(),
                auto_renew_cert: false,
            })
            .collect()
    }

    /// Return true when `host_id` is registered and within its lease TTL.
    #[must_use]
    pub fn is_runner_alive(&self, host_id: &HostId, now_ms: u64) -> bool {
        let guard = self.state.lock().expect("runner pool lock poisoned");
        guard
            .runners
            .get(host_id)
            .is_some_and(|runner| RunnerPoolState::is_alive(runner, now_ms))
    }

    /// Return true when at least one registered runner is within its lease TTL.
    #[must_use]
    pub fn has_any_alive_runner(&self, now_ms: u64) -> bool {
        let guard = self.state.lock().expect("runner pool lock poisoned");
        guard
            .runners
            .values()
            .any(|runner| RunnerPoolState::is_alive(runner, now_ms))
    }

    /// Return the shortest duration until any peer runner's lease expires.
    #[must_use]
    pub fn time_until_next_expiry(&self, exclude_host: &HostId, now_ms: u64) -> Option<Duration> {
        let guard = self.state.lock().expect("runner pool lock poisoned");
        guard
            .runners
            .iter()
            .filter(|(host, _)| *host != exclude_host)
            .map(|(_, runner)| {
                let expires_at = runner
                    .last_seen_ms
                    .saturating_add(runner.lease_ttl_ms)
                    .saturating_add(1);
                Duration::from_millis(expires_at.saturating_sub(now_ms))
            })
            .min()
    }

    /// Remove expired runners and fail any inflight PTY waiters targeting those dead hosts.
    pub fn reap_expired_hosts(&self, now_ms: u64) -> Vec<HostId> {
        let expired: Vec<HostId> = {
            let mut guard = self.state.lock().expect("runner pool lock poisoned");
            let expired: Vec<HostId> = guard
                .runners
                .iter()
                .filter(|(_, runner)| !RunnerPoolState::is_alive(runner, now_ms))
                .map(|(host_id, _)| host_id.clone())
                .collect();

            if expired.is_empty() {
                return Vec::new();
            }

            let expired_set: BTreeSet<HostId> = expired.iter().cloned().collect();
            for host_id in &expired {
                guard.runners.remove(host_id);
                guard.pending_pty_ops.remove(host_id);
            }

            let failed_op_ids: Vec<(String, HostId)> = guard
                .pty_waiters
                .iter()
                .filter_map(|(op_id, waiter)| {
                    waiter.host_id.as_ref().and_then(|host| {
                        expired_set
                            .contains(host)
                            .then(|| (op_id.clone(), host.clone()))
                    })
                })
                .collect();
            for (op_id, host_id) in failed_op_ids {
                if let Some(waiter) = guard.pty_waiters.remove(&op_id) {
                    let _ = waiter.tx.send(Err(format!(
                        "runner {host_id} lease expired while handling pty op {op_id}"
                    )));
                }
            }
            expired
        };

        self.notify.notify_waiters();
        expired
    }

    /// Enqueue a steering prompt and wake long-polling runners.
    pub fn enqueue_steer(&self, session_id: SessionId, request_id: String, prompt: String) {
        {
            let mut guard = self.state.lock().expect("runner pool lock poisoned");
            guard.pending_steers.push_back(PendingSteer {
                session_id,
                request_id,
                prompt,
            });
        }
        self.notify.notify_waiters();
    }

    /// Atomically take the next work item for `host_id`, claiming a `Pending` session when needed.
    ///
    /// Priority order:
    /// 1. Direct `PtyOp` queued for `host_id`.
    /// 2. Session-targeted `PtyOp` whose session is already `Active` on `host_id`.
    /// 3. `PendingSteer` whose session is already assigned to `host_id`.
    /// 4. `Pending` session with a waiting `PtyOp` (claimed on demand if runner has capacity).
    /// 5. `Pending` session with a `PendingSteer` (claimed on demand if runner has capacity).
    pub fn take_work_for_runner(
        &self,
        host_id: &HostId,
        sessions: &mut BTreeMap<SessionId, SessionState>,
        now_ms: u64,
    ) -> Option<ClaimedWork> {
        let mut guard = self.state.lock().expect("runner pool lock poisoned");
        let runner = guard.runners.get(host_id)?.clone();
        let has_capacity =
            runner.max_concurrency == 0 || runner.active_sessions.len() < runner.max_concurrency;

        // Drop steers belonging to deleted, terminated, or revocation-halted sessions.
        guard.pending_steers.retain(|steer| {
            sessions.get(&steer.session_id).is_some_and(|session| {
                session.status != SessionStatus::Terminated && !session.halted_by_revocation
            })
        });

        // 1. Direct PTY op already routed to this runner host.
        if let Some(queue) = guard.pending_pty_ops.get_mut(host_id) {
            if let Some(op) = queue.pop_front() {
                if queue.is_empty() {
                    guard.pending_pty_ops.remove(host_id);
                }
                return Some(ClaimedWork {
                    work: RunnerWorkItem::PtyOp {
                        op_id: op.op_id,
                        session_id: op.session_id,
                        epoch: op.epoch,
                        request: op.request,
                    },
                    claim_delta: None,
                    claimed_session: None,
                });
            }
        }

        // 2. Unassigned PTY op whose session was concurrently claimed by this host.
        if let Some(idx) = guard.unassigned_pty_ops.iter().position(|op| {
            sessions.get(&op.session_id).is_some_and(|session| {
                session.status == SessionStatus::Active && session.host_id == *host_id
            })
        }) {
            let mut op = guard
                .unassigned_pty_ops
                .remove(idx)
                .expect("index checked above");
            let epoch = sessions
                .get(&op.session_id)
                .map_or(1, |session| session.epoch.value());
            if let Some(waiter) = guard.pty_waiters.get_mut(&op.op_id) {
                waiter.host_id = Some(host_id.clone());
            }
            if let Some(tx) = op.claim_tx.take() {
                let _ = tx.send(host_id.clone());
            }
            return Some(ClaimedWork {
                work: RunnerWorkItem::PtyOp {
                    op_id: op.op_id,
                    session_id: op.session_id,
                    epoch,
                    request: op.request,
                },
                claim_delta: None,
                claimed_session: None,
            });
        }

        // Reap any expired external driver leases so sessions return to autonomous runner dispatch.
        for session in sessions.values_mut() {
            let _ = session.reap_expired_driver_lease(now_ms);
        }

        // 3. Pending steer for a session already owned by this runner host (not under external driver lease).
        if let Some(idx) = guard.pending_steers.iter().position(|steer| {
            sessions.get(&steer.session_id).is_some_and(|session| {
                session.status != SessionStatus::Pending
                    && session.status != SessionStatus::Terminated
                    && !session.has_active_driver_lease(now_ms)
                    && session.host_id == *host_id
            })
        }) {
            let steer = guard
                .pending_steers
                .remove(idx)
                .expect("index checked above");
            let session = sessions.get(&steer.session_id).expect("checked above");
            *guard
                .in_flight_steers
                .entry(steer.session_id.clone())
                .or_insert(0) += 1;
            return Some(ClaimedWork {
                work: RunnerWorkItem::Steer {
                    session_id: steer.session_id,
                    epoch: session.epoch.value(),
                    request_id: steer.request_id,
                    prompt: steer.prompt,
                    checkpoint_cas_digest: session.checkpoint_cas_digest.clone(),
                    recommended_model: None,
                },
                claim_delta: None,
                claimed_session: None,
            });
        }

        if !has_capacity {
            return None;
        }

        // 4. Claim a Pending session that has a waiting PTY operation.
        if let Some(idx) = guard.unassigned_pty_ops.iter().position(|op| {
            sessions.get(&op.session_id).is_some_and(|session| {
                session.status == SessionStatus::Pending
                    && !session.halted_by_revocation
                    && runner_allows_session_claim(&runner, session, sessions)
            })
        }) {
            let mut op = guard
                .unassigned_pty_ops
                .remove(idx)
                .expect("index checked above");
            let session = sessions.get_mut(&op.session_id).expect("checked above");
            if let Ok(claim_delta) = session.claim_by_host(host_id.clone(), now_ms) {
                let epoch = session.epoch.value();
                let claimed_session = session.clone();
                if let Some(runner) = guard.runners.get_mut(host_id) {
                    runner.active_sessions.insert(op.session_id.clone());
                }
                if let Some(waiter) = guard.pty_waiters.get_mut(&op.op_id) {
                    waiter.host_id = Some(host_id.clone());
                }
                if let Some(tx) = op.claim_tx.take() {
                    let _ = tx.send(host_id.clone());
                }
                return Some(ClaimedWork {
                    work: RunnerWorkItem::PtyOp {
                        op_id: op.op_id,
                        session_id: op.session_id,
                        epoch,
                        request: op.request,
                    },
                    claim_delta: Some(claim_delta),
                    claimed_session: Some(claimed_session),
                });
            }
        }

        // 5. Claim a Pending session that has a waiting steering prompt (not under external driver lease).
        if let Some(idx) = guard.pending_steers.iter().position(|steer| {
            sessions.get(&steer.session_id).is_some_and(|session| {
                session.status == SessionStatus::Pending
                    && !session.halted_by_revocation
                    && !session.has_active_driver_lease(now_ms)
                    && runner_allows_session_claim(&runner, session, sessions)
            })
        }) {
            let steer = guard
                .pending_steers
                .remove(idx)
                .expect("index checked above");
            let session = sessions.get_mut(&steer.session_id).expect("checked above");
            if let Ok(claim_delta) = session.claim_by_host(host_id.clone(), now_ms) {
                let epoch = session.epoch.value();
                let checkpoint_cas_digest = session.checkpoint_cas_digest.clone();
                let claimed_session = session.clone();
                if let Some(runner) = guard.runners.get_mut(host_id) {
                    runner.active_sessions.insert(steer.session_id.clone());
                }
                *guard
                    .in_flight_steers
                    .entry(steer.session_id.clone())
                    .or_insert(0) += 1;
                return Some(ClaimedWork {
                    work: RunnerWorkItem::Steer {
                        session_id: steer.session_id,
                        epoch,
                        request_id: steer.request_id,
                        prompt: steer.prompt,
                        checkpoint_cas_digest,
                        recommended_model: None,
                    },
                    claim_delta: Some(claim_delta),
                    claimed_session: Some(claimed_session),
                });
            }
        }

        None
    }

    /// Dispatch a remote PTY operation to a specific live runner and await its reply.
    pub async fn dispatch_pty_op(
        &self,
        host_id: HostId,
        session_id: SessionId,
        epoch: u64,
        request: Value,
        timeout: Duration,
    ) -> Result<Value, String> {
        let (op_id, rx) = {
            let mut guard = self.state.lock().expect("runner pool lock poisoned");
            let op_id = guard.alloc_op_id();
            let (tx, rx) = oneshot::channel();
            guard.pty_waiters.insert(
                op_id.clone(),
                PtyWaiter {
                    host_id: Some(host_id.clone()),
                    tx,
                },
            );
            guard
                .pending_pty_ops
                .entry(host_id.clone())
                .or_default()
                .push_back(PendingPtyOp {
                    op_id: op_id.clone(),
                    session_id,
                    epoch,
                    request,
                });
            (op_id, rx)
        };
        self.notify.notify_waiters();

        match tokio::time::timeout(timeout, rx).await {
            Ok(Ok(result)) => result,
            Ok(Err(_)) => Err(format!(
                "runner {host_id} dropped remote pty op {op_id} without replying"
            )),
            Err(_) => {
                let mut guard = self.state.lock().expect("runner pool lock poisoned");
                guard.pty_waiters.remove(&op_id);
                if let Some(queue) = guard.pending_pty_ops.get_mut(&host_id) {
                    queue.retain(|op| op.op_id != op_id);
                    if queue.is_empty() {
                        guard.pending_pty_ops.remove(&host_id);
                    }
                }
                Err(format!(
                    "timed out waiting for runner {host_id} to complete remote pty op {op_id}"
                ))
            }
        }
    }

    /// Queue a PTY operation for a `Pending` session, wait up to `claim_timeout` for a live runner
    /// to claim the session, and then await the runner's driver reply up to `op_timeout`.
    pub async fn dispatch_pending_session_pty_op(
        &self,
        session_id: SessionId,
        request: Value,
        claim_timeout: Duration,
        op_timeout: Duration,
    ) -> Result<Value, String> {
        let (op_id, claim_rx, resp_rx) = {
            let mut guard = self.state.lock().expect("runner pool lock poisoned");
            let op_id = guard.alloc_op_id();
            let (claim_tx, claim_rx) = oneshot::channel();
            let (resp_tx, resp_rx) = oneshot::channel();
            guard.pty_waiters.insert(
                op_id.clone(),
                PtyWaiter {
                    host_id: None,
                    tx: resp_tx,
                },
            );
            guard.unassigned_pty_ops.push_back(UnassignedPtyOp {
                op_id: op_id.clone(),
                session_id: session_id.clone(),
                request,
                claim_tx: Some(claim_tx),
            });
            (op_id, claim_rx, resp_rx)
        };
        self.notify.notify_waiters();

        let claimed_host = match tokio::time::timeout(claim_timeout, claim_rx).await {
            Ok(Ok(host_id)) => host_id,
            Ok(Err(_)) | Err(_) => {
                let mut guard = self.state.lock().expect("runner pool lock poisoned");
                guard.unassigned_pty_ops.retain(|op| op.op_id != op_id);
                guard.pty_waiters.remove(&op_id);
                return Err(format!(
                    "timed out waiting for a live runner to claim pending session {session_id}"
                ));
            }
        };

        match tokio::time::timeout(op_timeout, resp_rx).await {
            Ok(Ok(result)) => result,
            Ok(Err(_)) => Err(format!(
                "runner {claimed_host} dropped remote pty op {op_id} without replying"
            )),
            Err(_) => {
                let mut guard = self.state.lock().expect("runner pool lock poisoned");
                guard.pty_waiters.remove(&op_id);
                Err(format!(
                    "timed out waiting for runner {claimed_host} to complete remote pty op {op_id}"
                ))
            }
        }
    }

    /// Deliver the runner's driver reply for `op_id`. Returns `false` if unknown or expired.
    pub fn complete_pty_op(&self, op_id: &str, response: Value) -> bool {
        let waiter = {
            let mut guard = self.state.lock().expect("runner pool lock poisoned");
            guard.pty_waiters.remove(op_id)
        };
        match waiter {
            Some(waiter) => waiter.tx.send(Ok(response)).is_ok(),
            None => false,
        }
    }

    /// Wake all long-polling runners immediately.
    pub fn notify(&self) {
        self.notify.notify_waiters();
    }

    /// Return a future that resolves when new work or a runner pool event arrives.
    pub fn notified(&self) -> tokio::sync::futures::Notified<'_> {
        self.notify.notified()
    }
}

/// Enforce personal-runner ownership and multi-tenant fleet isolation boundaries before a runner
/// claims a `Pending` session.
fn runner_allows_session_claim(
    runner: &RunnerInfo,
    session: &SessionState,
    all_sessions: &BTreeMap<SessionId, SessionState>,
) -> bool {
    if let Some(ref pinned) = session.pinned_host_id {
        if pinned != &runner.host_id {
            return false;
        }
    }

    if runner.tenancy == "personal" {
        if let Some(ref owner) = runner.owner_spiffe_id {
            if !owner.is_empty()
                && !session.owner_spiffe_id.is_empty()
                && session.owner_spiffe_id != *owner
            {
                return false;
            }
        }
        return true;
    }

    // On a shared fleet runner without OS/container/microVM isolation, forbid co-locating
    // sessions belonging to distinct owners on the same host at the same time.
    if runner.isolation_tier == "host_process" && !session.owner_spiffe_id.is_empty() {
        for active_sid in &runner.active_sessions {
            if let Some(active) = all_sessions.get(active_sid) {
                if !active.owner_spiffe_id.is_empty()
                    && active.owner_spiffe_id != session.owner_spiffe_id
                {
                    return false;
                }
            }
        }
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn register_heartbeat_list_and_reap_lifecycle() {
        let pool = RunnerPool::new();
        let host_a = HostId::new("runner-a");
        let host_b = HostId::new("runner-b");

        let info_a = pool.register(host_a.clone(), vec!["pty".to_string()], 50, 4, 1_000);
        assert_eq!(info_a.host_id, host_a);
        assert_eq!(info_a.lease_ttl_ms, 50);
        pool.register(host_b.clone(), vec!["pty".to_string()], 500, 4, 1_000);

        assert!(pool.is_runner_alive(&host_a, 1_050));
        assert!(!pool.is_runner_alive(&host_a, 1_051));
        assert!(pool.has_any_alive_runner(1_051));

        let views = pool.list(1_060);
        assert_eq!(views.len(), 2);
        let view_a = views.iter().find(|v| v.host_id == host_a).expect("a view");
        let view_b = views.iter().find(|v| v.host_id == host_b).expect("b view");
        assert!(!view_a.alive);
        assert!(view_b.alive);

        let reaped = pool.reap_expired_hosts(1_060);
        assert_eq!(reaped, vec![host_a.clone()]);
        assert!(!pool.heartbeat(&host_a, BTreeSet::new(), 1_065));
        assert!(pool.heartbeat(&host_b, BTreeSet::new(), 1_065));
    }

    #[tokio::test]
    async fn reap_fails_inflight_pty_waiters_for_dead_host() {
        let pool = std::sync::Arc::new(RunnerPool::new());
        let host_a = HostId::new("runner-a");
        pool.register(host_a.clone(), vec!["pty".to_string()], 50, 4, 1_000);

        let pool_clone = pool.clone();
        let dispatch = tokio::spawn(async move {
            pool_clone
                .dispatch_pty_op(
                    HostId::new("runner-a"),
                    SessionId::new("sess-1"),
                    1,
                    serde_json::json!({"op": "pty_open", "argv": ["sh"]}),
                    Duration::from_secs(5),
                )
                .await
        });

        tokio::time::sleep(Duration::from_millis(10)).await;
        let reaped = pool.reap_expired_hosts(1_200);
        assert_eq!(reaped, vec![host_a]);

        let err = dispatch
            .await
            .expect("join dispatch")
            .expect_err("inflight waiter must fail on reap");
        assert!(err.contains("lease expired"), "unexpected err: {err}");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn wait_for_steer_drain_never_loses_concurrent_mark_steer_finished_wakeup() {
        let pool = std::sync::Arc::new(RunnerPool::new());
        let host = HostId::new("runner-drain");
        let sid = SessionId::new("sess-drain");
        pool.register(host.clone(), vec!["steer".to_string()], 60_000, 4, 1_000);

        for iter in 0..100 {
            let mut sessions = BTreeMap::new();
            sessions.insert(
                sid.clone(),
                SessionState::new(sid.clone(), host.clone(), 1_000),
            );
            pool.enqueue_steer(sid.clone(), format!("req-{iter}"), "ping".to_string());
            let claimed = pool.take_work_for_runner(&host, &mut sessions, 1_000);
            assert!(claimed.is_some());
            assert!(pool.is_steer_in_flight(&sid));

            let pool_wait = pool.clone();
            let sid_wait = sid.clone();
            let waiter = tokio::spawn(async move {
                let start = tokio::time::Instant::now();
                let drained = pool_wait
                    .wait_for_steer_drain(&sid_wait, Duration::from_secs(2))
                    .await;
                (drained, start.elapsed())
            });

            // Race mark_steer_finished right against wait_for_steer_drain entering its loop.
            let pool_fin = pool.clone();
            let sid_fin = sid.clone();
            let finisher = tokio::spawn(async move {
                tokio::task::yield_now().await;
                pool_fin.mark_steer_finished(&sid_fin);
            });

            let (drained, elapsed) = waiter.await.expect("waiter join");
            finisher.await.expect("finisher join");
            assert!(drained, "iteration {iter}: expected clean drain");
            assert!(
                elapsed < Duration::from_millis(500),
                "iteration {iter}: wait_for_steer_drain missed wakeup and took {elapsed:?}"
            );
        }
    }
}
