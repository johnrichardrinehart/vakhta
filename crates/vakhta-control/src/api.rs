use std::collections::BTreeMap;
use std::convert::Infallible;
use std::pin::Pin;
use std::sync::{Arc, RwLock};
use std::task::{Context, Poll};

use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::response::sse::{Event, KeepAlive, Sse};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use futures_core::Stream;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use tokio::sync::broadcast;
use tokio_stream::wrappers::BroadcastStream;
use vakhta_core::broker::{
    ApprovalRequest, ApprovalStatus, AuditEntry, BrokerDecision, BrokerError, Capability,
    CapabilityRequest, TrustMode, TrustScope,
};
use vakhta_core::classifier::{HumanOverrides, SessionClassification};
use vakhta_core::memory::{
    AdminReviewAlert, FeedbackKind, MemoryError, MemoryNote, MemoryQuery, NoteId, Provenance,
    QuarantineStatus, RankedMemory, Scope, ScrubResult,
};
use vakhta_core::now_ms;
use vakhta_core::session::{
    DeltaKind, Epoch, HostId, SemanticDelta, SessionError, SessionId, SessionState, SteeringIntent,
    SteeringReceipt,
};
use vakhta_storage::cas::{MultiBackendCas, StorageError};
use vakhta_storage::snapshot::{ControlPlaneSnapshot, SnapshotStore};

use crate::notifier::{ApprovalNotification, ApprovalNotifier};
use crate::restate::RestateAwakeableRegistry;

/// Shared control-plane runtime holding authoritative state, CAS, notifiers, and live streams.
pub struct ControlPlane {
    inner: RwLock<ControlPlaneSnapshot>,
    streams: RwLock<BTreeMap<SessionId, broadcast::Sender<SemanticDelta>>>,
    snapshot_store: Arc<dyn SnapshotStore>,
    cas: Arc<MultiBackendCas>,
    notifier: Arc<dyn ApprovalNotifier>,
    restate: Arc<RestateAwakeableRegistry>,
}

impl ControlPlane {
    /// Create a control plane, restoring persisted state and CAS tombstones if present.
    pub fn open(
        snapshot_store: Arc<dyn SnapshotStore>,
        cas: Arc<MultiBackendCas>,
        notifier: Arc<dyn ApprovalNotifier>,
    ) -> Result<Arc<Self>, StorageError> {
        let restored = snapshot_store.load()?.unwrap_or_default();
        cas.restore_tombstones(restored.cas_tombstones.iter().cloned());

        let restate = Arc::new(RestateAwakeableRegistry::new());
        for approval in restored.broker.approvals.values() {
            if approval.status == ApprovalStatus::Pending {
                restate.register(
                    approval.awakeable_id.clone(),
                    approval.request.session_id.to_string(),
                    approval.created_at_ms,
                );
            }
        }

        let mut streams = BTreeMap::new();
        for sid in restored.sessions.keys() {
            let (tx, _) = broadcast::channel(256);
            streams.insert(sid.clone(), tx);
        }

        Ok(Arc::new(Self {
            inner: RwLock::new(restored),
            streams: RwLock::new(streams),
            snapshot_store,
            cas,
            notifier,
            restate,
        }))
    }

    #[must_use]
    pub fn cas(&self) -> &Arc<MultiBackendCas> {
        &self.cas
    }

    #[must_use]
    pub fn restate(&self) -> &Arc<RestateAwakeableRegistry> {
        &self.restate
    }

    fn persist_locked(&self, state: &mut ControlPlaneSnapshot) -> Result<(), ApiError> {
        state.cas_tombstones = self.cas.tombstones();
        self.snapshot_store.save(state).map_err(ApiError::from)
    }

    fn channel_for(&self, session_id: &SessionId) -> broadcast::Sender<SemanticDelta> {
        let mut streams = self.streams.write().expect("lock poisoned");
        streams
            .entry(session_id.clone())
            .or_insert_with(|| broadcast::channel(256).0)
            .clone()
    }

    fn publish_delta(&self, delta: &SemanticDelta) {
        let tx = self.channel_for(&delta.session_id);
        let _ = tx.send(delta.clone());
    }
}

/// Build the HTTP/JSON + SSE `axum` router for the control plane.
pub fn build_router(state: Arc<ControlPlane>) -> Router {
    Router::new()
        .route("/healthz", get(healthz))
        .route("/v1/sessions", post(create_session).get(list_sessions))
        .route("/v1/sessions/{id}", get(get_session))
        .route("/v1/sessions/{id}/deltas", post(append_delta))
        .route("/v1/sessions/{id}/steer", post(steer_session))
        .route("/v1/sessions/{id}/migrate", post(migrate_session))
        .route("/v1/sessions/{id}/events", get(stream_session_events))
        .route("/v1/sessions/{id}/override", post(override_classification))
        .route("/v1/sessions/{id}/classify", post(apply_classification))
        .route("/v1/cas/{digest}", get(get_cas_object))
        .route("/v1/capabilities/request", post(request_capability))
        .route("/v1/trust-mode", post(set_trust_mode))
        .route("/v1/approvals", get(list_approvals))
        .route("/v1/approvals/{id}/resolve", post(resolve_approval))
        .route("/v1/audit", get(list_audit))
        .route("/v1/memory/notes", post(add_memory_note))
        .route("/v1/memory/query", post(query_memory))
        .route("/v1/memory/feedback", post(memory_feedback))
        .route("/v1/memory/scrub/{id}", post(scrub_memory_note))
        .route("/v1/memory/alerts", get(list_memory_alerts))
        .with_state(state)
}

#[derive(Debug)]
struct ApiError {
    status: StatusCode,
    message: String,
}

impl ApiError {
    fn new(status: StatusCode, message: impl Into<String>) -> Self {
        Self {
            status,
            message: message.into(),
        }
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let body = serde_json::json!({ "error": self.message });
        (self.status, Json(body)).into_response()
    }
}

impl From<SessionError> for ApiError {
    fn from(err: SessionError) -> Self {
        let status = match err {
            SessionError::StaleEpoch { .. } => StatusCode::CONFLICT,
            SessionError::Terminated(_) => StatusCode::GONE,
            _ => StatusCode::BAD_REQUEST,
        };
        Self::new(status, err.to_string())
    }
}

impl From<BrokerError> for ApiError {
    fn from(err: BrokerError) -> Self {
        let status = match err {
            BrokerError::ApprovalNotFound(_) => StatusCode::NOT_FOUND,
            BrokerError::AlreadyResolved(_) => StatusCode::CONFLICT,
        };
        Self::new(status, err.to_string())
    }
}

impl From<MemoryError> for ApiError {
    fn from(err: MemoryError) -> Self {
        let status = match err {
            MemoryError::NoteNotFound(_) => StatusCode::NOT_FOUND,
            MemoryError::InvalidNoteId(_) => StatusCode::BAD_REQUEST,
        };
        Self::new(status, err.to_string())
    }
}

impl From<StorageError> for ApiError {
    fn from(err: StorageError) -> Self {
        let status = match err {
            StorageError::NotFound(_) => StatusCode::NOT_FOUND,
            StorageError::Tombstoned(_) => StatusCode::GONE,
            StorageError::InvalidDigest(_) => StatusCode::BAD_REQUEST,
            _ => StatusCode::INTERNAL_SERVER_ERROR,
        };
        Self::new(status, err.to_string())
    }
}

async fn healthz() -> Json<Value> {
    Json(serde_json::json!({ "status": "ok" }))
}

#[derive(Debug, Deserialize)]
pub struct CreateSessionReq {
    pub session_id: String,
    pub host_id: String,
    #[serde(default)]
    pub embedding: Vec<f32>,
    #[serde(default)]
    pub classification: Option<SessionClassification>,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct SessionSummaryView {
    pub session: SessionState,
    pub classification: SessionClassification,
    pub has_human_overrides: bool,
}

async fn create_session(
    State(cp): State<Arc<ControlPlane>>,
    Json(req): Json<CreateSessionReq>,
) -> Result<(StatusCode, Json<SessionSummaryView>), ApiError> {
    if req.session_id.trim().is_empty() || req.host_id.trim().is_empty() {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "session_id and host_id are required",
        ));
    }
    let ts = now_ms();
    let sid = SessionId::new(req.session_id);
    let hid = HostId::new(req.host_id);

    let view = {
        let mut guard = cp.inner.write().expect("lock poisoned");
        if guard.sessions.contains_key(&sid) {
            return Err(ApiError::new(
                StatusCode::CONFLICT,
                format!("session {sid} already exists"),
            ));
        }
        let session = SessionState::new(sid.clone(), hid, ts);
        guard.sessions.insert(sid.clone(), session.clone());
        if !req.embedding.is_empty() {
            guard
                .memory
                .set_session_profile(sid.clone(), req.embedding, ts);
        }
        let classification = if let Some(cls) = req.classification {
            guard.classifier.apply_automated(sid.clone(), cls)
        } else {
            guard.classifier.effective(&sid)
        };
        cp.persist_locked(&mut guard)?;
        SessionSummaryView {
            session,
            classification,
            has_human_overrides: guard.classifier.human_overrides.contains_key(&sid),
        }
    };

    let _ = cp.channel_for(&view.session.session_id);
    Ok((StatusCode::CREATED, Json(view)))
}

async fn list_sessions(State(cp): State<Arc<ControlPlane>>) -> Json<Vec<SessionSummaryView>> {
    let guard = cp.inner.read().expect("lock poisoned");
    let mut views: Vec<SessionSummaryView> = guard
        .sessions
        .iter()
        .map(|(sid, session)| SessionSummaryView {
            session: session.clone(),
            classification: guard.classifier.effective(sid),
            has_human_overrides: guard.classifier.human_overrides.contains_key(sid),
        })
        .collect();
    views.sort_by(|a, b| {
        a.classification
            .group
            .cmp(&b.classification.group)
            .then_with(|| a.classification.facet.cmp(&b.classification.facet))
            .then_with(|| a.session.session_id.cmp(&b.session.session_id))
    });
    Json(views)
}

async fn get_session(
    State(cp): State<Arc<ControlPlane>>,
    Path(id): Path<String>,
) -> Result<Json<SessionSummaryView>, ApiError> {
    let sid = SessionId::new(id);
    let guard = cp.inner.read().expect("lock poisoned");
    let session =
        guard.sessions.get(&sid).cloned().ok_or_else(|| {
            ApiError::new(StatusCode::NOT_FOUND, format!("session {sid} not found"))
        })?;
    let classification = guard.classifier.effective(&sid);
    let has_human_overrides = guard.classifier.human_overrides.contains_key(&sid);
    Ok(Json(SessionSummaryView {
        session,
        classification,
        has_human_overrides,
    }))
}

#[derive(Debug, Deserialize)]
pub struct AppendDeltaReq {
    pub epoch: u64,
    pub kind: DeltaKind,
    pub summary: String,
    #[serde(default)]
    pub artifact_text: Option<String>,
    #[serde(default)]
    pub payload: Value,
}

async fn append_delta(
    State(cp): State<Arc<ControlPlane>>,
    Path(id): Path<String>,
    Json(req): Json<AppendDeltaReq>,
) -> Result<Json<SemanticDelta>, ApiError> {
    let sid = SessionId::new(id);
    let cas_digest = if let Some(text) = req.artifact_text {
        let report = cp.cas.put(text.as_bytes())?;
        Some(report.digest)
    } else {
        None
    };

    let delta = {
        let mut guard = cp.inner.write().expect("lock poisoned");
        let session = guard.sessions.get_mut(&sid).ok_or_else(|| {
            ApiError::new(StatusCode::NOT_FOUND, format!("session {sid} not found"))
        })?;
        let delta = session.append_delta(
            Epoch(req.epoch),
            req.kind,
            req.summary,
            cas_digest,
            req.payload,
            now_ms(),
        )?;
        cp.persist_locked(&mut guard)?;
        delta
    };

    cp.publish_delta(&delta);
    Ok(Json(delta))
}

#[derive(Debug, Deserialize)]
pub struct SteerReq {
    pub request_id: String,
    pub prompt: String,
    #[serde(default = "default_operator")]
    pub requested_by: String,
}

fn default_operator() -> String {
    "operator".to_string()
}

async fn steer_session(
    State(cp): State<Arc<ControlPlane>>,
    Path(id): Path<String>,
    Json(req): Json<SteerReq>,
) -> Result<Json<SteeringReceipt>, ApiError> {
    let sid = SessionId::new(id);
    let intent = SteeringIntent {
        request_id: req.request_id,
        session_id: sid.clone(),
        prompt: req.prompt,
        requested_by: req.requested_by,
        timestamp_ms: now_ms(),
    };

    let receipt = {
        let mut guard = cp.inner.write().expect("lock poisoned");
        let session = guard.sessions.get_mut(&sid).ok_or_else(|| {
            ApiError::new(StatusCode::NOT_FOUND, format!("session {sid} not found"))
        })?;
        let receipt = session.apply_steering(&intent)?;
        cp.persist_locked(&mut guard)?;
        receipt
    };

    if let Some(ref delta) = receipt.delta {
        cp.publish_delta(delta);
    }
    Ok(Json(receipt))
}

#[derive(Debug, Deserialize)]
pub struct MigrateReq {
    pub target_host: String,
    #[serde(default = "default_migration_reason")]
    pub reason: String,
    #[serde(default)]
    pub checkpoint_cas_digest: Option<String>,
}

fn default_migration_reason() -> String {
    "failover".to_string()
}

#[derive(Debug, Serialize, Deserialize)]
pub struct MigrateResp {
    pub session: SessionState,
    pub delta: SemanticDelta,
    pub checkpoint_digest: String,
}

async fn migrate_session(
    State(cp): State<Arc<ControlPlane>>,
    Path(id): Path<String>,
    Json(req): Json<MigrateReq>,
) -> Result<Json<MigrateResp>, ApiError> {
    let sid = SessionId::new(id);
    let (resp, delta) = {
        let mut guard = cp.inner.write().expect("lock poisoned");
        let current = guard.sessions.get(&sid).cloned().ok_or_else(|| {
            ApiError::new(StatusCode::NOT_FOUND, format!("session {sid} not found"))
        })?;

        // Persist a CAS checkpoint of the pre-migration session state if one was not supplied.
        let checkpoint_digest = match req.checkpoint_cas_digest {
            Some(digest) => digest,
            None => {
                let bytes = serde_json::to_vec(&current).map_err(|err| {
                    ApiError::new(StatusCode::INTERNAL_SERVER_ERROR, err.to_string())
                })?;
                cp.cas.put(&bytes)?.digest
            }
        };

        let session = guard.sessions.get_mut(&sid).expect("checked above");
        let delta = session.migrate(
            HostId::new(req.target_host),
            Some(checkpoint_digest.clone()),
            req.reason,
            now_ms(),
        )?;
        let updated = session.clone();
        cp.persist_locked(&mut guard)?;
        (
            MigrateResp {
                session: updated,
                delta: delta.clone(),
                checkpoint_digest,
            },
            delta,
        )
    };

    cp.publish_delta(&delta);
    Ok(Json(resp))
}

#[derive(Debug, Deserialize)]
pub struct EventsQuery {
    #[serde(default)]
    pub since_seq: u64,
}

struct CatchupAndLiveStream {
    backlog: std::vec::IntoIter<SemanticDelta>,
    last_sent_seq: u64,
    live: BroadcastStream<SemanticDelta>,
}

impl Stream for CatchupAndLiveStream {
    type Item = Result<Event, Infallible>;

    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        if let Some(delta) = self.backlog.next() {
            self.last_sent_seq = self.last_sent_seq.max(delta.seq);
            let data = serde_json::to_string(&delta).unwrap_or_else(|_| "{}".to_string());
            let event = Event::default()
                .id(delta.seq.to_string())
                .event("semantic_delta")
                .data(data);
            return Poll::Ready(Some(Ok(event)));
        }

        loop {
            match Pin::new(&mut self.live).poll_next(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(None) => return Poll::Ready(None),
                Poll::Ready(Some(Err(_))) => continue,
                Poll::Ready(Some(Ok(delta))) => {
                    if delta.seq <= self.last_sent_seq {
                        continue;
                    }
                    self.last_sent_seq = delta.seq;
                    let data = serde_json::to_string(&delta).unwrap_or_else(|_| "{}".to_string());
                    let event = Event::default()
                        .id(delta.seq.to_string())
                        .event("semantic_delta")
                        .data(data);
                    return Poll::Ready(Some(Ok(event)));
                }
            }
        }
    }
}

async fn stream_session_events(
    State(cp): State<Arc<ControlPlane>>,
    Path(id): Path<String>,
    Query(query): Query<EventsQuery>,
) -> Result<Sse<impl Stream<Item = Result<Event, Infallible>>>, ApiError> {
    let sid = SessionId::new(id);
    // Subscribe before taking the backlog snapshot so no live delta falls between catch-up and live.
    let rx = cp.channel_for(&sid).subscribe();
    let backlog = {
        let guard = cp.inner.read().expect("lock poisoned");
        let session = guard.sessions.get(&sid).ok_or_else(|| {
            ApiError::new(StatusCode::NOT_FOUND, format!("session {sid} not found"))
        })?;
        session.deltas_since(query.since_seq)
    };

    let stream = CatchupAndLiveStream {
        backlog: backlog.into_iter(),
        last_sent_seq: query.since_seq,
        live: BroadcastStream::new(rx),
    };
    Ok(Sse::new(stream).keep_alive(KeepAlive::default()))
}

#[derive(Debug, Deserialize)]
pub struct OverrideReq {
    #[serde(default)]
    pub group: Option<String>,
    #[serde(default)]
    pub facet: Option<String>,
    #[serde(default)]
    pub description: Option<String>,
    #[serde(default)]
    pub progress: Option<f32>,
    #[serde(default)]
    pub related_sessions: Option<Vec<SessionId>>,
    #[serde(default = "default_operator")]
    pub overridden_by: String,
    #[serde(default)]
    pub context_snippet: String,
}

async fn override_classification(
    State(cp): State<Arc<ControlPlane>>,
    Path(id): Path<String>,
    Json(req): Json<OverrideReq>,
) -> Result<Json<SessionClassification>, ApiError> {
    let sid = SessionId::new(id);
    let mut guard = cp.inner.write().expect("lock poisoned");
    if !guard.sessions.contains_key(&sid) {
        return Err(ApiError::new(
            StatusCode::NOT_FOUND,
            format!("session {sid} not found"),
        ));
    }
    let effective = guard.classifier.apply_human_override(
        sid,
        HumanOverrides {
            group: req.group,
            facet: req.facet,
            description: req.description,
            progress: req.progress,
            related_sessions: req.related_sessions,
            overridden_by: req.overridden_by,
            updated_at_ms: now_ms(),
        },
        req.context_snippet,
    );
    cp.persist_locked(&mut guard)?;
    Ok(Json(effective))
}

async fn apply_classification(
    State(cp): State<Arc<ControlPlane>>,
    Path(id): Path<String>,
    Json(mut classification): Json<SessionClassification>,
) -> Result<Json<SessionClassification>, ApiError> {
    let sid = SessionId::new(id);
    let mut guard = cp.inner.write().expect("lock poisoned");
    if !guard.sessions.contains_key(&sid) {
        return Err(ApiError::new(
            StatusCode::NOT_FOUND,
            format!("session {sid} not found"),
        ));
    }
    if classification.updated_at_ms == 0 {
        classification.updated_at_ms = now_ms();
    }
    let effective = guard.classifier.apply_automated(sid, classification);
    cp.persist_locked(&mut guard)?;
    Ok(Json(effective))
}

async fn get_cas_object(
    State(cp): State<Arc<ControlPlane>>,
    Path(digest): Path<String>,
) -> Result<Vec<u8>, ApiError> {
    let bytes = cp.cas.get(&digest)?;
    Ok(bytes)
}

#[derive(Debug, Deserialize)]
pub struct CapabilityHttpReq {
    pub request_id: String,
    #[serde(default = "default_deployment")]
    pub deployment: String,
    pub host_id: String,
    pub session_id: String,
    pub capability: Capability,
    pub resource: String,
    pub justification: String,
    #[serde(default)]
    pub estimated_cost_units: u64,
}

fn default_deployment() -> String {
    "default".to_string()
}

async fn request_capability(
    State(cp): State<Arc<ControlPlane>>,
    Json(req): Json<CapabilityHttpReq>,
) -> Result<Json<BrokerDecision>, ApiError> {
    let cap_req = CapabilityRequest {
        request_id: req.request_id,
        deployment: req.deployment,
        host_id: HostId::new(req.host_id),
        session_id: SessionId::new(req.session_id),
        capability: req.capability,
        resource: req.resource,
        justification: req.justification,
        estimated_cost_units: req.estimated_cost_units,
        timestamp_ms: now_ms(),
    };

    let (decision, pending_notification) = {
        let mut guard = cp.inner.write().expect("lock poisoned");
        let decision = guard.broker.evaluate(cap_req);
        let notif = if let BrokerDecision::RequireApproval(ref approval) = decision {
            cp.restate.register(
                approval.awakeable_id.clone(),
                approval.request.session_id.to_string(),
                approval.created_at_ms,
            );
            Some(ApprovalNotification::from(approval.as_ref()))
        } else {
            None
        };
        cp.persist_locked(&mut guard)?;
        (decision, notif)
    };

    if let Some(notification) = pending_notification {
        let _ = cp.notifier.notify(notification).await;
    }

    Ok(Json(decision))
}

#[derive(Debug, Deserialize)]
pub struct SetTrustModeReq {
    pub scope: TrustScope,
    pub mode: TrustMode,
}

async fn set_trust_mode(
    State(cp): State<Arc<ControlPlane>>,
    Json(req): Json<SetTrustModeReq>,
) -> Result<Json<Value>, ApiError> {
    let mut guard = cp.inner.write().expect("lock poisoned");
    guard.broker.trust_policy.set(req.scope.clone(), req.mode);
    cp.persist_locked(&mut guard)?;
    Ok(Json(serde_json::json!({
        "scope": req.scope,
        "mode": req.mode,
    })))
}

async fn list_approvals(State(cp): State<Arc<ControlPlane>>) -> Json<Vec<ApprovalRequest>> {
    let guard = cp.inner.read().expect("lock poisoned");
    Json(guard.broker.approvals.values().cloned().collect())
}

#[derive(Debug, Deserialize)]
pub struct ResolveApprovalReq {
    pub approved: bool,
    #[serde(default = "default_operator")]
    pub actor: String,
    #[serde(default)]
    pub reason: Option<String>,
}

async fn resolve_approval(
    State(cp): State<Arc<ControlPlane>>,
    Path(id): Path<String>,
    Json(req): Json<ResolveApprovalReq>,
) -> Result<Json<ApprovalRequest>, ApiError> {
    let ts = now_ms();
    let resolved = {
        let mut guard = cp.inner.write().expect("lock poisoned");
        let resolved =
            guard
                .broker
                .resolve_approval(&id, req.approved, req.actor, req.reason, ts)?;
        match &resolved.status {
            ApprovalStatus::Approved {
                lease_id,
                expires_at_ms,
                actor,
                ..
            } => {
                cp.restate.resolve(
                    &resolved.awakeable_id,
                    serde_json::json!({
                        "approved": true,
                        "actor": actor,
                        "lease_id": lease_id,
                        "expires_at_ms": expires_at_ms,
                    }),
                    ts,
                );
            }
            ApprovalStatus::Rejected { reason, .. } => {
                cp.restate
                    .reject(&resolved.awakeable_id, reason.clone(), ts);
            }
            ApprovalStatus::Pending => {}
        }
        cp.persist_locked(&mut guard)?;
        resolved
    };

    Ok(Json(resolved))
}

async fn list_audit(State(cp): State<Arc<ControlPlane>>) -> Json<Vec<AuditEntry>> {
    let guard = cp.inner.read().expect("lock poisoned");
    Json(guard.broker.audit_log.clone())
}

#[derive(Debug, Deserialize)]
pub struct AddNoteReq {
    pub session_id: String,
    pub scope: Scope,
    pub provenance: Provenance,
    pub content: String,
    #[serde(default)]
    pub embedding: Vec<f32>,
    #[serde(default)]
    pub valid_from_ms: Option<u64>,
    #[serde(default)]
    pub valid_until_ms: Option<u64>,
    #[serde(default)]
    pub supersedes: Option<String>,
    #[serde(default)]
    pub summary_block_id: Option<String>,
    #[serde(default)]
    pub store_in_cas: bool,
}

async fn add_memory_note(
    State(cp): State<Arc<ControlPlane>>,
    Json(req): Json<AddNoteReq>,
) -> Result<(StatusCode, Json<MemoryNote>), ApiError> {
    if req.content.trim().is_empty() {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "note content cannot be empty",
        ));
    }
    let supersedes = match req.supersedes {
        Some(raw) => Some(NoteId::parse_wire(&raw)?),
        None => None,
    };
    let cas_digest = if req.store_in_cas {
        Some(cp.cas.put(req.content.as_bytes())?.digest)
    } else {
        None
    };

    let ts = now_ms();
    let note = {
        let mut guard = cp.inner.write().expect("lock poisoned");
        let seq = guard.memory.next_seq.max(1);
        guard.memory.next_seq = seq.saturating_add(1);
        let sid = SessionId::new(req.session_id);
        let note = MemoryNote {
            id: NoteId::new(ts, sid.clone(), seq),
            author_session: sid,
            scope: req.scope,
            provenance: req.provenance,
            content: req.content,
            embedding: req.embedding,
            valid_from_ms: req.valid_from_ms.unwrap_or(ts),
            valid_until_ms: req.valid_until_ms,
            supersedes,
            summary_block_id: req.summary_block_id,
            cas_digest,
            quarantine: QuarantineStatus::Clear,
            tombstone: None,
        };
        guard.memory.insert_note(note.clone());
        cp.persist_locked(&mut guard)?;
        note
    };

    Ok((StatusCode::CREATED, Json(note)))
}

async fn query_memory(
    State(cp): State<Arc<ControlPlane>>,
    Json(query): Json<MemoryQuery>,
) -> Json<Vec<RankedMemory>> {
    let guard = cp.inner.read().expect("lock poisoned");
    Json(guard.memory.query(&query, now_ms()))
}

#[derive(Debug, Deserialize)]
pub struct MemoryFeedbackReq {
    pub note_id: String,
    pub rater_session: String,
    pub kind: FeedbackKind,
    #[serde(default = "default_weight")]
    pub weight: f64,
    #[serde(default)]
    pub reason: Option<String>,
}

const fn default_weight() -> f64 {
    1.0
}

#[derive(Debug, Serialize, Deserialize)]
pub struct MemoryFeedbackResp {
    pub note_id: String,
    pub quarantined: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub alert: Option<AdminReviewAlert>,
}

async fn memory_feedback(
    State(cp): State<Arc<ControlPlane>>,
    Json(req): Json<MemoryFeedbackReq>,
) -> Result<Json<MemoryFeedbackResp>, ApiError> {
    let note_id = NoteId::parse_wire(&req.note_id)?;
    let mut guard = cp.inner.write().expect("lock poisoned");
    let alert = guard.memory.record_feedback(
        &note_id,
        SessionId::new(req.rater_session),
        req.kind,
        req.weight,
        req.reason,
        now_ms(),
    )?;
    let quarantined = guard
        .memory
        .notes
        .get(&note_id)
        .is_some_and(|n| n.quarantine != QuarantineStatus::Clear);
    cp.persist_locked(&mut guard)?;

    Ok(Json(MemoryFeedbackResp {
        note_id: note_id.to_wire(),
        quarantined,
        alert,
    }))
}

#[derive(Debug, Deserialize)]
pub struct ScrubReq {
    #[serde(default = "default_operator")]
    pub actor: String,
    #[serde(default)]
    pub reason: Option<String>,
}

async fn scrub_memory_note(
    State(cp): State<Arc<ControlPlane>>,
    Path(id): Path<String>,
    Json(req): Json<ScrubReq>,
) -> Result<Json<ScrubResult>, ApiError> {
    let note_id = NoteId::parse_wire(&id)?;
    let result = {
        let mut guard = cp.inner.write().expect("lock poisoned");
        let res = guard
            .memory
            .confirm_dangerous(&note_id, req.actor, req.reason, now_ms())?;
        if let Some(ref digest) = res.scrubbed_cas_digest {
            let _ = cp.cas.tombstone_and_scrub(digest)?;
        }
        cp.persist_locked(&mut guard)?;
        res
    };

    Ok(Json(result))
}

async fn list_memory_alerts(State(cp): State<Arc<ControlPlane>>) -> Json<Vec<AdminReviewAlert>> {
    let guard = cp.inner.read().expect("lock poisoned");
    Json(guard.memory.alerts.values().cloned().collect())
}
