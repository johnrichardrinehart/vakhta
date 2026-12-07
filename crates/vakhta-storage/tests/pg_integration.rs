use std::collections::BTreeMap;
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::time::Duration;

use serde_json::json;
use tempfile::TempDir;
use vakhta_core::broker::{
    ApprovalRequest, ApprovalStatus, AuditEntry, Capability, CapabilityRequest, TrustMode,
    TrustScope,
};
use vakhta_core::classifier::{CorrectionExample, HumanOverrides, SessionClassification};
use vakhta_core::memory::{
    EvidenceEntry, EvidenceKey, FeedbackKind, MemoryNote, MemoryQuery, NoteId, Provenance,
    QuarantineStatus, Scope, Tombstone, TombstoneReason,
};
use vakhta_core::session::{
    DeltaKind, Epoch, HostId, SemanticDelta, SessionId, SessionState, SteeringIntent,
};
use vakhta_storage::cas::StorageError;
use vakhta_storage::pg::{
    AuthzPrincipalRecord, CedarPolicyRecord, EMBEDDING_DIM, HybridRrfConfig, LlmCredentialRecord,
    LlmProviderModelRecord, LlmProviderRecord, LlmUsageRecord, PermissionBundleRecord,
    PgProjectionStore, PrincipalGrantRecord, RunnerRegistryRecord, SessionShareRecord,
};

struct EphemeralPostgres {
    child: Child,
    _data_dir: TempDir,
    socket_dir: TempDir,
}

impl EphemeralPostgres {
    fn binary_available(name: &str) -> bool {
        Command::new(name)
            .arg("--version")
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .is_ok_and(|s| s.success())
    }

    async fn start() -> Option<Self> {
        if !Self::binary_available("initdb") || !Self::binary_available("postgres") {
            eprintln!("skipping pg_integration: initdb/postgres not found on PATH");
            return None;
        }

        let data_dir = tempfile::Builder::new()
            .prefix("vpg-data-")
            .tempdir()
            .expect("create pg data tempdir");
        // Keep Unix socket path short (< 107 bytes sun_path limit even inside Nix build sandboxes).
        let socket_dir = tempfile::Builder::new()
            .prefix("vpg")
            .tempdir_in("/tmp")
            .or_else(|_| tempfile::tempdir())
            .expect("create pg socket tempdir");

        let init = Command::new("initdb")
            .arg("-D")
            .arg(data_dir.path())
            .arg("-U")
            .arg("postgres")
            .arg("--auth=trust")
            .arg("--encoding=UTF8")
            .arg("--locale=C")
            .arg("--no-sync")
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .output()
            .expect("run initdb");
        assert!(
            init.status.success(),
            "initdb failed: {}",
            String::from_utf8_lossy(&init.stderr)
        );

        let child = Command::new("postgres")
            .arg("-D")
            .arg(data_dir.path())
            .arg("-k")
            .arg(socket_dir.path())
            .arg("-h")
            .arg("")
            .arg("-c")
            .arg("listen_addresses=")
            .arg("-c")
            .arg("fsync=off")
            .arg("-c")
            .arg("synchronous_commit=off")
            .arg("-c")
            .arg("full_page_writes=off")
            .arg("-c")
            .arg("max_connections=32")
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn postgres");

        let instance = Self {
            child,
            _data_dir: data_dir,
            socket_dir,
        };

        let dsn = instance.dsn();
        for _ in 0..80 {
            if PgProjectionStore::connect(&dsn).await.is_ok() {
                return Some(instance);
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        panic!("timed out waiting for temporary postgres on {dsn}");
    }

    fn socket_path(&self) -> PathBuf {
        self.socket_dir.path().to_path_buf()
    }

    fn dsn(&self) -> String {
        format!(
            "host={} user=postgres dbname=postgres",
            self.socket_path().display()
        )
    }
}

impl Drop for EphemeralPostgres {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn unit_vec(dim_weights: &[(usize, f32)]) -> Vec<f32> {
    let mut v = vec![0.0_f32; EMBEDDING_DIM];
    for &(idx, w) in dim_weights {
        v[idx % EMBEDDING_DIM] = w;
    }
    let norm = v.iter().map(|x| x * x).sum::<f32>().sqrt();
    if norm > 0.0 {
        for x in &mut v {
            *x /= norm;
        }
    }
    v
}

#[tokio::test]
async fn pg_projection_store_crud_and_hybrid_rrf_with_pgvector() {
    let Some(pg) = EphemeralPostgres::start().await else {
        return;
    };

    let store = PgProjectionStore::connect(&pg.dsn())
        .await
        .expect("connect to ephemeral postgres");

    // Verify migrations are idempotent.
    store.migrate().await.expect("first migrate");
    store.migrate().await.expect("second idempotent migrate");

    // Verify pgvector version and PG major version are live.
    let ext_ver: String = store
        .client()
        .await
        .query_one(
            "SELECT extversion FROM pg_extension WHERE extname = 'vector'",
            &[],
        )
        .await
        .expect("vector extension installed")
        .get(0);
    assert!(!ext_ver.is_empty(), "pgvector extension must be active");

    // 1. Sessions CRUD + atomic epoch CAS fencing.
    let sid = SessionId::new("sess-pg-1");
    let mut session = SessionState::new(sid.clone(), HostId::new("host-alpha"), 1_000);
    let requester_emb = unit_vec(&[(0, 1.0), (1, 0.2)]);
    store
        .upsert_session(&session, &requester_emb)
        .await
        .expect("upsert session");

    let fetched = store
        .get_session(&sid)
        .await
        .expect("get session")
        .expect("session exists");
    assert_eq!(fetched.host_id, HostId::new("host-alpha"));
    assert_eq!(fetched.epoch, Epoch(1));
    assert_eq!(store.list_sessions().await.expect("list sessions").len(), 1);

    let new_epoch = store
        .update_epoch_and_host(
            &sid,
            Epoch(1),
            &HostId::new("host-beta"),
            Some("a".repeat(64).as_str()),
            2_000,
        )
        .await
        .expect("epoch CAS succeeds");
    assert_eq!(new_epoch, Epoch(2));

    let stale_err = store
        .update_epoch_and_host(&sid, Epoch(1), &HostId::new("host-gamma"), None, 2_500)
        .await
        .expect_err("stale epoch must fail");
    assert!(matches!(stale_err, StorageError::Conflict(_)));

    // 2. Steering + turn digests + dual-config FTS search.
    let intent = SteeringIntent {
        request_id: "steer-pg-1".to_string(),
        session_id: sid.clone(),
        prompt: "inspect E_EPOCH_STALE_409 failover".to_string(),
        requested_by: "john".to_string(),
        timestamp_ms: 2_100,
    };
    store
        .record_steering_intent(&intent, Some(1))
        .await
        .expect("record steering");

    let delta1 = SemanticDelta {
        session_id: sid.clone(),
        epoch: Epoch(2),
        seq: 1,
        timestamp_ms: 2_200,
        kind: DeltaKind::TurnDigest,
        summary: "Resolved E_EPOCH_STALE_409 inside vakhta_storage::cas::MultiBackendCas"
            .to_string(),
        cas_digest: Some("b".repeat(64)),
        payload: json!({"step": 1}),
    };
    let delta2 = SemanticDelta {
        session_id: sid.clone(),
        epoch: Epoch(2),
        seq: 2,
        timestamp_ms: 2_300,
        kind: DeltaKind::TurnDigest,
        summary: "Migrating background workers cleanly across regional clusters".to_string(),
        cas_digest: None,
        payload: json!({"step": 2}),
    };
    session.epoch = Epoch(2);
    session.host_id = HostId::new("host-beta");
    session.next_seq = 3;
    store
        .upsert_session(&session, &requester_emb)
        .await
        .expect("update session");
    store
        .append_turn_digest(&delta1, Some(&unit_vec(&[(0, 1.0)])))
        .await
        .expect("append delta1");
    store
        .append_turn_digest(&delta2, Some(&unit_vec(&[(1, 1.0)])))
        .await
        .expect("append delta2");

    // Exact code symbol match via 'simple' weight A.
    let code_hits = store
        .search_digests_fts("E_EPOCH_STALE_409", Some(&sid), 5)
        .await
        .expect("fts exact symbol");
    assert_eq!(code_hits.len(), 1);
    assert_eq!(code_hits[0].delta.seq, 1);

    // Stemmed English prose match via 'english' weight B ('migration' matches 'Migrating').
    let prose_hits = store
        .search_digests_fts("migration cluster", None, 5)
        .await
        .expect("fts stemmed prose");
    assert_eq!(prose_hits.len(), 1);
    assert_eq!(prose_hits[0].delta.seq, 2);

    let reloaded = store
        .get_session(&sid)
        .await
        .expect("reload session")
        .expect("exists");
    assert_eq!(reloaded.deltas.len(), 2);
    assert!(reloaded.applied_steering_ids.contains("steer-pg-1"));

    // 3. Classifier tags, sticky human overrides, and corrections.
    let auto_cls = SessionClassification {
        group: "infra".to_string(),
        facet: "storage".to_string(),
        description: "postgres integration".to_string(),
        progress: 0.4,
        related_sessions: vec![SessionId::new("sess-ally")],
        updated_at_ms: 3_000,
    };
    store
        .upsert_classifier_tags(&sid, &auto_cls)
        .await
        .expect("upsert classifier tags");
    assert_eq!(
        store
            .get_classifier_tags(&sid)
            .await
            .expect("get classifier tags"),
        Some(auto_cls.clone())
    );

    let overrides = HumanOverrides {
        group: Some("control-plane".to_string()),
        facet: None,
        description: None,
        progress: Some(0.9),
        related_sessions: None,
        overridden_by: "john".to_string(),
        updated_at_ms: 3_100,
    };
    store
        .upsert_human_overrides(&sid, &overrides)
        .await
        .expect("upsert overrides");
    // Second override only changes facet -> existing sticky group is preserved via COALESCE.
    store
        .upsert_human_overrides(
            &sid,
            &HumanOverrides {
                group: None,
                facet: Some("data-plane".to_string()),
                description: None,
                progress: None,
                related_sessions: None,
                overridden_by: "john".to_string(),
                updated_at_ms: 3_200,
            },
        )
        .await
        .expect("merge overrides");
    let loaded_ovr = store
        .get_human_overrides(&sid)
        .await
        .expect("get overrides")
        .expect("overrides exist");
    assert_eq!(loaded_ovr.group.as_deref(), Some("control-plane"));
    assert_eq!(loaded_ovr.facet.as_deref(), Some("data-plane"));

    let mut after_cls = auto_cls.clone();
    after_cls.group = "control-plane".to_string();
    after_cls.facet = "data-plane".to_string();
    let corr_id = store
        .append_correction(&CorrectionExample {
            session_id: sid.clone(),
            automated_before: auto_cls,
            human_after: after_cls,
            context_snippet: "human corrected storage group".to_string(),
            timestamp_ms: 3_300,
        })
        .await
        .expect("append correction");
    assert!(corr_id >= 1);
    assert_eq!(
        store
            .list_corrections(Some(&sid))
            .await
            .expect("list corrections")
            .len(),
        1
    );

    // 4. Capability trust modes, budgets, approvals, and immutable audit log.
    store
        .set_trust_mode(
            &TrustScope::Host(HostId::new("host-beta")),
            TrustMode::Untrusted,
            4_000,
        )
        .await
        .expect("set trust mode");
    let policy = store.load_trust_policy().await.expect("load trust policy");
    assert_eq!(
        policy.effective_mode(&HostId::new("host-beta"), &sid),
        TrustMode::Untrusted
    );

    store
        .upsert_budget(&TrustScope::Session(sid.clone()), 5_000, 350, 4_100)
        .await
        .expect("upsert budget");
    assert_eq!(
        store
            .get_budget(&TrustScope::Session(sid.clone()))
            .await
            .expect("get budget"),
        Some((5_000, 350))
    );

    let approval = ApprovalRequest {
        approval_id: "apr-000001".to_string(),
        awakeable_id: "restate-awk-000001".to_string(),
        request: CapabilityRequest {
            request_id: "cap-req-1".to_string(),
            deployment: "prod".to_string(),
            host_id: HostId::new("host-beta"),
            session_id: sid.clone(),
            capability: Capability::GitPush,
            resource: "origin/main".to_string(),
            justification: "verified patch".to_string(),
            estimated_cost_units: 100,
            timestamp_ms: 4_200,
        },
        effective_trust_mode: TrustMode::Untrusted,
        status: ApprovalStatus::Pending,
        created_at_ms: 4_200,
    };
    store
        .upsert_approval(&approval)
        .await
        .expect("upsert approval");
    assert_eq!(
        store.list_approvals().await.expect("list approvals").len(),
        1
    );

    store
        .append_audit_entry(&AuditEntry {
            seq: 1,
            deployment: "prod".to_string(),
            host: HostId::new("host-beta"),
            session: sid.clone(),
            capability: Capability::GitPush,
            resource: "origin/main".to_string(),
            justification: "verified patch".to_string(),
            trust_mode: TrustMode::Untrusted,
            decision: "require_approval:apr-000001".to_string(),
            timestamp_ms: 4_200,
        })
        .await
        .expect("append audit");
    let audit = store
        .list_audit_entries(Some(&sid))
        .await
        .expect("list audit");
    assert_eq!(audit.len(), 1);
    assert_eq!(audit[0].seq, 1);

    // 5. Hybrid Weighted RRF (tsvector + pgvector halfvec(384) partial HNSW + iterative_scan).
    let ally_sid = SessionId::new("sess-ally");
    let ally_session = SessionState::new(ally_sid.clone(), HostId::new("host-beta"), 1_000);
    store
        .upsert_session(&ally_session, &requester_emb)
        .await
        .expect("upsert ally session");

    let query_vec = unit_vec(&[(0, 0.95), (1, 0.30), (2, 0.10)]);

    // Bulk-seed 1200 background notes with diverse 384-dim halfvec embeddings in a single SQL
    // statement so PostgreSQL's real cost-based planner chooses GIN and partial HNSW index scans
    // organically without planner overrides.
    store
        .client()
        .await
        .batch_execute(
            r#"
            INSERT INTO memory_notes (
                hlc_ms, session_id, seq, author_session, scope_kind, scope_target,
                provenance, content, embedding, embedding_vec, valid_from_ms, quarantine_status
            )
            SELECT
                10000 + g,
                'sess-bg',
                g,
                'sess-bg',
                'project',
                'vakhta',
                'trusted_agent',
                'background diagnostic telemetry item ' || g || ' for routine cluster health check',
                '[]'::jsonb,
                (
                    '[' || (
                        SELECT string_agg(
                            CASE
                                WHEN d = ((g % 370) + 11) THEN '0.95'
                                WHEN d = (((g * 7) % 370) + 11) THEN '0.30'
                                WHEN d = 1 THEN '0.02'
                                ELSE '0'
                            END,
                            ','
                        )
                        FROM generate_series(1, 384) AS d
                    ) || ']'
                )::halfvec(384),
                5000,
                'clear'
            FROM generate_series(1, 1200) AS g;
            "#,
        )
        .await
        .expect("bulk seed background corpus");

    // Target 1: matches BOTH exact lexical code symbol AND conceptual vector embedding.
    let hybrid_note = MemoryNote {
        id: NoteId::new(20_001, ally_sid.clone(), 1),
        author_session: ally_sid.clone(),
        scope: Scope::Project("vakhta".to_string()),
        provenance: Provenance::HumanAuthored,
        content: "Use MultiBackendCas::tombstone_and_scrub to purge leaked blobs across failover S3 replicas".to_string(),
        embedding: unit_vec(&[(0, 0.94), (1, 0.31), (2, 0.11)]),
        valid_from_ms: 5_000,
        valid_until_ms: None,
        supersedes: None,
        summary_block_id: Some("sum-cas".to_string()),
        cas_digest: None,
        quarantine: QuarantineStatus::Clear,
        tombstone: None,
    };
    store
        .upsert_memory_note(&hybrid_note)
        .await
        .expect("insert hybrid note");
    store
        .upsert_evidence(
            &EvidenceKey {
                note_id: hybrid_note.id.clone(),
                rater_session: sid.clone(),
                timestamp_ms: 20_500,
                seq: 1,
            },
            &EvidenceEntry {
                kind: FeedbackKind::Useful,
                weight_milli: 3_000,
                reason: Some("verified fix".to_string()),
            },
        )
        .await
        .expect("add useful evidence");

    // Target 2: exact lexical code symbol match ('simple' weight A), orthogonal embedding.
    let lexical_only_note = MemoryNote {
        id: NoteId::new(20_002, SessionId::new("sess-lex"), 1),
        author_session: SessionId::new("sess-lex"),
        scope: Scope::Project("vakhta".to_string()),
        provenance: Provenance::VerifiedTool,
        content: "Code path MultiBackendCas::tombstone_and_scrub returns ScrubReport".to_string(),
        embedding: unit_vec(&[(250, 1.0)]),
        valid_from_ms: 5_000,
        valid_until_ms: None,
        supersedes: None,
        summary_block_id: None,
        cas_digest: None,
        quarantine: QuarantineStatus::Clear,
        tombstone: None,
    };
    store
        .upsert_memory_note(&lexical_only_note)
        .await
        .expect("insert lexical note");

    // Target 3: conceptual vector match (no exact code symbol), very close embedding.
    let semantic_only_note = MemoryNote {
        id: NoteId::new(20_003, ally_sid.clone(), 2),
        author_session: ally_sid.clone(),
        scope: Scope::Project("vakhta".to_string()),
        provenance: Provenance::TrustedAgent,
        content:
            "Hard deletion workflow eliminates revoked artifacts from replicated object stores"
                .to_string(),
        embedding: unit_vec(&[(0, 0.96), (1, 0.28), (2, 0.08)]),
        valid_from_ms: 5_000,
        valid_until_ms: None,
        supersedes: None,
        summary_block_id: None,
        cas_digest: None,
        quarantine: QuarantineStatus::Clear,
        tombstone: None,
    };
    store
        .upsert_memory_note(&semantic_only_note)
        .await
        .expect("insert semantic note");

    // Insert 12 QUARANTINED and 12 TOMBSTONED notes with exact distance 0.0 to query_vec AND exact text match!
    let mut forbidden_ids = Vec::new();
    for i in 0..12_u64 {
        let q_note = MemoryNote {
            id: NoteId::new(21_000 + i, SessionId::new("sess-bad"), i + 1),
            author_session: SessionId::new("sess-bad"),
            scope: Scope::Project("vakhta".to_string()),
            provenance: Provenance::TrustedAgent,
            content: format!("DANGEROUS MultiBackendCas::tombstone_and_scrub credential leak {i}"),
            embedding: query_vec.clone(),
            valid_from_ms: 5_000,
            valid_until_ms: None,
            supersedes: None,
            summary_block_id: None,
            cas_digest: None,
            quarantine: QuarantineStatus::Clear,
            tombstone: None,
        };
        forbidden_ids.push(q_note.id.clone());
        store
            .upsert_memory_note(&q_note)
            .await
            .expect("insert q_note");
        store
            .upsert_evidence(
                &EvidenceKey {
                    note_id: q_note.id.clone(),
                    rater_session: sid.clone(),
                    timestamp_ms: 21_500 + i,
                    seq: 1,
                },
                &EvidenceEntry {
                    kind: FeedbackKind::Dangerous,
                    weight_milli: 1_000,
                    reason: Some("secret exposure".to_string()),
                },
            )
            .await
            .expect("flag dangerous");

        let t_note = MemoryNote {
            id: NoteId::new(22_000 + i, SessionId::new("sess-bad"), i + 1),
            author_session: SessionId::new("sess-bad"),
            scope: Scope::Project("vakhta".to_string()),
            provenance: Provenance::TrustedAgent,
            content: format!("TOMBSTONED MultiBackendCas::tombstone_and_scrub leaked token {i}"),
            embedding: query_vec.clone(),
            valid_from_ms: 5_000,
            valid_until_ms: None,
            supersedes: None,
            summary_block_id: None,
            cas_digest: None,
            quarantine: QuarantineStatus::Clear,
            tombstone: None,
        };
        forbidden_ids.push(t_note.id.clone());
        store
            .upsert_memory_note(&t_note)
            .await
            .expect("insert t_note");
        store
            .tombstone_note(
                &t_note.id,
                &Tombstone {
                    reason: TombstoneReason::AdminDangerous,
                    actor: "admin-john".to_string(),
                    timestamp_ms: 22_500 + i,
                    note: Some("scrubbed".to_string()),
                },
            )
            .await
            .expect("tombstone note");
    }

    // Refresh planner statistics so EXPLAIN chooses GIN and HNSW indexes.
    store
        .client()
        .await
        .batch_execute("ANALYZE memory_notes;")
        .await
        .expect("analyze memory_notes");

    let query = MemoryQuery {
        requesting_session: sid.clone(),
        scope: Scope::Project("vakhta".to_string()),
        query_text: "MultiBackendCas::tombstone_and_scrub".to_string(),
        query_embedding: query_vec.clone(),
        limit: 10,
        min_safety: 0.5,
        include_quarantined: false,
    };
    let rrf = HybridRrfConfig::default();

    let results = store
        .query_ranked_memory(&query, 30_000, &rrf)
        .await
        .expect("hybrid rrf query");

    // Iterative scan refills all 10 top-K slots with safe rows despite 24 distance-0.0 unsafe rows.
    assert_eq!(results.len(), 10, "iterative_scan must refill full top-K");

    // Rank #1 must be the hybrid note matching both exact lexical code symbol and vector semantics.
    assert_eq!(results[0].note.id, hybrid_note.id);

    let returned_ids: Vec<&NoteId> = results.iter().map(|r| &r.note.id).collect();
    assert!(
        returned_ids.contains(&&lexical_only_note.id),
        "exact lexical 'simple' match must surface in hybrid RRF results"
    );
    assert!(
        returned_ids.contains(&&semantic_only_note.id),
        "conceptual pgvector HNSW match must surface in hybrid RRF results"
    );
    for forbidden in &forbidden_ids {
        assert!(
            !returned_ids.contains(&forbidden),
            "quarantined/tombstoned note {forbidden} must never be returned"
        );
    }

    // Verify EXPLAIN plan uses both the GIN index (idx_memory_notes_tsv) and partial HNSW index
    // (idx_memory_notes_hnsw) under PostgreSQL's default cost-based planner.
    let plan = store
        .explain_hybrid_memory_query(&query, 30_000, &rrf, false)
        .await
        .expect("explain hybrid rrf");
    let plan_text = plan.join("\n");
    assert!(
        plan_text.contains("idx_memory_notes_tsv"),
        "expected GIN index scan on idx_memory_notes_tsv in EXPLAIN:\n{plan_text}"
    );
    assert!(
        plan_text.contains("idx_memory_notes_hnsw"),
        "expected partial HNSW index scan on idx_memory_notes_hnsw in EXPLAIN:\n{plan_text}"
    );
}

#[tokio::test]
async fn pg_llm_usage_ledger_records_and_aggregates_across_windows() {
    let Some(pg) = EphemeralPostgres::start().await else {
        return;
    };
    let store = PgProjectionStore::connect(&pg.dsn())
        .await
        .expect("connect pg");
    store.migrate().await.expect("migrate pg");

    store
        .record_llm_usage(&LlmUsageRecord {
            route_name: "anthropic".to_string(),
            model_id: "claude-opus-4-6".to_string(),
            credential_id: Some("cred-1".to_string()),
            session_id: Some("sess-1".to_string()),
            caller_spiffe_id: "spiffe://vakhta.internal/host/uz801-0".to_string(),
            actor_spiffe_id: None,
            billed_owner_spiffe_id: None,
            split_agreement_id: None,
            split_allocations_json: None,
            input_tokens: 1_000,
            output_tokens: 500,
            cache_read_tokens: 200,
            estimated_cost_usd: 0.0528,
            http_status: 200,
            created_at_ms: 10_000,
        })
        .await
        .expect("record old usage");

    store
        .record_llm_usage(&LlmUsageRecord {
            route_name: "anthropic".to_string(),
            model_id: "claude-opus-4-6".to_string(),
            credential_id: Some("cred-2".to_string()),
            session_id: Some("sess-2".to_string()),
            caller_spiffe_id: "spiffe://vakhta.internal/host/uz801-1".to_string(),
            actor_spiffe_id: None,
            billed_owner_spiffe_id: None,
            split_agreement_id: None,
            split_allocations_json: None,
            input_tokens: 2_000,
            output_tokens: 1_000,
            cache_read_tokens: 0,
            estimated_cost_usd: 0.105,
            http_status: 200,
            created_at_ms: 20_000,
        })
        .await
        .expect("record newer usage");

    store
        .record_llm_usage(&LlmUsageRecord {
            route_name: "openrouter".to_string(),
            model_id: "anthropic/claude-haiku-4.5".to_string(),
            credential_id: Some("cred-or".to_string()),
            session_id: Some("sess-2".to_string()),
            caller_spiffe_id: "spiffe://vakhta.internal/host/framie".to_string(),
            actor_spiffe_id: None,
            billed_owner_spiffe_id: None,
            split_agreement_id: None,
            split_allocations_json: None,
            input_tokens: 4_000,
            output_tokens: 500,
            cache_read_tokens: 0,
            estimated_cost_usd: 0.0052,
            http_status: 200,
            created_at_ms: 25_000,
        })
        .await
        .expect("record openrouter usage");

    let all = store
        .summarize_llm_usage(None, None)
        .await
        .expect("summarize all");
    assert_eq!(all.len(), 2);
    assert_eq!(all[0].route_name, "anthropic");
    assert_eq!(all[0].model_id, "claude-opus-4-6");
    assert_eq!(all[0].requests, 2);
    assert_eq!(all[0].input_tokens, 3_000);
    assert_eq!(all[0].output_tokens, 1_500);
    assert_eq!(all[0].cache_read_tokens, 200);
    assert!((all[0].spent_usd - 0.1578).abs() < 1e-6);

    let recent_anthropic = store
        .summarize_llm_usage(Some("anthropic"), Some(15_000))
        .await
        .expect("summarize windowed anthropic");
    assert_eq!(recent_anthropic.len(), 1);
    assert_eq!(recent_anthropic[0].requests, 1);
    assert_eq!(recent_anthropic[0].input_tokens, 2_000);
    assert!((recent_anthropic[0].spent_usd - 0.105).abs() < 1e-6);

    let cred_aggs = store
        .summarize_llm_credential_usage(Some("anthropic"), None)
        .await
        .expect("summarize credential usage");
    assert_eq!(cred_aggs.len(), 2);
    assert_eq!(cred_aggs[0].credential_id, "cred-1");
    assert_eq!(cred_aggs[1].credential_id, "cred-2");

    // Dynamic provider, multi-credential priority/cooldown, and model selection persistence.
    store
        .upsert_llm_provider(&LlmProviderRecord {
            name: "anthropic".to_string(),
            plugin_kind: "anthropic".to_string(),
            upstream_base_url: "https://api.anthropic.com".to_string(),
            enabled: true,
            model_selection_mode: "all".to_string(),
            budget_usd: Some(50.0),
            max_requests: Some(1_000),
            window_secs: Some(86_400),
            extra_headers: BTreeMap::new(),
            created_at_ms: 1_000,
            updated_at_ms: 1_000,
        })
        .await
        .expect("upsert provider");

    store
        .upsert_llm_credential(&LlmCredentialRecord {
            id: "cred-overflow".to_string(),
            provider_name: "anthropic".to_string(),
            label: "overflow".to_string(),
            auth_kind: "api_key".to_string(),
            owner_spiffe_id: "spiffe://vakhta.internal/human/alice".to_string(),
            scope: "personal".to_string(),
            priority: 20,
            enabled: true,
            secret_value: Some("sk-ant-overflow".to_string()),
            refresh_token: None,
            expires_at_ms: None,
            account_fingerprint: Some("secret-sha256:aaa".to_string()),
            openbao_mount: None,
            openbao_path: None,
            openbao_field: None,
            extra_headers: BTreeMap::new(),
            budget_usd: Some(25.0),
            max_requests: None,
            window_secs: None,
            cooldown_until_ms: 0,
            last_error: None,
            last_used_at_ms: None,
            created_at_ms: 1_000,
            updated_at_ms: 1_000,
        })
        .await
        .expect("upsert overflow cred");

    store
        .upsert_llm_credential(&LlmCredentialRecord {
            id: "cred-primary".to_string(),
            provider_name: "anthropic".to_string(),
            label: "primary".to_string(),
            auth_kind: "api_key".to_string(),
            owner_spiffe_id: "spiffe://vakhta.internal/human/alice".to_string(),
            scope: "personal".to_string(),
            priority: 10,
            enabled: true,
            secret_value: Some("sk-ant-primary".to_string()),
            refresh_token: None,
            expires_at_ms: None,
            account_fingerprint: Some("secret-sha256:aaa".to_string()),
            openbao_mount: None,
            openbao_path: None,
            openbao_field: None,
            extra_headers: BTreeMap::new(),
            budget_usd: Some(25.0),
            max_requests: None,
            window_secs: None,
            cooldown_until_ms: 0,
            last_error: None,
            last_used_at_ms: None,
            created_at_ms: 1_000,
            updated_at_ms: 1_000,
        })
        .await
        .expect("upsert primary cred");

    let creds = store
        .list_llm_credentials(Some("anthropic"))
        .await
        .expect("list creds");
    assert_eq!(creds.len(), 2);
    assert_eq!(creds[0].label, "primary");
    assert_eq!(creds[1].label, "overflow");

    store
        .update_llm_credential_health("cred-primary", 99_000, Some("HTTP 429"), Some(2_000), 2_000)
        .await
        .expect("update health");
    let creds = store
        .list_llm_credentials(Some("anthropic"))
        .await
        .expect("list creds after health");
    assert_eq!(creds[0].cooldown_until_ms, 99_000);
    assert_eq!(creds[0].last_error.as_deref(), Some("HTTP 429"));

    store
        .update_llm_credential_oauth_tokens(
            "cred-primary",
            "access-fresh-1",
            "refresh-fresh-1",
            500_000,
            4_000,
        )
        .await
        .expect("update oauth tokens");
    let creds = store
        .list_llm_credentials(Some("anthropic"))
        .await
        .expect("list creds after oauth refresh");
    assert_eq!(creds[0].secret_value.as_deref(), Some("access-fresh-1"));
    assert_eq!(creds[0].refresh_token.as_deref(), Some("refresh-fresh-1"));
    assert_eq!(creds[0].expires_at_ms, Some(500_000));

    store
        .upsert_llm_provider_models(
            &[
                LlmProviderModelRecord {
                    provider_name: "anthropic".to_string(),
                    model_id: "claude-haiku-4-5".to_string(),
                    tier: "fast".to_string(),
                    enabled: true,
                    default_thinking: Some("low".to_string()),
                    max_tokens: Some(8_192),
                    context_window: Some(200_000),
                    input_cost_per_mtok_usd: Some(0.8),
                    output_cost_per_mtok_usd: Some(4.0),
                    cache_read_cost_per_mtok_usd: Some(0.08),
                    budget_usd: None,
                    max_requests: None,
                    discovered_at_ms: 1_000,
                },
                LlmProviderModelRecord {
                    provider_name: "anthropic".to_string(),
                    model_id: "claude-opus-4-6".to_string(),
                    tier: "deep".to_string(),
                    enabled: true,
                    default_thinking: Some("high".to_string()),
                    max_tokens: Some(32_768),
                    context_window: Some(200_000),
                    input_cost_per_mtok_usd: Some(15.0),
                    output_cost_per_mtok_usd: Some(75.0),
                    cache_read_cost_per_mtok_usd: Some(1.5),
                    budget_usd: None,
                    max_requests: None,
                    discovered_at_ms: 1_000,
                },
            ],
            false,
        )
        .await
        .expect("upsert models");

    store
        .set_llm_provider_model_selection(
            "anthropic",
            "selected",
            Some(&["claude-haiku-4-5".to_string()]),
            3_000,
        )
        .await
        .expect("select subset");
    let models = store
        .list_llm_provider_models(Some("anthropic"))
        .await
        .expect("list models");
    assert_eq!(models.len(), 2);
    assert!(models[0].enabled);
    assert!(!models[1].enabled);
}

#[tokio::test]
async fn pg_multi_user_authz_shares_and_recursive_fork_revocation() {
    let Some(pg) = EphemeralPostgres::start().await else {
        return;
    };
    let store = PgProjectionStore::connect(&pg.dsn())
        .await
        .expect("connect pg");
    store.migrate().await.expect("migrate pg");

    let alice = "spiffe://corp.example/human/alice";
    let bob = "spiffe://corp.example/human/bob";
    let carol = "spiffe://corp.example/human/carol";

    // Principals, operator bundles, direct grants, and dynamic Cedar policies.
    store
        .upsert_authz_principal(&AuthzPrincipalRecord {
            spiffe_id: alice.to_string(),
            kind: "human".to_string(),
            display_name: Some("Alice".to_string()),
            attributes: BTreeMap::from([("dept".to_string(), serde_json::json!("eng"))]),
            active: true,
            created_at_ms: 1_000,
            updated_at_ms: 1_000,
        })
        .await
        .expect("upsert principal");
    assert_eq!(store.list_authz_principals().await.expect("list").len(), 1);

    store
        .upsert_permission_bundle(&PermissionBundleRecord {
            name: "auditor".to_string(),
            description: "Read-only session audit".to_string(),
            actions: vec![
                "session:list".to_string(),
                "session:read_metadata".to_string(),
                "credential:read_metadata".to_string(),
            ],
            resource_selector: "*".to_string(),
            effect: "permit".to_string(),
            created_at_ms: 1_000,
            updated_at_ms: 1_000,
        })
        .await
        .expect("upsert bundle");
    store
        .upsert_principal_grant(&PrincipalGrantRecord {
            grant_id: "grant-carol-auditor".to_string(),
            principal_spiffe_id: carol.to_string(),
            action: None,
            bundle_name: Some("auditor".to_string()),
            resource_selector: "*".to_string(),
            effect: "permit".to_string(),
            conditions: serde_json::json!({}),
            granted_by: alice.to_string(),
            expires_at_ms: None,
            revoked_at_ms: None,
            created_at_ms: 1_000,
        })
        .await
        .expect("upsert grant");
    store
        .upsert_cedar_policy(&CedarPolicyRecord {
            policy_id: "pol-audit".to_string(),
            description: "Deny deleting prod sessions".to_string(),
            cedar_src: "forbid(principal, action == Action::\"session:terminate\", resource);"
                .to_string(),
            enabled: true,
            updated_by: alice.to_string(),
            created_at_ms: 1_000,
            updated_at_ms: 1_000,
        })
        .await
        .expect("upsert cedar policy");
    assert_eq!(
        store
            .list_permission_bundles()
            .await
            .expect("bundles")
            .len(),
        1
    );
    assert_eq!(
        store.list_principal_grants().await.expect("grants").len(),
        1
    );
    assert_eq!(
        store.list_cedar_policies().await.expect("policies").len(),
        1
    );

    // Runner tenancy registry.
    store
        .upsert_runner_registry(&RunnerRegistryRecord {
            host_id: "alice-laptop".to_string(),
            owner_spiffe_id: Some(alice.to_string()),
            tenancy: "personal".to_string(),
            isolation_tier: "host_process".to_string(),
            allow_collaborators: false,
            attestation_kind: Some("oidc_pki".to_string()),
            updated_at_ms: 1_000,
        })
        .await
        .expect("upsert runner");
    assert_eq!(
        store.list_runner_registry().await.expect("runners").len(),
        1
    );

    // Session S owned by Alice -> fork S1 owned by Bob -> transitive fork S2 owned by Bob.
    let mut s_root = SessionState::new(SessionId::new("sess-root"), HostId::new("fleet-1"), 1_000);
    s_root.owner_spiffe_id = alice.to_string();
    s_root.origin_owner_spiffe_id = alice.to_string();
    s_root.pinned_host_id = Some(HostId::new("fleet-1"));
    store
        .upsert_session(&s_root, &[])
        .await
        .expect("upsert root");
    let loaded_root = store
        .get_session(&SessionId::new("sess-root"))
        .await
        .expect("get root")
        .expect("root exists");
    assert_eq!(loaded_root.pinned_host_id, Some(HostId::new("fleet-1")));

    let mut s_fork1 =
        SessionState::new(SessionId::new("sess-fork-1"), HostId::new("fleet-1"), 2_000);
    s_fork1.owner_spiffe_id = bob.to_string();
    s_fork1.parent_session_id = Some(SessionId::new("sess-root"));
    s_fork1.root_session_id = Some(SessionId::new("sess-root"));
    s_fork1.origin_owner_spiffe_id = alice.to_string();
    store
        .upsert_session(&s_fork1, &[])
        .await
        .expect("upsert fork1");

    let mut s_fork2 =
        SessionState::new(SessionId::new("sess-fork-2"), HostId::new("fleet-1"), 3_000);
    s_fork2.owner_spiffe_id = bob.to_string();
    s_fork2.parent_session_id = Some(SessionId::new("sess-fork-1"));
    s_fork2.root_session_id = Some(SessionId::new("sess-root"));
    s_fork2.origin_owner_spiffe_id = alice.to_string();
    store
        .upsert_session(&s_fork2, &[])
        .await
        .expect("upsert fork2");

    // Share S with Bob, then revoke and assert both S1 and S2 cascade-halt atomically.
    store
        .upsert_session_share(&SessionShareRecord {
            share_id: "share-1".to_string(),
            session_id: "sess-root".to_string(),
            owner_spiffe_id: alice.to_string(),
            grantee_spiffe_id: bob.to_string(),
            mode: "collaborative".to_string(),
            permissions: vec!["session:steer".to_string(), "session:fork".to_string()],
            invite_brief: Some("Need review on parser edge case".to_string()),
            invite_goal: Some("Fix parser crash".to_string()),
            billing_mode: "marginal_split".to_string(),
            grantee_cost_pct: 50,
            sunk_cost_usd_at_invite: 1.25,
            join_turn_seq: Some(4),
            status: "accepted".to_string(),
            accepted_at_ms: Some(1_500),
            revoked_at_ms: None,
            revoked_by: None,
            revoke_reason: None,
            created_at_ms: 1_200,
            updated_at_ms: 1_500,
        })
        .await
        .expect("upsert share");

    let mut halted = store
        .revoke_session_share_and_halt_forks(
            "share-1",
            "sess-root",
            bob,
            alice,
            "owner annulled collaboration",
            5_000,
        )
        .await
        .expect("revoke and halt");
    halted.sort();
    assert_eq!(
        halted,
        vec!["sess-fork-1".to_string(), "sess-fork-2".to_string()]
    );

    let f1 = store
        .get_session(&SessionId::new("sess-fork-1"))
        .await
        .expect("get f1")
        .expect("f1 exists");
    assert!(f1.halted_by_revocation);
    assert_eq!(f1.status, vakhta_core::session::SessionStatus::Terminated);
    let f2 = store
        .get_session(&SessionId::new("sess-fork-2"))
        .await
        .expect("get f2")
        .expect("f2 exists");
    assert!(f2.halted_by_revocation);
    assert_eq!(f2.status, vakhta_core::session::SessionStatus::Terminated);

    // Root session remains untouched and active.
    let root_after = store
        .get_session(&SessionId::new("sess-root"))
        .await
        .expect("get root")
        .expect("root exists");
    assert!(!root_after.halted_by_revocation);
    assert_eq!(
        root_after.status,
        vakhta_core::session::SessionStatus::Active
    );
}
