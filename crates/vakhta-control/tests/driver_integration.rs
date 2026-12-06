use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::time::{Duration, Instant};

use serde_json::{Value, json};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, UnixStream};
use vakhta_control::{ControlPlane, RecordingNotifier, build_router};
use vakhta_storage::cas::{MemoryObjectStore, MultiBackendCas, ObjectStore};
use vakhta_storage::snapshot::JsonFileSnapshotStore;

struct ChildGuard(Option<Child>);

impl Drop for ChildGuard {
    fn drop(&mut self) {
        if let Some(mut child) = self.0.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

fn resolve_driver_bin() -> Option<PathBuf> {
    if let Ok(path) = std::env::var("VAKHTA_DRIVER_BIN") {
        let pb = PathBuf::from(path);
        if pb.is_file() {
            return Some(pb);
        }
    }
    let fallback = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../driver/zig/zig-out/bin/vakhta-driver");
    if fallback.is_file() {
        return Some(fallback);
    }
    None
}

fn ieee_crc32(data: &[u8]) -> u32 {
    let mut crc = !0u32;
    for &byte in data {
        crc ^= u32::from(byte);
        for _ in 0..8 {
            if (crc & 1) != 0 {
                crc = (crc >> 1) ^ 0xedb8_8320;
            } else {
                crc >>= 1;
            }
        }
    }
    !crc
}

async fn wait_for_socket(sock_path: &Path) -> UnixStream {
    for _ in 0..100 {
        if let Ok(stream) = UnixStream::connect(sock_path).await {
            return stream;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    panic!(
        "driver unix socket did not become ready at {}",
        sock_path.display()
    );
}

async fn send_ndjson(
    reader: &mut BufReader<tokio::net::unix::OwnedReadHalf>,
    writer: &mut tokio::net::unix::OwnedWriteHalf,
    req: &Value,
) -> Value {
    let mut line = serde_json::to_string(req).expect("serialize request");
    line.push('\n');
    writer
        .write_all(line.as_bytes())
        .await
        .expect("write request");
    writer.flush().await.expect("flush request");

    let mut resp_line = String::new();
    let n = reader
        .read_line(&mut resp_line)
        .await
        .expect("read response line");
    assert!(n > 0, "unexpected EOF from vakhta-driver daemon");
    serde_json::from_str(&resp_line).expect("decode response JSON")
}

#[tokio::test]
async fn zig_driver_end_to_end_control_plane_slice_delta_and_pty() {
    let Some(driver_bin) = resolve_driver_bin() else {
        panic!("vakhta-driver binary not found; build driver/zig or set VAKHTA_DRIVER_BIN");
    };

    // 1. Start live in-process vakhtad Axum TCP server on an ephemeral port.
    let dir = tempfile::tempdir().expect("tempdir");
    let snapshot_store = Arc::new(JsonFileSnapshotStore::new(dir.path().join("state.json")));
    let cas = Arc::new(MultiBackendCas::new(
        vec![Arc::new(MemoryObjectStore::new("mem-cas")) as Arc<dyn ObjectStore>],
        1,
    ));
    let notifier = Arc::new(RecordingNotifier::new());
    let cp = ControlPlane::open(snapshot_store, cas, notifier).expect("open control plane");
    let router = build_router(cp);

    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind tcp listener");
    let addr = listener.local_addr().expect("local addr");
    let base_url = format!("http://{addr}");
    let server_handle = tokio::spawn(async move {
        axum::serve(listener, router).await.expect("serve axum");
    });

    // Create session in vakhtad before attaching the driver.
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let http = reqwest::Client::new();
    let create_resp = http
        .post(format!("{base_url}/v1/sessions"))
        .json(&json!({
            "session_id": "sess-zig-edge",
            "host_id": "uz801-edge-1"
        }))
        .send()
        .await
        .expect("create session");
    assert_eq!(create_resp.status(), reqwest::StatusCode::CREATED);

    // 2. Spawn vakhta-driver daemon on a temporary Unix socket.
    let sock_path = dir.path().join("driver.sock");
    let session_log = dir.path().join("session.jsonl");
    let mut daemon = ChildGuard(Some(
        Command::new(&driver_bin)
            .arg("daemon")
            .arg("--sock")
            .arg(&sock_path)
            .arg("--server")
            .arg(&base_url)
            .arg("--session")
            .arg("sess-zig-edge")
            .arg("--epoch")
            .arg("1")
            .arg("--session-log")
            .arg(&session_log)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn vakhta-driver daemon"),
    ));

    let stream = wait_for_socket(&sock_path).await;
    let (read_half, mut write_half) = stream.into_split();
    let mut reader = BufReader::new(read_half);

    // 3. Ping over Unix socket confirms headless build and session metadata.
    let ping = send_ndjson(&mut reader, &mut write_half, &json!({"op": "ping"})).await;
    assert_eq!(ping["ok"], json!(true));
    assert_eq!(ping["op"], json!("ping"));
    assert_eq!(ping["tui"], json!(false));
    assert_eq!(ping["session"], json!("sess-zig-edge"));
    assert_eq!(ping["epoch"], json!(1));

    // Verify batched NDJSON requests in a single write both return in order.
    write_half
        .write_all(b"{\"op\":\"ping\"}\n{\"op\":\"ping\"}\n")
        .await
        .expect("write batched pings");
    write_half.flush().await.expect("flush batched pings");
    for _ in 0..2 {
        let mut line = String::new();
        reader
            .read_line(&mut line)
            .await
            .expect("read batched ping");
        let parsed: Value = serde_json::from_str(&line).expect("parse batched ping");
        assert_eq!(parsed["ok"], json!(true));
        assert_eq!(parsed["op"], json!("ping"));
    }

    // Verify `vakhta-driver ctl` CLI subcommand against the live daemon.
    let driver_bin_ctl = driver_bin.clone();
    let sock_path_ctl = sock_path.clone();
    let ctl_out = tokio::task::spawn_blocking(move || {
        Command::new(&driver_bin_ctl)
            .arg("ctl")
            .arg("--sock")
            .arg(&sock_path_ctl)
            .arg("{\"op\":\"ping\"}")
            .output()
            .expect("run vakhta-driver ctl")
    })
    .await
    .expect("join ctl task");
    assert!(ctl_out.status.success());
    let ctl_json: Value = serde_json::from_slice(&ctl_out.stdout).expect("parse ctl JSON output");
    assert_eq!(ctl_json["ok"], json!(true));
    assert_eq!(ctl_json["tui"], json!(false));

    // 4. Generate a 2,500-line file and verify read_slice line count, slice, and IEEE CRC32.
    let sample_path = dir.path().join("lines_2500.txt");
    let mut file_body = String::new();
    let mut expected_slice_lines = Vec::new();
    for i in 0..2500usize {
        let line = format!("row-{i:04}: vakhta edge payload value={}", i * 17);
        if (1200..1250).contains(&i) {
            expected_slice_lines.push(line.clone());
        }
        file_body.push_str(&line);
        file_body.push('\n');
    }
    std::fs::write(&sample_path, &file_body).expect("write sample file");

    let expected_content = expected_slice_lines.join("\n");
    let expected_crc = format!("{:08x}", ieee_crc32(expected_content.as_bytes()));

    let slice_resp = send_ndjson(
        &mut reader,
        &mut write_half,
        &json!({
            "op": "read_slice",
            "path": sample_path.to_str().expect("utf8 path"),
            "offset": 1200,
            "limit": 50,
            "max_bytes": 16384
        }),
    )
    .await;
    assert_eq!(slice_resp["ok"], json!(true));
    assert_eq!(slice_resp["op"], json!("read_slice"));
    assert_eq!(slice_resp["total_lines"], json!(2500));
    assert_eq!(slice_resp["truncated"], json!(false));
    assert_eq!(slice_resp["content"], json!(expected_content));
    assert_eq!(slice_resp["crc32"], json!(expected_crc));
    let backend = slice_resp["backend"].as_str().expect("backend string");
    assert!(
        backend == "io_uring" || backend == "pread",
        "unexpected io backend: {backend}"
    );

    // 5. emit_delta appends to --session-log AND forwards to vakhtad + stores CAS artifact.
    let artifact_body = "compiled zig headless edge driver artifact payload\nline-2";
    let emit_resp = send_ndjson(
        &mut reader,
        &mut write_half,
        &json!({
            "op": "emit_delta",
            "kind": "turn_digest",
            "summary": "edge driver verified slice",
            "artifact_text": artifact_body,
            "payload": {"driver": "zig", "lines": 2500}
        }),
    )
    .await;
    assert_eq!(emit_resp["ok"], json!(true));
    assert_eq!(emit_resp["op"], json!("emit_delta"));
    assert_eq!(emit_resp["forwarded"], json!(true));
    assert_eq!(emit_resp["http_status"], json!(200));
    assert_eq!(emit_resp["seq"], json!(1));

    let log_contents = std::fs::read_to_string(&session_log).expect("read session log");
    let log_lines: Vec<&str> = log_contents.lines().collect();
    assert_eq!(log_lines.len(), 1);
    let log_entry: Value = serde_json::from_str(log_lines[0]).expect("parse session log line");
    assert_eq!(log_entry["summary"], json!("edge driver verified slice"));
    assert_eq!(log_entry["epoch"], json!(1));

    let sess_resp: Value = http
        .get(format!("{base_url}/v1/sessions/sess-zig-edge"))
        .send()
        .await
        .expect("get session")
        .json()
        .await
        .expect("decode session");
    let deltas = sess_resp["session"]["deltas"]
        .as_array()
        .expect("session deltas array");
    assert_eq!(deltas.len(), 1);
    assert_eq!(deltas[0]["summary"], json!("edge driver verified slice"));
    let cas_digest = deltas[0]["cas_digest"]
        .as_str()
        .expect("cas_digest stored by vakhtad");

    let cas_bytes = http
        .get(format!("{base_url}/v1/cas/{cas_digest}"))
        .send()
        .await
        .expect("get cas artifact")
        .bytes()
        .await
        .expect("cas artifact bytes");
    assert_eq!(cas_bytes.as_ref(), artifact_body.as_bytes());

    // 6. On-demand raw PTY attach/resize/write/read/close.
    let pty_open = send_ndjson(
        &mut reader,
        &mut write_half,
        &json!({
            "op": "pty_open",
            "argv": [
                "/bin/sh",
                "-c",
                "printf 'pty-hello\\n'; read line; printf 'echo:%s\\n' \"$line\""
            ],
            "rows": 24,
            "cols": 80
        }),
    )
    .await;

    if pty_open["ok"] == json!(false)
        && pty_open["error"] == json!("OpenPtmxFailed")
        && std::env::var_os("NIX_BUILD_TOP").is_some()
    {
        // Inside restricted Nix Linux sandboxes /dev/ptmx may be unavailable;
        // confirm the driver surfaced the structured error cleanly without crashing.
        assert!(pty_open["errno"].as_i64().unwrap_or(0) > 0);
    } else {
        assert_eq!(
            pty_open["ok"],
            json!(true),
            "pty_open failed unexpectedly: {pty_open}"
        );
        assert!(pty_open["pid"].as_i64().unwrap_or(0) > 0);
        assert_eq!(pty_open["pty_id"], json!(1));

        let pty_resize = send_ndjson(
            &mut reader,
            &mut write_half,
            &json!({"op": "pty_resize", "rows": 40, "cols": 120}),
        )
        .await;
        assert_eq!(pty_resize["ok"], json!(true));
        assert_eq!(pty_resize["rows"], json!(40));
        assert_eq!(pty_resize["cols"], json!(120));

        let mut captured = String::new();
        for _ in 0..20 {
            let chunk = send_ndjson(
                &mut reader,
                &mut write_half,
                &json!({"op": "pty_read", "timeout_ms": 150}),
            )
            .await;
            assert_eq!(chunk["ok"], json!(true));
            captured.push_str(chunk["data"].as_str().unwrap_or(""));
            if captured.contains("pty-hello") {
                break;
            }
        }
        assert!(
            captured.contains("pty-hello"),
            "expected 'pty-hello' in PTY output, got: {captured:?}"
        );

        let pty_write = send_ndjson(
            &mut reader,
            &mut write_half,
            &json!({"op": "pty_write", "data": "vakhta-ok\n"}),
        )
        .await;
        assert_eq!(pty_write["ok"], json!(true));
        assert_eq!(pty_write["written"], json!(10));

        let mut saw_exit = false;
        let mut exit_code = -1;
        for _ in 0..25 {
            let chunk = send_ndjson(
                &mut reader,
                &mut write_half,
                &json!({"op": "pty_read", "timeout_ms": 150}),
            )
            .await;
            assert_eq!(chunk["ok"], json!(true));
            captured.push_str(chunk["data"].as_str().unwrap_or(""));
            if chunk["exited"] == json!(true) {
                saw_exit = true;
                exit_code = chunk["exit_code"].as_i64().unwrap_or(-1);
            }
            if captured.contains("echo:vakhta-ok") && saw_exit {
                break;
            }
        }
        assert!(
            captured.contains("echo:vakhta-ok"),
            "expected 'echo:vakhta-ok' in PTY output, got: {captured:?}"
        );
        assert!(saw_exit, "expected PTY child to exit cleanly");
        assert_eq!(exit_code, 0);

        let pty_close =
            send_ndjson(&mut reader, &mut write_half, &json!({"op": "pty_close"})).await;
        assert_eq!(pty_close["ok"], json!(true));
    }

    // 7. Shutdown daemon cleanly and assert exit code 0.
    let shutdown = send_ndjson(&mut reader, &mut write_half, &json!({"op": "shutdown"})).await;
    assert_eq!(shutdown["ok"], json!(true));
    assert_eq!(shutdown["op"], json!("shutdown"));
    drop(reader);
    drop(write_half);

    let mut child = daemon.0.take().expect("daemon handle");
    let deadline = Instant::now() + Duration::from_secs(5);
    let status = loop {
        if let Some(st) = child.try_wait().expect("poll daemon exit") {
            break st;
        }
        assert!(
            Instant::now() < deadline,
            "daemon did not exit within timeout"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    };
    assert!(status.success(), "daemon exited with {status}");
    assert!(
        !sock_path.exists(),
        "daemon should unlink socket on clean shutdown"
    );

    server_handle.abort();
}
