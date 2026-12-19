use std::{
    collections::VecDeque,
    future::Future,
    pin::Pin,
    sync::{Arc, Mutex},
    time::Duration,
};

use kitsunebi_gameap::{
    Cancellation, Capabilities, Capability, CapabilityDiagnostic, CapabilityState, Client,
    ConsoleMessage, ConsoleSocket, CreateExecutionRequest, GameApError, HttpRequest, HttpResponse,
    HttpTransport, Lifecycle, MetricsReconnectPolicy, PROCESS_MANAGER_PLUGIN_ID, ProcessManager,
    Secret, TransportError, WebSocketTransport, reconnect_metrics,
};
use serde_json::json;

#[derive(Clone)]
struct MockHttp {
    requests: Arc<Mutex<Vec<HttpRequest>>>,
    responses: Arc<Mutex<VecDeque<Result<HttpResponse, TransportError>>>>,
}

impl MockHttp {
    fn new(responses: impl IntoIterator<Item = Result<HttpResponse, TransportError>>) -> Self {
        Self {
            requests: Arc::new(Mutex::new(Vec::new())),
            responses: Arc::new(Mutex::new(responses.into_iter().collect())),
        }
    }
    fn requests(&self) -> Vec<HttpRequest> {
        self.requests.lock().expect("request lock").clone()
    }
}

impl HttpTransport for MockHttp {
    fn send(
        &self,
        request: HttpRequest,
    ) -> Pin<Box<dyn Future<Output = Result<HttpResponse, TransportError>> + Send + '_>> {
        self.requests.lock().expect("request lock").push(request);
        let response = self
            .responses
            .lock()
            .expect("response lock")
            .pop_front()
            .expect("response");
        Box::pin(async move { response })
    }
}

fn response(body: impl Into<Vec<u8>>) -> Result<HttpResponse, TransportError> {
    Ok(HttpResponse {
        status: 200,
        body: body.into(),
        request_id: Some("req-test".into()),
    })
}

fn http_response(status: u16, body: impl Into<Vec<u8>>) -> Result<HttpResponse, TransportError> {
    Ok(HttpResponse {
        status,
        body: body.into(),
        request_id: Some("req-test".into()),
    })
}

fn enabled_capabilities() -> Capabilities {
    Capabilities {
        version: Some("4.4.2".into()),
        diagnostics: vec![
            CapabilityDiagnostic {
                capability: Capability::ExecutionCreate,
                state: CapabilityState::Supported,
                code: "endpoint_probe_ok".into(),
                reason: "mock deployment assertion".into(),
                endpoint: Some("/api/servers".into()),
            },
            CapabilityDiagnostic {
                capability: Capability::ExecutionDelete,
                state: CapabilityState::Supported,
                code: "endpoint_probe_ok".into(),
                reason: "mock deployment assertion".into(),
                endpoint: Some("/api/servers/{id}".into()),
            },
            CapabilityDiagnostic {
                capability: Capability::Lifecycle,
                state: CapabilityState::Supported,
                code: "endpoint_probe_ok".into(),
                reason: "mock deployment assertion".into(),
                endpoint: Some("/api/servers/{server}/restart".into()),
            },
            CapabilityDiagnostic {
                capability: Capability::ProcessManager,
                state: CapabilityState::Unknown,
                code: "process_manager_not_public".into(),
                reason: "not in public schema".into(),
                endpoint: None,
            },
            CapabilityDiagnostic {
                capability: Capability::PlacementMutation,
                state: CapabilityState::Unknown,
                code: "placement_not_public".into(),
                reason: "not in public schema".into(),
                endpoint: None,
            },
        ],
    }
}

fn client(mock: MockHttp) -> Client<MockHttp> {
    Client::new(
        "https://panel.example.test",
        Secret::new("pat_secret"),
        mock,
    )
    .expect("valid client")
    .with_capabilities(enabled_capabilities())
}

#[tokio::test]
async fn server_lifecycle_uses_official_operations() {
    let mock = MockHttp::new([
        response(r#"{"message":"created","result":{"taskId":7,"serverId":6}}"#),
        response(r#"{"id":6,"ds_id":1}"#),
        response(r#"{"gdaemonTaskId":8}"#),
        daemon_task("gsrest", "success"),
        response(r#"{"processActive":true}"#),
        response(Vec::<u8>::new()),
    ]);
    let client = client(mock.clone());
    let created = client
        .create_execution(&CreateExecutionRequest {
            name: "test".into(),
            ds_id: json!(1),
            game_id: "minecraft".into(),
            game_mod_id: json!(1),
            server_ip: "127.0.0.1".into(),
            server_port: json!(25565),
            query_port: None,
            rcon_port: None,
            rcon: None,
            dir: None,
            start_command: None,
            su_user: None,
            install: None,
        })
        .await
        .expect("create");
    assert_eq!(created.result.server_id, 6);
    client
        .lifecycle("6", "1", Lifecycle::Restart)
        .await
        .expect("restart");

    client.delete_execution("6").await.expect("delete");
    let requests = mock.requests();
    assert_eq!(requests[0].method, "POST");
    assert_eq!(requests[0].path, "/api/servers");
    assert_eq!(requests[1].path, "/api/servers/6");
    assert_eq!(requests[2].path, "/api/servers/6/restart");
    assert!(requests[2].body.is_empty());
    assert_eq!(requests[3].path, "/api/gdaemon_tasks/8");
    assert_eq!(requests[4].path, "/api/servers/6/status");
    assert_eq!(requests[5].method, "DELETE");
    assert_eq!(requests[5].path, "/api/servers/6");
}

fn daemon_task(task: &str, status: &str) -> Result<HttpResponse, TransportError> {
    response(
        json!({"id":8,"server_id":6,"dedicated_server_id":1,"task":task,"status":status})
            .to_string(),
    )
}

#[tokio::test(start_paused = true)]
async fn lifecycle_waits_for_task_then_status_and_never_reissues_a_command() {
    for (action, task, expected) in [
        (Lifecycle::Start, "gsstart", true),
        (Lifecycle::Stop, "gsstop", false),
        (Lifecycle::Restart, "gsrest", true),
    ] {
        let mock = MockHttp::new([
            response(r#"{"id":6,"ds_id":1}"#),
            response(r#"{"gdaemonTaskId":8}"#),
            daemon_task(task, "waiting"),
            daemon_task(task, "working"),
            daemon_task(task, "success"),
            response(json!({"processActive":!expected}).to_string()),
            response(json!({"processActive":expected}).to_string()),
        ]);
        client(mock.clone())
            .lifecycle("6", "1", action)
            .await
            .unwrap();
        let requests = mock.requests();
        assert_eq!(requests.iter().filter(|r| r.method == "POST").count(), 1);
        assert_eq!(requests.len(), 7);
        assert!(
            requests[2..5]
                .iter()
                .all(|r| r.method == "GET" && r.path == "/api/gdaemon_tasks/8")
        );
        assert!(
            requests[5..]
                .iter()
                .all(|r| r.path == "/api/servers/6/status")
        );
    }
}

#[tokio::test]
async fn lifecycle_rejects_unrelated_and_failed_tasks_even_when_restarting() {
    for task in [
        daemon_task("gsrest", "error"),
        daemon_task("gsrest", "canceled"),
        daemon_task("gsrest", "unknown"),
        daemon_task("gsstart", "success"),
        response(
            r#"{"id":9,"server_id":6,"dedicated_server_id":1,"task":"gsrest","status":"success"}"#,
        ),
        response(
            r#"{"id":8,"server_id":7,"dedicated_server_id":1,"task":"gsrest","status":"success"}"#,
        ),
        response(
            r#"{"id":8,"server_id":6,"dedicated_server_id":2,"task":"gsrest","status":"success"}"#,
        ),
        http_response(403, "denied"),
    ] {
        let mock = MockHttp::new([
            response(r#"{"id":6,"ds_id":1}"#),
            response(r#"{"gdaemonTaskId":8}"#),
            task,
        ]);
        assert!(
            client(mock.clone())
                .lifecycle("6", "1", Lifecycle::Restart)
                .await
                .is_err()
        );
        assert_eq!(mock.requests().len(), 3);
    }
}

#[tokio::test]
async fn lifecycle_checks_the_binding_before_dispatch_and_requires_a_task_id() {
    let mock = MockHttp::new([response(r#"{"id":6,"ds_id":2}"#)]);
    assert!(
        client(mock.clone())
            .lifecycle("6", "1", Lifecycle::Start)
            .await
            .is_err()
    );
    assert_eq!(mock.requests().len(), 1);
    for invalid in [r#"{}"#, r#"{"gdaemonTaskId":0}"#] {
        let mock = MockHttp::new([response(r#"{"id":6,"ds_id":1}"#), response(invalid)]);
        assert!(
            client(mock.clone())
                .lifecycle("6", "1", Lifecycle::Restart)
                .await
                .is_err()
        );
        assert_eq!(mock.requests().len(), 2);
    }
}

#[tokio::test(start_paused = true)]
async fn lifecycle_times_out_on_a_stuck_task_or_stale_status() {
    for stuck in [true, false] {
        let mut responses = vec![
            response(r#"{"id":6,"ds_id":1}"#),
            response(r#"{"gdaemonTaskId":8}"#),
        ];
        if !stuck {
            responses.push(daemon_task("gsstart", "success"));
        }
        responses.extend((0..60).map(|_| {
            if stuck {
                daemon_task("gsstart", "working")
            } else {
                response(r#"{"processActive":false}"#)
            }
        }));
        let mock = MockHttp::new(responses);
        assert!(matches!(
            client(mock.clone())
                .lifecycle("6", "1", Lifecycle::Start)
                .await,
            Err(GameApError::Transport(TransportError::Timeout))
        ));
        assert_eq!(
            mock.requests()
                .iter()
                .filter(|r| r.method == "POST")
                .count(),
            1
        );
    }
}

fn directory_listing(paths: &[&str]) -> Result<HttpResponse, TransportError> {
    let files = paths
        .iter()
        .map(|path| {
            json!({
                "path": path,
                "basename": path.rsplit('/').next().unwrap(),
                "type": "file",
                "size": 5,
                "timestamp": 1797711879,
            })
        })
        .collect::<Vec<_>>();
    response(
        json!({
            "result": {"status": "success", "message": null},
            "directories": [],
            "files": files,
        })
        .to_string(),
    )
}

#[tokio::test]
async fn file_operations_use_directory_metadata_and_authenticated_downloads() {
    let mock = MockHttp::new([
        directory_listing(&["config/server.properties"]),
        response("hello"),
        response(r#"{"status":"ok"}"#),
        response(r#"{"status":"ok"}"#),
        response(vec![0xff, 0x00]),
    ]);
    let client = client(mock.clone());
    let listing = client.list_files("6", "config").await.expect("list");
    assert_eq!(listing.files.len(), 1);
    assert_eq!(listing.files[0].path, "config/server.properties");
    assert_eq!(listing.files[0].size, 5);
    assert_eq!(
        client
            .read_file("6", "config/server.properties")
            .await
            .expect("read"),
        "hello"
    );
    client
        .write_file("6", "config/server.properties", "new")
        .await
        .expect("write");
    client
        .move_file("6", "old.cfg", "new.cfg", "file")
        .await
        .expect("move");
    assert_eq!(
        client
            .download_file("6", "config/server.properties")
            .await
            .expect("download"),
        [0xff, 0x00]
    );
    let requests = mock.requests();
    assert_eq!(requests[0].path, "/api/file-manager/6/content?path=config");
    assert_eq!(requests[2].path, "/api/file-manager/6/update-file");
    assert_eq!(requests[3].path, "/api/file-manager/6/rename");
    for request in [&requests[1], &requests[4]] {
        assert_eq!(request.method, "GET");
        assert!(request.body.is_empty());
        assert_eq!(
            request.path,
            "/api/file-manager/6/download?disk=server&path=config%2Fserver.properties"
        );
        assert_eq!(request.authorization, "Bearer pat_secret");
        assert!(!format!("{request:?}").contains("pat_secret"));
    }
}

#[tokio::test]
async fn file_listings_reject_invalid_or_out_of_scope_metadata() {
    let mock = MockHttp::new([
        directory_listing(&["config/../secret"]),
        directory_listing(&["other/file"]),
        directory_listing(&["config/nested/file"]),
        response(
            r#"{"result":{"status":"error","message":"sensitive"},"directories":[],"files":[]}"#,
        ),
        response(
            r#"{"result":{"status":"success"},"directories":[{"type":"file","path":"config/a","basename":"a"}],"files":[]}"#,
        ),
    ]);
    let client = client(mock.clone());
    for _ in 0..5 {
        let error = client.list_files("6", "config").await.unwrap_err();
        assert!(matches!(
            error,
            GameApError::Decode(_) | GameApError::InvalidPath
        ));
        assert!(!format!("{error:?}").contains("sensitive"));
    }
    assert!(
        mock.requests()
            .iter()
            .all(|request| request.path.ends_with("/content?path=config"))
    );
}

#[tokio::test]
async fn file_reads_validate_paths_size_and_utf8_without_retrying() {
    let mock = MockHttp::new([
        response(vec![0xff]),
        response("large"),
        http_response(403, ""),
    ]);
    let client = client(mock.clone()).with_config(kitsunebi_gameap::ClientConfig {
        max_download_bytes: 4,
        ..Default::default()
    });
    assert_eq!(
        client.download_file("6", "../a").await,
        Err(GameApError::InvalidPath)
    );
    assert_eq!(
        client.file_metadata("6", "/a").await,
        Err(GameApError::InvalidPath)
    );
    assert!(matches!(
        client.read_file("6", "a").await,
        Err(GameApError::Decode(_))
    ));
    assert_eq!(
        client.read_file("6", "a").await,
        Err(GameApError::TransferTooLarge)
    );
    assert!(matches!(
        client.read_file("6", "a").await,
        Err(GameApError::Http { status: 403, .. })
    ));
    assert_eq!(mock.requests().len(), 3);
}

#[tokio::test]
async fn directory_and_absent_file_observations_never_download_other_entries() {
    let mock = MockHttp::new([
        response(
            r#"{"result":{"status":"success"},"directories":[{"path":"config","basename":"config","timestamp":1797711879,"type":"dir"}],"files":[]}"#,
        ),
        directory_listing(&["config/other"]),
    ]);
    let client = client(mock.clone());
    let directory = client.file_metadata("6", "config").await.unwrap();
    assert!(directory.is_directory);
    assert_eq!(directory.hash, None);
    assert_eq!(directory.modified.as_deref(), Some("1797711879"));
    assert!(matches!(
        client.observe_file("6", "config/missing").await,
        Err(GameApError::Http { status: 404, .. })
    ));
    let requests = mock.requests();
    assert_eq!(requests[0].path, "/api/file-manager/6/content");
    assert_eq!(requests[1].path, "/api/file-manager/6/content?path=config");
}

#[tokio::test]
async fn quarantine_labels_are_mapped_to_the_public_file_rename_kind() {
    let mock = MockHttp::new([
        response(r#"{"status":"ok"}"#),
        response(r#"{"status":"ok"}"#),
    ]);
    let client = client(mock.clone());
    client
        .move_file(
            "6",
            "config/server.properties",
            ".kitsunebi-quarantine/a",
            "quarantine",
        )
        .await
        .expect("quarantine move");
    client
        .move_file(
            "6",
            ".kitsunebi-quarantine/a",
            "config/server.properties",
            "quarantine-restore",
        )
        .await
        .expect("quarantine restore");

    let requests = mock.requests();
    for request in requests {
        let body: serde_json::Value = serde_json::from_slice(&request.body).expect("rename JSON");
        assert_eq!(body["type"], "file");
        assert_ne!(body["type"], "quarantine");
    }
}

#[tokio::test]
async fn checked_move_uses_digest_cas_and_post_move_observations() {
    let mock = MockHttp::new([
        directory_listing(&["config/server.properties"]),
        response(b"hello".to_vec()),
        http_response(404, r#"{"error":"file not found"}"#),
        response(r#"{"status":"renamed"}"#),
        directory_listing(&[]),
        directory_listing(&[".kitsunebi-quarantine/abc"]),
        response(b"hello".to_vec()),
    ]);
    let client = client(mock.clone());
    let digest = kitsunebi_gameap::sha256_hex(b"hello");
    let destination = ".kitsunebi-quarantine/abc";
    let observation = client
        .move_file_checked("6", "config/server.properties", destination, &digest, None)
        .await
        .expect("checked move");

    assert_eq!(observation.moved_digest, digest);
    assert_eq!(observation.source_before.path, "config/server.properties");
    assert_eq!(
        observation.source_before.digest.as_deref(),
        Some(digest.as_str())
    );
    assert_eq!(observation.destination_before.path, destination);
    assert_eq!(observation.destination_before.digest, None);
    assert_eq!(observation.source.path, "config/server.properties");
    assert_eq!(observation.source.digest, None);
    assert_eq!(observation.destination.path, destination);
    assert_eq!(
        observation.destination.digest.as_deref(),
        Some(digest.as_str())
    );
    let requests = mock.requests();
    let rename: serde_json::Value = serde_json::from_slice(&requests[3].body).expect("rename JSON");
    assert_eq!(rename["type"], "file");
    assert_eq!(rename["oldName"], "config/server.properties");
    assert_eq!(rename["newName"], destination);
}

#[tokio::test]
async fn quarantine_file_moves_to_the_controller_owned_path_and_verifies_it() {
    let path = "config/server.properties";
    let quarantine = Client::<MockHttp>::quarantine_path(path).expect("quarantine path");
    let mock = MockHttp::new([
        directory_listing(&[path]),
        response(b"hello".to_vec()),
        directory_listing(&[path]),
        response(b"hello".to_vec()),
        http_response(404, r#"{"error":"file not found"}"#),
        response(r#"{"status":"renamed"}"#),
        directory_listing(&[]),
        directory_listing(&[&quarantine]),
        response(b"hello".to_vec()),
    ]);
    let client = client(mock.clone());
    let result = client.quarantine_file("6", path).await.expect("quarantine");
    assert_eq!(result.source_before.path, path);
    assert_eq!(result.destination_before.path, quarantine);
    assert_eq!(result.destination.path, quarantine);
    assert_eq!(
        result.destination.digest.as_deref(),
        Some("2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824")
    );
    let requests = mock.requests();
    let rename: serde_json::Value = serde_json::from_slice(&requests[5].body).expect("rename JSON");
    assert_eq!(rename["type"], "file");
    assert_eq!(rename["newName"], quarantine);
}

#[tokio::test]
async fn quarantine_path_and_reverse_move_are_deterministic() {
    let path = "config/server.properties";
    let quarantine = Client::<MockHttp>::quarantine_path(path).expect("quarantine path");
    assert_eq!(
        quarantine,
        format!(
            ".kitsunebi-quarantine/{}",
            kitsunebi_gameap::sha256_hex(path.as_bytes())
        )
    );
    assert!(Client::<MockHttp>::quarantine_path("../escape").is_err());

    let mock = MockHttp::new([
        directory_listing(&[&quarantine]),
        response(b"hello".to_vec()),
        http_response(404, r#"{"error":"file not found"}"#),
        response(r#"{"status":"renamed"}"#),
        directory_listing(&[]),
        directory_listing(&[path]),
        response(b"hello".to_vec()),
    ]);
    let client = client(mock);
    let digest = kitsunebi_gameap::sha256_hex(b"hello");
    let observation = client
        .reverse_move_file_checked("6", &quarantine, path, &digest)
        .await
        .expect("reverse move");
    assert_eq!(observation.source_before.path, quarantine);
    assert_eq!(
        observation.source_before.digest.as_deref(),
        Some(digest.as_str())
    );
    assert_eq!(observation.destination_before.path, path);
    assert_eq!(observation.destination.path, path);
    assert_eq!(
        observation.destination.digest.as_deref(),
        Some(digest.as_str())
    );
}

#[tokio::test]
async fn upload_and_delete_use_official_file_manager_contract() {
    let mock = MockHttp::new([
        response(r#"{"status":"ok"}"#),
        response(r#"{"status":"ok"}"#),
    ]);
    let client = client(mock.clone());
    client
        .upload_file("6", "mods/a.jar", b"bytes")
        .await
        .expect("upload");
    client.delete_file("6", "mods/a.jar").await.expect("delete");

    let requests = mock.requests();
    assert_eq!(requests[0].method, "POST");
    assert_eq!(requests[0].path, "/api/file-manager/6/upload");
    assert_eq!(requests[0].authorization, "Bearer pat_secret");
    assert_eq!(
        requests[0].content_type.as_deref(),
        Some("multipart/form-data; boundary=kitsunebi-gameap")
    );
    let body = String::from_utf8_lossy(&requests[0].body);
    assert!(body.contains("name=\"file\""));
    assert!(body.contains("name=\"path\""));
    assert!(body.contains("mods/a.jar"));
    assert!(body.contains("bytes"));

    assert_eq!(requests[1].method, "POST");
    assert_eq!(requests[1].path, "/api/file-manager/6/delete");
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&requests[1].body).expect("delete JSON"),
        json!({"items":["mods/a.jar"]})
    );
}

#[tokio::test]
async fn capability_probe_reports_read_operations_and_keeps_mutation_unknown() {
    let mock = MockHttp::new([
        response(r#"{"processActive":false}"#),
        response(r#"{"id":1,"name":"node","connection_type":"http","version":null}"#),
        response(r#"{"path":"/srv/game"}"#),
        response(
            r#"{"node_id":1,"process_manager":"systemd","evidence_hash":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","version":"1","timestamp":1720000000}"#,
        ),
    ]);
    let client = client(mock);
    let capabilities = client.discover_capabilities("6", "1").await.expect("probe");
    assert_eq!(capabilities.version, None);
    assert_eq!(
        capabilities.state(Capability::StatusRead),
        CapabilityState::Supported
    );
    assert_eq!(
        capabilities.state(Capability::NodeStatusRead),
        CapabilityState::Supported
    );
    assert_eq!(
        capabilities.state(Capability::FileList),
        CapabilityState::Supported
    );
    assert_eq!(
        capabilities.state(Capability::ExecutionCreate),
        CapabilityState::Unknown
    );
    assert_eq!(
        capabilities.state(Capability::PlacementMutation),
        CapabilityState::Unknown
    );
    assert_eq!(
        capabilities.state(Capability::ProcessManager),
        CapabilityState::Supported
    );
}

#[tokio::test]
async fn process_manager_plugin_observation_is_typed_and_authenticated() {
    let mock = MockHttp::new([response(
        r#"{"node_id":42,"process_manager":"unknown","evidence_hash":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","version":"1","timestamp":1720000000}"#,
    )]);
    let client = Client::new(
        "http://127.0.0.1:18080",
        Secret::new("pat_secret"),
        mock.clone(),
    )
    .expect("valid client");
    let observation = client
        .observe_process_manager(PROCESS_MANAGER_PLUGIN_ID, 42)
        .await
        .expect("observation");
    assert_eq!(observation.plugin_id, PROCESS_MANAGER_PLUGIN_ID);
    assert_eq!(observation.node_id, 42);
    assert_eq!(observation.process_manager, ProcessManager::Unknown);
    let requests = mock.requests();
    assert_eq!(requests[0].method, "POST");
    assert_eq!(requests[0].path, "/api/plugins/pmobserve2j7d/observe");
    assert_eq!(requests[0].authorization, "Bearer pat_secret");
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&requests[0].body).expect("request JSON"),
        serde_json::json!({"node_id": 42})
    );
}

#[tokio::test]
async fn process_manager_plugin_response_is_strict_and_https_is_required() {
    let malformed = MockHttp::new([response(
        r#"{"node_id":42,"process_manager":"systemd","evidence_hash":"bad","version":"1","timestamp":1720000000,"secret":"leak"}"#,
    )]);
    let client = Client::new("https://panel.example.test", Secret::new("pat"), malformed)
        .expect("valid client");
    assert!(matches!(
        client
            .observe_process_manager(PROCESS_MANAGER_PLUGIN_ID, 42)
            .await,
        Err(GameApError::Decode(_))
    ));

    let local_only = Client::new(
        "http://panel.example.test",
        Secret::new("pat"),
        MockHttp::new([]),
    )
    .expect("valid client");
    assert!(matches!(
        local_only
            .observe_process_manager(PROCESS_MANAGER_PLUGIN_ID, 42)
            .await,
        Err(GameApError::Decode(_))
    ));
}

#[tokio::test]
async fn unknown_process_manager_observation_does_not_enable_mutation() {
    let mock = MockHttp::new([
        response(r#"{"processActive":false}"#),
        response(r#"{"id":1,"name":"node","connection_type":"http","version":null}"#),
        response(r#"{"path":"/srv/game"}"#),
        response(
            r#"{"node_id":1,"process_manager":"unknown","evidence_hash":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","version":"1","timestamp":1720000000}"#,
        ),
    ]);
    let client =
        Client::new("https://panel.example.test", Secret::new("pat"), mock).expect("valid client");
    let capabilities = client.discover_capabilities("6", "1").await.expect("probe");
    assert_eq!(
        capabilities.state(Capability::ProcessManager),
        CapabilityState::Unknown
    );
    assert!(!capabilities.allows_mutation(Capability::ProcessManager));
}

#[tokio::test]
async fn capability_probe_rejects_an_overflowing_node_id() {
    let client = Client::new(
        "https://panel.example.test",
        Secret::new("pat"),
        MockHttp::new([]),
    )
    .expect("valid client");
    assert_eq!(
        client
            .discover_capabilities("6", "18446744073709551616")
            .await,
        Err(GameApError::InvalidPath)
    );
}

#[tokio::test]
async fn public_unknown_capabilities_fail_closed() {
    let mock = MockHttp::new([]);
    let client =
        Client::new("https://panel.example.test", Secret::new("pat"), mock).expect("valid client");
    let error = client
        .create_execution(&CreateExecutionRequest {
            name: "x".into(),
            ds_id: json!(1),
            game_id: "x".into(),
            game_mod_id: json!(1),
            server_ip: "127.0.0.1".into(),
            server_port: json!(1),
            query_port: None,
            rcon_port: None,
            rcon: None,
            dir: None,
            start_command: None,
            su_user: None,
            install: None,
        })
        .await
        .expect_err("unknown creation must fail");
    assert_eq!(error, GameApError::Unsupported(Capability::ExecutionCreate));
}

#[tokio::test]
async fn errors_are_mapped_without_secret_body() {
    let mock = MockHttp::new([Ok(HttpResponse {
        status: 429,
        body: b"{\"token\":\"glst_secret\"}".to_vec(),
        request_id: Some("r-429".into()),
    })]);
    let error = Client::new("https://panel.example.test", Secret::new("pat"), mock)
        .expect("valid client")
        .status("6")
        .await
        .expect_err("429");
    let GameApError::Http {
        status,
        body,
        request_id,
        ..
    } = error
    else {
        panic!("wrong error")
    };
    assert_eq!(status, 429);
    assert_eq!(request_id.as_deref(), Some("r-429"));
    assert!(!body.contains("glst_secret"));
}

#[derive(Clone, Default)]
struct MockWs {
    calls: Arc<Mutex<Vec<(String, String)>>>,
    sent: Arc<Mutex<Vec<String>>>,
    messages: VecDeque<ConsoleMessage>,
}
struct MockSocket {
    sent: Arc<Mutex<Vec<String>>>,
    messages: VecDeque<ConsoleMessage>,
}
impl ConsoleSocket for MockSocket {
    fn send_message(
        &mut self,
        message: String,
    ) -> Pin<Box<dyn Future<Output = Result<(), GameApError>> + Send + '_>> {
        let sent = self.sent.clone();
        Box::pin(async move {
            sent.lock().expect("sent lock").push(message);
            Ok(())
        })
    }
    fn next(
        &mut self,
    ) -> Pin<Box<dyn Future<Output = Result<Option<ConsoleMessage>, GameApError>> + Send + '_>>
    {
        let next = self.messages.pop_front();
        Box::pin(async move { Ok(next) })
    }
}
impl WebSocketTransport for MockWs {
    fn connect(
        &self,
        url: String,
        token: Secret,
    ) -> Pin<Box<dyn Future<Output = Result<Box<dyn ConsoleSocket>, TransportError>> + Send + '_>>
    {
        self.calls
            .lock()
            .expect("calls lock")
            .push((url, token.expose().into()));
        let socket = MockSocket {
            sent: self.sent.clone(),
            messages: self.messages.clone(),
        };
        Box::pin(async move { Ok(Box::new(socket) as Box<dyn ConsoleSocket>) })
    }
}

fn attach_frame(kind: &str, payload: serde_json::Value) -> ConsoleMessage {
    ConsoleMessage {
        kind: kind.into(),
        payload,
        ts: None,
    }
}

fn console_client() -> Client<MockHttp> {
    client(MockHttp::new([response(
        r#"{"token":"glst_console","expires_in":10}"#,
    )]))
}

#[tokio::test]
async fn console_uses_server_side_short_token_and_bidirectional_socket() {
    let ws = MockWs {
        messages: VecDeque::from([
            attach_frame("attach.started", json!({"session_id":"abc","server_id":6})),
            attach_frame(
                "attach.output",
                json!({"session_id":"abc","data":"44GT44KT44Gr44Gh44GvCg=="}),
            ),
            attach_frame("attach.closed", json!({"session_id":"abc","exit_code":0})),
        ]),
        ..Default::default()
    };
    let mut socket = console_client()
        .connect_console(&ws, "6")
        .await
        .expect("console");
    for invalid in ["", " ", "list\nstop", "list\rstop", "\x03", "\x1b[A"] {
        assert_eq!(
            socket.send_command(invalid).await,
            Err(GameApError::InvalidConsoleInput)
        );
    }
    assert_eq!(
        socket.send_command(&"x".repeat(8192)).await,
        Err(GameApError::TransferTooLarge)
    );
    socket.send_command("list").await.expect("command");
    assert_eq!(
        *ws.sent.lock().unwrap(),
        [json!({"type":"attach.input","payload":{"data":"bGlzdAo="}}).to_string()]
    );
    assert_eq!(
        socket.receive().await.unwrap().unwrap(),
        "こんにちは\n".as_bytes()
    );
    assert_eq!(socket.receive().await.unwrap(), None);
    let calls = ws.calls.lock().expect("calls lock");
    assert_eq!(
        calls[0].0,
        "wss://panel.example.test/api/ws/servers/6/attach"
    );
    assert_eq!(calls[0].1, "glst_console");
}

#[tokio::test]
async fn console_requires_an_attachment_for_the_requested_server() {
    for message in [
        None,
        Some(attach_frame("error", json!({"message":"failure"}))),
        Some(attach_frame("attach.closed", json!({"session_id":"abc"}))),
        Some(attach_frame(
            "attach.started",
            json!({"session_id":"","server_id":6}),
        )),
        Some(attach_frame(
            "attach.started",
            json!({"session_id":"abc","server_id":7}),
        )),
    ] {
        let ws = MockWs {
            messages: message.into_iter().collect(),
            ..Default::default()
        };
        assert!(console_client().connect_console(&ws, "6").await.is_err());
        assert!(ws.sent.lock().unwrap().is_empty());
    }
}

#[tokio::test]
async fn console_rejects_invalid_output_and_never_forwards_provider_errors() {
    for message in [
        attach_frame("error", json!({"message":"private provider details"})),
        attach_frame("attach.output", json!({"session_id":"other","data":"eA=="})),
        attach_frame("attach.output", json!({"session_id":"abc","data":"!"})),
        attach_frame("attach.output", json!({"session_id":"abc"})),
    ] {
        let ws = MockWs {
            messages: VecDeque::from([
                attach_frame("attach.started", json!({"session_id":"abc","server_id":6})),
                message,
            ]),
            ..Default::default()
        };
        let mut socket = console_client().connect_console(&ws, "6").await.unwrap();
        let error = socket.receive().await.unwrap_err();
        assert!(!error.to_string().contains("private provider details"));
    }
}

#[tokio::test]
async fn metrics_uses_official_server_socket_path() {
    let http = MockHttp::new([response(r#"{"token":"glst_metrics","expires_in":10}"#)]);
    let client = client(http);
    let ws = MockWs::default();
    let _socket = client.connect_metrics(&ws, "6").await.expect("metrics");
    let calls = ws.calls.lock().expect("calls lock");
    assert_eq!(
        calls[0].0,
        "wss://panel.example.test/api/ws/servers/6/metrics"
    );
    assert_eq!(calls[0].1, "glst_metrics");
}

#[derive(Clone)]
struct FlakyWs {
    calls: Arc<Mutex<Vec<(String, String)>>>,
    failures: Arc<Mutex<usize>>,
}

impl FlakyWs {
    fn new(failures: usize) -> Self {
        Self {
            calls: Arc::new(Mutex::new(Vec::new())),
            failures: Arc::new(Mutex::new(failures)),
        }
    }
}

impl WebSocketTransport for FlakyWs {
    fn connect(
        &self,
        url: String,
        token: Secret,
    ) -> Pin<Box<dyn Future<Output = Result<Box<dyn ConsoleSocket>, TransportError>> + Send + '_>>
    {
        self.calls
            .lock()
            .expect("calls lock")
            .push((url, token.expose().into()));
        let failures = self.failures.clone();
        Box::pin(async move {
            let mut remaining = failures.lock().expect("failure lock");
            if *remaining > 0 {
                *remaining -= 1;
                Err(TransportError::Unavailable)
            } else {
                Ok(Box::new(MockSocket {
                    sent: Arc::new(Mutex::new(Vec::new())),
                    messages: VecDeque::new(),
                }) as Box<dyn ConsoleSocket>)
            }
        })
    }
}

#[tokio::test]
async fn metrics_reconnect_mints_a_fresh_token_after_outage() {
    let http = MockHttp::new([
        response(r#"{"token":"glst_first","expires_in":10}"#),
        response(r#"{"token":"glst_second","expires_in":10}"#),
    ]);
    let client = client(http);
    let ws = FlakyWs::new(1);
    let cancellation = Cancellation::default();
    let socket = reconnect_metrics(
        &ws,
        client.base_url(),
        "6",
        &client,
        MetricsReconnectPolicy {
            initial_backoff: Duration::ZERO,
            max_backoff: Duration::ZERO,
            max_attempts: 2,
        },
        &cancellation,
    )
    .await
    .expect("reconnected metrics");
    drop(socket);
    let calls = ws.calls.lock().expect("calls lock");
    assert_eq!(calls.len(), 2);
    assert_eq!(calls[0].1, "glst_first");
    assert_eq!(calls[1].1, "glst_second");
    assert!(
        calls
            .iter()
            .all(|call| call.0.ends_with("/api/ws/servers/6/metrics"))
    );
}
