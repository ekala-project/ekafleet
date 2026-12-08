//! Fleet state durability against the real `ekafleet server` binary:
//! acknowledged writes survive a crash (SIGKILL) and a fleet-key rotation,
//! unreadable state stops the server instead of starting it empty, and the
//! REST API enforces write permissions and is served over TLS.

mod common;

use std::net::SocketAddr;
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::time::Duration;

use ekafleet::proto::fleet_control_client::FleetControlClient;
use ekafleet::proto::{CreateAclTokenRequest, RotateFleetKeyRequest};

const ADMIN_TOKEN: &str = "state-admin-token";

fn free_addr() -> SocketAddr {
    std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
}

struct Server {
    child: Child,
    grpc: SocketAddr,
    http: SocketAddr,
    /// Verifies the REST API's server SVID against the fleet CA.
    client: reqwest::Client,
}

impl Server {
    fn url(&self, path: &str) -> String {
        // The SVID's name, resolved to the server's address.
        format!("https://ekafleet:{}{path}", self.http.port())
    }

    /// Simulate a crash: no graceful shutdown, no final snapshot.
    fn crash(mut self) {
        self.child.kill().unwrap();
        self.child.wait().unwrap();
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn server_command(dir: &Path, grpc: SocketAddr, http: SocketAddr) -> Command {
    let token_file = dir.join("admin-token");
    std::fs::write(&token_file, ADMIN_TOKEN).unwrap();
    let mut cmd = Command::new(assert_cmd::cargo::cargo_bin("ekafleet"));
    cmd.args(["server", "--data-dir"])
        .arg(dir.join("data"))
        .args(["--listen", &grpc.to_string()])
        .args(["--http-listen", &http.to_string()])
        .arg("--token-file")
        .arg(&token_file)
        .env_remove("EKAFLEET_TOKEN")
        .env_remove("EKAFLEET_SEAL_PASSPHRASE")
        .env_remove("EKAFLEET_SEAL_PASSPHRASE_FILE")
        .stdin(Stdio::null());
    cmd
}

async fn start(dir: &Path) -> Server {
    let (grpc, http) = (free_addr(), free_addr());
    let child = server_command(dir, grpc, http)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let mut server = Server {
        child,
        grpc,
        http,
        client: reqwest::Client::new(),
    };
    for _ in 0..300 {
        if let Ok(ca_pem) = std::fs::read_to_string(dir.join("data/ca-cert.pem"))
            && let Ok(ca) = reqwest::Certificate::from_pem(ca_pem.as_bytes())
        {
            server.client = reqwest::Client::builder()
                .add_root_certificate(ca)
                .resolve("ekafleet", http)
                .build()
                .unwrap();
            if let Ok(resp) = server.client.get(server.url("/health")).send().await
                && resp.status().is_success()
                && tokio::net::TcpStream::connect(grpc).await.is_ok()
            {
                common::wait_for_leader(grpc, &ca_pem, ADMIN_TOKEN).await;
                return server;
            }
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("server did not start");
}

/// List endpoints filter by field, page through the matches, and project
/// fields (alert silences, through the production server).
#[tokio::test]
async fn list_endpoints_filter_page_and_project() {
    let dir = tempfile::tempdir().unwrap();
    let server = start(dir.path()).await;
    let client = &server.client;
    for (i, team) in ["a", "b", "a", "a"].iter().enumerate() {
        let status = client
            .post(server.url("/v1/alerts/silences"))
            .bearer_auth(ADMIN_TOKEN)
            .header("content-type", "application/json")
            .body(
                serde_json::json!({
                    "matchers": { "team": team },
                    "starts_at": 0,
                    "ends_at": 4_000_000_000u64,
                    "comment": format!("silence {i}"),
                })
                .to_string(),
            )
            .send()
            .await
            .unwrap()
            .status();
        assert!(status.is_success(), "{status}");
    }
    let list = |query: &'static str| {
        let request = client
            .get(server.url(&format!("/v1/alerts/silences?{query}")))
            .bearer_auth(ADMIN_TOKEN)
            .send();
        async move {
            let resp = request.await.unwrap();
            (resp.status(), resp.text().await.unwrap())
        }
    };
    let comments = |body: &str| -> Vec<String> {
        serde_json::from_str::<Vec<serde_json::Value>>(body)
            .unwrap()
            .iter()
            .map(|s| s["comment"].as_str().unwrap().to_string())
            .collect()
    };

    let (status, body) = list("matchers.team=a&offset=1&limit=1").await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(comments(&body), ["silence 2"]);
    let (_, body) = list("matchers.team=a&fields=comment").await;
    let items: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(
        items,
        serde_json::json!([
            { "comment": "silence 0" },
            { "comment": "silence 2" },
            { "comment": "silence 3" },
        ])
    );
    let (status, body) = list("limit=many").await;
    assert_eq!(status, 400, "{body}");
}

async fn kv_put(server: &Server, token: &str, key: &str, value: &str) -> reqwest::StatusCode {
    server
        .client
        .put(server.url(&format!("/v1/kv/{key}")))
        .bearer_auth(token)
        .body(value.to_string())
        .send()
        .await
        .unwrap()
        .status()
}

async fn kv_get(server: &Server, key: &str) -> Option<String> {
    let resp = server
        .client
        .get(server.url(&format!("/v1/kv/{key}")))
        .bearer_auth(ADMIN_TOKEN)
        .send()
        .await
        .unwrap();
    if resp.status() == reqwest::StatusCode::NOT_FOUND {
        return None;
    }
    let body: serde_json::Value = serde_json::from_str(&resp.text().await.unwrap()).unwrap();
    body[0]["Value"].as_str().map(str::to_string)
}

async fn admin(
    server: &Server,
    dir: &Path,
) -> FleetControlClient<
    tonic::service::interceptor::InterceptedService<
        tonic::transport::Channel,
        impl tonic::service::Interceptor + use<>,
    >,
> {
    let ca_pem = std::fs::read_to_string(dir.join("data/ca-cert.pem")).unwrap();
    let channel = tonic::transport::Endpoint::from_shared(format!("https://{}", server.grpc))
        .unwrap()
        .tls_config(ekafleet::agent::bootstrap::tls_config(
            &server.grpc.to_string(),
            &ca_pem,
        ))
        .unwrap()
        .connect()
        .await
        .unwrap();
    #[allow(clippy::result_large_err)]
    FleetControlClient::with_interceptor(channel, |mut req: tonic::Request<()>| {
        req.metadata_mut().insert(
            "authorization",
            format!("Bearer {ADMIN_TOKEN}").parse().unwrap(),
        );
        Ok(req)
    })
}

#[tokio::test]
async fn kv_writes_survive_a_crash() {
    let dir = tempfile::tempdir().unwrap();
    let server = start(dir.path()).await;
    assert!(
        kv_put(&server, ADMIN_TOKEN, "app/config", "v1")
            .await
            .is_success()
    );
    assert!(
        kv_put(&server, ADMIN_TOKEN, "app/other", "v2")
            .await
            .is_success()
    );
    server.crash();

    let server = start(dir.path()).await;
    assert_eq!(kv_get(&server, "app/config").await.as_deref(), Some("v1"));

    // Only user keys are listed, never internal state.
    let body = server
        .client
        .get(server.url("/v1/kv?prefix=app/"))
        .bearer_auth(ADMIN_TOKEN)
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    let keys: Vec<String> = serde_json::from_str(&body).unwrap();
    assert_eq!(keys, ["app/config", "app/other"]);

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        for key in ["fleet-key", "raft-key"] {
            let mode = std::fs::metadata(dir.path().join("data").join(key))
                .unwrap()
                .permissions()
                .mode();
            assert_eq!(mode & 0o777, 0o600, "{key}");
        }
    }
}

#[tokio::test]
async fn state_survives_fleet_key_rotation() {
    let dir = tempfile::tempdir().unwrap();
    let server = start(dir.path()).await;
    assert!(
        kv_put(&server, ADMIN_TOKEN, "k", "before")
            .await
            .is_success()
    );
    let rotated = admin(&server, dir.path())
        .await
        .rotate_fleet_key(RotateFleetKeyRequest {})
        .await
        .unwrap()
        .into_inner();
    assert!(rotated.success);
    server.crash();

    let server = start(dir.path()).await;
    assert_eq!(kv_get(&server, "k").await.as_deref(), Some("before"));
}

#[tokio::test]
async fn viewers_cannot_write() {
    let dir = tempfile::tempdir().unwrap();
    let server = start(dir.path()).await;
    let viewer = admin(&server, dir.path())
        .await
        .create_acl_token(CreateAclTokenRequest {
            role: "viewer".into(),
            description: "read-only".into(),
            namespace: String::new(),
        })
        .await
        .unwrap()
        .into_inner()
        .token;

    assert_eq!(
        kv_put(&server, &viewer, "k", "v").await,
        reqwest::StatusCode::FORBIDDEN
    );
    let status = server
        .client
        .post(server.url("/v1/alerts/silences"))
        .bearer_auth(&viewer)
        .header("content-type", "application/json")
        .body(r#"{"matchers": {}, "duration_secs": 60}"#)
        .send()
        .await
        .unwrap()
        .status();
    assert_eq!(status, reqwest::StatusCode::FORBIDDEN);

    // Viewers still read.
    let status = server
        .client
        .get(server.url("/v1/kv?prefix="))
        .bearer_auth(&viewer)
        .send()
        .await
        .unwrap()
        .status();
    assert!(status.is_success());
    assert_eq!(kv_get(&server, "k").await, None);
}

#[tokio::test]
async fn unreadable_state_refuses_to_start() {
    let dir = tempfile::tempdir().unwrap();
    let server = start(dir.path()).await;
    assert!(kv_put(&server, ADMIN_TOKEN, "k", "v").await.is_success());
    server.crash();

    // The last consensus log entry: the write just acknowledged.
    let log_dir = dir.path().join("data/raft/entries");
    let entry = std::fs::read_dir(&log_dir)
        .unwrap()
        .map(|e| e.unwrap().path())
        .filter(|p| p.extension().is_some_and(|e| e == "entry"))
        .max()
        .expect("a log entry");
    let mut bytes = std::fs::read(&entry).unwrap();
    *bytes.last_mut().unwrap() ^= 0xff;
    std::fs::write(&entry, bytes).unwrap();

    let output = server_command(dir.path(), free_addr(), free_addr())
        .output()
        .unwrap();
    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("Refusing to start"), "{stderr}");
}

/// Wait for `/health` to answer through `client`.
async fn wait_healthy(client: &reqwest::Client, url: &str) {
    for _ in 0..300 {
        if let Ok(resp) = client.get(url).send().await
            && resp.status().is_success()
        {
            return;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("{url} did not answer");
}

struct Running(Child);

impl Drop for Running {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

#[tokio::test]
async fn the_rest_api_is_https_unless_turned_off() {
    // By default: the server SVID, verified against the fleet CA.
    let dir = tempfile::tempdir().unwrap();
    let server = start(dir.path()).await;
    let plain = reqwest::Client::new()
        .get(format!("http://{}/health", server.http))
        .send()
        .await;
    assert!(
        plain.is_err() || !plain.unwrap().status().is_success(),
        "plain HTTP answered on a TLS listener"
    );
    drop(server);

    // Turned off: plain HTTP.
    let dir = tempfile::tempdir().unwrap();
    let http = free_addr();
    let _off = Running(
        server_command(dir.path(), free_addr(), http)
            .args(["--http-tls", "false"])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap(),
    );
    wait_healthy(&reqwest::Client::new(), &format!("http://{http}/health")).await;
}

#[tokio::test]
async fn the_rest_api_presents_an_operator_certificate() {
    let dir = tempfile::tempdir().unwrap();
    let key = rcgen::KeyPair::generate().unwrap();
    let cert = rcgen::CertificateParams::new(vec!["rest.example.org".to_string()])
        .unwrap()
        .self_signed(&key)
        .unwrap();
    let (cert_path, key_path) = (dir.path().join("rest.pem"), dir.path().join("rest.key"));
    std::fs::write(&cert_path, cert.pem()).unwrap();
    std::fs::write(&key_path, key.serialize_pem()).unwrap();

    let http = free_addr();
    let _server = Running(
        server_command(dir.path(), free_addr(), http)
            .arg("--http-tls-cert")
            .arg(&cert_path)
            .arg("--http-tls-key")
            .arg(&key_path)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap(),
    );
    // Verified by its own name, with no fleet CA involved.
    let client = reqwest::Client::builder()
        .add_root_certificate(reqwest::Certificate::from_pem(cert.pem().as_bytes()).unwrap())
        .resolve("rest.example.org", http)
        .build()
        .unwrap();
    wait_healthy(
        &client,
        &format!("https://rest.example.org:{}/health", http.port()),
    )
    .await;

    // A certificate without its key is refused at start.
    let output = server_command(dir.path(), free_addr(), free_addr())
        .arg("--http-tls-cert")
        .arg(&cert_path)
        .output()
        .unwrap();
    assert!(!output.status.success());
}

#[tokio::test]
async fn rest_lists_are_paginated() {
    let dir = tempfile::tempdir().unwrap();
    let server = start(dir.path()).await;
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    for i in 0..5 {
        let status = server
            .client
            .post(server.url("/v1/alerts/silences"))
            .bearer_auth(ADMIN_TOKEN)
            .header("content-type", "application/json")
            .body(
                serde_json::json!({
                    "starts_at": now,
                    "ends_at": now + 3600,
                    "comment": format!("s{i}"),
                })
                .to_string(),
            )
            .send()
            .await
            .unwrap()
            .status();
        assert!(status.is_success(), "{status}");
    }
    let comments = |query: &'static str| {
        let server = &server;
        async move {
            let text = server
                .client
                .get(server.url(&format!("/v1/alerts/silences{query}")))
                .bearer_auth(ADMIN_TOKEN)
                .send()
                .await
                .unwrap()
                .text()
                .await
                .unwrap();
            let body: serde_json::Value = serde_json::from_str(&text).unwrap();
            body.as_array()
                .unwrap()
                .iter()
                .map(|s| s["comment"].as_str().unwrap().to_string())
                .collect::<Vec<_>>()
        }
    };
    assert_eq!(comments("").await.len(), 5);
    assert_eq!(comments("?offset=1&limit=2").await, ["s1", "s2"]);
    assert_eq!(comments("?offset=3").await, ["s3", "s4"]);
    assert!(comments("?offset=9").await.is_empty());
}

#[tokio::test]
async fn grpc_negotiates_post_quantum_key_exchange() {
    use rustls_pki_types::{CertificateDer, ServerName, pem::PemObject};
    let dir = tempfile::tempdir().unwrap();
    let server = start(dir.path()).await;

    let mut roots = rustls::RootCertStore::empty();
    roots
        .add(CertificateDer::from_pem_file(dir.path().join("data/ca-cert.pem")).unwrap())
        .unwrap();
    let connector = tokio_rustls::TlsConnector::from(std::sync::Arc::new(
        rustls::ClientConfig::builder_with_provider(ekafleet::tls::provider())
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth(),
    ));
    let tcp = tokio::net::TcpStream::connect(server.grpc).await.unwrap();
    let tls = connector
        .connect(ServerName::try_from("ekafleet").unwrap(), tcp)
        .await
        .unwrap();
    let group = tls.get_ref().1.negotiated_key_exchange_group().unwrap();
    assert_eq!(group.name(), rustls::NamedGroup::X25519MLKEM768);
}
