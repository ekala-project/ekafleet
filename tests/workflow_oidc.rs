//! Single sign-on against the real `ekafleet server` binary and an
//! in-process HTTPS identity provider:
//!
//! `ekafleet login` (device flow) → the server verifies the ID token
//! against the provider's keys and maps its claims → a namespace-scoped ACL
//! token, saved to the client context, that works until it is revoked by
//! ID. Forged, misaddressed, unmapped and replayed ID tokens are refused
//! over gRPC and REST, and every refusal is audited.

mod common;
#[path = "common/mock_idp.rs"]
mod mock_idp;

use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::{Child, Stdio};
use std::time::Duration;

use ekafleet::proto::fleet_bootstrap_client::FleetBootstrapClient;
use ekafleet::proto::{OidcConfigRequest, OidcLoginRequest};
use mock_idp::{MockIdp, MockKey};
use serde_json::{Value, json};
use tonic::transport::{Channel, Endpoint};

const ADMIN_TOKEN: &str = "oidc-admin-token";

fn free_addr() -> SocketAddr {
    std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
}

/// Kills the server when dropped, even when the test fails.
struct Running(Child);

impl Drop for Running {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

struct Server {
    _child: Running,
    grpc: SocketAddr,
    http: SocketAddr,
    ca_path: PathBuf,
    ca_pem: String,
    /// Verifies the REST API's server SVID against the fleet CA.
    client: reqwest::Client,
}

impl Server {
    fn url(&self, path: &str) -> String {
        format!("https://ekafleet:{}{path}", self.http.port())
    }

    async fn bootstrap(&self) -> FleetBootstrapClient<Channel> {
        let tls = ekafleet::agent::bootstrap::tls_config(&self.grpc.to_string(), &self.ca_pem);
        let channel = Endpoint::from_shared(format!("https://{}", self.grpc))
            .unwrap()
            .tls_config(tls)
            .unwrap()
            .connect()
            .await
            .unwrap();
        FleetBootstrapClient::new(channel)
    }

    /// Audit entries for single sign-ons, newest first.
    async fn sso_audit(&self, outcome: &str) -> Vec<Value> {
        let response = self
            .client
            .get(self.url(&format!("/v1/audit?action=oidc_login&outcome={outcome}")))
            .bearer_auth(ADMIN_TOKEN)
            .send()
            .await
            .unwrap();
        assert!(response.status().is_success(), "{}", response.status());
        json_body(response).await
    }
}

/// `ekafleet server` trusting `idp`: members of `platform` are fleet-wide
/// admins, members of `team-a` operators in the namespace `team-a`.
async fn start(dir: &Path, idp: &MockIdp) -> Server {
    let (grpc, http) = (free_addr(), free_addr());
    let token_file = dir.join("admin-token");
    std::fs::write(&token_file, ADMIN_TOKEN).unwrap();
    let idp_ca = dir.join("idp-ca.pem");
    std::fs::write(&idp_ca, &idp.ca_pem).unwrap();
    let log = std::fs::File::create(dir.join("server.log")).unwrap();
    let child = Running(
        std::process::Command::new(assert_cmd::cargo::cargo_bin("ekafleet"))
            .args(["server", "--data-dir"])
            .arg(dir.join("data"))
            .args(["--listen", &grpc.to_string()])
            .args(["--http-listen", &http.to_string()])
            .arg("--token-file")
            .arg(&token_file)
            .args(["--oidc-issuer", &idp.issuer, "--oidc-client-id", "ekafleet"])
            .arg("--oidc-ca-cert")
            .arg(&idp_ca)
            .args(["--oidc-role-mapping", "groups=platform:admin"])
            .args(["--oidc-role-mapping", "groups=team-a:operator@team-a"])
            .args(["--oidc-token-ttl", "1h"])
            .env_remove("EKAFLEET_TOKEN")
            .env_remove("EKAFLEET_SEAL_PASSPHRASE")
            .env_remove("EKAFLEET_SEAL_PASSPHRASE_FILE")
            .env("RUST_LOG", "info")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(log)
            .spawn()
            .unwrap(),
    );
    let ca_path = dir.join("data/ca-cert.pem");
    for _ in 0..300 {
        if let Ok(ca_pem) = std::fs::read_to_string(&ca_path)
            && let Ok(ca) = reqwest::Certificate::from_pem(ca_pem.as_bytes())
        {
            let client = reqwest::Client::builder()
                .add_root_certificate(ca)
                .resolve("ekafleet", http)
                .build()
                .unwrap();
            if let Ok(resp) = client
                .get(format!("https://ekafleet:{}/health", http.port()))
                .send()
                .await
                && resp.status().is_success()
                && tokio::net::TcpStream::connect(grpc).await.is_ok()
            {
                common::wait_for_leader(grpc, &ca_pem, ADMIN_TOKEN).await;
                return Server {
                    _child: child,
                    grpc,
                    http,
                    ca_path,
                    ca_pem,
                    client,
                };
            }
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!(
        "server did not start:\n{}",
        std::fs::read_to_string(dir.join("server.log")).unwrap_or_default()
    );
}

/// The CLI with its client config at `config` and no connection settings
/// from the environment.
fn cli(config: &Path) -> tokio::process::Command {
    let mut cmd = tokio::process::Command::new(assert_cmd::cargo::cargo_bin("ekafleet"));
    cmd.env("EKAFLEET_CONFIG", config)
        .env_remove("EKAFLEET_CONTEXT")
        .env_remove("EKAFLEET_SERVER")
        .env_remove("EKAFLEET_TOKEN")
        .env_remove("EKAFLEET_CA_CERT")
        .env_remove("EKAFLEET_NAMESPACE")
        .env_remove("EKAFLEET_OIDC_CA_CERT")
        .stdin(Stdio::null());
    cmd
}

async fn json_body<T: serde::de::DeserializeOwned>(response: reqwest::Response) -> T {
    serde_json::from_str(&response.text().await.unwrap()).unwrap()
}

fn text(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn login_saves_a_namespace_scoped_token_that_works_until_revoked() {
    let idp = MockIdp::start().await;
    let dir = tempfile::tempdir().unwrap();
    let server = start(dir.path(), &idp).await;
    let config = dir.path().join("client/config.json");
    let grpc = server.grpc.to_string();

    // Device flow: the prompt goes to stderr, the result to stdout.
    let out = cli(&config)
        .args(["login", "--server", &grpc, "--ca-cert"])
        .arg(&server.ca_path)
        .arg("--oidc-ca-cert")
        .arg(dir.path().join("idp-ca.pem"))
        .args(["--output", "json"])
        .output()
        .await
        .unwrap();
    assert!(out.status.success(), "login failed: {}", text(&out.stderr));
    assert!(
        text(&out.stderr).contains("WDJB-MJHT"),
        "{}",
        text(&out.stderr)
    );
    let grant: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(grant["role"], "operator");
    assert_eq!(grant["namespace"], "team-a");
    assert_eq!(grant["subject"], "alice-0001");
    assert_eq!(grant["issuer"], idp.issuer.as_str());
    assert_eq!(grant["name"], "alice@example.com");
    assert_eq!(grant["context"], "default");
    let token_id = grant["tokenId"].as_str().unwrap().to_string();
    assert!(token_id.starts_with("token:"), "{token_id}");
    // The provider was asked for the configured scopes.
    let scope = idp.state.lock().unwrap().device_scope.clone().unwrap();
    assert!(scope.split(' ').any(|s| s == "openid"), "{scope}");

    // Saved, owner-only, to the context the next commands use; the token
    // itself was never printed.
    use std::os::unix::fs::PermissionsExt;
    let mode = std::fs::metadata(&config).unwrap().permissions().mode();
    assert_eq!(mode & 0o777, 0o600);
    let saved: Value = serde_json::from_str(&std::fs::read_to_string(&config).unwrap()).unwrap();
    assert_eq!(saved["currentContext"], "default");
    let context = &saved["contexts"]["default"];
    assert_eq!(context["server"], grpc.as_str());
    assert_eq!(context["namespace"], "team-a");
    assert_eq!(context["caCert"], server.ca_path.to_str().unwrap());
    let token = context["token"].as_str().unwrap().to_string();
    assert_eq!(token.len(), 64);
    assert!(!text(&out.stdout).contains(&token));
    assert!(!text(&out.stderr).contains(&token));

    // The saved context works in its namespace...
    let status = cli(&config).arg("status").output().await.unwrap();
    assert!(status.status.success(), "{}", text(&status.stderr));
    // ...and nowhere else.
    let other = cli(&config)
        .args(["status", "--namespace", "team-b"])
        .output()
        .await
        .unwrap();
    assert!(!other.status.success());
    assert!(
        text(&other.stderr).contains("scoped to namespace 'team-a'"),
        "{}",
        text(&other.stderr)
    );
    // A namespace-scoped token cannot use the fleet-wide HTTP API.
    let rest = server
        .client
        .get(server.url("/v1/status"))
        .bearer_auth(&token)
        .send()
        .await
        .unwrap();
    assert_eq!(rest.status(), reqwest::StatusCode::FORBIDDEN);

    // Operators see the token, its expiry and whose it is.
    let admin = |args: &[&str]| {
        let mut cmd = cli(&config);
        cmd.args(args)
            .args(["--server", &grpc, "--token", ADMIN_TOKEN, "--ca-cert"])
            .arg(&server.ca_path);
        cmd
    };
    let list = admin(&["acl", "token", "list", "--output", "json"])
        .output()
        .await
        .unwrap();
    assert!(list.status.success(), "{}", text(&list.stderr));
    let tokens: Vec<Value> = serde_json::from_slice(&list.stdout).unwrap();
    let listed = tokens
        .iter()
        .find(|t| t["id"] == token_id.as_str())
        .unwrap_or_else(|| panic!("{token_id} not in {tokens:?}"));
    assert_eq!(listed["role"], "operator");
    assert_eq!(listed["namespace"], "team-a");
    assert_eq!(listed["oidc"]["subject"], "alice-0001");
    assert_eq!(listed["oidc"]["issuer"], idp.issuer.as_str());
    let created = listed["createdAt"].as_u64().unwrap();
    let expires = listed["expiresAt"].as_u64().unwrap();
    assert!((3599..=3601).contains(&(expires - created)), "{listed}");
    let listed_text = admin(&["acl", "token", "list"]).output().await.unwrap();
    assert!(
        text(&listed_text.stdout).contains("(subject alice-0001)"),
        "{}",
        text(&listed_text.stdout)
    );

    // The login was audited with the person behind it.
    let audited = server.sso_audit("success").await;
    assert!(
        audited.iter().any(|e| e["resource"] == token_id.as_str()
            && e["actor"].as_str().unwrap().starts_with("oidc:alice-0001")),
        "{audited:?}"
    );

    // Revoked by its ID, the saved token stops working at once.
    let revoke = admin(&["acl", "token", "revoke", "--id", &token_id])
        .output()
        .await
        .unwrap();
    assert!(revoke.status.success(), "{}", text(&revoke.stderr));
    let status = cli(&config).arg("status").output().await.unwrap();
    assert!(!status.status.success(), "a revoked token still works");
    let list = admin(&["acl", "token", "list", "--output", "json"])
        .output()
        .await
        .unwrap();
    let tokens: Vec<Value> = serde_json::from_slice(&list.stdout).unwrap();
    assert!(tokens.iter().all(|t| t["id"] != token_id.as_str()));
    // An ID matches nothing twice.
    let again = admin(&["acl", "token", "revoke", "--id", &token_id])
        .output()
        .await
        .unwrap();
    assert!(!again.status.success());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn bad_id_tokens_are_refused_and_audited() {
    let idp = MockIdp::start().await;
    let dir = tempfile::tempdir().unwrap();
    let server = start(dir.path(), &idp).await;
    let mut bootstrap = server.bootstrap().await;

    // What `ekafleet login` asks first: no credentials needed.
    let config = bootstrap
        .oidc_config(OidcConfigRequest { nonce: false })
        .await
        .unwrap()
        .into_inner();
    assert_eq!(config.issuer, idp.issuer);
    assert_eq!(config.client_id, "ekafleet");
    assert!(config.scopes.iter().any(|s| s == "openid"));
    assert!(config.nonce.is_empty());

    let refused = [
        // Signed by a key the provider never published, under its key ID.
        (
            "forged",
            MockKey::es256("rsa-1").sign(&idp.claims(json!({}))),
        ),
        // Unsigned.
        ("alg none", {
            let b64 = |v: &Value| {
                use base64::Engine;
                base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(v.to_string())
            };
            format!(
                "{}.{}.",
                b64(&json!({"alg": "none", "typ": "JWT"})),
                b64(&idp.claims(json!({})))
            )
        }),
        // For another client.
        ("audience", idp.token(json!({"aud": "someone-else"}))),
        // From another issuer.
        (
            "issuer",
            idp.token(json!({"iss": "https://elsewhere.example"})),
        ),
        // Expired.
        (
            "expired",
            idp.token(json!({"iat": 1_000_000_000u64, "exp": 1_000_000_300u64})),
        ),
        // Valid, but no mapping matches.
        ("unmapped", idp.token(json!({"groups": ["contractors"]}))),
    ];
    for (why, id_token) in &refused {
        let status = bootstrap
            .oidc_login(OidcLoginRequest {
                id_token: id_token.clone(),
                nonce: String::new(),
            })
            .await
            .expect_err(why);
        assert_eq!(
            status.code(),
            tonic::Code::Unauthenticated,
            "{why}: {status:?}"
        );
    }

    // A good token is accepted once.
    let good = idp.token(json!({}));
    let grant = bootstrap
        .oidc_login(OidcLoginRequest {
            id_token: good.clone(),
            nonce: String::new(),
        })
        .await
        .unwrap()
        .into_inner();
    assert_eq!(grant.role, "operator");
    assert_eq!(grant.namespace, "team-a");
    let replay = bootstrap
        .oidc_login(OidcLoginRequest {
            id_token: good,
            nonce: String::new(),
        })
        .await
        .expect_err("replayed");
    assert_eq!(replay.code(), tonic::Code::Unauthenticated);

    // The same over REST.
    let config: Value = json_body(
        server
            .client
            .get(server.url("/v1/auth/oidc/config"))
            .send()
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(config["issuer"], idp.issuer.as_str());
    let login = |body: Value| {
        server
            .client
            .post(server.url("/v1/auth/oidc"))
            .header(reqwest::header::CONTENT_TYPE, "application/json")
            .body(body.to_string())
            .send()
    };
    let garbage = login(json!({"id_token": "not.a.token"})).await.unwrap();
    assert_eq!(garbage.status(), reqwest::StatusCode::UNAUTHORIZED);
    let unmapped = login(json!({
        "id_token": idp.token(json!({"sub": "carol-0003", "email": "carol@example.com", "groups": []}))
    }))
    .await
    .unwrap();
    assert_eq!(unmapped.status(), reqwest::StatusCode::UNAUTHORIZED);

    // A fleet-wide admin sign-in may use the HTTP API.
    let response = login(json!({
        "id_token": idp.token(json!({"sub": "bob-0002", "email": "bob@example.com", "groups": ["platform"]}))
    }))
    .await
    .unwrap();
    assert_eq!(response.status(), reqwest::StatusCode::OK);
    assert_eq!(
        response.headers()[reqwest::header::CACHE_CONTROL],
        "no-store"
    );
    let grant: Value = json_body(response).await;
    assert_eq!(grant["role"], "admin");
    assert_eq!(grant["namespace"], Value::Null);
    assert_eq!(grant["subject"], "bob-0002");
    let token = grant["token"].as_str().unwrap();
    let status = server
        .client
        .get(server.url("/v1/status"))
        .bearer_auth(token)
        .send()
        .await
        .unwrap();
    assert_eq!(status.status(), reqwest::StatusCode::OK);

    // Every refusal is in the audit log (each differs, so none is
    // coalesced): six over gRPC, one replay, two over REST.
    let denied = server.sso_audit("denied").await;
    assert_eq!(denied.len(), 9, "{denied:#?}");
    assert!(
        denied.iter().all(|e| e["resource"] == "id-token"),
        "{denied:#?}"
    );
    // A verified but unmapped sign-in names who it was.
    for (who, email) in [
        ("alice-0001", "alice@example.com"),
        ("carol-0003", "carol@example.com"),
    ] {
        assert!(
            denied
                .iter()
                .any(|e| e["actor"] == format!("oidc:{who} ({email})").as_str()
                    && e["detail"]
                        .as_str()
                        .unwrap()
                        .contains("no role mapping matches")),
            "{who}: {denied:#?}"
        );
    }
    let succeeded = server.sso_audit("success").await;
    assert_eq!(succeeded.len(), 2, "{succeeded:#?}");
}
