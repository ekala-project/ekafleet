//! `ekafleet upgrade` against the real `ekafleet server` binary and joined
//! (simulated) hosts:
//!
//! - The leader realises the target, plans agent-only hosts first and the
//!   server's host last, and refuses to start while a host cannot upgrade.
//! - Only fleet-wide admins may start an upgrade; anyone who can read the
//!   fleet may see it.
//! - A host is told to switch, confirmed once it reports the new build, and
//!   a host that does not come back halts the upgrade once it has rolled
//!   back, leaving later hosts alone.
//!
//! Needs `nix-store` and `nix` on `PATH` (the dev shell provides them).

mod common;

use std::net::SocketAddr;
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::time::Duration;

use ekafleet::proto::agent_command_response::Result as CommandResult;
use ekafleet::proto::agent_message::Payload;
use ekafleet::proto::fleet_control_client::FleetControlClient;
use ekafleet::proto::server_message::Payload as ServerPayload;
use ekafleet::proto::{
    AgentCommandResponse, AgentMessage, AuditQueryRequest, CacheNarInfoRequest,
    CreateAclTokenRequest, CreateJoinTokenRequest, EventsRequest, GetUpgradeRequest, Heartbeat,
    UpgradeCapability, UpgradeCommand, UpgradeRequest, UpgradeResult, UpgradeStatus,
};
use tokio::sync::{mpsc, watch};
use tonic::transport::{Channel, Endpoint, Identity};

const ADMIN_TOKEN: &str = "upgrade-admin-token";
/// The build every host runs before the upgrade.
const OLD: &str = "/nix/store/0000000000000000000000000000000a-ekafleet-0.1.0/bin/ekafleet";

fn free_addr() -> SocketAddr {
    std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
}

struct Server {
    child: Child,
    grpc: SocketAddr,
}

impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

async fn start(dir: &Path) -> Server {
    let token_file = dir.join("admin-token");
    std::fs::write(&token_file, ADMIN_TOKEN).unwrap();
    let grpc = free_addr();
    let child = Command::new(assert_cmd::cargo::cargo_bin("ekafleet"))
        .args(["server", "--data-dir"])
        .arg(dir.join("data"))
        .args(["--listen", &grpc.to_string()])
        .args(["--http-listen", &free_addr().to_string()])
        .arg("--token-file")
        .arg(&token_file)
        .env_remove("EKAFLEET_TOKEN")
        .env_remove("EKAFLEET_SEAL_PASSPHRASE")
        .env_remove("EKAFLEET_SEAL_PASSPHRASE_FILE")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let server = Server { child, grpc };
    for _ in 0..300 {
        if dir.join("data/ca-cert.pem").exists()
            && tokio::net::TcpStream::connect(grpc).await.is_ok()
        {
            common::wait_for_leader(grpc, &ca_pem(dir), ADMIN_TOKEN).await;
            return server;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("server did not start");
}

fn ca_pem(dir: &Path) -> String {
    std::fs::read_to_string(dir.join("data/ca-cert.pem")).unwrap()
}

async fn channel(server: &Server, dir: &Path, identity: Option<Identity>) -> Channel {
    let mut tls = ekafleet::agent::bootstrap::tls_config(&server.grpc.to_string(), &ca_pem(dir));
    if let Some(identity) = identity {
        tls = tls.identity(identity);
    }
    Endpoint::from_shared(format!("https://{}", server.grpc))
        .unwrap()
        .tls_config(tls)
        .unwrap()
        .connect()
        .await
        .unwrap()
}

type Ascii = tonic::metadata::MetadataValue<tonic::metadata::Ascii>;

#[derive(Clone)]
struct Bearer(Ascii);

impl tonic::service::Interceptor for Bearer {
    fn call(&mut self, mut req: tonic::Request<()>) -> Result<tonic::Request<()>, tonic::Status> {
        req.metadata_mut().insert("authorization", self.0.clone());
        Ok(req)
    }
}

type Client = FleetControlClient<tonic::service::interceptor::InterceptedService<Channel, Bearer>>;

async fn client(server: &Server, dir: &Path, token: &str) -> Client {
    let header = format!("Bearer {token}").parse().unwrap();
    FleetControlClient::with_interceptor(channel(server, dir, None).await, Bearer(header))
}

async fn acl_token(admin: &mut Client, role: &str, namespace: &str) -> String {
    admin
        .create_acl_token(CreateAclTokenRequest {
            role: role.into(),
            description: format!("{role} {namespace}"),
            namespace: namespace.into(),
        })
        .await
        .unwrap()
        .into_inner()
        .token
}

/// A directory holding an "ekafleet" that only answers `--version`, added
/// to the store: the upgrade target.
fn add_target(dir: &Path, version: &str) -> String {
    use std::os::unix::fs::PermissionsExt;
    let root = dir.join(format!("ekafleet-{version}"));
    let bin = root.join("bin/ekafleet");
    std::fs::create_dir_all(bin.parent().unwrap()).unwrap();
    std::fs::write(&bin, format!("#!/bin/sh\necho 'ekafleet {version}'\n")).unwrap();
    std::fs::set_permissions(&bin, std::fs::Permissions::from_mode(0o755)).unwrap();
    let out = Command::new("nix-store")
        .arg("--add")
        .arg(&root)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8(out.stdout).unwrap().trim().to_string()
}

fn nix_available() -> bool {
    let ok = ["nix-store", "nix"].iter().all(|program| {
        Command::new(program)
            .arg("--version")
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .is_ok_and(|s| s.success())
    });
    if !ok {
        eprintln!("skipping: nix is not available");
    }
    ok
}

/// A joined host whose agent reports `binary` (changeable) and forwards
/// the upgrade commands it receives.
struct Host {
    name: String,
    identity: Identity,
    binary: watch::Sender<String>,
    commands: mpsc::UnboundedReceiver<ServerPayload>,
    outbox: mpsc::Sender<AgentMessage>,
}

async fn join(server: &Server, dir: &Path, name: &str) -> Identity {
    let token = client(server, dir, ADMIN_TOKEN)
        .await
        .create_join_token(CreateJoinTokenRequest {
            node_name: name.into(),
            ttl_secs: 0,
            host_key: String::new(),
        })
        .await
        .unwrap()
        .into_inner()
        .token;
    let mut identity = ekafleet::agent::NodeIdentity::new(&dir.join(name));
    ekafleet::agent::bootstrap::join(
        &server.grpc.to_string(),
        &ca_pem(dir),
        name,
        &token,
        None,
        &mut identity,
    )
    .await
    .unwrap();
    Identity::from_pem(
        identity.cert_pem.unwrap().as_bytes(),
        identity.key_pem.unwrap().as_bytes(),
    )
}

/// Join `name` and connect its agent. `capability` is what its heartbeats
/// say about upgrading (`None`: an agent from before rolling upgrades).
async fn connect(
    server: &Server,
    dir: &Path,
    name: &str,
    capability: Option<UpgradeCapability>,
) -> Host {
    let identity = join(server, dir, name).await;
    let node_id = name.to_string();
    let heartbeat = move |binary: String| AgentMessage {
        payload: Some(Payload::Heartbeat(Heartbeat {
            node_id: node_id.clone(),
            version: "0.1.0".into(),
            binary,
            upgrade: capability.clone(),
            ..Default::default()
        })),
    };
    let (tx, rx) = mpsc::channel(16);
    tx.send(heartbeat(OLD.into())).await.unwrap();
    let mut inbound = FleetControlClient::new(channel(server, dir, Some(identity.clone())).await)
        .stream_control(tokio_stream::wrappers::ReceiverStream::new(rx))
        .await
        .unwrap()
        .into_inner();
    let (binary, reported) = watch::channel(OLD.to_string());
    let (commands_tx, commands) = mpsc::unbounded_channel();
    let outbox = tx.clone();
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(Duration::from_millis(200));
        loop {
            tokio::select! {
                msg = inbound.message() => {
                    let Ok(Some(msg)) = msg else { return };
                    if let Some(p @ (ServerPayload::Upgrade(_) | ServerPayload::UpgradeConfirm(_))) = msg.payload {
                        let _ = commands_tx.send(p);
                    }
                }
                _ = tick.tick() => {
                    let binary = reported.borrow().clone();
                    if tx.send(heartbeat(binary)).await.is_err() {
                        return;
                    }
                }
            }
        }
    });
    Host {
        name: name.to_string(),
        identity,
        binary,
        commands,
        outbox,
    }
}

fn capable(local_server_id: u64) -> Option<UpgradeCapability> {
    Some(UpgradeCapability {
        unsupported: String::new(),
        units: vec!["ekafleet-agent.service".into()],
        local_server_id,
    })
}

impl Host {
    async fn next_command(&mut self) -> ServerPayload {
        tokio::time::timeout(Duration::from_secs(60), self.commands.recv())
            .await
            .unwrap_or_else(|_| panic!("{} received no upgrade command", self.name))
            .expect("agent stream closed")
    }

    async fn expect_upgrade(&mut self) -> UpgradeCommand {
        match self.next_command().await {
            ServerPayload::Upgrade(cmd) => cmd,
            other => panic!("{}: expected an upgrade, got {other:?}", self.name),
        }
    }

    async fn answer(&self, correlation_id: &str, result: Option<CommandResult>) {
        self.outbox
            .send(AgentMessage {
                payload: Some(Payload::CommandResponse(AgentCommandResponse {
                    correlation_id: correlation_id.to_string(),
                    success: true,
                    result,
                    ..Default::default()
                })),
            })
            .await
            .unwrap();
    }

    async fn ack(&self, cmd: &UpgradeCommand) {
        let result = CommandResult::UpgradeResult(UpgradeResult {
            previous_generation: 3,
            units: vec!["ekafleet-agent.service".into()],
        });
        self.answer(&cmd.correlation_id, Some(result)).await;
    }

    /// Whether the host can fetch `store_path` from the binary cache.
    async fn can_fetch(&self, server: &Server, dir: &Path, store_path: &str) -> bool {
        let hash = store_path.strip_prefix("/nix/store/").unwrap()[..32].to_string();
        FleetControlClient::new(channel(server, dir, Some(self.identity.clone())).await)
            .cache_nar_info(CacheNarInfoRequest { hash_part: hash })
            .await
            .unwrap()
            .into_inner()
            .found
    }
}

/// Poll `GetUpgrade` until `done` holds.
async fn wait_for(
    client: &mut Client,
    what: &str,
    done: impl Fn(&UpgradeStatus) -> bool,
) -> UpgradeStatus {
    let mut last = UpgradeStatus::default();
    for _ in 0..300 {
        last = client
            .get_upgrade(GetUpgradeRequest {})
            .await
            .unwrap()
            .into_inner();
        if done(&last) {
            return last;
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    panic!("{what}: last status {last:?}");
}

fn node<'a>(status: &'a UpgradeStatus, name: &str) -> &'a ekafleet::proto::UpgradeNode {
    status
        .nodes
        .iter()
        .find(|n| n.node_id == name)
        .unwrap_or_else(|| panic!("{name} is not in {status:?}"))
}

fn upgrade(target: &str, dry_run: bool, max_parallel: u32) -> UpgradeRequest {
    UpgradeRequest {
        target: target.into(),
        dry_run,
        max_parallel,
        deadline_secs: 10,
    }
}

#[tokio::test]
async fn the_plan_orders_hosts_and_only_admins_may_start_it() {
    if !nix_available() {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let target = add_target(dir.path(), "9.9.9");
    let server = start(dir.path()).await;
    let mut admin = client(&server, dir.path(), ADMIN_TOKEN).await;
    let _web1 = connect(&server, dir.path(), "web-1", capable(0)).await;
    let _web2 = connect(&server, dir.path(), "web-2", capable(0)).await;
    let control = connect(&server, dir.path(), "control-1", capable(1)).await;

    // Nothing has run yet.
    let none = admin
        .get_upgrade(GetUpgradeRequest {})
        .await
        .unwrap()
        .into_inner();
    assert!(none.id.is_empty(), "{none:?}");

    // Agent-only hosts one at a time, then the server's host.
    let plan = admin
        .upgrade(upgrade(&target, true, 1))
        .await
        .unwrap()
        .into_inner();
    assert_eq!(plan.state, "planned");
    assert!(plan.id.is_empty(), "a dry run records nothing: {plan:?}");
    assert_eq!(plan.store_path, target);
    assert_eq!(plan.binary, format!("{target}/bin/ekafleet"));
    assert_eq!(plan.version, "9.9.9");
    assert_eq!(plan.deadline_secs, 10);
    let order: Vec<(&str, &str, u32, &str)> = plan
        .nodes
        .iter()
        .map(|n| {
            (
                n.node_id.as_str(),
                n.role.as_str(),
                n.batch,
                n.state.as_str(),
            )
        })
        .collect();
    assert_eq!(
        order,
        [
            ("web-1", "agent", 1, "pending"),
            ("web-2", "agent", 2, "pending"),
            ("control-1", "server", 3, "pending"),
        ]
    );
    assert_eq!(node(&plan, "control-1").server_id, 1);
    assert_eq!(node(&plan, "web-1").from_binary, OLD);

    // Two agent-only hosts at once.
    let plan = admin
        .upgrade(upgrade(&target, true, 2))
        .await
        .unwrap()
        .into_inner();
    assert_eq!(node(&plan, "web-1").batch, 1);
    assert_eq!(node(&plan, "web-2").batch, 1);
    assert_eq!(node(&plan, "control-1").batch, 2);

    // The dry runs left nothing behind.
    let none = admin
        .get_upgrade(GetUpgradeRequest {})
        .await
        .unwrap()
        .into_inner();
    assert!(none.id.is_empty(), "{none:?}");
    assert!(
        !control.can_fetch(&server, dir.path(), &target).await,
        "the target is served only while an upgrade runs"
    );

    // A target that is not an ekafleet is refused.
    let err = admin
        .upgrade(upgrade("/nix/store/not-a-store-path", true, 1))
        .await
        .unwrap_err();
    assert_eq!(err.code(), tonic::Code::InvalidArgument, "{err:?}");

    // Viewers, operators, namespaced admins and agents cannot upgrade the
    // fleet, not even as a dry run; viewers can see it.
    let viewer = acl_token(&mut admin, "viewer", "").await;
    let operator = acl_token(&mut admin, "operator", "").await;
    let team = acl_token(&mut admin, "operator", "team-a").await;
    for token in [&viewer, &operator, &team] {
        let mut c = client(&server, dir.path(), token).await;
        for dry_run in [true, false] {
            let err = c.upgrade(upgrade(&target, dry_run, 1)).await.unwrap_err();
            assert_eq!(err.code(), tonic::Code::PermissionDenied, "{err:?}");
        }
    }
    let mut as_agent =
        FleetControlClient::new(channel(&server, dir.path(), Some(control.identity.clone())).await);
    let err = as_agent
        .upgrade(upgrade(&target, true, 1))
        .await
        .unwrap_err();
    assert_eq!(err.code(), tonic::Code::PermissionDenied, "{err:?}");
    client(&server, dir.path(), &viewer)
        .await
        .get_upgrade(GetUpgradeRequest {})
        .await
        .unwrap();

    // The CLI shows the same plan.
    let out = Command::new(assert_cmd::cargo::cargo_bin("ekafleet"))
        .args(["upgrade", &target, "--dry-run", "-o", "json"])
        .env("EKAFLEET_CONFIG", dir.path().join("no-config.json"))
        .env("EKAFLEET_SERVER", server.grpc.to_string())
        .env("EKAFLEET_TOKEN", ADMIN_TOKEN)
        .env("EKAFLEET_CA_CERT", dir.path().join("data/ca-cert.pem"))
        .env_remove("EKAFLEET_CONTEXT")
        .env_remove("EKAFLEET_NAMESPACE")
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let json: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(json["state"], "planned");
    assert_eq!(json["version"], "9.9.9");
    let hosts: Vec<&str> = json["nodes"]
        .as_array()
        .unwrap()
        .iter()
        .map(|n| n["node"].as_str().unwrap())
        .collect();
    assert_eq!(hosts, ["web-1", "web-2", "control-1"]);

    let out = Command::new(assert_cmd::cargo::cargo_bin("ekafleet"))
        .args(["upgrade", "status", "-o", "json"])
        .env("EKAFLEET_CONFIG", dir.path().join("no-config.json"))
        .env("EKAFLEET_SERVER", server.grpc.to_string())
        .env("EKAFLEET_TOKEN", &viewer)
        .env("EKAFLEET_CA_CERT", dir.path().join("data/ca-cert.pem"))
        .env_remove("EKAFLEET_CONTEXT")
        .env_remove("EKAFLEET_NAMESPACE")
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(String::from_utf8_lossy(&out.stdout).trim(), "null");
}

#[tokio::test]
async fn a_host_that_cannot_upgrade_blocks_the_upgrade() {
    if !nix_available() {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let target = add_target(dir.path(), "9.9.9");
    let server = start(dir.path()).await;
    let mut admin = client(&server, dir.path(), ADMIN_TOKEN).await;
    let _control = connect(&server, dir.path(), "control-1", capable(1)).await;
    let _old = connect(&server, dir.path(), "old-1", None).await;
    let _manual = connect(
        &server,
        dir.path(),
        "manual-1",
        Some(UpgradeCapability {
            unsupported: "the agent does not run as root".into(),
            units: Vec::new(),
            local_server_id: 0,
        }),
    )
    .await;

    let plan = admin
        .upgrade(upgrade(&target, true, 1))
        .await
        .unwrap()
        .into_inner();
    assert_eq!(node(&plan, "old-1").state, "blocked");
    assert!(
        node(&plan, "old-1").message.contains("predates"),
        "{plan:?}"
    );
    assert_eq!(node(&plan, "manual-1").state, "blocked");
    assert!(
        node(&plan, "manual-1")
            .message
            .contains("does not run as root"),
        "{plan:?}"
    );
    assert_eq!(node(&plan, "control-1").state, "pending");

    let err = admin.upgrade(upgrade(&target, false, 1)).await.unwrap_err();
    assert_eq!(err.code(), tonic::Code::FailedPrecondition, "{err:?}");
    assert!(err.message().contains("old-1"), "{err:?}");
    let none = admin
        .get_upgrade(GetUpgradeRequest {})
        .await
        .unwrap()
        .into_inner();
    assert!(none.id.is_empty(), "{none:?}");
    let audit = admin
        .query_audit(AuditQueryRequest {
            action: "upgrade".into(),
            ..Default::default()
        })
        .await
        .unwrap()
        .into_inner();
    assert!(
        audit.entries.iter().any(|e| e.outcome == "failed"),
        "{audit:?}"
    );
}

#[tokio::test]
async fn hosts_are_upgraded_in_turn_and_a_failed_host_halts_the_upgrade() {
    if !nix_available() {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let target = add_target(dir.path(), "9.9.9");
    let binary = format!("{target}/bin/ekafleet");
    let server = start(dir.path()).await;
    let mut admin = client(&server, dir.path(), ADMIN_TOKEN).await;
    let mut web1 = connect(&server, dir.path(), "web-1", capable(0)).await;
    let mut web2 = connect(&server, dir.path(), "web-2", capable(0)).await;
    let mut control = connect(&server, dir.path(), "control-1", capable(1)).await;

    let started = admin
        .upgrade(upgrade(&target, false, 1))
        .await
        .unwrap()
        .into_inner();
    assert_eq!(started.state, "running", "{started:?}");
    assert!(!started.id.is_empty());
    assert!(started.started_by.starts_with("token:"), "{started:?}");
    let id = started.id.clone();

    // A second upgrade waits for this one.
    let err = admin.upgrade(upgrade(&target, false, 1)).await.unwrap_err();
    assert_eq!(err.code(), tonic::Code::FailedPrecondition, "{err:?}");

    // The first host is told to switch to the target, which it may now
    // fetch from the binary cache.
    let cmd = web1.expect_upgrade().await;
    assert_eq!(cmd.upgrade_id, id);
    assert_eq!(cmd.store_path, target);
    assert_eq!(cmd.binary, binary);
    assert!(cmd.cache_public_key.starts_with("ekafleet-"), "{cmd:?}");
    assert_eq!(cmd.rollback_after_secs, 10 + 30);
    assert!(web1.can_fetch(&server, dir.path(), &target).await);
    web1.ack(&cmd).await;
    let status = wait_for(&mut admin, "web-1 restarting", |s| {
        node(s, "web-1").message.starts_with("restarting")
    })
    .await;
    assert_eq!(node(&status, "web-1").state, "upgrading");
    assert_eq!(node(&status, "web-2").state, "pending");

    // Back on the new build: the server confirms it, so it keeps it.
    web1.binary.send_replace(binary.clone());
    let confirm = match web1.next_command().await {
        ServerPayload::UpgradeConfirm(c) => c,
        other => panic!("expected a confirmation, got {other:?}"),
    };
    assert_eq!(confirm.upgrade_id, id);
    assert_eq!(confirm.binary, binary);
    web1.answer(&confirm.correlation_id, None).await;
    let status = wait_for(&mut admin, "web-1 upgraded", |s| {
        node(s, "web-1").state == "upgraded"
    })
    .await;
    assert_eq!(node(&status, "web-1").message, "runs ekafleet 9.9.9");

    // The next host switches but never comes back on the new build: it
    // fails at the deadline, rolls back (its timer fires, it reports the
    // old build), and the upgrade halts before the server's host.
    let cmd = web2.expect_upgrade().await;
    web2.ack(&cmd).await;
    let status = wait_for(&mut admin, "upgrade halted", |s| s.state != "running").await;
    assert_eq!(status.state, "failed", "{status:?}");
    assert!(status.message.starts_with("halted"), "{status:?}");
    assert!(
        status.message.contains("1 host(s) stay upgraded"),
        "{status:?}"
    );
    let web2_node = node(&status, "web-2");
    assert_eq!(web2_node.state, "rolled-back", "{status:?}");
    assert!(
        web2_node.message.contains("did not come back"),
        "{web2_node:?}"
    );
    assert!(
        web2_node.message.contains("rolled back to"),
        "{web2_node:?}"
    );
    assert_eq!(node(&status, "web-1").state, "upgraded");
    assert_eq!(node(&status, "control-1").state, "pending");
    assert!(status.finished_at >= status.started_at);

    // Nothing more is sent, and the target is no longer served.
    tokio::time::sleep(Duration::from_secs(1)).await;
    assert!(control.commands.try_recv().is_err());
    assert!(
        web2.commands.try_recv().is_err(),
        "a failed host is never confirmed"
    );
    assert!(!control.can_fetch(&server, dir.path(), &target).await);

    // The record outlives the run; viewers can read it.
    let viewer = acl_token(&mut admin, "viewer", "").await;
    let seen = client(&server, dir.path(), &viewer)
        .await
        .get_upgrade(GetUpgradeRequest {})
        .await
        .unwrap()
        .into_inner();
    assert_eq!(seen.id, id);
    assert_eq!(seen.state, "failed");

    let events = admin
        .events(EventsRequest {
            limit: 100,
            ..Default::default()
        })
        .await
        .unwrap()
        .into_inner()
        .events;
    let messages: Vec<&str> = events.iter().map(|e| e.message.as_str()).collect();
    assert!(
        events
            .iter()
            .any(|e| e.node == "web-1" && e.message.contains("runs ekafleet 9.9.9")),
        "{messages:?}"
    );
    assert!(
        events
            .iter()
            .any(|e| e.node == "web-2" && e.level == "error"),
        "{messages:?}"
    );
    let audit = admin
        .query_audit(AuditQueryRequest {
            action: "upgrade".into(),
            ..Default::default()
        })
        .await
        .unwrap()
        .into_inner();
    assert!(
        audit
            .entries
            .iter()
            .any(|e| e.outcome == "success" && e.actor == started.started_by),
        "{audit:?}"
    );
}
