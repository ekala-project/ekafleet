//! High availability against the production server (`server::run`):
//!
//! three servers form a cluster from `--peers` (the first one's keys
//! carried to the others in a key bundle) → followers refuse the control
//! plane and name the leader → ACL and join tokens replicate → the leader
//! dies → the others elect a new one, which accepts the replicated tokens,
//! refuses a join token already used, and seals secrets under the fleet
//! key the old leader rotated. A canary awaiting promotion is kept on its
//! node by the new leader, which promotes it.

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::time::Duration;

use ekafleet::proto::agent_message::Payload;
use ekafleet::proto::fleet_control_client::FleetControlClient;
use ekafleet::proto::server_message::Payload as ServerPayload;
use ekafleet::proto::{
    AgentMessage, ApplyRequest, ApplyStatus, CreateAclTokenRequest, CreateJoinTokenRequest,
    DeploymentRecord, FailDeploymentRequest, Heartbeat, ListDeploymentsRequest, PromoteRequest,
    RaftStatusRequest, RaftStatusResponse, RotateFleetKeyRequest, ServiceInstance, ServiceSpec,
    ServiceState, SetSecretRequest, StatusReport, StatusRequest,
};
use tokio::sync::mpsc;
use tonic::transport::{Channel, Endpoint, Identity};

const ADMIN_TOKEN: &str = "ha-admin-token";
const DOMAIN: &str = "ha.test";
const PASSPHRASE: &str = "workflow bundle passphrase";

fn free_addr() -> SocketAddr {
    std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
}

/// A server on its own runtime, so stopping it stops everything it runs
/// (Raft included), as a crash would.
struct Server {
    id: u64,
    grpc: SocketAddr,
    dir: PathBuf,
    runtime: Option<tokio::runtime::Runtime>,
}

impl Server {
    fn start(id: u64, grpc: SocketAddr, dir: &Path, peers: &BTreeMap<u64, String>) -> Self {
        let config = ekafleet::server::ServerConfig {
            data_dir: dir.to_path_buf(),
            node_id: id,
            peers: peers.clone(),
            grpc_listen: grpc.to_string(),
            raft_addr: None,
            http_listen: free_addr().to_string(),
            token: ADMIN_TOKEN.into(),
            domain: DOMAIN.into(),
            ca_socket: None,
            allow_bearer_agents: false,
            embedded_agent: None,
            federation_listen: None,
            node_eviction_timeout: ekafleet::server::DEFAULT_NODE_EVICTION_TIMEOUT,
            http_tls: ekafleet::server::http_tls::HttpTls::Svid,
            flake_webhook_secret_file: None,
        };
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .unwrap();
        runtime.spawn(async move {
            if let Err(e) = ekafleet::server::run(config).await {
                panic!("server {id} exited: {e:#}");
            }
        });
        Self {
            id,
            grpc,
            dir: dir.to_path_buf(),
            runtime: Some(runtime),
        }
    }

    fn stop(&mut self) {
        if let Some(runtime) = self.runtime.take() {
            runtime.shutdown_background();
        }
    }

    fn ca_pem(&self) -> String {
        std::fs::read_to_string(self.dir.join("ca-cert.pem")).unwrap()
    }

    async fn channel(&self) -> Channel {
        let tls = ekafleet::agent::bootstrap::tls_config(&self.grpc.to_string(), &self.ca_pem());
        for _ in 0..200 {
            if let Ok(channel) = Endpoint::from_shared(format!("https://{}", self.grpc))
                .unwrap()
                .tls_config(tls.clone())
                .unwrap()
                .connect()
                .await
            {
                return channel;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        panic!("server {} does not accept connections", self.id);
    }

    async fn client(
        &self,
        token: &str,
    ) -> FleetControlClient<
        tonic::service::interceptor::InterceptedService<
            Channel,
            impl tonic::service::Interceptor + use<>,
        >,
    > {
        let channel = self.channel().await;
        let bearer: tonic::metadata::MetadataValue<_> = format!("Bearer {token}").parse().unwrap();
        #[allow(clippy::result_large_err)]
        FleetControlClient::with_interceptor(channel, move |mut req: tonic::Request<()>| {
            req.metadata_mut().insert("authorization", bearer.clone());
            Ok(req)
        })
    }

    async fn raft_status(&self) -> Option<RaftStatusResponse> {
        let mut client = self.client(ADMIN_TOKEN).await;
        client
            .raft_status(RaftStatusRequest {})
            .await
            .ok()
            .map(|r| r.into_inner())
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        self.stop();
    }
}

/// The leader every running server in `servers` agrees on, with all of
/// `voters` voting, other than `not`.
async fn agreed_leader(servers: &[&Server], voters: usize, not: u64) -> RaftStatusResponse {
    for _ in 0..300 {
        let mut statuses = Vec::new();
        for server in servers {
            statuses.push(server.raft_status().await);
        }
        if let Some(Some(first)) = statuses.first()
            && first.leader_id != 0
            && first.leader_id != not
            && first.members.iter().filter(|m| m.voter).count() == voters
            && statuses
                .iter()
                .all(|s| s.as_ref().is_some_and(|s| s.leader_id == first.leader_id))
        {
            return first.clone();
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    panic!("the servers did not agree on a leader");
}

async fn wait_for(path: &Path) {
    for _ in 0..300 {
        if path.exists() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("{} was never created", path.display());
}

async fn join(server: &Server, node: &str, token: &str) -> anyhow::Result<()> {
    let dir = tempfile::tempdir().unwrap();
    let mut identity = ekafleet::agent::NodeIdentity::new(dir.path());
    ekafleet::agent::bootstrap::join(
        &server.grpc.to_string(),
        &server.ca_pem(),
        node,
        token,
        None,
        &mut identity,
    )
    .await
}

/// Three servers under `root`: the first makes the cluster's keys, the
/// others start from them.
async fn start_cluster(root: &Path) -> (Vec<Server>, BTreeMap<u64, String>) {
    let addrs: BTreeMap<u64, SocketAddr> = (1..=3).map(|id| (id, free_addr())).collect();
    let peers: BTreeMap<u64, String> = addrs.iter().map(|(id, a)| (*id, a.to_string())).collect();
    let dirs: BTreeMap<u64, PathBuf> = (1..=3)
        .map(|id| (id, root.join(format!("s{id}"))))
        .collect();

    let mut servers = vec![Server::start(1, addrs[&1], &dirs[&1], &peers)];
    wait_for(&dirs[&1].join("cache-signing-key.pk8")).await;
    let bundle = ekafleet::server::keybundle::export(&dirs[&1], None, DOMAIN, PASSPHRASE)
        .await
        .unwrap();
    for id in 2..=3 {
        ekafleet::server::keybundle::import(
            &bundle,
            PASSPHRASE,
            &dirs[&id],
            ekafleet::server::keybundle::Scope::All,
            Some(DOMAIN),
        )
        .await
        .unwrap();
        servers.push(Server::start(id, addrs[&id], &dirs[&id], &peers));
    }
    (servers, peers)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn servers_fail_over_with_replicated_state_and_shared_keys() {
    let root = tempfile::tempdir().unwrap();
    let (mut servers, peers) = start_cluster(root.path()).await;

    let status = agreed_leader(&servers.iter().collect::<Vec<_>>(), 3, 0).await;
    let leader_id = status.leader_id;
    assert_eq!(status.leader_addr, peers[&leader_id]);
    let leader = &servers[(leader_id - 1) as usize];
    let follower = servers.iter().find(|s| s.id != leader_id).unwrap();

    // Followers serve nothing but Raft status, and name the leader.
    let refused = follower
        .client(ADMIN_TOKEN)
        .await
        .status(StatusRequest::default())
        .await
        .unwrap_err();
    assert_eq!(refused.code(), tonic::Code::Unavailable);
    assert_eq!(
        refused
            .metadata()
            .get("x-ekafleet-leader")
            .and_then(|v| v.to_str().ok()),
        Some(peers[&leader_id].as_str())
    );

    // State written through the leader before it fails.
    let mut admin = leader.client(ADMIN_TOKEN).await;
    let viewer = admin
        .create_acl_token(CreateAclTokenRequest {
            role: "viewer".into(),
            description: "replicated".into(),
            namespace: String::new(),
        })
        .await
        .unwrap()
        .into_inner()
        .token;
    let join_token = |node: &str| CreateJoinTokenRequest {
        node_name: node.into(),
        ttl_secs: 0,
        host_key: String::new(),
    };
    let used = admin
        .create_join_token(join_token("web-1"))
        .await
        .unwrap()
        .into_inner()
        .token;
    let unused = admin
        .create_join_token(join_token("web-2"))
        .await
        .unwrap()
        .into_inner()
        .token;
    join(leader, "web-1", &used).await.unwrap();
    admin
        .set_secret(SetSecretRequest {
            service_name: "web".into(),
            secret_name: "password".into(),
            value: b"before".to_vec(),
        })
        .await
        .unwrap();
    admin
        .rotate_fleet_key(RotateFleetKeyRequest {})
        .await
        .unwrap();

    // An API token works on every server, not only the one that made it.
    let mut replicated = None;
    for _ in 0..100 {
        replicated = follower
            .client(&viewer)
            .await
            .raft_status(RaftStatusRequest {})
            .await
            .ok();
        if replicated.is_some() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(
        replicated.is_some(),
        "the viewer token reached the follower"
    );

    // The leader dies; the other two carry on.
    drop(admin);
    servers[(leader_id - 1) as usize].stop();
    let survivors: Vec<&Server> = servers.iter().filter(|s| s.id != leader_id).collect();
    let status = agreed_leader(&survivors, 3, leader_id).await;
    assert_ne!(status.leader_id, leader_id);
    let new_leader = survivors.iter().find(|s| s.id == status.leader_id).unwrap();

    // Its SVID chains to the same root, and the tokens were replicated.
    new_leader
        .client(&viewer)
        .await
        .raft_status(RaftStatusRequest {})
        .await
        .unwrap();
    // Raft names the new leader a moment before it confirms its term and
    // serves leader-only requests such as joins.
    let mut replay = join(new_leader, "web-1", &used).await.unwrap_err();
    for _ in 0..100 {
        if !replay.to_string().contains("not the leader") {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
        replay = join(new_leader, "web-1", &used).await.unwrap_err();
    }
    assert!(replay.to_string().contains("already used"), "{replay:#}");
    join(new_leader, "web-2", &unused).await.unwrap();

    // The rotated fleet key reached it: it seals new secrets once its copy
    // is current.
    let mut admin = new_leader.client(ADMIN_TOKEN).await;
    let mut sealed = Err(tonic::Status::unknown("not tried"));
    for _ in 0..100 {
        sealed = admin
            .set_secret(SetSecretRequest {
                service_name: "web".into(),
                secret_name: "password".into(),
                value: b"after".to_vec(),
            })
            .await;
        if sealed.is_ok() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    sealed.unwrap();

    // The key version carries over, and the two survivors are a majority
    // of the three servers: the next rotation is staged and committed.
    let rotated = admin
        .rotate_fleet_key(RotateFleetKeyRequest {})
        .await
        .unwrap()
        .into_inner();
    assert_eq!((rotated.previous_version, rotated.new_version), (2, 3));
}

fn nix_available() -> bool {
    let ok = std::process::Command::new("nix")
        .args(["flake", "--help"])
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .is_ok_and(|s| s.success());
    if !ok {
        eprintln!("skipping: nix with flakes is not available");
    }
    ok
}

/// A flake (committed on its first write) whose fleet runs `web` at
/// `command` as a canary on `web-1`.
fn write_canary_fleet(flake: &Path, command: &str) {
    let first = !flake.exists();
    std::fs::create_dir_all(flake).unwrap();
    std::fs::write(
        flake.join("flake.nix"),
        "{ outputs = _: { fleet = builtins.fromJSON (builtins.readFile ./fleet.json); }; }\n",
    )
    .unwrap();
    let fleet = serde_json::json!({
        "name": "ha-test",
        "domain": DOMAIN,
        "machines": {
            "web-1": { "targetHost": "127.0.0.1", "capacity": { "cpu": 4000, "memory": 4096 } }
        },
        "services": {
            "web": {
                "command": command,
                "resources": { "cpu": { "request": 100 }, "memory": { "request": 64 } },
                "scheduling": {
                    "replicas": 1,
                    "update": {
                        "strategy": "canary",
                        "minHealthyTime": 0,
                        "healthyDeadline": 300
                    }
                }
            }
        },
    });
    std::fs::write(flake.join("fleet.json"), fleet.to_string()).unwrap();
    if first {
        for args in [
            &["init", "-q"][..],
            &["add", "."],
            &[
                "-c",
                "user.name=t",
                "-c",
                "user.email=t@t",
                "commit",
                "-qm",
                "fleet",
            ],
        ] {
            let status = std::process::Command::new("git")
                .args(args)
                .current_dir(flake)
                .status()
                .unwrap();
            assert!(status.success(), "git {args:?}");
        }
    }
}

/// Apply `flake` through `server` and return the final status and messages.
async fn apply(server: &Server, flake: &Path) -> (ApplyStatus, Vec<String>) {
    let mut client = server.client(ADMIN_TOKEN).await;
    let mut stream = client
        .apply(ApplyRequest {
            flake_ref: flake.display().to_string(),
            follow: false,
            watch_interval_secs: 0,
        })
        .await
        .unwrap()
        .into_inner();
    let (mut status, mut messages) = (ApplyStatus::ApplyPending, Vec::new());
    while let Some(event) = tokio::time::timeout(Duration::from_secs(120), stream.message())
        .await
        .expect("apply stalled")
        .unwrap()
    {
        status = ApplyStatus::try_from(event.status).unwrap();
        messages.push(event.message);
    }
    (status, messages)
}

/// Join `node` through `server` and return its mTLS identity.
async fn join_identity(server: &Server, node: &str, token: &str, dir: &Path) -> Identity {
    let mut identity = ekafleet::agent::NodeIdentity::new(dir);
    ekafleet::agent::bootstrap::join(
        &server.grpc.to_string(),
        &server.ca_pem(),
        node,
        token,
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

/// A simulated agent on `web-1` connected to one server. It runs each
/// service at the version (store path) its desired state or a later
/// deploy gives it, reports them running, and forwards each `web` command
/// it is given.
struct Agent {
    commands: mpsc::UnboundedReceiver<String>,
    task: tokio::task::JoinHandle<()>,
}

impl Drop for Agent {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl Agent {
    /// Connect to `server`, retrying while it does not lead yet.
    async fn connect(server: &Server, identity: &Identity) -> Self {
        for _ in 0..100 {
            let tls =
                ekafleet::agent::bootstrap::tls_config(&server.grpc.to_string(), &server.ca_pem())
                    .identity(identity.clone());
            let Ok(channel) = Endpoint::from_shared(format!("https://{}", server.grpc))
                .unwrap()
                .tls_config(tls)
                .unwrap()
                .connect()
                .await
            else {
                tokio::time::sleep(Duration::from_millis(100)).await;
                continue;
            };
            let (tx, rx) = mpsc::channel(16);
            tx.send(AgentMessage {
                payload: Some(Payload::Heartbeat(Heartbeat {
                    node_id: "web-1".into(),
                    ..Default::default()
                })),
            })
            .await
            .unwrap();
            let Ok(inbound) = FleetControlClient::new(channel)
                .stream_control(tokio_stream::wrappers::ReceiverStream::new(rx))
                .await
            else {
                tokio::time::sleep(Duration::from_millis(100)).await;
                continue;
            };
            let mut inbound = inbound.into_inner();
            let (commands_tx, commands) = mpsc::unbounded_channel();
            let task = tokio::spawn(async move {
                let mut services: Vec<ServiceSpec> = Vec::new();
                let mut tick = tokio::time::interval(Duration::from_millis(200));
                loop {
                    tokio::select! {
                        msg = inbound.message() => {
                            let Ok(Some(msg)) = msg else { return };
                            match msg.payload {
                                Some(ServerPayload::DesiredState(ds)) => services = ds.services,
                                Some(ServerPayload::Deploy(cmd)) => {
                                    if let Some(spec) = services.iter_mut().find(|s| s.name == cmd.service_name) {
                                        spec.store_path = cmd.store_path.clone();
                                        spec.command = cmd.store_path;
                                    }
                                }
                                _ => continue,
                            }
                            if let Some(web) = services.iter().find(|s| s.name == "web") {
                                let _ = commands_tx.send(web.command.clone());
                            }
                        }
                        _ = tick.tick() => {
                            let running = AgentMessage {
                                payload: Some(Payload::Status(StatusReport {
                                    node_id: "web-1".into(),
                                    running_services: services
                                        .iter()
                                        .map(|spec| ServiceInstance {
                                            service_name: spec.name.clone(),
                                            instance_id: format!("{}-0", spec.name),
                                            store_path: spec.store_path.clone(),
                                            state: ServiceState::ServiceRunning as i32,
                                        })
                                        .collect(),
                                    current_system_path: String::new(),
                                })),
                            };
                            if tx.send(running).await.is_err() {
                                return;
                            }
                        }
                    }
                }
            });
            return Self { commands, task };
        }
        panic!("server {} never took the agent", server.id);
    }

    /// Wait for the server to give `web` the command `want`.
    async fn expect_command(&mut self, want: &str) {
        tokio::time::timeout(Duration::from_secs(60), async {
            while let Some(command) = self.commands.recv().await {
                if command == want {
                    return;
                }
            }
            panic!("agent stream closed");
        })
        .await
        .unwrap_or_else(|_| panic!("agent never received {want}"))
    }
}

/// `web`'s newest deployment on `server`, once it has `status`.
async fn wait_deployment(server: &Server, status: &str) -> DeploymentRecord {
    let mut last = Vec::new();
    for _ in 0..300 {
        if let Ok(response) = server
            .client(ADMIN_TOKEN)
            .await
            .list_deployments(ListDeploymentsRequest {
                service: "web".into(),
                limit: 10,
            })
            .await
        {
            last = response.into_inner().deployments;
            if last.first().is_some_and(|d| d.status == status) {
                return last.remove(0);
            }
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    panic!("web's deployment never became {status}: {last:?}");
}

/// A canary awaiting promotion survives the leader: the new leader keeps
/// it on its node and promotes it, and fails the next one.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_canary_awaiting_promotion_survives_a_leader_failover() {
    if !nix_available() {
        return;
    }
    let root = tempfile::tempdir().unwrap();
    let flake = root.path().join("fleet");
    let (mut servers, _peers) = start_cluster(root.path()).await;
    let leader_id = agreed_leader(&servers.iter().collect::<Vec<_>>(), 3, 0)
        .await
        .leader_id;
    let leader = &servers[(leader_id - 1) as usize];

    let token = leader
        .client(ADMIN_TOKEN)
        .await
        .create_join_token(CreateJoinTokenRequest {
            node_name: "web-1".into(),
            ttl_secs: 0,
            host_key: String::new(),
        })
        .await
        .unwrap()
        .into_inner()
        .token;
    let identity = join_identity(leader, "web-1", &token, &root.path().join("agent")).await;
    let mut agent = Agent::connect(leader, &identity).await;

    write_canary_fleet(&flake, "/bin/v1");
    let (status, messages) = apply(leader, &flake).await;
    assert_eq!(status, ApplyStatus::ApplySucceeded, "{messages:?}");
    agent.expect_command("/bin/v1").await;
    write_canary_fleet(&flake, "/bin/v2");
    let (status, messages) = apply(leader, &flake).await;
    assert_eq!(status, ApplyStatus::ApplySucceeded, "{messages:?}");
    agent.expect_command("/bin/v2").await;
    let waiting = wait_deployment(leader, "awaiting_promotion").await;

    // The leader dies; the agent moves to the new one, which keeps the
    // canary version on its node.
    drop(agent);
    servers[(leader_id - 1) as usize].stop();
    let survivors: Vec<&Server> = servers.iter().filter(|s| s.id != leader_id).collect();
    let new_id = agreed_leader(&survivors, 3, leader_id).await.leader_id;
    let new_leader = survivors.iter().find(|s| s.id == new_id).unwrap();
    let mut agent = Agent::connect(new_leader, &identity).await;
    agent.expect_command("/bin/v2").await;
    let still = wait_deployment(new_leader, "awaiting_promotion").await;
    assert_eq!(still.deployment_id, waiting.deployment_id);
    assert_eq!(still.previous_store_path, "/bin/v1");

    let promoted = new_leader
        .client(ADMIN_TOKEN)
        .await
        .promote_deployment(PromoteRequest {
            service_name: "web".into(),
        })
        .await
        .unwrap()
        .into_inner();
    assert!(promoted.success, "{}", promoted.message);
    let done = wait_deployment(new_leader, "succeeded").await;
    assert_eq!(done.store_path, "/bin/v2");

    // The new leader fails the next canary: its node goes back to v2.
    write_canary_fleet(&flake, "/bin/v3");
    let (status, messages) = apply(new_leader, &flake).await;
    assert_eq!(status, ApplyStatus::ApplySucceeded, "{messages:?}");
    agent.expect_command("/bin/v3").await;
    wait_deployment(new_leader, "awaiting_promotion").await;
    let failed = new_leader
        .client(ADMIN_TOKEN)
        .await
        .fail_deployment(FailDeploymentRequest {
            service_name: "web".into(),
        })
        .await
        .unwrap()
        .into_inner();
    assert!(failed.success, "{}", failed.message);
    agent.expect_command("/bin/v2").await;
    let rolled_back = wait_deployment(new_leader, "rolled_back").await;
    assert_eq!(rolled_back.store_path, "/bin/v3");
    assert_eq!(rolled_back.previous_store_path, "/bin/v2");
}
