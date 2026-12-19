use super::*;
use crate::proto::UpgradeCapability;

const OLD: &str = "/nix/store/00000000000000000000000000000000-ekafleet-0.1.0";
const NEW: &str = "/nix/store/11111111111111111111111111111111-ekafleet-0.2.0";

fn bin(store_path: &str) -> String {
    format!("{store_path}/bin/ekafleet")
}

fn build(binary: &str, server: NodeId) -> NodeBuild {
    NodeBuild {
        binary: binary.to_string(),
        version: "0.1.0".into(),
        upgrade: Some(UpgradeCapability {
            unsupported: String::new(),
            units: vec!["ekafleet-agent.service".into()],
            local_server_id: server,
        }),
    }
}

fn servers(ids: &[(NodeId, Option<&str>)]) -> BTreeMap<NodeId, ServerView> {
    ids.iter()
        .map(|(id, binary)| {
            (
                *id,
                ServerView {
                    binary: binary.map(String::from),
                },
            )
        })
        .collect()
}

fn summary(nodes: &[NodeRecord]) -> Vec<(String, u32, NodeState)> {
    nodes
        .iter()
        .map(|n| (n.label(), n.batch, n.state))
        .collect()
}

#[test]
fn plan_orders_agents_in_batches_then_followers_then_the_leader() {
    let old = bin(OLD);
    let mut builds = HashMap::new();
    for name in ["web-3", "web-1", "web-2"] {
        builds.insert(name.to_string(), build(&old, 0));
    }
    builds.insert("srv-a".into(), build(&old, 2));
    builds.insert("srv-b".into(), build(&old, 1));
    builds.insert("srv-c".into(), build(&old, 3));
    let known = BTreeSet::new();
    let servers = servers(&[(1, Some(&old)), (2, Some(&old)), (3, Some(&old))]);
    let nodes = plan(&PlanInput {
        binary: &bin(NEW),
        builds: &builds,
        known: &known,
        servers: &servers,
        leader: 2,
        max_parallel: 2,
    });
    use NodeState::Pending;
    assert_eq!(
        summary(&nodes),
        vec![
            ("web-1".into(), 1, Pending),
            ("web-2".into(), 1, Pending),
            ("web-3".into(), 2, Pending),
            // Followers by id, the leader (2) last.
            ("srv-b".into(), 3, Pending),
            ("srv-c".into(), 4, Pending),
            ("srv-a".into(), 5, Pending),
        ]
    );
    assert!(nodes[..3].iter().all(|n| n.role == Role::Agent));
    assert!(nodes[3..].iter().all(|n| n.role == Role::Server));
    assert_eq!(nodes[5].server_id, 2);
    assert_eq!(nodes[0].from_binary, old);
}

#[test]
fn plan_skips_hosts_on_the_target_and_hosts_not_connected() {
    let (old, new) = (bin(OLD), bin(NEW));
    let mut builds = HashMap::new();
    builds.insert("done".to_string(), build(&new, 0));
    builds.insert("todo".to_string(), build(&old, 0));
    // The agent is new but the server next to it is not.
    builds.insert("srv".to_string(), build(&new, 1));
    let known: BTreeSet<String> = ["gone".to_string(), "todo".to_string()].into();
    let nodes = plan(&PlanInput {
        binary: &new,
        builds: &builds,
        known: &known,
        servers: &servers(&[(1, Some(&old))]),
        leader: 1,
        max_parallel: 1,
    });
    use NodeState::*;
    assert_eq!(
        summary(&nodes),
        vec![
            ("todo".into(), 1, Pending),
            ("srv".into(), 2, Pending),
            ("done".into(), 0, Skipped),
            ("gone".into(), 0, Skipped),
        ]
    );
    assert_eq!(nodes[3].message, "not connected");

    // Once the server runs it too, the host is done.
    let nodes = plan(&PlanInput {
        binary: &new,
        builds: &builds,
        known: &known,
        servers: &servers(&[(1, Some(&new))]),
        leader: 1,
        max_parallel: 1,
    });
    assert_eq!(
        nodes.iter().find(|n| n.node == "srv").unwrap().state,
        Skipped
    );
}

#[test]
fn plan_blocks_hosts_it_cannot_upgrade() {
    let old = bin(OLD);
    let new = bin(NEW);
    let mut builds = HashMap::new();
    builds.insert(
        "ancient".to_string(),
        NodeBuild {
            binary: String::new(),
            version: "0.0.1".into(),
            upgrade: None,
        },
    );
    let mut unsupported = build(&old, 0);
    unsupported.upgrade.as_mut().unwrap().unsupported = "the agent does not run as root".into();
    builds.insert("user".to_string(), unsupported);
    builds.insert("twin-1".to_string(), build(&old, 1));
    builds.insert("twin-2".to_string(), build(&old, 1));
    builds.insert("far".to_string(), build(&old, 2));
    let nodes = plan(&PlanInput {
        binary: &new,
        builds: &builds,
        known: &BTreeSet::new(),
        // Server 3 has no agent next to it; server 2 does not answer.
        servers: &servers(&[(1, Some(&old)), (2, None), (3, Some(&old))]),
        leader: 1,
        max_parallel: 4,
    });
    let reason = |label: &str| {
        let node = nodes.iter().find(|n| n.label() == label).unwrap();
        assert_eq!(node.state, NodeState::Blocked, "{label}");
        assert_eq!(node.batch, 0);
        node.message.clone()
    };
    assert!(reason("ancient").contains("predates"));
    assert_eq!(reason("user"), "the agent does not run as root");
    assert!(reason("twin-1").contains("several hosts claim server 1: twin-1, twin-2"));
    assert!(reason("twin-2").contains("several hosts claim server 1"));
    assert!(reason("far").contains("did not answer"));
    assert!(reason("server 3").contains("--local-server-id"));
    let record = UpgradeRecord {
        nodes,
        ..record(vec![])
    };
    assert_eq!(record.blocked().len(), 6);
}

#[test]
fn a_host_already_on_the_target_is_never_blocked() {
    let new = bin(NEW);
    let mut done = build(&new, 0);
    done.upgrade.as_mut().unwrap().unsupported = "not root".into();
    let builds: HashMap<String, NodeBuild> = [("done".to_string(), done)].into();
    let nodes = plan(&PlanInput {
        binary: &new,
        builds: &builds,
        known: &BTreeSet::new(),
        servers: &BTreeMap::new(),
        leader: 0,
        max_parallel: 1,
    });
    assert_eq!(nodes[0].state, NodeState::Skipped);
}

fn node(name: &str, batch: u32, state: NodeState) -> NodeRecord {
    let mut n = NodeRecord::new(name, Role::Agent, state, "");
    n.batch = batch;
    n
}

fn server_node(name: &str, batch: u32, id: NodeId, state: NodeState) -> NodeRecord {
    let mut n = node(name, batch, state);
    n.role = Role::Server;
    n.server_id = id;
    n
}

fn record(nodes: Vec<NodeRecord>) -> UpgradeRecord {
    UpgradeRecord {
        id: "u1".into(),
        target: NEW.into(),
        store_path: NEW.into(),
        binary: bin(NEW),
        version: "0.2.0".into(),
        state: RunState::Running,
        message: String::new(),
        started_by: "token:t".into(),
        started_at: 1,
        finished_at: 0,
        max_parallel: 1,
        deadline_secs: 60,
        nodes,
    }
}

#[test]
fn batches_run_in_order_with_this_servers_host_last() {
    use NodeState::*;
    let mut r = record(vec![
        node("a", 1, Upgraded),
        node("b", 2, Pending),
        server_node("s1", 3, 1, Pending),
        server_node("s2", 4, 2, Pending),
        node("idle", 0, Skipped),
    ]);
    assert_eq!(next_batch(&r, 2), Some(2));
    r.nodes[1].state = Upgraded;
    assert_eq!(next_batch(&r, 2), Some(3));
    // Led by server 1 now (an unplanned change of leader): server 2's host
    // goes first and server 1's last.
    assert_eq!(next_batch(&r, 1), Some(4));
    r.nodes[3].state = Upgraded;
    assert_eq!(next_batch(&r, 1), Some(3));
    // A batch in flight is resumed before anything else.
    r.nodes[2].state = Upgrading;
    assert_eq!(next_batch(&r, 2), Some(3));
    r.nodes[2].state = Upgraded;
    assert_eq!(next_batch(&r, 2), None);
}

#[test]
fn a_failure_halts_once_its_batch_settles() {
    use NodeState::*;
    let mut r = record(vec![
        node("a", 1, Failed),
        node("b", 1, Upgrading),
        node("c", 2, Pending),
    ]);
    assert!(!halted(&r));
    r.nodes[1].state = Upgraded;
    assert!(halted(&r));
    r.nodes[0].message = "did not come back".into();
    let message = halt_message(&r);
    assert!(message.starts_with("halted; a failed: did not come back"));
    assert!(message.ends_with("1 host(s) stay upgraded"));
    r.nodes[0].state = RolledBack;
    assert!(halted(&r));
}

#[test]
fn rollback_waits_for_the_previous_build_then_gives_up() {
    let mut n = node("a", 1, NodeState::Failed);
    n.from_binary = bin(OLD);
    n.deadline_at = 1000;
    let give_up = 1000 + GUARD_GRACE_SECS + ROLLBACK_WAIT_SECS;
    assert_eq!(rollback_check(&n, None, 1001), Rollback::Wait);
    assert_eq!(
        rollback_check(&n, Some(&bin(NEW)), 1001),
        Rollback::Wait,
        "still on the new build"
    );
    assert_eq!(
        rollback_check(&n, Some(&bin(OLD)), 1001),
        Rollback::Restored
    );
    assert_eq!(rollback_check(&n, None, give_up), Rollback::Missing);
}

#[test]
fn leadership_goes_to_an_upgraded_follower_most_caught_up_first() {
    use NodeState::*;
    let r = record(vec![
        server_node("s1", 1, 1, Upgraded),
        server_node("s2", 2, 2, Upgraded),
        server_node("s3", 3, 3, Skipped),
        server_node("s4", 4, 4, Failed),
        server_node("s5", 5, 5, Pending),
    ]);
    let matched: BTreeMap<NodeId, u64> = [(1, 10), (2, 12), (3, 12), (4, 20)].into();
    let runs: BTreeMap<NodeId, bool> =
        [(1, true), (2, true), (3, true), (4, true), (5, false)].into();
    assert_eq!(handover_candidates(&r, 5, &matched, &runs), vec![2, 3, 1]);
    // A follower whose server does not run the target is not a candidate.
    let runs: BTreeMap<NodeId, bool> = [(1, true), (2, false), (3, true)].into();
    assert_eq!(handover_candidates(&r, 5, &matched, &runs), vec![3, 1]);
    // Never this server itself.
    assert_eq!(handover_candidates(&r, 3, &matched, &runs), vec![1]);
}

#[test]
fn requests_are_validated() {
    let ok = |target: &str, max_parallel, deadline_secs| {
        settings(&UpgradeRequest {
            target: target.into(),
            dry_run: false,
            max_parallel,
            deadline_secs,
        })
    };
    assert_eq!(
        ok(NEW, 0, 0).unwrap(),
        Settings {
            target: NEW.into(),
            max_parallel: 1,
            deadline_secs: DEFAULT_DEADLINE_SECS,
        }
    );
    // A path inside the closure names the closure.
    assert_eq!(
        ok(&bin(NEW), 3, 60).unwrap().target,
        NEW,
        "bin/ekafleet resolves to its store path"
    );
    assert_eq!(
        ok("github:ekala-project/ekafleet", 1, 60).unwrap().target,
        "github:ekala-project/ekafleet"
    );
    for (target, max_parallel, deadline) in [
        ("", 1, 60),
        ("--impure", 1, 60),
        ("a b", 1, 60),
        ("/nix/store/short", 1, 60),
        (NEW, MAX_PARALLEL + 1, 60),
        (NEW, 1, MIN_DEADLINE_SECS - 1),
        (NEW, 1, MAX_DEADLINE_SECS + 1),
    ] {
        let err = ok(target, max_parallel, deadline).unwrap_err();
        assert_eq!(err.code(), tonic::Code::InvalidArgument, "{target}");
    }
}

#[tokio::test]
async fn only_the_running_upgrade_is_modified() {
    let raft = FleetStateMachine::new();
    assert!(modify(&raft, "u1", |_| {}).await.unwrap().is_none());
    let mut r = record(vec![node("a", 1, NodeState::Pending)]);
    save(&raft, &r).await.unwrap();
    assert!(modify(&raft, "u2", |_| {}).await.unwrap().is_none());
    let changed = modify(&raft, "u1", |r| r.message = "hi".into())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(changed.message, "hi");
    assert_eq!(load(&raft).await.unwrap().message, "hi");
    r.state = RunState::Failed;
    save(&raft, &r).await.unwrap();
    assert!(modify(&raft, "u1", |_| {}).await.unwrap().is_none());
}

#[test]
fn out_links_of_one_upgrade_only_are_removed() {
    let dir = tempfile::tempdir().unwrap();
    let upgrades = dir.path().join("upgrades");
    std::fs::create_dir_all(&upgrades).unwrap();
    for name in ["u1", "u1-1", "u1-2", "u10", "u1-x", "u2"] {
        std::fs::write(upgrades.join(name), b"").unwrap();
    }
    tokio::runtime::Runtime::new()
        .unwrap()
        .block_on(remove_out_links(dir.path(), "u1"));
    let mut left: Vec<String> = std::fs::read_dir(&upgrades)
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    left.sort();
    assert_eq!(left, vec!["u1-x", "u10", "u2"]);
}

/// A simulated agent: answers upgrade commands as told and reports the
/// build it "runs".
struct FakeHost {
    state: FleetState,
    name: String,
}

impl FakeHost {
    async fn connect(
        state: &FleetState,
        name: &str,
        binary: &str,
    ) -> (Self, tokio::sync::mpsc::Receiver<ServerMessage>) {
        let (_, rx) = state
            .register_agent_connection(name, "10.0.0.1:1".into(), "default".into())
            .await;
        state.update_build(name, build(binary, 0)).await;
        (
            Self {
                state: state.clone(),
                name: name.to_string(),
            },
            rx,
        )
    }

    async fn runs(&self, binary: &str) {
        self.state.update_build(&self.name, build(binary, 0)).await;
    }

    async fn answer(&self, correlation_id: &str, result: Result<Option<CommandResult>, &str>) {
        let response = match result {
            Ok(result) => AgentCommandResponse {
                correlation_id: correlation_id.to_string(),
                success: true,
                error_message: String::new(),
                result,
            },
            Err(e) => AgentCommandResponse {
                correlation_id: correlation_id.to_string(),
                success: false,
                error_message: e.to_string(),
                result: None,
            },
        };
        self.state.complete_request(correlation_id, response).await;
    }
}

async fn next_message(rx: &mut tokio::sync::mpsc::Receiver<ServerMessage>) -> ServerPayload {
    tokio::time::timeout(Duration::from_secs(20), rx.recv())
        .await
        .expect("a message for the host")
        .expect("the host stays connected")
        .payload
        .expect("a payload")
}

fn driver(state: &FleetState, raft: &FleetStateMachine, dir: &Path) -> Driver {
    Driver {
        raft: raft.clone(),
        state: state.clone(),
        events: EventStore::new(),
        network: None,
        cache_key: "ekafleet-test-1:key".into(),
        data_dir: dir.to_path_buf(),
        id: 1,
        wake: Arc::new(Notify::new()),
    }
}

async fn wait_for(
    raft: &FleetStateMachine,
    done: impl Fn(&UpgradeRecord) -> bool,
) -> UpgradeRecord {
    for _ in 0..300 {
        if let Some(r) = load(raft).await
            && done(&r)
        {
            return r;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    panic!(
        "upgrade record never reached the expected state: {:?}",
        load(raft).await
    );
}

#[tokio::test]
async fn hosts_are_upgraded_confirmed_and_a_failure_halts_after_rollback() {
    let dir = tempfile::tempdir().unwrap();
    let state = FleetState::new();
    let raft = FleetStateMachine::new();
    let (good, mut good_rx) = FakeHost::connect(&state, "good", &bin(OLD)).await;
    let (bad, mut bad_rx) = FakeHost::connect(&state, "bad", &bin(OLD)).await;
    let (_later, mut later_rx) = FakeHost::connect(&state, "later", &bin(OLD)).await;
    let mut r = record(vec![
        node("good", 1, NodeState::Pending),
        node("bad", 2, NodeState::Pending),
        node("later", 3, NodeState::Pending),
    ]);
    r.deadline_secs = 3;
    save(&raft, &r).await.unwrap();
    let term = CancellationToken::new();
    let d = driver(&state, &raft, dir.path());
    let run = {
        let (d, term) = (d.clone(), term.clone());
        tokio::spawn(async move { d.run("u1", &term).await })
    };

    // The first host switches, comes back on the new build, is confirmed.
    let ServerPayload::Upgrade(cmd) = next_message(&mut good_rx).await else {
        panic!("expected an upgrade command");
    };
    assert_eq!(cmd.upgrade_id, "u1");
    assert_eq!(cmd.store_path, NEW);
    assert_eq!(cmd.binary, bin(NEW));
    assert_eq!(cmd.cache_public_key, "ekafleet-test-1:key");
    assert_eq!(cmd.rollback_after_secs, 3 + GUARD_GRACE_SECS);
    let upgrading = load(&raft).await.unwrap();
    assert_eq!(upgrading.nodes[0].state, NodeState::Upgrading);
    assert!(upgrading.nodes[0].rollback_due);
    good.answer(
        &cmd.correlation_id,
        Ok(Some(CommandResult::UpgradeResult(
            crate::proto::UpgradeResult {
                previous_generation: 4,
                units: vec!["ekafleet-agent.service".into()],
            },
        ))),
    )
    .await;
    good.runs(&bin(NEW)).await;
    let ServerPayload::UpgradeConfirm(confirm) = next_message(&mut good_rx).await else {
        panic!("expected a confirmation");
    };
    assert_eq!(confirm.upgrade_id, "u1");
    assert_eq!(confirm.binary, bin(NEW));
    good.answer(&confirm.correlation_id, Ok(None)).await;

    // The second answers but never comes back on the new build; its timer
    // puts the old one back.
    let ServerPayload::Upgrade(cmd) = next_message(&mut bad_rx).await else {
        panic!("expected an upgrade command");
    };
    let first = load(&raft).await.unwrap();
    assert_eq!(first.nodes[0].state, NodeState::Upgraded);
    assert_eq!(first.nodes[0].previous_generation, 4);
    assert!(!first.nodes[0].rollback_due);
    bad.answer(
        &cmd.correlation_id,
        Ok(Some(CommandResult::UpgradeResult(
            crate::proto::UpgradeResult {
                previous_generation: 0,
                units: vec!["ekafleet-agent.service".into()],
            },
        ))),
    )
    .await;
    // Restarting: no build reported.
    bad.runs("").await;
    let failed = wait_for(&raft, |r| r.nodes[1].state == NodeState::Failed).await;
    assert!(
        failed.nodes[1].message.contains("did not come back"),
        "{failed:?}"
    );
    assert_eq!(failed.state, RunState::Running, "waits for the rollback");
    bad.runs(&bin(OLD)).await;

    let done = wait_for(&raft, |r| r.state != RunState::Running).await;
    run.await.unwrap();
    assert_eq!(done.state, RunState::Failed);
    assert_eq!(done.nodes[0].state, NodeState::Upgraded);
    assert_eq!(done.nodes[1].state, NodeState::RolledBack);
    assert_eq!(done.nodes[2].state, NodeState::Pending, "halted before it");
    assert!(
        done.message.starts_with("halted; bad rolled-back"),
        "{}",
        done.message
    );
    assert!(done.finished_at > 0);
    assert!(later_rx.try_recv().is_err(), "the halted batch got nothing");
}

#[tokio::test]
async fn a_refusal_fails_the_host_without_waiting_for_a_rollback() {
    let dir = tempfile::tempdir().unwrap();
    let state = FleetState::new();
    let raft = FleetStateMachine::new();
    let (host, mut rx) = FakeHost::connect(&state, "web", &bin(OLD)).await;
    save(&raft, &record(vec![node("web", 1, NodeState::Pending)]))
        .await
        .unwrap();
    let d = driver(&state, &raft, dir.path());
    let run = tokio::spawn(async move { d.run("u1", &CancellationToken::new()).await });
    let ServerPayload::Upgrade(cmd) = next_message(&mut rx).await else {
        panic!("expected an upgrade command");
    };
    host.answer(&cmd.correlation_id, Err("nar hash mismatch"))
        .await;
    let done = wait_for(&raft, |r| r.state != RunState::Running).await;
    run.await.unwrap();
    assert_eq!(done.state, RunState::Failed);
    assert_eq!(done.nodes[0].state, NodeState::Failed);
    assert_eq!(done.nodes[0].message, "refused: nar hash mismatch");
    assert!(!done.nodes[0].rollback_due);
}

#[tokio::test]
async fn a_resumed_upgrade_confirms_a_host_that_came_back() {
    // The leader restarted while the host switched: the host is
    // `upgrading` with no answer recorded.
    let dir = tempfile::tempdir().unwrap();
    let state = FleetState::new();
    let raft = FleetStateMachine::new();
    let (host, mut rx) = FakeHost::connect(&state, "web", &bin(NEW)).await;
    let mut n = node("web", 1, NodeState::Upgrading);
    n.from_binary = bin(OLD);
    n.rollback_due = true;
    n.deadline_at = unix_now() + 60;
    save(&raft, &record(vec![n])).await.unwrap();
    let d = driver(&state, &raft, dir.path());
    let run = tokio::spawn(async move { d.run("u1", &CancellationToken::new()).await });
    let ServerPayload::UpgradeConfirm(confirm) = next_message(&mut rx).await else {
        panic!("expected a confirmation, not a second upgrade");
    };
    host.answer(&confirm.correlation_id, Ok(None)).await;
    let done = wait_for(&raft, |r| r.state != RunState::Running).await;
    run.await.unwrap();
    assert_eq!(done.state, RunState::Succeeded);
    assert_eq!(done.nodes[0].state, NodeState::Upgraded);
}

#[tokio::test]
async fn leadership_moves_to_the_chosen_follower() {
    use crate::raft::consensus::testing::{Router, node as raft_node};
    let router = Router::default();
    let dirs: Vec<_> = (0..3).map(|_| tempfile::tempdir().unwrap()).collect();
    let mut rafts = BTreeMap::new();
    for (i, dir) in dirs.iter().enumerate() {
        let id = i as NodeId + 1;
        let (raft, _) = raft_node(&router, id, dir.path()).await;
        rafts.insert(id, raft);
    }
    let members: BTreeMap<NodeId, openraft::BasicNode> = rafts
        .keys()
        .map(|id| (*id, openraft::BasicNode::new(format!("s{id}"))))
        .collect();
    rafts[&1].initialize(members).await.unwrap();
    rafts[&1]
        .wait(Some(Duration::from_secs(10)))
        .metrics(|m| m.current_leader == Some(1), "leader")
        .await
        .unwrap();

    // Not the leader: refused before anything happens.
    let err = transfer(
        &rafts[&2],
        2,
        3,
        |_, _| async { Ok(()) },
        Duration::from_secs(1),
    )
    .await
    .unwrap_err();
    assert!(err.contains("no longer leads"));

    // The follower is asked (as `RaftInternal.Elect` would) on behalf of
    // the current leader and term.
    let target = rafts[&3].clone();
    let term = rafts[&1].metrics().borrow().current_term;
    transfer(
        &rafts[&1],
        1,
        3,
        move |leader, asked_term| async move {
            assert_eq!((leader, asked_term), (1, term));
            target.trigger().elect().await?;
            Ok(())
        },
        Duration::from_secs(10),
    )
    .await
    .unwrap();
    rafts[&1]
        .wait(Some(Duration::from_secs(10)))
        .metrics(|m| m.current_leader == Some(3), "server 3 leads")
        .await
        .unwrap();

    // A follower that never stands leaves the leader in place, with its
    // election timer back on.
    let err = transfer(
        &rafts[&3],
        3,
        2,
        |_, _| async { Err(anyhow::anyhow!("unreachable")) },
        Duration::from_secs(5),
    )
    .await
    .unwrap_err();
    assert!(err.contains("did not stand"), "{err}");
    assert_eq!(rafts[&3].metrics().borrow().current_leader, Some(3));
    for raft in rafts.values() {
        raft.shutdown().await.unwrap();
    }
}
