//! `ekafleet upgrade`: rolling upgrades of ekafleet itself.
//!
//! The leader realises the target closure (a store path or a flake
//! reference) and serves it from its signed binary cache. Each host's agent
//! fetches it, checks the cache signature, points the ekafleet profile at
//! it and restarts its units (see [`crate::agent::upgrade`]). Before
//! switching, the host arms a transient systemd timer that puts the profile
//! back and restarts the units again unless the leader confirms, within the
//! deadline, that the host reconnected running the new build.
//!
//! Hosts go in this order: agent-only hosts in batches of `max_parallel`,
//! then the hosts of follower servers one at a time, then the leader's host
//! once leadership has moved to an upgraded follower. openraft has no
//! leadership transfer, so the leader turns off its own election timer and
//! asks the chosen follower (`RaftInternal.Elect`, which only the current
//! leader may ask for its current term) to stand for election in the next
//! term. The leader, an up-to-date voter, grants that vote and steps down;
//! the follower wins with it and the leader is never left without a quorum.
//! If the move does not happen the upgrade stops before the leader's host
//! restarts.
//!
//! A host that does not come back on the new build within the deadline is
//! rolled back by its timer, and the upgrade halts after that batch. Hosts
//! already upgraded stay upgraded.
//!
//! Every step is recorded in Raft (`upgrade/current`) before it is taken,
//! so a new leader, including a single server restarted on the new build,
//! resumes the upgrade, and any leader reports it.

// tonic's `Status` is the error these handlers return.
#![allow(clippy::result_large_err)]

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::future::Future;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use tokio::sync::Notify;
use tokio_util::sync::CancellationToken;
use tonic::{Request, Status};

use super::api::{FleetControlService, unix_now};
use super::audit::{AuditAction, AuditOutcome};
use super::events::{EventCategory, EventLevel, EventStore};
use super::rbac::{Permission, require_fleet_permission};
use super::state::{FleetState, NodeBuild};
use crate::proto::agent_command_response::Result as CommandResult;
use crate::proto::server_message::Payload as ServerPayload;
use crate::proto::{
    AgentCommandResponse, GetUpgradeRequest, ServerMessage, UpgradeCommand, UpgradeConfirm,
    UpgradeNode, UpgradeRequest, UpgradeStatus,
};
use crate::raft::RaftError;
use crate::raft::consensus::{NodeId, Raft};
use crate::raft::state::{Command, FleetStateMachine};
use crate::upgrade::{running_binary, same_build, store_path_of};

/// Raft KV key of the current (or last) upgrade.
const KEY: &str = "upgrade/current";

/// Serializes read-modify-write cycles of the record.
static RECORD: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

/// How long a host has, by default, to come back on the new build.
pub const DEFAULT_DEADLINE_SECS: u64 = 180;
const MIN_DEADLINE_SECS: u64 = 10;
const MAX_DEADLINE_SECS: u64 = 3600;
/// Most hosts upgraded at once.
pub const MAX_PARALLEL: u32 = 64;
/// How long a host may take to fetch and install the closure.
const ACK_TIMEOUT: Duration = Duration::from_secs(15 * 60);
/// How much later than the leader's deadline a host's timer rolls it back,
/// leaving time to confirm a host that came back at the last moment.
const GUARD_GRACE_SECS: u64 = 30;
/// How long after its timer fired a failed host has to report its previous
/// build again.
const ROLLBACK_WAIT_SECS: u64 = 90;
const CONFIRM_TIMEOUT: Duration = Duration::from_secs(10);
const VERSION_TIMEOUT: Duration = Duration::from_secs(30);
const TICK: Duration = Duration::from_secs(2);
const IDLE_TICK: Duration = Duration::from_secs(5);
/// How long the leader waits for a follower to take over, per attempt.
const HANDOVER_WAIT: Duration = Duration::from_secs(10);
const HANDOVER_ATTEMPTS: usize = 3;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum RunState {
    /// A dry run's plan; never recorded.
    Planned,
    Running,
    Succeeded,
    Failed,
}

impl RunState {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Planned => "planned",
            Self::Running => "running",
            Self::Succeeded => "succeeded",
            Self::Failed => "failed",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Role {
    /// A host without a Raft voter.
    Agent,
    /// The host of a Raft voter.
    Server,
}

impl Role {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Agent => "agent",
            Self::Server => "server",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum NodeState {
    Pending,
    /// Told to switch; not confirmed yet.
    Upgrading,
    Upgraded,
    /// Nothing to do (already on the target, or not connected).
    Skipped,
    /// Cannot be upgraded; the upgrade does not start.
    Blocked,
    Failed,
    /// Failed, and back on its previous build.
    RolledBack,
}

impl NodeState {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Upgrading => "upgrading",
            Self::Upgraded => "upgraded",
            Self::Skipped => "skipped",
            Self::Blocked => "blocked",
            Self::Failed => "failed",
            Self::RolledBack => "rolled-back",
        }
    }
}

/// One host of an upgrade.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NodeRecord {
    /// The host's node name; empty for a server no connected agent claims.
    pub node: String,
    pub role: Role,
    /// The Raft id of the server on this host, for [`Role::Server`].
    #[serde(default)]
    pub server_id: NodeId,
    /// 1-based position in the upgrade order; 0 for hosts not upgraded.
    #[serde(default)]
    pub batch: u32,
    pub state: NodeState,
    #[serde(default)]
    pub message: String,
    /// The build the host ran before.
    #[serde(default)]
    pub from_binary: String,
    /// Its profile generation before the switch (0: no profile).
    #[serde(default)]
    pub previous_generation: u64,
    /// The units it restarts.
    #[serde(default)]
    pub units: Vec<String>,
    #[serde(default)]
    pub sent_at: u64,
    #[serde(default)]
    pub acked_at: u64,
    /// When the leader stops waiting for the host to come back.
    #[serde(default)]
    pub deadline_at: u64,
    /// The host may have switched, so its timer rolls it back unless
    /// confirmed.
    #[serde(default)]
    pub rollback_due: bool,
}

impl NodeRecord {
    fn new(node: &str, role: Role, state: NodeState, message: impl Into<String>) -> Self {
        Self {
            node: node.to_string(),
            role,
            server_id: 0,
            batch: 0,
            state,
            message: message.into(),
            from_binary: String::new(),
            previous_generation: 0,
            units: Vec::new(),
            sent_at: 0,
            acked_at: 0,
            deadline_at: 0,
            rollback_due: false,
        }
    }

    /// What the record calls this host in messages.
    fn label(&self) -> String {
        if self.node.is_empty() {
            format!("server {}", self.server_id)
        } else {
            self.node.clone()
        }
    }

    fn hosts_server(&self, id: NodeId) -> bool {
        self.role == Role::Server && self.server_id == id
    }
}

/// A rolling upgrade, as recorded in Raft.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpgradeRecord {
    pub id: String,
    /// What the operator asked for.
    pub target: String,
    /// The realised closure, and the canonical path of its binary.
    pub store_path: String,
    pub binary: String,
    pub version: String,
    pub state: RunState,
    #[serde(default)]
    pub message: String,
    #[serde(default)]
    pub started_by: String,
    #[serde(default)]
    pub started_at: u64,
    #[serde(default)]
    pub finished_at: u64,
    pub max_parallel: u32,
    pub deadline_secs: u64,
    pub nodes: Vec<NodeRecord>,
}

impl UpgradeRecord {
    pub fn to_proto(&self) -> UpgradeStatus {
        UpgradeStatus {
            id: self.id.clone(),
            target: self.target.clone(),
            store_path: self.store_path.clone(),
            binary: self.binary.clone(),
            version: self.version.clone(),
            state: self.state.as_str().to_string(),
            message: self.message.clone(),
            started_by: self.started_by.clone(),
            started_at: self.started_at,
            finished_at: self.finished_at,
            max_parallel: self.max_parallel,
            deadline_secs: self.deadline_secs,
            nodes: self
                .nodes
                .iter()
                .map(|n| UpgradeNode {
                    node_id: n.node.clone(),
                    role: n.role.as_str().to_string(),
                    server_id: n.server_id,
                    batch: n.batch,
                    state: n.state.as_str().to_string(),
                    message: n.message.clone(),
                    from_binary: n.from_binary.clone(),
                })
                .collect(),
        }
    }

    fn node_mut(&mut self, node: &str) -> Option<&mut NodeRecord> {
        self.nodes.iter_mut().find(|n| n.node == node)
    }

    /// Hosts that keep the upgrade from starting, as `host: reason`.
    pub fn blocked(&self) -> Vec<String> {
        self.nodes
            .iter()
            .filter(|n| n.state == NodeState::Blocked)
            .map(|n| format!("{}: {}", n.label(), n.message))
            .collect()
    }
}

/// The current (or last) upgrade.
pub async fn load(raft: &FleetStateMachine) -> Option<UpgradeRecord> {
    let raw = raft.kv_get(KEY).await?;
    match serde_json::from_slice(&raw) {
        Ok(record) => Some(record),
        Err(e) => {
            tracing::warn!(error = %e, "Unreadable upgrade record");
            None
        }
    }
}

async fn save(raft: &FleetStateMachine, record: &UpgradeRecord) -> Result<(), RaftError> {
    raft.apply_next(Command::KvPut {
        key: KEY.to_string(),
        value: serde_json::to_vec(record).unwrap_or_default(),
    })
    .await
    .map(|_| ())
}

/// Apply `change` to the running upgrade `id`. Returns the record as it is
/// afterwards, or `None` when `id` is no longer the running upgrade.
async fn modify<F>(
    raft: &FleetStateMachine,
    id: &str,
    change: F,
) -> Result<Option<UpgradeRecord>, RaftError>
where
    F: FnOnce(&mut UpgradeRecord),
{
    let _guard = RECORD.lock().await;
    let Some(mut record) = load(raft).await else {
        return Ok(None);
    };
    if record.id != id || record.state != RunState::Running {
        return Ok(None);
    }
    let before = record.clone();
    change(&mut record);
    if record != before {
        save(raft, &record).await?;
    }
    Ok(Some(record))
}

// ---------------------------------------------------------------------------
// Planning
// ---------------------------------------------------------------------------

/// What the planner knows of a Raft voter.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ServerView {
    /// The binary it runs; `None` when it did not answer.
    pub binary: Option<String>,
}

pub struct PlanInput<'a> {
    /// The target's binary.
    pub binary: &'a str,
    /// What each connected host reported.
    pub builds: &'a HashMap<String, NodeBuild>,
    /// Every host the leader knows of, connected or not.
    pub known: &'a BTreeSet<String>,
    /// The Raft voters.
    pub servers: &'a BTreeMap<NodeId, ServerView>,
    /// The leader's id.
    pub leader: NodeId,
    pub max_parallel: u32,
}

/// Order the hosts of an upgrade: agent-only hosts in batches of
/// `max_parallel` (by name), then follower servers' hosts one at a time (by
/// id), then the leader's host. Hosts on the target already, or not
/// connected, are skipped; hosts that cannot be upgraded are blocked.
pub fn plan(input: &PlanInput<'_>) -> Vec<NodeRecord> {
    let mut names: Vec<&String> = input.builds.keys().collect();
    names.sort();
    let voter = |build: &NodeBuild| {
        build
            .upgrade
            .as_ref()
            .map(|c| c.local_server_id)
            .filter(|id| *id != 0 && input.servers.contains_key(id))
    };
    let mut claims: BTreeMap<NodeId, Vec<&str>> = BTreeMap::new();
    for name in &names {
        if let Some(id) = voter(&input.builds[*name]) {
            claims.entry(id).or_default().push(name.as_str());
        }
    }

    let mut agents = Vec::new();
    let mut servers = Vec::new();
    let mut idle = Vec::new();
    for name in names {
        let build = &input.builds[name];
        let mut record = NodeRecord::new(name, Role::Agent, NodeState::Pending, "");
        record.from_binary = build.binary.clone();
        let server = voter(build);
        if let Some(id) = server {
            record.role = Role::Server;
            record.server_id = id;
        }
        let server_binary = server.and_then(|id| input.servers[&id].binary.as_deref());
        let on_target = same_build(&build.binary, input.binary)
            && server.is_none_or(|_| server_binary.is_some_and(|b| same_build(b, input.binary)));
        let blocked = if on_target {
            None
        } else if build.binary.is_empty() || build.upgrade.is_none() {
            Some("its agent predates `ekafleet upgrade`; upgrade this host by hand".to_string())
        } else if let Some(reason) = build
            .upgrade
            .as_ref()
            .map(|c| c.unsupported.clone())
            .filter(|r| !r.is_empty())
        {
            Some(reason)
        } else if let Some(id) = server
            && claims[&id].len() > 1
        {
            Some(format!(
                "several hosts claim server {id}: {}",
                claims[&id].join(", ")
            ))
        } else if let Some(id) = server
            && server_binary.is_none()
        {
            Some(format!("server {id} on this host did not answer"))
        } else {
            None
        };
        if on_target {
            record.state = NodeState::Skipped;
            record.message = "already runs the target".to_string();
            idle.push(record);
        } else if let Some(reason) = blocked {
            record.state = NodeState::Blocked;
            record.message = reason;
            idle.push(record);
        } else if record.role == Role::Server {
            servers.push(record);
        } else {
            agents.push(record);
        }
    }
    for node in input.known {
        if !input.builds.contains_key(node) {
            idle.push(NodeRecord::new(
                node,
                Role::Agent,
                NodeState::Skipped,
                "not connected",
            ));
        }
    }
    for id in input.servers.keys() {
        if !claims.contains_key(id) {
            let mut record = NodeRecord::new(
                "",
                Role::Server,
                NodeState::Blocked,
                "no connected agent runs on this server's host (an agent next to a \
                 server needs --local-server-id)",
            );
            record.server_id = *id;
            idle.push(record);
        }
    }

    // Followers by id, the leader last.
    servers.sort_by_key(|n| (n.server_id == input.leader, n.server_id));
    let mut batch = 0;
    let mut ordered = Vec::new();
    for chunk in agents.chunks(input.max_parallel.max(1) as usize) {
        batch += 1;
        for mut node in chunk.iter().cloned() {
            node.batch = batch;
            ordered.push(node);
        }
    }
    for mut node in servers {
        batch += 1;
        node.batch = batch;
        ordered.push(node);
    }
    ordered.extend(idle);
    ordered
}

/// The batch to work on next: one in flight (a resumed upgrade), else the
/// first pending one, keeping the batch of `own` (this server's host) for
/// last.
pub fn next_batch(record: &UpgradeRecord, own: NodeId) -> Option<u32> {
    if let Some(node) = record
        .nodes
        .iter()
        .find(|n| n.state == NodeState::Upgrading)
    {
        return Some(node.batch);
    }
    let pending: BTreeSet<u32> = record
        .nodes
        .iter()
        .filter(|n| n.state == NodeState::Pending)
        .map(|n| n.batch)
        .collect();
    let is_own = |batch: u32| {
        record
            .nodes
            .iter()
            .any(|n| n.batch == batch && n.state == NodeState::Pending && n.hosts_server(own))
    };
    pending
        .iter()
        .copied()
        .find(|b| !is_own(*b))
        .or_else(|| pending.first().copied())
}

/// Whether the upgrade must stop: a host failed and none is in flight.
fn halted(record: &UpgradeRecord) -> bool {
    let failed = record
        .nodes
        .iter()
        .any(|n| matches!(n.state, NodeState::Failed | NodeState::RolledBack));
    let in_flight = record.nodes.iter().any(|n| n.state == NodeState::Upgrading);
    failed && !in_flight
}

/// The message an upgrade that halted finishes with.
fn halt_message(record: &UpgradeRecord) -> String {
    let failures: Vec<String> = record
        .nodes
        .iter()
        .filter(|n| matches!(n.state, NodeState::Failed | NodeState::RolledBack))
        .map(|n| format!("{} {}: {}", n.label(), n.state.as_str(), n.message))
        .collect();
    let upgraded = record
        .nodes
        .iter()
        .filter(|n| n.state == NodeState::Upgraded)
        .count();
    format!(
        "halted; {}; {upgraded} host(s) stay upgraded",
        failures.join("; ")
    )
}

/// What to do about a failed host whose timer may roll it back, given the
/// build it reports now (`None`: not connected).
#[derive(Debug, PartialEq, Eq)]
pub enum Rollback {
    /// It runs its previous build again.
    Restored,
    /// Keep waiting.
    Wait,
    /// It did not come back on its previous build in time.
    Missing,
}

pub fn rollback_check(node: &NodeRecord, reported: Option<&str>, now: u64) -> Rollback {
    if reported.is_some_and(|b| same_build(b, &node.from_binary)) {
        Rollback::Restored
    } else if now >= node.deadline_at + GUARD_GRACE_SECS + ROLLBACK_WAIT_SECS {
        Rollback::Missing
    } else {
        Rollback::Wait
    }
}

/// The follower to hand leadership to: a voter (other than `own`) whose
/// host is upgraded and whose server runs the target, most caught up
/// first.
pub fn handover_candidates(
    record: &UpgradeRecord,
    own: NodeId,
    matched: &BTreeMap<NodeId, u64>,
    runs_target: &BTreeMap<NodeId, bool>,
) -> Vec<NodeId> {
    let mut candidates: Vec<NodeId> = record
        .nodes
        .iter()
        .filter(|n| {
            n.role == Role::Server
                && n.server_id != own
                && matches!(n.state, NodeState::Upgraded | NodeState::Skipped)
                && runs_target.get(&n.server_id) == Some(&true)
        })
        .map(|n| n.server_id)
        .collect();
    candidates.sort_by_key(|id| (std::cmp::Reverse(matched.get(id).copied()), *id));
    candidates
}

/// Move leadership from this server (`own`) to `target`, by asking
/// `target` (through `elect(leader, term)`) to stand for election in the
/// next term while this server's own election timer is off. Waits up to
/// `wait` for another server to lead.
pub async fn transfer<F, Fut>(
    raft: &Raft,
    own: NodeId,
    target: NodeId,
    elect: F,
    wait: Duration,
) -> Result<(), String>
where
    F: FnOnce(NodeId, u64) -> Fut,
    Fut: Future<Output = anyhow::Result<()>>,
{
    let (leader, term, last) = {
        let m = raft.metrics().borrow().clone();
        (
            m.current_leader,
            m.current_term,
            m.last_log_index.unwrap_or_default(),
        )
    };
    if leader != Some(own) {
        return Err("this server no longer leads".to_string());
    }
    // A candidate behind the leader's log cannot win its vote.
    let caught_up = raft
        .wait(Some(wait))
        .metrics(
            |m| {
                m.replication
                    .as_ref()
                    .and_then(|r| r.get(&target).cloned().flatten())
                    .is_some_and(|log| log.index >= last)
            },
            "follower caught up",
        )
        .await;
    if caught_up.is_err() {
        return Err(format!("server {target} did not catch up with the log"));
    }
    raft.runtime_config().elect(false);
    let moved = async {
        elect(own, term)
            .await
            .map_err(|e| format!("server {target} did not stand for election: {e}"))?;
        raft.wait(Some(wait))
            .metrics(
                |m| m.current_leader.is_some_and(|l| l != own),
                "leadership moved",
            )
            .await
            .map_err(|_| format!("server {target} did not take over within {wait:?}"))?;
        Ok(())
    }
    .await;
    raft.runtime_config().elect(true);
    moved
}

// ---------------------------------------------------------------------------
// The RPCs
// ---------------------------------------------------------------------------

/// A validated `UpgradeRequest`.
#[derive(Debug, PartialEq, Eq)]
struct Settings {
    target: String,
    max_parallel: u32,
    deadline_secs: u64,
}

fn settings(req: &UpgradeRequest) -> Result<Settings, Status> {
    let target = req.target.trim();
    if target.is_empty() {
        return Err(Status::invalid_argument(
            "an upgrade needs a target: a store path or a flake reference",
        ));
    }
    if target.starts_with('-') || target.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err(Status::invalid_argument(format!(
            "invalid upgrade target {target:?}"
        )));
    }
    let target = match target.starts_with("/nix/store/") {
        true => store_path_of(target)
            .ok_or_else(|| Status::invalid_argument(format!("{target} is not a store path")))?
            .to_string(),
        false => target.to_string(),
    };
    let max_parallel = match req.max_parallel {
        0 => 1,
        n if n > MAX_PARALLEL => {
            return Err(Status::invalid_argument(format!(
                "--max-parallel is at most {MAX_PARALLEL}"
            )));
        }
        n => n,
    };
    let deadline_secs = match req.deadline_secs {
        0 => DEFAULT_DEADLINE_SECS,
        d if !(MIN_DEADLINE_SECS..=MAX_DEADLINE_SECS).contains(&d) => {
            return Err(Status::invalid_argument(format!(
                "--deadline must be between {MIN_DEADLINE_SECS} and {MAX_DEADLINE_SECS} seconds"
            )));
        }
        d => d,
    };
    Ok(Settings {
        target,
        max_parallel,
        deadline_secs,
    })
}

/// A realised upgrade target.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Realised {
    pub store_path: String,
    pub binary: String,
    pub version: String,
}

/// Realise `target` (rooted at `out_link`, if given) and find its ekafleet
/// binary and version.
pub async fn realise_target(target: &str, out_link: Option<&Path>) -> Result<Realised, Status> {
    let outputs = super::nix::realise(target, out_link)
        .await
        .map_err(|e| Status::failed_precondition(format!("cannot realise {target}: {e}")))?;
    for output in &outputs {
        if store_path_of(output) != Some(output.as_str()) {
            continue;
        }
        let candidate = Path::new(output).join("bin/ekafleet");
        if !crate::upgrade::is_executable(&candidate) {
            continue;
        }
        let binary = tokio::fs::canonicalize(&candidate)
            .await
            .map_err(|e| Status::internal(format!("{}: {e}", candidate.display())))?
            .display()
            .to_string();
        if store_path_of(&binary).is_none() {
            return Err(Status::failed_precondition(format!(
                "{} leads outside the Nix store ({binary})",
                candidate.display()
            )));
        }
        let version = binary_version(&binary).await?;
        return Ok(Realised {
            store_path: output.clone(),
            binary,
            version,
        });
    }
    Err(Status::failed_precondition(format!(
        "{target} has no executable bin/ekafleet (outputs: {})",
        outputs.join(", ")
    )))
}

/// What `binary --version` prints, which must name ekafleet.
async fn binary_version(binary: &str) -> Result<String, Status> {
    let output = tokio::process::Command::new(binary)
        .arg("--version")
        .stdin(std::process::Stdio::null())
        .kill_on_drop(true)
        .output();
    let output = tokio::time::timeout(VERSION_TIMEOUT, output)
        .await
        .map_err(|_| Status::failed_precondition(format!("{binary} --version did not finish")))?
        .map_err(|e| Status::failed_precondition(format!("cannot run {binary}: {e}")))?;
    let printed = String::from_utf8_lossy(&output.stdout).trim().to_string();
    match printed.strip_prefix("ekafleet ") {
        Some(version) if output.status.success() && !version.is_empty() => Ok(version.to_string()),
        _ => Err(Status::failed_precondition(format!(
            "{binary} does not look like ekafleet (--version printed {printed:?})"
        ))),
    }
}

fn new_id() -> String {
    let random = uuid::Uuid::new_v4().simple().to_string();
    format!("{}-{}", unix_now(), &random[..8])
}

/// Out-links rooting upgrade `id`'s closure on the leader.
fn out_link(data_dir: &Path, id: &str) -> PathBuf {
    data_dir.join("upgrades").join(id)
}

/// Drop upgrade `id`'s out-links (`<id>`, `<id>-1`, ...).
async fn remove_out_links(data_dir: &Path, id: &str) {
    let dir = data_dir.join("upgrades");
    let Ok(mut entries) = tokio::fs::read_dir(&dir).await else {
        return;
    };
    while let Ok(Some(entry)) = entries.next_entry().await {
        let name = entry.file_name().to_string_lossy().into_owned();
        let ours = name == id
            || name
                .strip_prefix(id)
                .and_then(|rest| rest.strip_prefix('-'))
                .is_some_and(|n| n.bytes().all(|b| b.is_ascii_digit()));
        if ours && let Err(e) = tokio::fs::remove_file(entry.path()).await {
            tracing::warn!(path = %entry.path().display(), error = %e, "Cannot drop an upgrade root");
        }
    }
}

impl FleetControlService {
    pub(super) async fn handle_upgrade(
        &self,
        request: Request<UpgradeRequest>,
    ) -> Result<UpgradeStatus, Status> {
        require_fleet_permission(&request, Permission::ManageCluster)?;
        let req = request.get_ref().clone();
        let settings = settings(&req)?;
        if !req.dry_run
            && let Some(current) = load(&self.raft_state).await
            && current.state == RunState::Running
        {
            return Err(Status::failed_precondition(format!(
                "upgrade {} is still running; see `ekafleet upgrade status`",
                current.id
            )));
        }
        let cache = self.binary_cache.as_ref().ok_or_else(|| {
            Status::failed_precondition("this server has no binary cache to serve the upgrade from")
        })?;
        let id = new_id();
        let link = (!req.dry_run).then(|| out_link(&self.data_dir, &id));
        let started = async {
            let realised = realise_target(&settings.target, link.as_deref()).await?;
            let hash = super::cache::hash_part(&realised.store_path).unwrap_or_default();
            match cache
                .authorize(std::slice::from_ref(&realised.store_path), hash)
                .await
            {
                Ok(Some(_)) => {}
                Ok(None) => {
                    return Err(Status::internal(format!(
                        "the binary cache cannot serve {}",
                        realised.store_path
                    )));
                }
                Err(e) => return Err(Status::internal(format!("binary cache: {e}"))),
            }
            let nodes = self
                .plan_upgrade(&realised.binary, settings.max_parallel)
                .await?;
            Ok::<_, Status>(UpgradeRecord {
                id: id.clone(),
                target: settings.target.clone(),
                store_path: realised.store_path,
                binary: realised.binary,
                version: realised.version,
                state: RunState::Planned,
                message: String::new(),
                started_by: Self::actor(&request),
                started_at: 0,
                finished_at: 0,
                max_parallel: settings.max_parallel,
                deadline_secs: settings.deadline_secs,
                nodes,
            })
        }
        .await;
        let mut record = match started {
            Ok(record) => record,
            Err(e) => {
                remove_out_links(&self.data_dir, &id).await;
                if !req.dry_run {
                    self.audit(
                        &request,
                        AuditAction::Upgrade,
                        &settings.target,
                        e.message(),
                        AuditOutcome::Failed,
                    )
                    .await;
                }
                return Err(e);
            }
        };
        if req.dry_run {
            let blocked = record.blocked();
            // Nothing was recorded under it.
            record.id.clear();
            record.message = if blocked.is_empty() {
                format!("would upgrade to ekafleet {}", record.version)
            } else {
                format!("cannot start: {}", blocked.join("; "))
            };
            return Ok(record.to_proto());
        }

        let blocked = record.blocked();
        let pending = record.nodes.iter().any(|n| n.state == NodeState::Pending);
        let now = unix_now();
        record.started_at = now;
        let refused = if !blocked.is_empty() {
            Some(Status::failed_precondition(format!(
                "cannot upgrade: {}",
                blocked.join("; ")
            )))
        } else {
            if pending {
                record.state = RunState::Running;
                record.message = format!("upgrading to ekafleet {}", record.version);
            } else {
                record.state = RunState::Succeeded;
                record.message = format!("every host already runs ekafleet {}", record.version);
                record.finished_at = now;
            }
            let _guard = RECORD.lock().await;
            match load(&self.raft_state).await {
                Some(current) if current.state == RunState::Running => {
                    Some(Status::failed_precondition(format!(
                        "upgrade {} is still running; see `ekafleet upgrade status`",
                        current.id
                    )))
                }
                _ => save(&self.raft_state, &record)
                    .await
                    .err()
                    .map(super::membership::write_failed),
            }
        };
        if let Some(e) = refused {
            remove_out_links(&self.data_dir, &id).await;
            self.audit(
                &request,
                AuditAction::Upgrade,
                &record.store_path,
                e.message(),
                AuditOutcome::Failed,
            )
            .await;
            return Err(e);
        }
        if !pending {
            remove_out_links(&self.data_dir, &id).await;
        }
        let detail = format!(
            "upgrade {} to {} ({}), {} host(s)",
            record.id,
            record.binary,
            record.version,
            record
                .nodes
                .iter()
                .filter(|n| n.state == NodeState::Pending)
                .count()
        );
        self.audit(
            &request,
            AuditAction::Upgrade,
            &record.store_path,
            &detail,
            AuditOutcome::Success,
        )
        .await;
        tracing::info!(
            upgrade = %record.id,
            binary = %record.binary,
            version = %record.version,
            "Rolling upgrade started"
        );
        self.event_store
            .emit_kind(
                "upgrade.started",
                EventLevel::Info,
                EventCategory::Deployment,
                None,
                None,
                &format!("Upgrading ekafleet to {}: {detail}", record.version),
            )
            .await;
        self.upgrade_wake.notify_one();
        Ok(record.to_proto())
    }

    pub(super) async fn handle_get_upgrade(
        &self,
        request: Request<GetUpgradeRequest>,
    ) -> Result<UpgradeStatus, Status> {
        require_fleet_permission(&request, Permission::Read)?;
        Ok(load(&self.raft_state)
            .await
            .map(|r| r.to_proto())
            .unwrap_or_default())
    }

    /// Plan an upgrade to `binary` from what this leader knows now.
    async fn plan_upgrade(
        &self,
        binary: &str,
        max_parallel: u32,
    ) -> Result<Vec<NodeRecord>, Status> {
        let builds = self.state.node_builds().await;
        let mut known: BTreeSet<String> = self.state.joined_nodes().await.into_iter().collect();
        known.extend(self.state.assigned_nodes().await);
        let (leader, servers) = match self.raft_state.raft() {
            Some(raft) => {
                let network = self.raft_network.as_ref();
                server_views(raft, network).await
            }
            None => (0, BTreeMap::new()),
        };
        Ok(plan(&PlanInput {
            binary,
            builds: &builds,
            known: &known,
            servers: &servers,
            leader,
            max_parallel,
        }))
    }
}

/// This server's id and what each voter runs.
async fn server_views(
    raft: &Raft,
    network: Option<&super::raft_rpc::GrpcNetwork>,
) -> (NodeId, BTreeMap<NodeId, ServerView>) {
    let m = raft.metrics().borrow().clone();
    let own = m.id;
    let membership = m.membership_config.membership().clone();
    let mut views = BTreeMap::new();
    for id in membership.voter_ids() {
        let binary = if id == own {
            Some(running_binary())
        } else {
            match (network, membership.get_node(&id)) {
                (Some(network), Some(node)) => {
                    network.status(&node.addr).await.ok().map(|s| s.binary)
                }
                _ => None,
            }
        };
        views.insert(id, ServerView { binary });
    }
    (own, views)
}

// ---------------------------------------------------------------------------
// The driver
// ---------------------------------------------------------------------------

/// Carries out the running upgrade while this server leads.
#[derive(Clone)]
pub struct Driver {
    pub raft: FleetStateMachine,
    pub state: FleetState,
    pub events: EventStore,
    pub network: Option<super::raft_rpc::GrpcNetwork>,
    /// The binary cache's public key, sent to hosts to check the closure.
    pub cache_key: String,
    pub data_dir: PathBuf,
    /// This server's Raft id.
    pub id: NodeId,
    /// Woken when an upgrade starts.
    pub wake: Arc<Notify>,
}

/// Why a command to a host got no answer.
#[derive(Debug, PartialEq, Eq)]
enum Unanswered {
    Disconnected,
    TimedOut,
}

impl Driver {
    pub fn spawn(self, term: CancellationToken) -> tokio::task::JoinHandle<()> {
        tokio::spawn(async move {
            let mut served: Option<String> = None;
            loop {
                if let Some(record) = load(&self.raft).await
                    && record.state == RunState::Running
                    && self.leading()
                {
                    if served.as_deref() != Some(record.id.as_str()) {
                        match self.serve(&record).await {
                            Ok(()) => served = Some(record.id.clone()),
                            Err(e) => {
                                self.finish(&record.id, RunState::Failed, &e).await;
                                continue;
                            }
                        }
                    }
                    tokio::select! {
                        _ = term.cancelled() => return,
                        _ = self.run(&record.id, &term) => {}
                    }
                } else {
                    self.state.set_upgrade_root(None).await;
                }
                tokio::select! {
                    _ = term.cancelled() => return,
                    _ = self.wake.notified() => {}
                    _ = tokio::time::sleep(IDLE_TICK) => {}
                }
            }
        })
    }

    fn leading(&self) -> bool {
        self.raft
            .raft()
            .is_none_or(|r| r.metrics().borrow().current_leader == Some(self.id))
    }

    /// Make the closure available here and let hosts fetch it.
    async fn serve(&self, record: &UpgradeRecord) -> Result<(), String> {
        let link = out_link(&self.data_dir, &record.id);
        let realised = match super::nix::realise(&record.store_path, Some(&link)).await {
            Ok(outputs) => outputs,
            Err(e) if record.target != record.store_path => {
                tracing::info!(error = %e, target = %record.target, "Rebuilding the upgrade target");
                super::nix::realise(&record.target, Some(&link))
                    .await
                    .map_err(|e| format!("this leader cannot get {}: {e}", record.store_path))?
            }
            Err(e) => return Err(format!("this leader cannot get {}: {e}", record.store_path)),
        };
        if !realised.contains(&record.store_path) {
            return Err(format!(
                "{} no longer builds {} (got {})",
                record.target,
                record.store_path,
                realised.join(", ")
            ));
        }
        self.state
            .set_upgrade_root(Some(record.store_path.clone()))
            .await;
        Ok(())
    }

    /// Work through upgrade `id` until it finishes or this server stops
    /// leading.
    async fn run(&self, id: &str, term: &CancellationToken) {
        loop {
            let Some(record) = load(&self.raft).await else {
                return;
            };
            if record.id != id || record.state != RunState::Running || !self.leading() {
                return;
            }
            if halted(&record) {
                self.halt(&record).await;
                return;
            }
            let Some(batch) = next_batch(&record, self.id) else {
                let message = format!("every host runs ekafleet {}", record.version);
                self.finish(id, RunState::Succeeded, &message).await;
                return;
            };
            let nodes: Vec<NodeRecord> = record
                .nodes
                .iter()
                .filter(|n| {
                    n.batch == batch && matches!(n.state, NodeState::Pending | NodeState::Upgrading)
                })
                .cloned()
                .collect();
            if nodes
                .iter()
                .any(|n| n.state == NodeState::Pending && n.hosts_server(self.id))
                && self.has_other_voters()
            {
                match self.hand_over(&record).await {
                    // The next leader carries on.
                    Ok(()) => return,
                    Err(e) => {
                        let message = format!(
                            "halted: could not hand leadership to an upgraded follower before \
                             upgrading the leader's host: {e}"
                        );
                        self.finish(id, RunState::Failed, &message).await;
                        return;
                    }
                }
            }
            let record = Arc::new(record);
            let mut tasks = tokio::task::JoinSet::new();
            for node in nodes {
                let (this, record) = (self.clone(), record.clone());
                tasks.spawn(async move { this.drive(&record, node).await });
            }
            tokio::select! {
                _ = term.cancelled() => {
                    tasks.abort_all();
                    return;
                }
                _ = async { while tasks.join_next().await.is_some() {} } => {}
            }
        }
    }

    fn has_other_voters(&self) -> bool {
        self.raft.raft().is_some_and(|r| {
            r.metrics()
                .borrow()
                .membership_config
                .membership()
                .voter_ids()
                .any(|v| v != self.id)
        })
    }

    async fn update<F>(&self, id: &str, node: &str, change: F) -> Option<NodeRecord>
    where
        F: FnOnce(&mut NodeRecord),
    {
        let result = modify(&self.raft, id, |record| {
            if let Some(n) = record.node_mut(node) {
                change(n);
            }
        })
        .await;
        match result {
            Ok(Some(mut record)) => record.node_mut(node).cloned(),
            Ok(None) => None,
            Err(e) => {
                tracing::warn!(upgrade = id, node, error = %e, "Cannot record upgrade progress");
                None
            }
        }
    }

    /// Upgrade one host: tell it to switch (unless that already happened),
    /// then wait for it to come back on the new build.
    async fn drive(&self, record: &UpgradeRecord, node: NodeRecord) {
        let node = match node.state {
            NodeState::Pending => match self.send(record, node).await {
                Some(node) => node,
                None => return,
            },
            _ => node,
        };
        self.gate(record, node).await;
    }

    async fn connection(&self, node: &str) -> Option<u64> {
        self.state
            .connections()
            .await
            .into_iter()
            .find(|(n, _)| n == node)
            .map(|(_, conn)| conn)
    }

    /// Send `payload` to `node` over connection `conn` and wait for the
    /// answer, giving up if the node disconnects first.
    async fn command(
        &self,
        node: &str,
        conn: u64,
        payload: ServerPayload,
        correlation_id: String,
        timeout: Duration,
    ) -> Result<AgentCommandResponse, Unanswered> {
        let message = ServerMessage {
            payload: Some(payload),
        };
        let gone = async {
            loop {
                tokio::time::sleep(Duration::from_secs(1)).await;
                if self.connection(node).await != Some(conn) {
                    return;
                }
            }
        };
        let answer = tokio::select! {
            answer = self.state.send_command(node, message, correlation_id.clone(), timeout) => answer,
            _ = gone => {
                self.state.forget_request(&correlation_id).await;
                return Err(Unanswered::Disconnected);
            }
        };
        answer.map_err(|status| match status.code() {
            tonic::Code::DeadlineExceeded => Unanswered::TimedOut,
            _ => Unanswered::Disconnected,
        })
    }

    async fn send(&self, record: &UpgradeRecord, node: NodeRecord) -> Option<NodeRecord> {
        let name = node.node.clone();
        let now = unix_now();
        let from = self
            .state
            .node_builds()
            .await
            .get(&name)
            .map(|b| b.binary.clone())
            .filter(|b| !b.is_empty())
            .unwrap_or(node.from_binary);
        let Some(conn) = self.connection(&name).await else {
            self.fail(record, &name, "disconnected before its turn", false)
                .await;
            return None;
        };
        let provisional = now + ACK_TIMEOUT.as_secs() + record.deadline_secs;
        let version = record.version.clone();
        self.update(&record.id, &name, |n| {
            n.state = NodeState::Upgrading;
            n.message = format!("installing ekafleet {version}");
            n.from_binary = from;
            n.sent_at = now;
            n.deadline_at = provisional;
            n.rollback_due = true;
        })
        .await?;
        tracing::info!(upgrade = %record.id, node = %name, "Upgrading host");

        let command = UpgradeCommand {
            correlation_id: uuid::Uuid::new_v4().to_string(),
            upgrade_id: record.id.clone(),
            store_path: record.store_path.clone(),
            binary: record.binary.clone(),
            cache_public_key: self.cache_key.clone(),
            rollback_after_secs: record.deadline_secs + GUARD_GRACE_SECS,
        };
        let correlation_id = command.correlation_id.clone();
        let answer = self
            .command(
                &name,
                conn,
                ServerPayload::Upgrade(command),
                correlation_id,
                ACK_TIMEOUT,
            )
            .await;
        let now = unix_now();
        match answer {
            Ok(AgentCommandResponse {
                success: true,
                result: Some(CommandResult::UpgradeResult(result)),
                ..
            }) => {
                let deadline = record.deadline_secs;
                self.update(&record.id, &name, |n| {
                    n.message = format!(
                        "restarting {} on ekafleet {version}",
                        result.units.join(", ")
                    );
                    n.acked_at = now;
                    n.deadline_at = now + deadline;
                    n.previous_generation = result.previous_generation;
                    n.units = result.units;
                })
                .await
            }
            Ok(response) => {
                let reason = match response.error_message.as_str() {
                    "" => "unexpected answer".to_string(),
                    e => e.to_string(),
                };
                // The host did not switch (it undoes a half-done switch
                // before answering).
                self.fail(record, &name, &format!("refused: {reason}"), false)
                    .await;
                None
            }
            Err(Unanswered::Disconnected) => {
                // Most likely restarting already.
                let deadline = record.deadline_secs;
                self.update(&record.id, &name, |n| {
                    n.message = format!("restarting on ekafleet {version}");
                    n.deadline_at = now + deadline;
                })
                .await
            }
            Err(Unanswered::TimedOut) => {
                let message = format!("did not finish installing within {ACK_TIMEOUT:?}");
                let deadline = record.deadline_secs;
                self.update(&record.id, &name, |n| n.deadline_at = now + deadline)
                    .await;
                self.fail(record, &name, &message, true).await;
                None
            }
        }
    }

    /// Whether `node` runs the target: its agent, and the server on its
    /// host.
    async fn passes(&self, record: &UpgradeRecord, node: &NodeRecord) -> bool {
        let builds = self.state.node_builds().await;
        if !builds
            .get(&node.node)
            .is_some_and(|b| same_build(&b.binary, &record.binary))
        {
            return false;
        }
        if node.role == Role::Agent {
            return true;
        }
        if node.server_id == self.id {
            return same_build(&running_binary(), &record.binary);
        }
        let (Some(raft), Some(network)) = (self.raft.raft(), self.network.as_ref()) else {
            return false;
        };
        let addr = raft
            .metrics()
            .borrow()
            .membership_config
            .membership()
            .get_node(&node.server_id)
            .map(|n| n.addr.clone());
        let Some(addr) = addr else {
            return false;
        };
        network
            .status(&addr)
            .await
            .is_ok_and(|s| same_build(&s.binary, &record.binary) && s.leader_id != 0)
    }

    /// Wait for `node` to come back on the new build, then confirm it.
    async fn gate(&self, record: &UpgradeRecord, node: NodeRecord) {
        loop {
            if self.passes(record, &node).await {
                self.confirm(record, &node).await;
                return;
            }
            if unix_now() >= node.deadline_at {
                let message = format!(
                    "did not come back on {} within {}s",
                    record.binary, record.deadline_secs
                );
                self.fail(record, &node.node, &message, true).await;
                return;
            }
            tokio::time::sleep(TICK).await;
        }
    }

    /// Tell `node` to keep the new build (stopping its rollback timer).
    async fn confirm(&self, record: &UpgradeRecord, node: &NodeRecord) {
        let until = node.deadline_at + GUARD_GRACE_SECS / 2;
        loop {
            if let Some(conn) = self.connection(&node.node).await {
                let confirm = UpgradeConfirm {
                    correlation_id: uuid::Uuid::new_v4().to_string(),
                    upgrade_id: record.id.clone(),
                    binary: record.binary.clone(),
                };
                let correlation_id = confirm.correlation_id.clone();
                let answer = self
                    .command(
                        &node.node,
                        conn,
                        ServerPayload::UpgradeConfirm(confirm),
                        correlation_id,
                        CONFIRM_TIMEOUT,
                    )
                    .await;
                match answer {
                    Ok(response) if response.success => {
                        let message = format!("runs ekafleet {}", record.version);
                        self.update(&record.id, &node.node, |n| {
                            n.state = NodeState::Upgraded;
                            n.message = message.clone();
                            n.rollback_due = false;
                        })
                        .await;
                        tracing::info!(upgrade = %record.id, node = %node.node, "Host upgraded");
                        self.events
                            .emit_kind(
                                "upgrade.node_upgraded",
                                EventLevel::Info,
                                EventCategory::Deployment,
                                None,
                                Some(&node.node),
                                &format!("{} {message}", node.label()),
                            )
                            .await;
                        return;
                    }
                    Ok(response) => {
                        let message = format!("could not confirm: {}", response.error_message);
                        self.fail(record, &node.node, &message, true).await;
                        return;
                    }
                    Err(_) => {}
                }
            }
            if unix_now() >= until {
                self.fail(record, &node.node, "could not be confirmed in time", true)
                    .await;
                return;
            }
            tokio::time::sleep(TICK).await;
        }
    }

    async fn fail(&self, record: &UpgradeRecord, node: &str, message: &str, rollback_due: bool) {
        self.update(&record.id, node, |n| {
            n.state = NodeState::Failed;
            n.message = message.to_string();
            n.rollback_due = rollback_due;
        })
        .await;
        tracing::warn!(upgrade = %record.id, node, reason = message, "Host upgrade failed");
        self.events
            .emit_kind(
                "upgrade.node_failed",
                EventLevel::Error,
                EventCategory::Deployment,
                None,
                Some(node),
                &format!("{node}: {message}"),
            )
            .await;
    }

    /// Wait for failed hosts to be rolled back by their timers, then end
    /// the upgrade.
    async fn halt(&self, record: &UpgradeRecord) {
        let id = record.id.clone();
        loop {
            let Some(record) = load(&self.raft).await else {
                return;
            };
            if record.id != id || record.state != RunState::Running {
                return;
            }
            let due: Vec<NodeRecord> = record
                .nodes
                .iter()
                .filter(|n| n.state == NodeState::Failed && n.rollback_due)
                .cloned()
                .collect();
            if due.is_empty() {
                self.finish(&id, RunState::Failed, &halt_message(&record))
                    .await;
                return;
            }
            let builds = self.state.node_builds().await;
            let now = unix_now();
            for node in due {
                let reported = builds.get(&node.node).map(|b| b.binary.as_str());
                match rollback_check(&node, reported, now) {
                    Rollback::Restored => {
                        let from = node.from_binary.clone();
                        self.update(&id, &node.node, |n| {
                            n.state = NodeState::RolledBack;
                            n.rollback_due = false;
                            n.message = format!("{}; rolled back to {from}", n.message);
                        })
                        .await;
                    }
                    Rollback::Missing => {
                        self.update(&id, &node.node, |n| {
                            n.rollback_due = false;
                            n.message =
                                format!("{}; has not reported its previous build since", n.message);
                        })
                        .await;
                    }
                    Rollback::Wait => {}
                }
            }
            tokio::time::sleep(TICK).await;
        }
    }

    async fn finish(&self, id: &str, state: RunState, message: &str) {
        let now = unix_now();
        let finished = modify(&self.raft, id, |record| {
            record.state = state;
            record.message = message.to_string();
            record.finished_at = now;
        })
        .await;
        match finished {
            Ok(Some(_)) => {}
            Ok(None) => return,
            Err(e) => {
                tracing::warn!(upgrade = id, error = %e, "Cannot record the end of the upgrade");
                return;
            }
        }
        self.state.set_upgrade_root(None).await;
        remove_out_links(&self.data_dir, id).await;
        let (kind, level) = match state {
            RunState::Succeeded => ("upgrade.succeeded", EventLevel::Info),
            _ => ("upgrade.failed", EventLevel::Error),
        };
        match state {
            RunState::Succeeded => tracing::info!(upgrade = id, message, "Upgrade finished"),
            _ => tracing::error!(upgrade = id, message, "Upgrade failed"),
        }
        self.events
            .emit_kind(kind, level, EventCategory::Deployment, None, None, message)
            .await;
    }

    /// Hand leadership to an upgraded follower before this server's host
    /// restarts.
    async fn hand_over(&self, record: &UpgradeRecord) -> Result<(), String> {
        let raft = self
            .raft
            .raft()
            .ok_or_else(|| "this server does not run Raft".to_string())?;
        let network = self
            .network
            .as_ref()
            .ok_or_else(|| "this server cannot reach the others".to_string())?;
        let (matched, addrs) = {
            let m = raft.metrics().borrow().clone();
            let matched: BTreeMap<NodeId, u64> = m
                .replication
                .iter()
                .flatten()
                .filter_map(|(id, log)| log.as_ref().map(|l| (*id, l.index)))
                .collect();
            let addrs: BTreeMap<NodeId, String> = m
                .membership_config
                .membership()
                .nodes()
                .map(|(id, n)| (*id, n.addr.clone()))
                .collect();
            (matched, addrs)
        };
        let mut runs_target = BTreeMap::new();
        for (id, addr) in &addrs {
            if *id == self.id {
                continue;
            }
            let runs = network
                .status(addr)
                .await
                .is_ok_and(|s| same_build(&s.binary, &record.binary));
            runs_target.insert(*id, runs);
        }
        let candidates = handover_candidates(record, self.id, &matched, &runs_target);
        if candidates.is_empty() {
            return Err("no follower runs the new build".to_string());
        }
        let mut last = String::new();
        for attempt in 0..HANDOVER_ATTEMPTS {
            let target = candidates[attempt % candidates.len()];
            let addr = addrs[&target].clone();
            tracing::info!(upgrade = %record.id, to = target, "Handing leadership over");
            let elect = |leader, term| {
                let addr = addr.clone();
                async move { network.elect(&addr, leader, term).await }
            };
            match transfer(raft, self.id, target, elect, HANDOVER_WAIT).await {
                Ok(()) => {
                    tracing::info!(upgrade = %record.id, to = target, "Leadership handed over");
                    return Ok(());
                }
                Err(e) => {
                    tracing::warn!(upgrade = %record.id, to = target, error = %e, "Handover failed");
                    last = e;
                }
            }
            if raft.metrics().borrow().current_leader != Some(self.id) {
                return Ok(());
            }
        }
        Err(last)
    }
}

#[cfg(test)]
mod tests;
