//! Blue-green cutovers onto separate nodes.
//!
//! A `blue-green` service keeps a record in Raft: the version that serves
//! traffic (blue), the nodes it runs on, and the cutover in progress, if
//! any. When an applied configuration changes the service, the reconciler
//! schedules a full green set on nodes blue does not use and runs both.
//! Traffic stays on blue (DNS and ingress leave green out) until every
//! green replica has been healthy for `minHealthyTime`; then it switches to
//! green and blue keeps running, idle, for `keepBlue` seconds so a switch
//! back is immediate. After that blue is retired and green becomes blue.
//!
//! A green set that misses `healthyDeadline` fails: green stops and blue
//! keeps serving until the service's configuration changes again.
//! `ekafleet promote` switches (or retires blue) early, `ekafleet fail`
//! switches back to blue.
//!
//! The first deployment of a service, with no blue to keep, is made in place.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use tokio_util::sync::CancellationToken;

use super::events::{EventCategory, EventLevel, EventStore};
use super::scheduler::{self, Placement};
use super::state::FleetState;
use crate::config::{self, FleetConfig, ServiceConfig, UpdateStrategy};
use crate::raft::RaftError;
use crate::raft::state::{Command, FleetStateMachine, PlacementRecord};

/// Raft KV prefix of each service's record.
const KEY_PREFIX: &str = "blue-green/";

/// How often the leader checks cutovers in progress.
const TICK: Duration = Duration::from_secs(1);

/// Serialises read-modify-write of records between the reconciler, the
/// driver and RPCs, which all run on the leader.
static RECORDS: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Phase {
    /// Green runs; blue serves.
    Staging,
    /// Green serves; blue runs idle.
    Live,
    /// Green failed and stopped; blue serves.
    Failed,
}

/// A green set being brought up next to blue.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Cutover {
    /// Green's service configuration.
    pub config: serde_json::Value,
    pub placements: Vec<PlacementRecord>,
    pub phase: Phase,
    /// When green was staged (unix seconds); identifies the cutover.
    pub started: u64,
    /// When `phase` was entered (unix seconds).
    pub since: u64,
    /// Why the cutover failed.
    #[serde(default)]
    pub reason: String,
}

impl Cutover {
    pub fn nodes(&self) -> Vec<String> {
        self.placements
            .iter()
            .map(|p| p.machine_name.clone())
            .collect()
    }
}

/// A blue-green service's serving version and cutover.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Record {
    /// Blue's service configuration.
    pub live: serde_json::Value,
    pub live_nodes: Vec<String>,
    #[serde(default)]
    pub cutover: Option<Cutover>,
}

/// The configuration as recorded.
fn to_value(cfg: &ServiceConfig) -> serde_json::Value {
    serde_json::to_value(cfg).unwrap_or_default()
}

/// What a deployment replaces: everything but placement, so scaling or a
/// new constraint moves replicas without a cutover.
fn version(value: &serde_json::Value) -> serde_json::Value {
    let mut value = value.clone();
    if let Some(fields) = value.as_object_mut() {
        fields.remove("scheduling");
    }
    value
}

fn same_version(a: &serde_json::Value, b: &serde_json::Value) -> bool {
    version(a) == version(b)
}

fn is_blue_green(cfg: &ServiceConfig) -> bool {
    cfg.scheduling.update.strategy == UpdateStrategy::BlueGreen
}

pub async fn records(raft: &FleetStateMachine) -> BTreeMap<String, Record> {
    raft.kv_list_prefix(KEY_PREFIX)
        .await
        .into_iter()
        .filter_map(|(key, value)| {
            let service = key.strip_prefix(KEY_PREFIX)?.to_string();
            match serde_json::from_slice(&value) {
                Ok(record) => Some((service, record)),
                Err(e) => {
                    tracing::error!(service = %service, error = %e, "Unreadable blue-green record");
                    None
                }
            }
        })
        .collect()
}

pub async fn record(raft: &FleetStateMachine, service: &str) -> Option<Record> {
    let value = raft.kv_get(&format!("{KEY_PREFIX}{service}")).await?;
    serde_json::from_slice(&value).ok()
}

/// Replace `service`'s record with what `change` makes of it, if anything.
async fn modify<F>(raft: &FleetStateMachine, service: &str, change: F) -> Result<bool, RaftError>
where
    F: FnOnce(Option<Record>) -> Option<Option<Record>>,
{
    let _guard = RECORDS.lock().await;
    let current = record(raft, service).await;
    let Some(next) = change(current.clone()) else {
        return Ok(false);
    };
    if next == current {
        return Ok(false);
    }
    let key = format!("{KEY_PREFIX}{service}");
    let command = match next {
        Some(next) => Command::KvPut {
            key,
            value: serde_json::to_vec(&next).unwrap_or_default(),
        },
        None => Command::KvDelete { key },
    };
    raft.apply_next(command).await?;
    Ok(true)
}

/// The replicas that run but take no traffic: green until it is live,
/// blue after.
pub fn hidden(records: &BTreeMap<String, Record>) -> HashSet<(String, String)> {
    let mut hidden = HashSet::new();
    for (service, record) in records {
        let Some(cutover) = &record.cutover else {
            continue;
        };
        let idle = match cutover.phase {
            Phase::Staging | Phase::Failed => cutover.nodes(),
            Phase::Live => record.live_nodes.clone(),
        };
        hidden.extend(idle.into_iter().map(|node| (node, service.clone())));
    }
    hidden
}

/// Tell DNS and ingress which replicas take no traffic.
pub async fn publish_hidden(state: &FleetState, raft: &FleetStateMachine) {
    state
        .set_hidden_replicas(hidden(&records(raft).await))
        .await;
}

/// Where this cycle runs a service's green replicas.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Green {
    /// Start a cutover on nodes other than these (blue's).
    Exclude(Vec<String>),
    /// Keep the cutover's green on its nodes.
    Pin(Vec<String>),
    /// Green failed: run blue only.
    Stopped,
}

/// A blue-green service between versions this cycle.
#[derive(Debug, Clone)]
pub struct Stage {
    /// The version serving (or about to serve back) traffic, and its nodes.
    pub blue: ServiceConfig,
    pub blue_nodes: Vec<String>,
    pub green: Green,
    /// The record this stage was read from; changes made since void it.
    record: Record,
}

/// The blue-green services between versions under `desired`. Services that
/// match their blue (or have none yet) are deployed as usual.
pub async fn stages(desired: &FleetConfig, raft: &FleetStateMachine) -> HashMap<String, Stage> {
    let mut stages = HashMap::new();
    let records = records(raft).await;
    for (name, cfg) in &desired.services {
        if !is_blue_green(cfg) {
            continue;
        }
        let Some(record) = records.get(name) else {
            continue;
        };
        let want = to_value(cfg);
        let stage = |blue: &serde_json::Value, blue_nodes: Vec<String>, green| {
            let blue = serde_json::from_value(blue.clone())
                .inspect_err(|e| {
                    tracing::error!(service = %name, error = %e, "Unreadable blue configuration");
                })
                .ok()?;
            Some(Stage {
                blue,
                blue_nodes,
                green,
                record: record.clone(),
            })
        };
        let staged = match &record.cutover {
            Some(cutover) if same_version(&cutover.config, &want) => match cutover.phase {
                Phase::Staging | Phase::Live => stage(
                    &record.live,
                    record.live_nodes.clone(),
                    Green::Pin(cutover.nodes()),
                ),
                Phase::Failed => stage(&record.live, record.live_nodes.clone(), Green::Stopped),
            },
            // Changed again while green served: green is blue now.
            Some(cutover) if cutover.phase == Phase::Live => stage(
                &cutover.config,
                cutover.nodes(),
                Green::Exclude(cutover.nodes()),
            ),
            _ if same_version(&record.live, &want) => None,
            _ => stage(
                &record.live,
                record.live_nodes.clone(),
                Green::Exclude(record.live_nodes.clone()),
            ),
        };
        if let Some(staged) = staged {
            stages.insert(name.clone(), staged);
        }
    }
    stages
}

/// Affinity that keeps a blue-green service on its nodes between
/// deployments; it outweighs every other preference, so the service moves
/// only when one of its nodes cannot take it.
const STICKY_WEIGHT: i32 = 1000;

/// Restrict each staged service's scheduling to its green nodes, and keep
/// the others on the nodes they run on: a service job is otherwise placed
/// afresh each cycle, and moving one would skip the cutover.
pub fn constrain(
    services: &mut HashMap<String, ServiceConfig>,
    stages: &HashMap<String, Stage>,
    records: &BTreeMap<String, Record>,
) {
    for (name, record) in records {
        if stages.contains_key(name) || record.live_nodes.is_empty() {
            continue;
        }
        if let Some(cfg) = services.get_mut(name)
            && is_blue_green(cfg)
        {
            cfg.scheduling.affinity.push(config::AffinityConfig {
                attribute: "name".into(),
                op: "in".into(),
                value: record.live_nodes.join(","),
                weight: STICKY_WEIGHT,
            });
        }
    }
    for (name, stage) in stages {
        let (op, nodes) = match &stage.green {
            Green::Stopped => {
                services.remove(name);
                continue;
            }
            Green::Exclude(nodes) if nodes.is_empty() => continue,
            Green::Exclude(nodes) => ("not_in", nodes),
            Green::Pin(nodes) => ("in", nodes),
        };
        if let Some(cfg) = services.get_mut(name) {
            cfg.scheduling.constraints.push(config::Constraint {
                attribute: "name".into(),
                op: op.into(),
                value: nodes.join(","),
            });
        }
    }
}

/// The resources blue's replicas hold while their service is between
/// versions. Blue is not scheduled (it stays where it ran until it is
/// retired), so without this its share of each of its nodes would look
/// free to green and to every other service.
pub fn reserved(stages: &HashMap<String, Stage>) -> scheduler::Reserved {
    let mut reserved = scheduler::Reserved::new();
    for stage in stages.values() {
        let reqs = scheduler::ResourceRequirements::for_service(&stage.blue);
        for node in &stage.blue_nodes {
            reserved.entry(node.clone()).or_default().push(reqs.clone());
        }
    }
    reserved
}

fn unix_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// Start the cutovers this cycle schedules. Returns the services whose
/// green could not be placed in full: they run blue only, and retry next
/// cycle. Records of services no longer blue-green are dropped.
pub async fn begin(
    desired: &FleetConfig,
    stages: &HashMap<String, Stage>,
    green: &HashMap<String, Vec<Placement>>,
    raft: &FleetStateMachine,
    events: Option<&EventStore>,
) -> Result<HashSet<String>, RaftError> {
    for service in records(raft).await.into_keys() {
        if !desired.services.get(&service).is_some_and(is_blue_green) {
            modify(raft, &service, |_| Some(None)).await?;
        }
    }

    let mut withheld = HashSet::new();
    for (name, stage) in stages {
        if !matches!(stage.green, Green::Exclude(_)) {
            continue;
        }
        let Some(cfg) = desired.services.get(name) else {
            continue;
        };
        let placements = green.get(name).map(Vec::as_slice).unwrap_or_default();
        let replicas = cfg.scheduling.replicas as usize;
        if placements.is_empty() || placements.len() < replicas {
            tracing::warn!(
                service = %name,
                placed = placements.len(),
                replicas,
                "Not enough nodes outside blue for a green set; blue keeps serving"
            );
            withheld.insert(name.clone());
            continue;
        }
        let now = unix_now();
        let cutover = Cutover {
            config: to_value(cfg),
            placements: placements
                .iter()
                .map(|p| PlacementRecord {
                    instance_id: p.instance_id.clone(),
                    machine_name: p.machine_name.clone(),
                })
                .collect(),
            phase: Phase::Staging,
            started: now,
            since: now,
            reason: String::new(),
        };
        let nodes = cutover.nodes();
        // A live green being replaced is retired first: it serves, so it
        // is blue now.
        if let Some(previous) = &stage.record.cutover
            && previous.phase == Phase::Live
            && !same_version(&previous.config, &cutover.config)
        {
            record_deploy(raft, name, previous).await?;
        }
        let expected = stage.record.clone();
        let staged = Record {
            live: to_value(&stage.blue),
            live_nodes: stage.blue_nodes.clone(),
            cutover: Some(cutover),
        };
        let started = modify(raft, name, |current| {
            (current.as_ref() == Some(&expected)).then_some(Some(staged))
        })
        .await?;
        if !started {
            withheld.insert(name.clone());
            continue;
        }
        tracing::info!(service = %name, green = ?nodes, "Blue-green: staging green");
        if let Some(events) = events {
            events
                .emit_kind(
                    "deploy.bluegreen.staged",
                    EventLevel::Info,
                    EventCategory::Deployment,
                    Some(name),
                    None,
                    &format!("Staging green on {}; blue keeps serving", nodes.join(", ")),
                )
                .await;
        }
    }
    Ok(withheld)
}

/// Record the version a blue-green service now runs after a deployment
/// made in place (its first, or one matching blue).
pub async fn settle(
    raft: &FleetStateMachine,
    service: &str,
    cfg: &ServiceConfig,
    placements: &[Placement],
) -> Result<(), RaftError> {
    if !is_blue_green(cfg) {
        return Ok(());
    }
    let live = to_value(cfg);
    let mut nodes: Vec<String> = placements.iter().map(|p| p.machine_name.clone()).collect();
    nodes.sort();
    nodes.dedup();
    modify(raft, service, |current| {
        if let Some(current) = &current
            && !same_version(&current.live, &live)
        {
            // A cutover started since: it owns the record.
            return None;
        }
        Some(Some(Record {
            live,
            live_nodes: nodes,
            cutover: None,
        }))
    })
    .await
    .map(drop)
}

/// Record green as the service's deployment: its nodes are where the
/// service runs once blue is retired.
async fn record_deploy(
    raft: &FleetStateMachine,
    service: &str,
    cutover: &Cutover,
) -> Result<(), RaftError> {
    let store_path = cutover
        .config
        .get("command")
        .and_then(|c| c.as_str())
        .unwrap_or_default()
        .to_string();
    raft.apply_next(Command::Deploy {
        service_name: service.to_string(),
        store_path,
        placements: cutover.placements.clone(),
    })
    .await
    .map(drop)
}

/// Whether every green replica runs and, when probed, is healthy.
async fn green_healthy(state: &FleetState, service: &str, nodes: &[String], probed: bool) -> bool {
    let (_, services, _) = state.fleet_status().await;
    let Some(status) = services.iter().find(|s| s.name == service) else {
        return false;
    };
    !nodes.is_empty()
        && nodes.iter().all(|node| {
            status.instances.iter().any(|i| {
                &i.node_id == node
                    && i.state == crate::proto::ServiceState::ServiceRunning as i32
                    && (!probed || i.health == crate::proto::HealthStatus::Healthy as i32)
            })
        })
}

/// A change to a cutover in progress.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Step {
    /// Switch traffic to green.
    Switch,
    /// Switch traffic back to blue and stop green.
    Fail(String),
    /// Retire blue: green is the service's version.
    Retire,
}

/// Apply `step` to `service`'s cutover `started`, if it is still in
/// `phase`. Returns whether it was.
async fn advance(
    raft: &FleetStateMachine,
    state: &FleetState,
    events: Option<&EventStore>,
    service: &str,
    started: u64,
    phase: Phase,
    step: Step,
) -> Result<bool, RaftError> {
    let now = unix_now();
    let current = |record: &Option<Record>| {
        record
            .as_ref()
            .and_then(|r| r.cutover.clone())
            .filter(|c| c.started == started && c.phase == phase)
    };
    if step == Step::Retire {
        let Some(cutover) = current(&record(raft, service).await) else {
            return Ok(false);
        };
        record_deploy(raft, service, &cutover).await?;
    }
    let changed = modify(raft, service, |record| {
        let mut cutover = current(&record)?;
        let mut record = record?;
        match &step {
            Step::Switch => {
                cutover.phase = Phase::Live;
                cutover.since = now;
                record.cutover = Some(cutover);
            }
            Step::Fail(reason) => {
                cutover.phase = Phase::Failed;
                cutover.since = now;
                cutover.reason = reason.clone();
                record.cutover = Some(cutover);
            }
            Step::Retire => {
                record.live_nodes = cutover.nodes();
                record.live = cutover.config;
                record.cutover = None;
            }
        }
        Some(Some(record))
    })
    .await?;
    if !changed {
        return Ok(false);
    }
    publish_hidden(state, raft).await;
    state.reconcile_trigger().trigger();
    let (kind, level, message) = match &step {
        Step::Switch => (
            "deploy.bluegreen.switched",
            EventLevel::Info,
            "Traffic switched to green; blue kept running idle".to_string(),
        ),
        Step::Fail(reason) => (
            "deploy.bluegreen.failed",
            EventLevel::Error,
            format!("Green failed ({reason}); traffic stays on blue"),
        ),
        Step::Retire => (
            "deploy.bluegreen.retired",
            EventLevel::Info,
            "Blue retired; green is the service's version".to_string(),
        ),
    };
    tracing::info!(service = %service, ?step, "Blue-green cutover advanced");
    if let Some(events) = events {
        events
            .emit_kind(
                kind,
                level,
                EventCategory::Deployment,
                Some(service),
                None,
                &message,
            )
            .await;
    }
    Ok(true)
}

/// The next step of a cutover, if any is due at `now`. `healthy_since` is
/// when green was last seen to turn healthy.
fn due(
    cutover: &Cutover,
    update: &config::UpdateConfig,
    healthy: bool,
    healthy_since: Option<u64>,
    now: u64,
) -> Option<Step> {
    match cutover.phase {
        Phase::Staging => {
            if healthy
                && healthy_since
                    .is_some_and(|t| now.saturating_sub(t) >= update.min_healthy_time_secs)
            {
                Some(Step::Switch)
            } else if now.saturating_sub(cutover.started) >= update.healthy_deadline_secs {
                Some(Step::Fail(format!(
                    "not healthy within {}s",
                    update.healthy_deadline_secs
                )))
            } else {
                None
            }
        }
        Phase::Live if update.auto_revert && !healthy => {
            Some(Step::Fail("green became unhealthy after the switch".into()))
        }
        Phase::Live if now.saturating_sub(cutover.since) >= update.keep_blue_secs => {
            Some(Step::Retire)
        }
        Phase::Live | Phase::Failed => None,
    }
}

/// Moves cutovers along on the leader: health gate, switch, retirement.
pub struct Driver {
    pub raft: FleetStateMachine,
    pub state: FleetState,
    pub events: EventStore,
}

impl Driver {
    pub fn spawn(self, term: CancellationToken) -> tokio::task::JoinHandle<()> {
        tokio::spawn(async move {
            let mut tick = tokio::time::interval(TICK);
            let mut healthy_since = HashMap::new();
            loop {
                tokio::select! {
                    _ = term.cancelled() => return,
                    _ = tick.tick() => {
                        self.tick(&mut healthy_since, unix_now()).await;
                    }
                }
            }
        })
    }

    /// Check each cutover of the current configuration once.
    /// `healthy_since` maps (service, cutover) to when green turned healthy.
    pub(super) async fn tick(&self, healthy_since: &mut HashMap<(String, u64), u64>, now: u64) {
        let records = records(&self.raft).await;
        self.state.set_hidden_replicas(hidden(&records)).await;
        let desired = match self.raft.current_config().await.map(|r| r.config()) {
            Some(Ok(config)) => config,
            _ => return,
        };
        let mut staging = HashSet::new();
        for (service, record) in records {
            let Some(cutover) = record.cutover else {
                continue;
            };
            // A cutover the applied configuration moved past is replaced
            // by the reconciler, not finished.
            let Some(cfg) = desired.services.get(&service) else {
                continue;
            };
            if !same_version(&cutover.config, &to_value(cfg)) {
                continue;
            }
            let key = (service.clone(), cutover.started);
            let probed = super::reconciler::health_checked(cfg);
            let healthy = green_healthy(&self.state, &service, &cutover.nodes(), probed).await;
            if cutover.phase == Phase::Staging {
                staging.insert(key.clone());
                if healthy {
                    healthy_since.entry(key.clone()).or_insert(now);
                } else {
                    healthy_since.remove(&key);
                }
            }
            let since = healthy_since.get(&key).copied();
            let Some(step) = due(&cutover, &cfg.scheduling.update, healthy, since, now) else {
                continue;
            };
            if let Err(e) = advance(
                &self.raft,
                &self.state,
                Some(&self.events),
                &service,
                cutover.started,
                cutover.phase,
                step,
            )
            .await
            {
                tracing::error!(service = %service, error = %e, "Cannot advance blue-green cutover");
            }
        }
        healthy_since.retain(|key, _| staging.contains(key));
    }
}

/// `ekafleet promote` on a blue-green service: switch to a healthy green
/// now, or retire blue now. `None` if no cutover is in progress.
pub async fn promote(
    raft: &FleetStateMachine,
    state: &FleetState,
    events: Option<&EventStore>,
    service: &str,
    cfg: &ServiceConfig,
) -> Option<Result<String, String>> {
    let cutover = record(raft, service).await?.cutover?;
    let step = match cutover.phase {
        Phase::Staging => {
            let probed = super::reconciler::health_checked(cfg);
            if !green_healthy(state, service, &cutover.nodes(), probed).await {
                return Some(Err(format!(
                    "green replicas of '{service}' are not all healthy yet"
                )));
            }
            Step::Switch
        }
        Phase::Live => Step::Retire,
        Phase::Failed => {
            return Some(Err(format!(
                "green of '{service}' failed ({}); apply a new configuration to try again",
                cutover.reason
            )));
        }
    };
    let message = match step {
        Step::Switch => format!("Traffic for '{service}' switched to green"),
        _ => format!("Blue of '{service}' retired; green is the service's version"),
    };
    Some(
        match advance(
            raft,
            state,
            events,
            service,
            cutover.started,
            cutover.phase,
            step,
        )
        .await
        {
            Ok(true) => Ok(message),
            Ok(false) => Err(format!("the cutover of '{service}' moved on; try again")),
            Err(e) => Err(e.to_string()),
        },
    )
}

/// `ekafleet fail` on a blue-green service: switch traffic back to blue and
/// stop green. `None` if no cutover is in progress.
pub async fn fail(
    raft: &FleetStateMachine,
    state: &FleetState,
    events: Option<&EventStore>,
    service: &str,
) -> Option<Result<String, String>> {
    let cutover = record(raft, service).await?.cutover?;
    if cutover.phase == Phase::Failed {
        return Some(Err(format!("green of '{service}' already failed")));
    }
    Some(
        match advance(
            raft,
            state,
            events,
            service,
            cutover.started,
            cutover.phase,
            Step::Fail("failed by an operator".into()),
        )
        .await
        {
            Ok(true) => Ok(format!(
                "Green of '{service}' failed; traffic is on blue and green stops"
            )),
            Ok(false) => Err(format!("the cutover of '{service}' moved on; try again")),
            Err(e) => Err(e.to_string()),
        },
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cutover(phase: Phase, started: u64, since: u64) -> Cutover {
        Cutover {
            config: serde_json::json!({"command": "/green"}),
            placements: vec![PlacementRecord {
                instance_id: "web-0".into(),
                machine_name: "green-1".into(),
            }],
            phase,
            started,
            since,
            reason: String::new(),
        }
    }

    fn update() -> config::UpdateConfig {
        config::UpdateConfig {
            min_healthy_time_secs: 10,
            healthy_deadline_secs: 60,
            keep_blue_secs: 100,
            ..Default::default()
        }
    }

    #[test]
    fn green_switches_after_staying_healthy_and_fails_past_its_deadline() {
        let staging = cutover(Phase::Staging, 1000, 1000);
        let u = update();
        assert_eq!(due(&staging, &u, true, Some(1005), 1010), None);
        assert_eq!(
            due(&staging, &u, true, Some(1005), 1015),
            Some(Step::Switch)
        );
        assert_eq!(due(&staging, &u, false, None, 1059), None);
        assert!(matches!(
            due(&staging, &u, false, None, 1060),
            Some(Step::Fail(_))
        ));
    }

    #[test]
    fn blue_is_retired_after_the_keep_window_or_switched_back_to() {
        let live = cutover(Phase::Live, 1000, 1020);
        let mut u = update();
        assert_eq!(due(&live, &u, true, None, 1119), None);
        assert_eq!(due(&live, &u, true, None, 1120), Some(Step::Retire));
        // Without auto-revert an unhealthy green keeps serving until an
        // operator fails it.
        assert_eq!(due(&live, &u, false, None, 1050), None);
        u.auto_revert = true;
        assert!(matches!(
            due(&live, &u, false, None, 1050),
            Some(Step::Fail(_))
        ));
        assert_eq!(
            due(&cutover(Phase::Failed, 1, 2), &u, false, None, 9999),
            None
        );
    }

    #[test]
    fn the_idle_side_is_hidden() {
        let mut records = BTreeMap::new();
        let mut record = Record {
            live: serde_json::json!({}),
            live_nodes: vec!["blue-1".into()],
            cutover: Some(cutover(Phase::Staging, 1, 1)),
        };
        records.insert("web".to_string(), record.clone());
        assert_eq!(
            hidden(&records),
            HashSet::from([("green-1".to_string(), "web".to_string())])
        );
        record.cutover.as_mut().unwrap().phase = Phase::Live;
        records.insert("web".to_string(), record.clone());
        assert_eq!(
            hidden(&records),
            HashSet::from([("blue-1".to_string(), "web".to_string())])
        );
        record.cutover = None;
        records.insert("web".to_string(), record);
        assert!(hidden(&records).is_empty());
    }

    #[test]
    fn scheduling_changes_are_not_a_new_version() {
        let a = serde_json::json!({"command": "/a", "scheduling": {"replicas": 1}});
        let b = serde_json::json!({"command": "/a", "scheduling": {"replicas": 3}});
        let c = serde_json::json!({"command": "/c", "scheduling": {"replicas": 1}});
        assert!(same_version(&a, &b));
        assert!(!same_version(&a, &c));
    }
}
