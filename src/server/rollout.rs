//! Durable rolling and canary rollouts.
//!
//! When an applied configuration changes the version of a service that
//! already runs (its `command`, which the agent starts), the reconciler
//! rolls the new version out under a record kept in Raft: the version, the
//! version it replaces, the nodes updated so far and the rollout's phase.
//! Nodes are added to the record before they are sent the new version, so
//! a new leader, or the same server after a restart, knows which version
//! each node runs and resumes the rollout where it stopped: it checks the
//! nodes already updated again, then carries on with the rest.
//!
//! A canary rollout updates `canary` nodes (at least one) and, once they
//! pass the health gate, waits for `ekafleet deployment promote` unless
//! `autoPromote` is set. `ekafleet deployment fail` stops a rollout in any
//! phase and rolls every updated node back to the version it replaced. A
//! rollout whose health gate fails is rolled back with `autoRevert`, and
//! otherwise left failed, its updated nodes on the new version, until an
//! operator fails it or a new version is applied.
//!
//! The record of a rolled-back rollout stays while its version is the
//! configured one, so the service keeps running the version it replaced;
//! applying another version replaces it. A first deployment, with nothing
//! to roll back to, is made in place without a record.

use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, PoisonError};

use serde::{Deserialize, Serialize};
use tokio_util::sync::CancellationToken;

use super::events::{DeployOutcome, DeployRecord, EventCategory, EventLevel, EventStore};
use super::state::FleetState;
use crate::config::{FleetConfig, ServiceConfig, UpdateStrategy};
use crate::proto::{DeployCommand, DeployStrategy};
use crate::raft::RaftError;
use crate::raft::state::{Command, FleetStateMachine};

/// Raft KV prefix of each service's record.
const KEY_PREFIX: &str = "rollout/";

/// Serialises read-modify-write of records between the reconciler and
/// RPCs, which all run on the leader.
static RECORDS: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Phase {
    /// Rolling out; for a canary, to its canary nodes.
    InProgress,
    /// The canary nodes passed the health gate; waiting for a promotion.
    AwaitingPromotion,
    /// Promoted: rolling out to the remaining nodes.
    Promoting,
    /// The health gate failed; the updated nodes keep the new version.
    Failed,
    /// Every updated node went back to the version replaced.
    RolledBack,
}

impl Phase {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::InProgress => "in_progress",
            Self::AwaitingPromotion => "awaiting_promotion",
            Self::Promoting => "promoting",
            Self::Failed => "failed",
            Self::RolledBack => "rolled_back",
        }
    }

    /// The reconciler carries the rollout on.
    pub fn runs(self) -> bool {
        matches!(self, Self::InProgress | Self::Promoting)
    }

    /// The rollout ended without its version running everywhere.
    pub fn finished(self) -> bool {
        matches!(self, Self::Failed | Self::RolledBack)
    }
}

/// A service's rollout of a new version.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Record {
    pub deployment_id: String,
    pub strategy: UpdateStrategy,
    /// The version rolled out.
    pub store_path: String,
    /// The version it replaces: the service's last recorded deployment.
    pub previous_store_path: String,
    /// The replicas being updated.
    pub instances: u32,
    /// The nodes sent the new version, in order; each is added before it
    /// is sent.
    pub deployed: Vec<String>,
    pub phase: Phase,
    /// When the rollout started (unix seconds).
    pub started: u64,
    /// When `phase` was entered (unix seconds); the progress deadline
    /// counts from here.
    pub since: u64,
    /// Why the rollout failed or was rolled back.
    #[serde(default)]
    pub reason: String,
}

impl Record {
    /// The version `node` runs under this rollout.
    pub fn version_on(&self, node: &str) -> &str {
        if self.phase != Phase::RolledBack && self.deployed.iter().any(|n| n == node) {
            &self.store_path
        } else {
            &self.previous_store_path
        }
    }

    /// The deployment history entry this record stands for.
    pub fn history(&self, service: &str) -> DeployRecord {
        DeployRecord {
            deployment_id: self.deployment_id.clone(),
            service_name: service.to_string(),
            started_at: self.started,
            completed_at: self.phase.finished().then_some(self.since),
            status: match self.phase {
                Phase::Failed => DeployOutcome::Failed,
                Phase::RolledBack => DeployOutcome::RolledBack,
                _ => DeployOutcome::InProgress,
            },
            strategy: strategy_name(&self.strategy).to_string(),
            instance_count: self.instances,
            store_path: self.store_path.clone(),
            message: self.reason.clone(),
        }
    }
}

pub fn strategy_name(strategy: &UpdateStrategy) -> &'static str {
    match strategy {
        UpdateStrategy::Rolling => "rolling",
        UpdateStrategy::Canary => "canary",
        UpdateStrategy::BlueGreen => "blue-green",
    }
}

pub fn deploy_strategy(strategy: &UpdateStrategy) -> DeployStrategy {
    match strategy {
        UpdateStrategy::Rolling => DeployStrategy::Rolling,
        UpdateStrategy::Canary => DeployStrategy::Canary,
        UpdateStrategy::BlueGreen => DeployStrategy::BlueGreen,
    }
}

pub fn unix_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// The version a service is configured to run.
pub fn configured(cfg: &ServiceConfig) -> String {
    cfg.command.clone().unwrap_or_default()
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
                    tracing::error!(service = %service, error = %e, "Unreadable rollout record");
                    None
                }
            }
        })
        .collect()
}

pub async fn record(raft: &FleetStateMachine, service: &str) -> Option<Record> {
    let value = raft.kv_get(&format!("{KEY_PREFIX}{service}")).await?;
    serde_json::from_slice(&value)
        .inspect_err(|e| {
            tracing::error!(service = %service, error = %e, "Unreadable rollout record");
        })
        .ok()
}

/// Replace `service`'s record with what `change` makes of it, if anything.
/// Returns whether it changed.
pub(super) async fn modify<F>(
    raft: &FleetStateMachine,
    service: &str,
    change: F,
) -> Result<bool, RaftError>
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

/// The record that governs `desired`: one rolling it out over the
/// service's last recorded deployment. Any other is left over.
pub fn current<'a>(
    record: Option<&'a Record>,
    desired: &str,
    last_good: Option<&str>,
) -> Option<&'a Record> {
    record.filter(|r| {
        r.store_path == desired
            && r.store_path != r.previous_store_path
            && last_good == Some(r.previous_store_path.as_str())
    })
}

/// What the reconciler does with a service this cycle.
#[derive(Debug, Clone, PartialEq)]
pub enum Decision {
    /// Run this version on every placement, without a rollout.
    Converge(String),
    /// Roll the configured version out over `previous`.
    Start { previous: String },
    /// Carry a rollout on.
    Resume(Record),
    /// Leave a rollout as it is: it awaits a promotion, or failed.
    Hold(Record),
}

/// Decide what to do with a service configured to run `desired`, whose
/// last recorded deployment ran `last_good`.
pub fn decide(record: Option<&Record>, desired: &str, last_good: Option<&str>) -> Decision {
    if let Some(record) = current(record, desired, last_good) {
        return match record.phase {
            Phase::RolledBack => Decision::Converge(record.previous_store_path.clone()),
            phase if phase.runs() => Decision::Resume(record.clone()),
            _ => Decision::Hold(record.clone()),
        };
    }
    match last_good {
        Some(last) if last != desired => Decision::Start {
            previous: last.to_string(),
        },
        _ => Decision::Converge(desired.to_string()),
    }
}

/// The version `node` runs of a service configured to run `desired`.
pub fn version_on(
    record: Option<&Record>,
    desired: &str,
    last_good: Option<&str>,
    node: &str,
) -> String {
    match current(record, desired, last_good) {
        Some(record) => record.version_on(node).to_string(),
        // Until a rollout starts the service keeps its version.
        None => last_good.unwrap_or(desired).to_string(),
    }
}

/// Drop `service`'s record if it is still `stale`: its version is no
/// longer the configured one, or it already completed.
pub async fn forget(
    raft: &FleetStateMachine,
    service: &str,
    stale: &Record,
) -> Result<(), RaftError> {
    let dropped = modify(raft, service, |current| {
        (current.as_ref() == Some(stale)).then_some(None)
    })
    .await?;
    if dropped {
        tracing::info!(
            service = %service,
            deployment_id = %stale.deployment_id,
            phase = stale.phase.as_str(),
            "Dropped the record of a superseded rollout"
        );
    }
    Ok(())
}

/// Drop the records of services no longer configured.
pub async fn forget_removed(
    desired: &FleetConfig,
    raft: &FleetStateMachine,
) -> Result<(), RaftError> {
    for (service, record) in records(raft).await {
        if !desired.services.contains_key(&service) {
            forget(raft, &service, &record).await?;
        }
    }
    Ok(())
}

/// The rollout completed: its version is recorded as the service's
/// deployment. Drop the record.
pub async fn finish(
    raft: &FleetStateMachine,
    events: Option<&EventStore>,
    service: &str,
    done: &Record,
) -> Result<(), RaftError> {
    let dropped = modify(raft, service, |current| {
        current
            .is_some_and(|c| c.deployment_id == done.deployment_id)
            .then_some(None)
    })
    .await?;
    if !dropped {
        return Ok(());
    }
    tracing::info!(
        service = %service,
        deployment_id = %done.deployment_id,
        store_path = %done.store_path,
        "Rollout completed"
    );
    if let Some(events) = events {
        events.track_deploy(done.history(service)).await;
        events
            .record_deploy_complete(
                &done.deployment_id,
                DeployOutcome::Succeeded,
                &format!("{} running on every replica", done.store_path),
            )
            .await;
    }
    Ok(())
}

/// Send `version` of `service` to `nodes`. A node not connected runs it
/// when it reconnects: its desired state carries the version.
pub(super) async fn send_version(
    state: &FleetState,
    deployment_id: &str,
    service: &str,
    version: &str,
    strategy: &UpdateStrategy,
    nodes: &[String],
) {
    for node in nodes {
        let cmd = DeployCommand {
            deployment_id: deployment_id.to_string(),
            service_name: service.to_string(),
            store_path: version.to_string(),
            strategy: deploy_strategy(strategy) as i32,
            container_image: String::new(),
        };
        if !state.send_deploy_command(node, cmd).await {
            tracing::warn!(
                service = %service,
                node = %node,
                deployment_id = %deployment_id,
                "Node not connected; it gets the version when it reconnects"
            );
        }
    }
}

/// `ekafleet deployment fail` on a service rolling out under a record:
/// stop the rollout and roll every updated node back to the version it
/// replaced. `None` if the configured version has no record.
pub async fn fail(
    raft: &FleetStateMachine,
    state: &FleetState,
    events: Option<&EventStore>,
    service: &str,
    cfg: &ServiceConfig,
) -> Option<Result<String, String>> {
    let desired = configured(cfg);
    let last_good = raft.get_deployment(service).await.map(|d| d.store_path);
    let found = record(raft, service).await;
    let found = current(found.as_ref(), &desired, last_good.as_deref())?.clone();
    if found.phase == Phase::RolledBack {
        return Some(Err(format!(
            "deployment {} of '{service}' was already rolled back",
            found.deployment_id
        )));
    }

    // Stop the rollout running on this server, if any, and keep the next
    // from starting until the record says it is rolled back.
    let _turn = state.rollouts().stop(service).await;

    let now = unix_now();
    let reason = "failed by an operator".to_string();
    let mut rolled_back = None;
    let changed = modify(raft, service, |current| {
        let mut current = current?;
        if current.deployment_id != found.deployment_id || current.phase == Phase::RolledBack {
            return None;
        }
        current.phase = Phase::RolledBack;
        current.since = now;
        current.reason = reason.clone();
        rolled_back = Some(current.clone());
        Some(Some(current))
    })
    .await;
    let record = match (changed, rolled_back) {
        (Ok(true), Some(record)) => record,
        (Ok(_), _) => {
            return Some(Err(format!(
                "deployment {} of '{service}' changed while it was being stopped; \
                 check its status",
                found.deployment_id
            )));
        }
        (Err(e), _) => return Some(Err(format!("cannot record the rollback: {e}"))),
    };

    send_version(
        state,
        &record.deployment_id,
        service,
        &record.previous_store_path,
        &record.strategy,
        &record.deployed,
    )
    .await;
    tracing::warn!(
        service = %service,
        deployment_id = %record.deployment_id,
        nodes = ?record.deployed,
        previous = %record.previous_store_path,
        "Rollout failed by an operator; rolled back"
    );
    let message = format!(
        "rolled back {} node(s) to {}",
        record.deployed.len(),
        record.previous_store_path
    );
    if let Some(events) = events {
        events.track_deploy(found.history(service)).await;
        events
            .record_deploy_complete(
                &record.deployment_id,
                DeployOutcome::RolledBack,
                &format!("{reason}; {message}"),
            )
            .await;
    }
    state.reconcile_trigger().trigger();
    Some(Ok(format!(
        "deployment {} of '{service}' failed: {message}",
        record.deployment_id
    )))
}

/// `ekafleet deployment promote` on a canary awaiting promotion: let the
/// reconciler roll it out to the remaining nodes. `None` if the configured
/// version has no record.
pub async fn promote(
    raft: &FleetStateMachine,
    state: &FleetState,
    events: Option<&EventStore>,
    service: &str,
    cfg: &ServiceConfig,
) -> Option<Result<String, String>> {
    let desired = configured(cfg);
    let last_good = raft.get_deployment(service).await.map(|d| d.store_path);
    let found = record(raft, service).await;
    let found = current(found.as_ref(), &desired, last_good.as_deref())?.clone();
    let id = &found.deployment_id;
    let refusal = match found.phase {
        Phase::AwaitingPromotion => None,
        Phase::InProgress if found.strategy == UpdateStrategy::Canary => Some(format!(
            "the canary of deployment {id} of '{service}' has not passed its health gate yet"
        )),
        Phase::InProgress => Some(format!(
            "deployment {id} of '{service}' is a {} rollout; it has no canary to promote",
            strategy_name(&found.strategy)
        )),
        Phase::Promoting => Some(format!(
            "deployment {id} of '{service}' is already promoted and rolling out"
        )),
        Phase::Failed => Some(format!(
            "deployment {id} of '{service}' failed ({}); fail it to roll back, \
             or apply another version",
            found.reason
        )),
        Phase::RolledBack => Some(format!(
            "deployment {id} of '{service}' was rolled back ({})",
            found.reason
        )),
    };
    if let Some(refusal) = refusal {
        return Some(Err(refusal));
    }

    let now = unix_now();
    let changed = modify(raft, service, |current| {
        let mut current = current?;
        if current.deployment_id != found.deployment_id || current.phase != Phase::AwaitingPromotion
        {
            return None;
        }
        current.phase = Phase::Promoting;
        current.since = now;
        Some(Some(current))
    })
    .await;
    match changed {
        Ok(true) => {}
        Ok(false) => {
            return Some(Err(format!(
                "deployment {id} of '{service}' changed while it was being promoted; \
                 check its status"
            )));
        }
        Err(e) => return Some(Err(format!("cannot record the promotion: {e}"))),
    }
    let remaining = found.instances.saturating_sub(found.deployed.len() as u32);
    tracing::info!(service = %service, deployment_id = %id, "Canary promoted");
    if let Some(events) = events {
        events
            .emit_kind(
                "deploy.promoted",
                EventLevel::Info,
                EventCategory::Deployment,
                Some(service),
                None,
                &format!("Deployment {id} promoted; rolling out to the remaining replicas"),
            )
            .await;
    }
    state.reconcile_trigger().trigger();
    Some(Ok(format!(
        "deployment {id} of '{service}' promoted; rolling out to {remaining} more replica(s)"
    )))
}

/// The rollout each service runs on this server, so an operator failing
/// one can stop it first, and a server that stops leading can stop them
/// all. One runs per service at a time.
#[derive(Clone, Default)]
pub struct Runs {
    slots: Arc<std::sync::Mutex<HashMap<String, Arc<Slot>>>>,
}

#[derive(Default)]
struct Slot {
    turn: Arc<tokio::sync::Mutex<()>>,
    stop: std::sync::Mutex<Stop>,
}

#[derive(Default)]
struct Stop {
    /// Cancelled to stop the rollout holding the turn.
    token: CancellationToken,
    /// Callers waiting to stop it; a rollout taking the turn meanwhile is
    /// stopped at once.
    waiting: usize,
}

/// A service's turn to change its rollout; the next waits until it drops.
pub struct Turn {
    _guard: tokio::sync::OwnedMutexGuard<()>,
    stopped: CancellationToken,
}

impl Turn {
    /// Cancelled when the rollout must stop.
    pub fn stopped(&self) -> &CancellationToken {
        &self.stopped
    }
}

/// Decrements a slot's waiting count, also when the wait is abandoned.
struct Waiting(Arc<Slot>);

impl Drop for Waiting {
    fn drop(&mut self) {
        let mut stop = self.0.stop.lock().unwrap_or_else(PoisonError::into_inner);
        stop.waiting = stop.waiting.saturating_sub(1);
    }
}

impl Runs {
    fn slot(&self, service: &str) -> Arc<Slot> {
        self.slots
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .entry(service.to_string())
            .or_default()
            .clone()
    }

    /// Take `service`'s turn to roll out.
    pub async fn run(&self, service: &str) -> Turn {
        let slot = self.slot(service);
        let guard = slot.turn.clone().lock_owned().await;
        let token = CancellationToken::new();
        {
            let mut stop = slot.stop.lock().unwrap_or_else(PoisonError::into_inner);
            if stop.waiting > 0 {
                token.cancel();
            }
            stop.token = token.clone();
        }
        Turn {
            _guard: guard,
            stopped: token,
        }
    }

    /// Stop `service`'s rollout, if one runs, and take the turn.
    pub async fn stop(&self, service: &str) -> Turn {
        let slot = self.slot(service);
        {
            let mut stop = slot.stop.lock().unwrap_or_else(PoisonError::into_inner);
            stop.waiting += 1;
            stop.token.cancel();
        }
        let waiting = Waiting(slot.clone());
        let guard = slot.turn.clone().lock_owned().await;
        drop(waiting);
        Turn {
            _guard: guard,
            stopped: CancellationToken::new(),
        }
    }

    /// Stop every rollout running now: this server no longer leads. Their
    /// records stay for the next leader to resume.
    pub fn halt(&self) {
        let slots: Vec<Arc<Slot>> = self
            .slots
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .values()
            .cloned()
            .collect();
        for slot in slots {
            slot.stop
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .token
                .cancel();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rolling(phase: Phase, deployed: &[&str]) -> Record {
        Record {
            deployment_id: "d1".into(),
            strategy: UpdateStrategy::Rolling,
            store_path: "/v2".into(),
            previous_store_path: "/v1".into(),
            instances: 3,
            deployed: deployed.iter().map(|n| n.to_string()).collect(),
            phase,
            started: 100,
            since: 100,
            reason: String::new(),
        }
    }

    #[test]
    fn a_changed_version_starts_a_rollout_and_a_first_one_is_made_in_place() {
        assert_eq!(
            decide(None, "/v2", Some("/v1")),
            Decision::Start {
                previous: "/v1".into()
            }
        );
        assert_eq!(
            decide(None, "/v1", Some("/v1")),
            Decision::Converge("/v1".into())
        );
        assert_eq!(decide(None, "/v1", None), Decision::Converge("/v1".into()));
    }

    #[test]
    fn a_record_is_resumed_held_or_rolled_back_by_its_phase() {
        for phase in [Phase::InProgress, Phase::Promoting] {
            let record = rolling(phase, &["a"]);
            assert_eq!(
                decide(Some(&record), "/v2", Some("/v1")),
                Decision::Resume(record.clone())
            );
        }
        for phase in [Phase::AwaitingPromotion, Phase::Failed] {
            let record = rolling(phase, &["a"]);
            assert_eq!(
                decide(Some(&record), "/v2", Some("/v1")),
                Decision::Hold(record.clone())
            );
        }
        let record = rolling(Phase::RolledBack, &["a"]);
        assert_eq!(
            decide(Some(&record), "/v2", Some("/v1")),
            Decision::Converge("/v1".into())
        );
    }

    #[test]
    fn a_superseded_or_completed_record_is_left_over() {
        let record = rolling(Phase::InProgress, &["a", "b"]);
        // Another version was applied.
        assert!(current(Some(&record), "/v3", Some("/v1")).is_none());
        assert_eq!(
            decide(Some(&record), "/v3", Some("/v1")),
            Decision::Start {
                previous: "/v1".into()
            }
        );
        // It completed, but its record was not dropped yet.
        assert!(current(Some(&record), "/v2", Some("/v2")).is_none());
        assert_eq!(
            decide(Some(&record), "/v2", Some("/v2")),
            Decision::Converge("/v2".into())
        );
        // The service was removed and deployed afresh.
        assert!(current(Some(&record), "/v2", None).is_none());
    }

    #[test]
    fn each_node_runs_the_version_the_record_gives_it() {
        let record = rolling(Phase::AwaitingPromotion, &["a"]);
        assert_eq!(version_on(Some(&record), "/v2", Some("/v1"), "a"), "/v2");
        assert_eq!(version_on(Some(&record), "/v2", Some("/v1"), "b"), "/v1");
        let failed = rolling(Phase::Failed, &["a"]);
        assert_eq!(version_on(Some(&failed), "/v2", Some("/v1"), "a"), "/v2");
        let rolled_back = rolling(Phase::RolledBack, &["a"]);
        assert_eq!(
            version_on(Some(&rolled_back), "/v2", Some("/v1"), "a"),
            "/v1"
        );
        // Before a rollout starts every node keeps the last version.
        assert_eq!(version_on(None, "/v2", Some("/v1"), "a"), "/v1");
        assert_eq!(version_on(None, "/v2", None, "a"), "/v2");
        // A left-over record does not count.
        assert_eq!(version_on(Some(&record), "/v3", Some("/v2"), "a"), "/v2");
    }

    #[test]
    fn records_read_back_as_written() {
        let record = rolling(Phase::Promoting, &["a", "b"]);
        let json = serde_json::to_value(&record).unwrap();
        assert_eq!(json["phase"], "promoting");
        assert_eq!(json["strategy"], "rolling");
        let back: Record = serde_json::from_value(json).unwrap();
        assert_eq!(back, record);
    }

    #[tokio::test]
    async fn records_are_kept_in_raft_and_changed_only_when_different() {
        let raft = FleetStateMachine::new();
        let record = rolling(Phase::InProgress, &[]);
        assert!(
            modify(&raft, "web", |_| Some(Some(record.clone())))
                .await
                .unwrap()
        );
        assert!(
            !modify(&raft, "web", |_| Some(Some(record.clone())))
                .await
                .unwrap()
        );
        assert_eq!(super::record(&raft, "web").await, Some(record.clone()));
        assert_eq!(records(&raft).await.len(), 1);

        // A completed rollout of another deployment leaves it.
        let mut other = record.clone();
        other.deployment_id = "d0".into();
        finish(&raft, None, "web", &other).await.unwrap();
        assert!(super::record(&raft, "web").await.is_some());
        finish(&raft, None, "web", &record).await.unwrap();
        assert!(super::record(&raft, "web").await.is_none());
    }

    #[tokio::test]
    async fn stopping_cancels_the_rollout_holding_the_turn_and_waits_for_it() {
        let runs = Runs::default();
        let turn = runs.run("web").await;
        assert!(!turn.stopped().is_cancelled());

        let stopper = {
            let runs = runs.clone();
            tokio::spawn(async move {
                let _turn = runs.stop("web").await;
            })
        };
        tokio::time::timeout(
            std::time::Duration::from_secs(5),
            turn.stopped().cancelled(),
        )
        .await
        .expect("the running rollout is told to stop");
        assert!(!stopper.is_finished());
        drop(turn);
        stopper.await.unwrap();

        // Later rollouts run until stopped again.
        let next = runs.run("web").await;
        assert!(!next.stopped().is_cancelled());
        // Other services are not affected by a stop.
        let other = runs.run("api").await;
        runs.halt();
        assert!(next.stopped().is_cancelled());
        assert!(other.stopped().is_cancelled());
    }

    #[tokio::test]
    async fn a_rollout_queued_behind_a_stop_is_stopped_at_once() {
        let runs = Runs::default();
        let first = runs.run("web").await;
        let queued = {
            let runs = runs.clone();
            tokio::spawn(async move { runs.run("web").await.stopped().is_cancelled() })
        };
        // Let it queue for the turn first.
        for _ in 0..10 {
            tokio::task::yield_now().await;
        }
        let stopper = {
            let runs = runs.clone();
            tokio::spawn(async move {
                let _turn = runs.stop("web").await;
            })
        };
        // Let the stopper register before the turn is released.
        while runs
            .slot("web")
            .stop
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .waiting
            == 0
        {
            tokio::task::yield_now().await;
        }
        drop(first);
        assert!(queued.await.unwrap(), "the queued rollout sees the stop");
        stopper.await.unwrap();
    }
}
