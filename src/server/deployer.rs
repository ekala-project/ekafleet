//! Rolling and canary rollouts of a new service version.
//!
//! [`roll_out`] carries a service's rollout forward under its Raft record
//! (see [`super::rollout`]): it updates the nodes in batches, each written
//! to the record before it is sent the version and checked by the health
//! gate before the next, and stops a canary rollout after its canary nodes
//! until it is promoted. A rollout an operator fails, or one this server
//! stops leading for, stops where it is; its record says what runs where.

#![allow(dead_code)]

use std::collections::HashMap;
use std::time::Duration;

use super::events::{DeployOutcome, EventCategory, EventLevel, EventStore};
use super::rollout::{self, Decision, Phase, Record, Turn};
use super::scheduler::Placement;
use super::state::FleetState;
use crate::config::{DisruptionBudget, ServiceConfig, UpdateStrategy};
use crate::raft::state::FleetStateMachine;

#[derive(Debug, thiserror::Error)]
pub enum DeployError {
    #[error("deployment timed out waiting for healthy status")]
    HealthTimeout,
    #[error("deployment failed on node {node}: {reason}")]
    NodeFailed { node: String, reason: String },
    #[error("disruption budget violated: {0}")]
    DisruptionBudgetViolation(String),
    #[error("rollout of {service} rolled back: {reason}")]
    RolledBack { service: String, reason: String },
    #[error("rollout of {service} failed: {reason}")]
    Failed { service: String, reason: String },
    #[error("rollout of {0} stopped before it completed")]
    Stopped(String),
    #[error("failed to record deployment: {0}")]
    State(#[from] crate::raft::RaftError),
}

/// A rollout of a service's configured version to its placements.
#[derive(Debug, Clone)]
pub struct DeploymentPlan {
    pub service_name: String,
    pub strategy: UpdateStrategy,
    pub max_parallel: u32,
    /// Nodes a canary rollout updates before it waits for a promotion.
    pub canaries: u32,
    pub placements: Vec<Placement>,
    /// The version rolled out.
    pub store_path: String,
    pub auto_revert: bool,
    pub auto_promote: bool,
    pub min_healthy_time: Duration,
    pub healthy_deadline: Duration,
    /// How long each phase may take, counted from its start (the rollout's,
    /// or its promotion's).
    pub progress_deadline: Option<Duration>,
    /// Disruption budget limiting how many instances can be down simultaneously.
    pub disruption_budget: Option<DisruptionBudget>,
    /// Total desired replica count (used with disruption budget).
    pub total_replicas: u32,
    /// Whether the agent probes this service's health. Without probes a
    /// running replica passes the health gate.
    pub health_checked: bool,
}

impl DeploymentPlan {
    pub fn new(service_name: &str, cfg: &ServiceConfig, placements: Vec<Placement>) -> Self {
        let update = &cfg.scheduling.update;
        Self {
            service_name: service_name.to_string(),
            strategy: update.strategy.clone(),
            max_parallel: update.max_parallel,
            canaries: update.canary,
            placements,
            store_path: rollout::configured(cfg),
            auto_revert: update.auto_revert,
            auto_promote: update.auto_promote,
            min_healthy_time: Duration::from_secs(update.min_healthy_time_secs),
            healthy_deadline: Duration::from_secs(update.healthy_deadline_secs),
            progress_deadline: update.progress_deadline_secs.map(Duration::from_secs),
            disruption_budget: cfg.scheduling.disruption_budget.clone(),
            total_replicas: cfg.scheduling.replicas,
            health_checked: super::reconciler::health_checked(cfg),
        }
    }

    /// The nodes the service is placed on, in placement order.
    fn nodes(&self) -> Vec<String> {
        let mut nodes: Vec<String> = Vec::new();
        for p in &self.placements {
            if !nodes.contains(&p.machine_name) {
                nodes.push(p.machine_name.clone());
            }
        }
        nodes
    }

    /// Nodes updated at once, within the disruption budget.
    fn batch_size(&self) -> Result<usize, DeployError> {
        let parallel = match &self.disruption_budget {
            Some(budget) => {
                let allowed = budget.allowed_disruptions(self.total_replicas);
                if allowed == 0 {
                    return Err(DeployError::DisruptionBudgetViolation(
                        "disruption budget allows 0 simultaneous disruptions".to_string(),
                    ));
                }
                self.max_parallel.min(allowed)
            }
            None => self.max_parallel,
        };
        Ok(parallel.max(1) as usize)
    }
}

/// Where a rollout left off.
#[derive(Debug)]
pub enum Outcome {
    /// The version runs on every placement.
    Completed(Record),
    /// Nothing more to do now: the canary awaits a promotion, or the record
    /// changed meanwhile and a later cycle picks it up.
    Waiting,
}

/// Start or carry on the rollout of `plan`'s version, as its record says.
pub async fn roll_out(
    state: &FleetState,
    raft: &FleetStateMachine,
    events: Option<&EventStore>,
    plan: &DeploymentPlan,
) -> Result<Outcome, DeployError> {
    let batch = plan.batch_size()?;
    let service = plan.service_name.as_str();
    let turn = state.rollouts().run(service).await;
    let last_good = raft.get_deployment(service).await.map(|d| d.store_path);
    let found = rollout::record(raft, service).await;
    let record = match rollout::decide(found.as_ref(), &plan.store_path, last_good.as_deref()) {
        Decision::Start { previous } => {
            match start(raft, events, plan, found.as_ref(), previous).await? {
                Some(record) => record,
                None => return Ok(Outcome::Waiting),
            }
        }
        Decision::Resume(record) => {
            tracing::info!(
                service = %service,
                deployment_id = %record.deployment_id,
                phase = record.phase.as_str(),
                updated = ?record.deployed,
                "Resuming rollout"
            );
            if let Some(events) = events {
                events.track_deploy(record.history(service)).await;
            }
            record
        }
        Decision::Converge(_) | Decision::Hold(_) => return Ok(Outcome::Waiting),
    };
    Run {
        state,
        raft,
        events,
        plan,
        turn: &turn,
        record,
    }
    .run(batch)
    .await
}

/// Record a new rollout over `previous`, replacing `found` (a left-over
/// record), unless the record changed meanwhile.
async fn start(
    raft: &FleetStateMachine,
    events: Option<&EventStore>,
    plan: &DeploymentPlan,
    found: Option<&Record>,
    previous: String,
) -> Result<Option<Record>, DeployError> {
    let now = rollout::unix_now();
    let record = Record {
        deployment_id: uuid::Uuid::new_v4().to_string(),
        strategy: plan.strategy.clone(),
        store_path: plan.store_path.clone(),
        previous_store_path: previous,
        instances: plan.placements.len() as u32,
        deployed: Vec::new(),
        phase: Phase::InProgress,
        started: now,
        since: now,
        reason: String::new(),
    };
    let expected = found.cloned();
    let started = rollout::modify(raft, &plan.service_name, |current| {
        (current == expected).then(|| Some(record.clone()))
    })
    .await?;
    if !started {
        return Ok(None);
    }
    tracing::info!(
        service = %plan.service_name,
        deployment_id = %record.deployment_id,
        strategy = rollout::strategy_name(&record.strategy),
        store_path = %record.store_path,
        previous = %record.previous_store_path,
        instances = record.instances,
        "Starting rollout"
    );
    if let Some(events) = events {
        events
            .record_deploy_start(
                &record.deployment_id,
                &plan.service_name,
                rollout::strategy_name(&record.strategy),
                record.instances,
                &record.store_path,
            )
            .await;
    }
    Ok(Some(record))
}

/// A rollout being carried on, holding its service's turn.
struct Run<'a> {
    state: &'a FleetState,
    raft: &'a FleetStateMachine,
    events: Option<&'a EventStore>,
    plan: &'a DeploymentPlan,
    turn: &'a Turn,
    record: Record,
}

impl Run<'_> {
    fn service(&self) -> &str {
        &self.plan.service_name
    }

    async fn run(mut self, batch: usize) -> Result<Outcome, DeployError> {
        let nodes = self.plan.nodes();
        // Nodes updated before (by an earlier leader, before a restart, or
        // the canaries of a promoted canary) are checked again first.
        let updated: Vec<String> = nodes
            .iter()
            .filter(|n| self.record.deployed.contains(n))
            .cloned()
            .collect();
        if !updated.is_empty() {
            self.gate(&updated).await?;
        }

        if self.record.strategy == UpdateStrategy::Canary
            && self.record.phase == Phase::InProgress
            && !nodes.is_empty()
        {
            let wanted = (self.plan.canaries.max(1) as usize).min(nodes.len());
            let mut canaries = updated.clone();
            for node in &nodes {
                if canaries.len() >= wanted {
                    break;
                }
                if !canaries.contains(node) {
                    canaries.push(node.clone());
                }
            }
            let fresh: Vec<String> = canaries
                .into_iter()
                .filter(|n| !self.record.deployed.contains(n))
                .collect();
            if !fresh.is_empty() {
                self.deploy(&fresh).await?;
                self.gate(&fresh).await?;
            }
            if !self.plan.auto_promote {
                self.enter(Phase::AwaitingPromotion).await?;
                self.emit(
                    "deploy.awaiting_promotion",
                    EventLevel::Info,
                    &format!(
                        "Deployment {}: canary healthy on {}; awaiting promotion",
                        self.record.deployment_id,
                        self.record.deployed.join(", ")
                    ),
                )
                .await;
                return Ok(Outcome::Waiting);
            }
            self.enter(Phase::Promoting).await?;
            self.emit(
                "deploy.promoted",
                EventLevel::Info,
                &format!(
                    "Deployment {} auto-promoted; rolling out to the remaining replicas",
                    self.record.deployment_id
                ),
            )
            .await;
        }

        let remaining: Vec<String> = nodes
            .into_iter()
            .filter(|n| !self.record.deployed.contains(n))
            .collect();
        // A blue-green service without a blue to keep (its strategy just
        // changed) switches every node at once.
        let size = if self.record.strategy == UpdateStrategy::BlueGreen {
            remaining.len().max(1)
        } else {
            batch
        };
        for nodes in remaining.chunks(size) {
            self.deploy(nodes).await?;
            self.gate(nodes).await?;
        }
        Ok(Outcome::Completed(self.record))
    }

    /// Add `nodes` to the record, then send them the version.
    async fn deploy(&mut self, nodes: &[String]) -> Result<(), DeployError> {
        if self.turn.stopped().is_cancelled() {
            return Err(DeployError::Stopped(self.service().to_string()));
        }
        let id = self.record.deployment_id.clone();
        let mut next = None;
        rollout::modify(self.raft, self.service(), |current| {
            let mut current = current?;
            if current.deployment_id != id || !current.phase.runs() {
                return None;
            }
            for node in nodes {
                if !current.deployed.contains(node) {
                    current.deployed.push(node.clone());
                }
            }
            next = Some(current.clone());
            Some(Some(current))
        })
        .await?;
        let Some(next) = next else {
            return Err(DeployError::Stopped(self.service().to_string()));
        };
        self.record = next;
        tracing::info!(
            service = %self.service(),
            deployment_id = %id,
            nodes = ?nodes,
            store_path = %self.record.store_path,
            "Rolling out to nodes"
        );
        rollout::send_version(
            self.state,
            &id,
            self.service(),
            &self.record.store_path,
            &self.record.strategy,
            nodes,
        )
        .await;
        Ok(())
    }

    /// Wait for `nodes` to run the version healthily, within the healthy
    /// deadline and what is left of the progress deadline.
    async fn gate(&mut self, nodes: &[String]) -> Result<(), DeployError> {
        let plan = self.plan;
        let elapsed = Duration::from_secs(rollout::unix_now().saturating_sub(self.record.since));
        let progress_left = plan.progress_deadline.map(|p| p.saturating_sub(elapsed));
        let (deadline, by_progress) = match progress_left {
            Some(left) if left < plan.healthy_deadline => (left, true),
            _ => (plan.healthy_deadline, false),
        };
        let gate = wait_healthy(
            self.state,
            self.service(),
            plan.health_checked,
            nodes,
            Some(&self.record.store_path),
            plan.min_healthy_time,
            deadline,
        );
        let passed = tokio::select! {
            _ = self.turn.stopped().cancelled() => {
                tracing::warn!(
                    service = %self.service(),
                    deployment_id = %self.record.deployment_id,
                    "Rollout stopped"
                );
                return Err(DeployError::Stopped(self.service().to_string()));
            }
            passed = gate => passed,
        };
        match passed {
            Err(DeployError::HealthTimeout) => {
                let reason = match (by_progress, plan.progress_deadline) {
                    (true, Some(p)) => format!("missed its progress deadline of {}s", p.as_secs()),
                    _ => format!(
                        "{} not healthy within {}s",
                        nodes.join(", "),
                        plan.healthy_deadline.as_secs()
                    ),
                };
                Err(self.fail(reason).await)
            }
            other => other,
        }
    }

    /// The health gate failed: roll back (`autoRevert`) or stop as failed.
    async fn fail(&mut self, reason: String) -> DeployError {
        let phase = if self.plan.auto_revert {
            Phase::RolledBack
        } else {
            Phase::Failed
        };
        let id = self.record.deployment_id.clone();
        let now = rollout::unix_now();
        let mut next = None;
        let changed = rollout::modify(self.raft, self.service(), |current| {
            let mut current = current?;
            if current.deployment_id != id || !current.phase.runs() {
                return None;
            }
            current.phase = phase;
            current.since = now;
            current.reason = reason.clone();
            next = Some(current.clone());
            Some(Some(current))
        })
        .await;
        if let Err(e) = changed {
            return e.into();
        }
        let Some(record) = next else {
            return DeployError::Stopped(self.service().to_string());
        };
        self.record = record;
        let service = self.service().to_string();
        if phase == Phase::RolledBack {
            rollout::send_version(
                self.state,
                &id,
                &service,
                &self.record.previous_store_path,
                &self.record.strategy,
                &self.record.deployed,
            )
            .await;
        }
        tracing::error!(
            service = %service,
            deployment_id = %id,
            phase = phase.as_str(),
            reason = %reason,
            "Rollout did not pass its health gate"
        );
        if let Some(events) = self.events {
            let outcome = if phase == Phase::RolledBack {
                DeployOutcome::RolledBack
            } else {
                DeployOutcome::Failed
            };
            events.record_deploy_complete(&id, outcome, &reason).await;
        }
        if phase == Phase::RolledBack {
            DeployError::RolledBack { service, reason }
        } else {
            DeployError::Failed { service, reason }
        }
    }

    /// Move the rollout to `phase`, which its progress deadline counts from.
    async fn enter(&mut self, phase: Phase) -> Result<(), DeployError> {
        let id = self.record.deployment_id.clone();
        let now = rollout::unix_now();
        let mut next = None;
        rollout::modify(self.raft, self.service(), |current| {
            let mut current = current?;
            if current.deployment_id != id || !current.phase.runs() {
                return None;
            }
            current.phase = phase;
            current.since = now;
            next = Some(current.clone());
            Some(Some(current))
        })
        .await?;
        match next {
            Some(next) => {
                self.record = next;
                Ok(())
            }
            None => Err(DeployError::Stopped(self.service().to_string())),
        }
    }

    async fn emit(&self, kind: &str, level: EventLevel, message: &str) {
        tracing::info!(service = %self.service(), kind, "{message}");
        if let Some(events) = self.events {
            events
                .emit_kind(
                    kind,
                    level,
                    EventCategory::Deployment,
                    Some(self.service()),
                    None,
                    message,
                )
                .await;
        }
    }
}

/// Wait for `service` to run on every node in `nodes`, the given `version`
/// if any, and pass its probes (or just run, when it has none) for
/// `min_healthy_time`, within `deadline`.
pub(super) async fn wait_healthy(
    state: &FleetState,
    service_name: &str,
    health_checked: bool,
    nodes: &[String],
    version: Option<&str>,
    min_healthy_time: Duration,
    deadline: Duration,
) -> Result<(), DeployError> {
    tracing::debug!(
        service = %service_name,
        nodes = ?nodes,
        version = ?version,
        min_healthy = ?min_healthy_time,
        deadline = ?deadline,
        "Waiting for health gate"
    );

    let started = tokio::time::Instant::now();
    let mut healthy_since: Option<tokio::time::Instant> = None;

    loop {
        if started.elapsed() > deadline {
            return Err(DeployError::HealthTimeout);
        }

        let replicas = state.replicas(service_name).await;
        let all_healthy = nodes.iter().all(|node| {
            replicas.get(node).is_some_and(|r| {
                version.is_none_or(|v| r.store_path == v)
                    && if health_checked {
                        r.health == crate::proto::HealthStatus::Healthy
                    } else {
                        r.state == crate::proto::ServiceState::ServiceRunning
                    }
            })
        });

        if all_healthy {
            match healthy_since {
                Some(since) if since.elapsed() >= min_healthy_time => {
                    tracing::info!(service = %service_name, nodes = ?nodes, "Health gate passed");
                    return Ok(());
                }
                None => {
                    healthy_since = Some(tokio::time::Instant::now());
                }
                _ => {}
            }
        } else {
            healthy_since = None;
        }

        tokio::time::sleep(Duration::from_secs(1)).await;
    }
}

/// Execute a deployment lifecycle hook script.
///
/// The hook command is executed with the following environment variables:
/// - `EKAFLEET_SERVICE`: the name of the service being deployed
/// - `EKAFLEET_ACTION`: the lifecycle action (e.g., "pre-deploy", "post-deploy")
pub async fn run_hook(
    hook: &[String],
    service_name: &str,
    action: &str,
) -> Result<(), DeployError> {
    if hook.is_empty() {
        return Ok(());
    }

    let program = &hook[0];
    let args = &hook[1..];

    tracing::info!(
        service = %service_name,
        action = %action,
        command = %program,
        "Executing deployment hook"
    );

    let output = tokio::process::Command::new(program)
        .args(args)
        .env("EKAFLEET_SERVICE", service_name)
        .env("EKAFLEET_ACTION", action)
        .output()
        .await
        .map_err(|e| DeployError::NodeFailed {
            node: "hook".to_string(),
            reason: format!("failed to execute hook: {e}"),
        })?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        tracing::error!(
            service = %service_name,
            action = %action,
            stderr = %stderr,
            "Hook failed"
        );
        return Err(DeployError::NodeFailed {
            node: "hook".to_string(),
            reason: format!("hook '{action}' failed: {stderr}"),
        });
    }

    tracing::info!(
        service = %service_name,
        action = %action,
        "Hook completed successfully"
    );

    Ok(())
}

/// Compute a dependency-ordered deployment sequence.
/// Services with dependencies are deployed after their dependencies.
pub fn compute_deploy_order(
    services: &HashMap<String, crate::config::ServiceConfig>,
) -> Vec<Vec<String>> {
    // Build dependency graph from identity.allowedCallers
    // A service that is in allowedCallers of another is a dependency
    let mut dependents: HashMap<&str, Vec<&str>> = HashMap::new();

    for (name, cfg) in services {
        for caller in &cfg.identity.allowed_callers {
            dependents
                .entry(caller.as_str())
                .or_default()
                .push(name.as_str());
        }
    }

    // Simple topological sort into tiers
    let mut remaining: Vec<&str> = services.keys().map(|s| s.as_str()).collect();
    let mut tiers = Vec::new();
    let mut deployed: Vec<&str> = Vec::new();

    while !remaining.is_empty() {
        // Find services whose dependencies are all deployed.
        // A service's deps are the things it calls (allowed_targets).
        let tier: Vec<&str> = remaining
            .iter()
            .filter(|&&svc| {
                services[svc].identity.allowed_targets.iter().all(|target| {
                    deployed.contains(&target.as_str()) || !services.contains_key(target.as_str())
                })
            })
            .copied()
            .collect();

        if tier.is_empty() {
            // Circular dependency or no progress — deploy remaining
            tiers.push(remaining.iter().map(|s| s.to_string()).collect());
            break;
        }

        deployed.extend(&tier);
        remaining.retain(|s| !tier.contains(s));
        tiers.push(tier.iter().map(|s| s.to_string()).collect());
    }

    tiers
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::proto::server_message::Payload;
    use crate::raft::state::{Command, PlacementRecord};
    use std::sync::{Arc, Mutex};

    fn placement(service: &str, instance: &str, machine: &str) -> Placement {
        Placement {
            service_name: service.to_string(),
            instance_id: instance.to_string(),
            machine_name: machine.to_string(),
        }
    }

    /// Deploy commands each fake agent received: (node, version).
    type Received = Arc<Mutex<Vec<(String, String)>>>;

    /// Fake agents on `nodes` running `web` at /v1. A node runs (and
    /// reports) each version it is sent, except the ones `broken`.
    async fn fleet(nodes: &[&str], broken: &'static [&'static str]) -> (FleetState, Received) {
        let state = FleetState::new();
        let received: Received = Default::default();
        for &node in nodes {
            let mut rx = state
                .register_agent(node, "127.0.0.1:5000".into(), "default".into())
                .await;
            report(&state, node, "/v1").await;
            let (state, received, node) = (state.clone(), received.clone(), node.to_string());
            tokio::spawn(async move {
                while let Some(msg) = rx.recv().await {
                    if let Some(Payload::Deploy(cmd)) = msg.payload {
                        received
                            .lock()
                            .unwrap()
                            .push((node.clone(), cmd.store_path.clone()));
                        if !broken.contains(&cmd.store_path.as_str()) {
                            report(&state, &node, &cmd.store_path).await;
                        }
                    }
                }
            });
        }
        (state, received)
    }

    async fn report(state: &FleetState, node: &str, version: &str) {
        state
            .update_status(
                node,
                vec![crate::proto::ServiceInstance {
                    service_name: "web".into(),
                    instance_id: format!("web@{node}"),
                    store_path: version.into(),
                    state: crate::proto::ServiceState::ServiceRunning as i32,
                }],
            )
            .await;
    }

    /// `web` deployed at /v1 on `nodes`.
    async fn deployed(nodes: &[&str]) -> FleetStateMachine {
        let raft = FleetStateMachine::new();
        raft.apply_next(Command::Deploy {
            service_name: "web".into(),
            store_path: "/v1".into(),
            placements: nodes
                .iter()
                .map(|n| PlacementRecord {
                    instance_id: format!("web@{n}"),
                    machine_name: n.to_string(),
                })
                .collect(),
        })
        .await
        .unwrap();
        raft
    }

    fn plan(strategy: UpdateStrategy, nodes: &[&str]) -> DeploymentPlan {
        DeploymentPlan {
            service_name: "web".into(),
            strategy,
            max_parallel: 1,
            canaries: 1,
            placements: nodes
                .iter()
                .map(|n| placement("web", &format!("web@{n}"), n))
                .collect(),
            store_path: "/v2".into(),
            auto_revert: false,
            auto_promote: false,
            min_healthy_time: Duration::ZERO,
            healthy_deadline: Duration::from_secs(10),
            progress_deadline: None,
            disruption_budget: None,
            total_replicas: nodes.len() as u32,
            health_checked: false,
        }
    }

    fn sent(received: &Received) -> Vec<(String, String)> {
        received.lock().unwrap().clone()
    }

    /// The deploy commands received once `count` arrived: the fake agents
    /// take them off their channels in their own tasks.
    async fn sent_at_least(received: &Received, count: usize) -> Vec<(String, String)> {
        for _ in 0..500 {
            if received.lock().unwrap().len() >= count {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        sent(received)
    }

    fn pair(node: &str, version: &str) -> (String, String) {
        (node.to_string(), version.to_string())
    }

    #[tokio::test]
    async fn a_rolling_rollout_updates_one_batch_at_a_time_through_the_gate() {
        let nodes = ["a", "b"];
        let (state, received) = fleet(&nodes, &[]).await;
        let raft = deployed(&nodes).await;
        let plan = plan(UpdateStrategy::Rolling, &nodes);

        let Outcome::Completed(record) = roll_out(&state, &raft, None, &plan).await.unwrap() else {
            panic!("the rollout completes");
        };
        assert_eq!(record.deployed, ["a", "b"]);
        assert_eq!(record.phase, Phase::InProgress);
        assert_eq!(sent(&received), [pair("a", "/v2"), pair("b", "/v2")]);
        // Completing is recorded by the reconciler: the record stays until then.
        assert_eq!(rollout::record(&raft, "web").await, Some(record));
    }

    #[tokio::test]
    async fn a_canary_waits_for_promotion_across_a_restart() {
        let nodes = ["a", "b", "c"];
        let (state, received) = fleet(&nodes, &[]).await;
        let raft = deployed(&nodes).await;
        let plan = plan(UpdateStrategy::Canary, &nodes);

        assert!(matches!(
            roll_out(&state, &raft, None, &plan).await.unwrap(),
            Outcome::Waiting
        ));
        let record = rollout::record(&raft, "web").await.unwrap();
        assert_eq!(record.phase, Phase::AwaitingPromotion);
        assert_eq!(record.deployed, ["a"]);
        assert_eq!(sent(&received), [pair("a", "/v2")]);
        // Until promoted, it stays where it is.
        assert!(matches!(
            roll_out(&state, &raft, None, &plan).await.unwrap(),
            Outcome::Waiting
        ));
        assert_eq!(sent(&received).len(), 1);

        // A server that starts afresh on the same Raft state promotes it.
        let (state, received) = fleet(&nodes, &[]).await;
        report(&state, "a", "/v2").await;
        let mut cfg: ServiceConfig = serde_json::from_value(serde_json::json!({
            "command": "/v2",
            "scheduling": { "update": { "strategy": "canary" } },
        }))
        .unwrap();
        cfg.scheduling.replicas = 3;
        let promoted = rollout::promote(&raft, &state, None, "web", &cfg)
            .await
            .unwrap();
        assert!(promoted.is_ok(), "{promoted:?}");
        assert_eq!(
            rollout::record(&raft, "web").await.unwrap().phase,
            Phase::Promoting
        );
        let Outcome::Completed(record) = roll_out(&state, &raft, None, &plan).await.unwrap() else {
            panic!("the promoted canary completes");
        };
        assert_eq!(record.deployed, ["a", "b", "c"]);
        assert_eq!(sent(&received), [pair("b", "/v2"), pair("c", "/v2")]);
    }

    #[tokio::test]
    async fn an_unhealthy_batch_rolls_back_with_auto_revert() {
        let nodes = ["a", "b"];
        let (state, received) = fleet(&nodes, &["/v2"]).await;
        let raft = deployed(&nodes).await;
        let mut plan = plan(UpdateStrategy::Rolling, &nodes);
        plan.auto_revert = true;
        plan.healthy_deadline = Duration::from_secs(1);

        let err = roll_out(&state, &raft, None, &plan).await.unwrap_err();
        assert!(matches!(err, DeployError::RolledBack { .. }), "{err}");
        let record = rollout::record(&raft, "web").await.unwrap();
        assert_eq!(record.phase, Phase::RolledBack);
        assert!(
            record.reason.contains("not healthy within 1s"),
            "{record:?}"
        );
        assert_eq!(
            sent_at_least(&received, 2).await,
            [pair("a", "/v2"), pair("a", "/v1")]
        );
        // The rolled-back version is not tried again.
        assert!(matches!(
            roll_out(&state, &raft, None, &plan).await.unwrap(),
            Outcome::Waiting
        ));
        assert_eq!(sent(&received).len(), 2);
    }

    #[tokio::test]
    async fn an_unhealthy_batch_is_left_failed_without_auto_revert() {
        let nodes = ["a", "b"];
        let (state, received) = fleet(&nodes, &["/v2"]).await;
        let raft = deployed(&nodes).await;
        let mut plan = plan(UpdateStrategy::Rolling, &nodes);
        plan.healthy_deadline = Duration::from_secs(1);

        let err = roll_out(&state, &raft, None, &plan).await.unwrap_err();
        assert!(matches!(err, DeployError::Failed { .. }), "{err}");
        let record = rollout::record(&raft, "web").await.unwrap();
        assert_eq!(record.phase, Phase::Failed);
        assert_eq!(record.version_on("a"), "/v2");
        assert_eq!(record.version_on("b"), "/v1");
        assert_eq!(sent(&received), [pair("a", "/v2")]);
    }

    #[tokio::test]
    async fn the_progress_deadline_bounds_the_rollout() {
        let nodes = ["a"];
        let (state, _received) = fleet(&nodes, &["/v2"]).await;
        let raft = deployed(&nodes).await;
        let mut plan = plan(UpdateStrategy::Rolling, &nodes);
        plan.progress_deadline = Some(Duration::from_secs(1));

        let started = tokio::time::Instant::now();
        let err = roll_out(&state, &raft, None, &plan).await.unwrap_err();
        assert!(started.elapsed() < Duration::from_secs(5));
        assert!(err.to_string().contains("progress deadline of 1s"), "{err}");
    }

    #[tokio::test]
    async fn failing_a_rollout_stops_it_and_rolls_its_nodes_back() {
        let nodes = ["a", "b"];
        let (state, received) = fleet(&nodes, &["/v2"]).await;
        let raft = deployed(&nodes).await;
        let mut plan = plan(UpdateStrategy::Rolling, &nodes);
        plan.healthy_deadline = Duration::from_secs(60);
        let cfg: ServiceConfig =
            serde_json::from_value(serde_json::json!({ "command": "/v2" })).unwrap();

        let rolling = {
            let (state, raft, plan) = (state.clone(), raft.clone(), plan.clone());
            tokio::spawn(async move { roll_out(&state, &raft, None, &plan).await })
        };
        // Stuck in the gate of its first batch.
        while rollout::record(&raft, "web")
            .await
            .is_none_or(|r| r.deployed.is_empty())
        {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        let events = EventStore::new();
        let failed = rollout::fail(&raft, &state, Some(&events), "web", &cfg)
            .await
            .unwrap();
        assert!(failed.is_ok(), "{failed:?}");
        let stopped = tokio::time::timeout(Duration::from_secs(5), rolling)
            .await
            .expect("the rollout stops at once")
            .unwrap();
        assert!(matches!(stopped, Err(DeployError::Stopped(_))));

        let record = rollout::record(&raft, "web").await.unwrap();
        assert_eq!(record.phase, Phase::RolledBack);
        assert_eq!(
            sent_at_least(&received, 2).await,
            [pair("a", "/v2"), pair("a", "/v1")]
        );
        let rolled_back = events.query(None, Some("web"), 10).await;
        assert!(
            rolled_back.iter().any(|e| e.kind == "deploy.rolled_back"),
            "{rolled_back:?}"
        );
        // Failing it again is refused.
        assert!(
            rollout::fail(&raft, &state, None, "web", &cfg)
                .await
                .unwrap()
                .is_err()
        );
    }

    #[tokio::test]
    async fn a_resumed_rollout_checks_its_updated_nodes_first() {
        let nodes = ["a", "b"];
        let (state, received) = fleet(&nodes, &[]).await;
        let raft = deployed(&nodes).await;
        let plan = plan(UpdateStrategy::Rolling, &nodes);
        // A previous leader recorded `a` and stopped before it was sent.
        rollout::modify(&raft, "web", |_| {
            Some(Some(Record {
                deployment_id: "d1".into(),
                strategy: UpdateStrategy::Rolling,
                store_path: "/v2".into(),
                previous_store_path: "/v1".into(),
                instances: 2,
                deployed: vec!["a".into()],
                phase: Phase::InProgress,
                started: rollout::unix_now(),
                since: rollout::unix_now(),
                reason: String::new(),
            }))
        })
        .await
        .unwrap();
        // `a` comes back with the version from its desired state.
        let resumed = {
            let (state, raft, plan) = (state.clone(), raft.clone(), plan.clone());
            tokio::spawn(async move { roll_out(&state, &raft, None, &plan).await })
        };
        tokio::time::sleep(Duration::from_millis(1500)).await;
        assert!(sent(&received).is_empty(), "b waits for a");
        report(&state, "a", "/v2").await;
        let Outcome::Completed(record) = resumed.await.unwrap().unwrap() else {
            panic!("the resumed rollout completes");
        };
        assert_eq!(record.deployment_id, "d1");
        assert_eq!(sent(&received), [pair("b", "/v2")]);
    }

    #[tokio::test]
    async fn a_closed_disruption_budget_starts_nothing() {
        let nodes = ["a"];
        let (state, received) = fleet(&nodes, &[]).await;
        let raft = deployed(&nodes).await;
        let mut plan = plan(UpdateStrategy::Rolling, &nodes);
        plan.disruption_budget =
            Some(serde_json::from_value(serde_json::json!({ "maxUnavailable": 0 })).unwrap());
        assert!(matches!(
            roll_out(&state, &raft, None, &plan).await,
            Err(DeployError::DisruptionBudgetViolation(_))
        ));
        assert!(rollout::record(&raft, "web").await.is_none());
        assert!(sent(&received).is_empty());
    }

    #[tokio::test]
    async fn running_replicas_pass_the_gate_only_without_probes() {
        let (state, _received) = fleet(&["n1"], &[]).await;
        let nodes = ["n1".to_string()];
        let gate = |health_checked, version| {
            wait_healthy(
                &state,
                "web",
                health_checked,
                &nodes,
                version,
                Duration::ZERO,
                Duration::from_millis(1500),
            )
        };
        // Running and never probed: unknown health only blocks probed services.
        assert!(gate(false, None).await.is_ok());
        assert!(gate(false, Some("/v1")).await.is_ok());
        assert!(matches!(
            gate(true, None).await,
            Err(DeployError::HealthTimeout)
        ));
        // Another version does not count.
        assert!(matches!(
            gate(false, Some("/v2")).await,
            Err(DeployError::HealthTimeout)
        ));
    }
}
