//! Batch and sysbatch jobs: runs to completion, once per applied version,
//! on a cron schedule, or when dispatched.
//!
//! The leader's [`JobDriver`] turns the applied configuration into job runs
//! (see [`crate::raft::jobs`]):
//!
//! - A plain batch job gets `replicas` runs per version of its
//!   configuration (closure included); a sysbatch job gets one run on every
//!   eligible node, including nodes that become eligible later. Applying an
//!   unchanged configuration again starts nothing; a new version cancels
//!   the old version's unfinished runs.
//! - A periodic job gets new runs at each tick of its cron schedule.
//!   Ticks missed while no server led are not caught up; with
//!   `prohibitOverlap` a tick is skipped while an earlier run is unfinished.
//! - A parameterized job runs only when dispatched ([`dispatch`]).
//!
//! Runs are placed through the scheduler around what already runs on each
//! node, at most one run of a job per node. A placed run is part of its
//! node's desired state until it finishes: the agent runs it as a oneshot
//! unit, restarting it up to `restartAttempts` times, and reports the
//! outcome ([`record_report`]). Finished runs leave the desired state, so
//! they neither count as unhealthy nor hold resources.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::time::Duration;

use base64::Engine as _;
use tokio_util::sync::CancellationToken;

use super::cloud::instance_tracker::InstanceTracker;
use super::events::{EventCategory, EventLevel, EventStore};
use super::scheduler::{self, FixedAllocation, ResourceRequirements};
use super::state::FleetState;
use crate::agent::jobs::PAYLOAD_PATH;
use crate::config::{FleetConfig, JobType, ParameterizedConfig, PeriodicConfig, ServiceConfig};
use crate::raft::RaftError;
use crate::raft::jobs::{
    JobRun, JobRunState, JobRunUpdate, JobRuns, JobTrigger, MAX_JOB_RUNS, MAX_PAYLOAD_BYTES,
};
use crate::raft::state::{Command, FleetStateMachine};

/// How often the leader looks at the job runs.
const TICK: Duration = Duration::from_secs(2);

/// How long a node may be away before its unfinished runs count as failed.
pub const NODE_LOST_GRACE_SECS: u64 = 300;

/// Finished runs kept per job and trigger: dispatches, and apply runs of
/// earlier versions. Periodic jobs keep their configured history.
const DISPATCH_HISTORY: usize = 20;
const APPLY_HISTORY: usize = 10;

/// Unfinished runs beyond which dispatches are refused.
const MAX_ACTIVE_RUNS: usize = MAX_JOB_RUNS / 4;

/// The longest dispatch parameter value.
const MAX_PARAM_BYTES: usize = 4096;

#[derive(Debug, thiserror::Error)]
pub enum JobError {
    #[error("no configuration has been applied")]
    NoConfig,
    #[error("the applied configuration is unreadable: {0}")]
    Config(String),
    #[error("service '{0}' is not in the applied configuration")]
    UnknownService(String),
    #[error("service '{0}' is not a parameterized batch or sysbatch job")]
    NotParameterized(String),
    #[error("{0}")]
    InvalidDispatch(String),
    #[error("no node can run '{0}' now")]
    Unplaceable(String),
    #[error("{0} job runs are unfinished; wait for some to finish")]
    TooManyActive(usize),
    #[error(transparent)]
    Raft(#[from] RaftError),
}

/// Whether `cfg` is a batch or sysbatch job.
pub fn is_job(cfg: &ServiceConfig) -> bool {
    cfg.scheduling.job_type.is_job()
}

/// Digest of a job's configuration, closure and image included: a new
/// digest is a new version, which runs again.
pub fn version(cfg: &ServiceConfig) -> String {
    let canonical = serde_json::to_value(cfg)
        .and_then(|v| serde_json::to_vec(&v))
        .unwrap_or_default();
    hex(ring::digest::digest(&ring::digest::SHA256, &canonical).as_ref())
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// A fresh random id (16 hex digits).
fn new_id() -> String {
    use ring::rand::SecureRandom as _;
    let mut bytes = [0u8; 8];
    if ring::rand::SystemRandom::new().fill(&mut bytes).is_err() {
        // Uniqueness, not secrecy, is what matters here.
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        bytes = (nanos as u64).to_be_bytes();
    }
    hex(&bytes)
}

fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

/// The apply group of a job that runs once per version: plain (neither
/// periodic nor parameterized) batch and sysbatch jobs.
fn apply_group(cfg: &ServiceConfig) -> Option<String> {
    let s = &cfg.scheduling;
    (s.job_type.is_job() && s.periodic.is_none() && s.parameterized.is_none())
        .then(|| format!("apply:{}", &version(cfg)[..16]))
}

/// The configuration the leader works toward, with its revision.
async fn applied(raft: &FleetStateMachine) -> Result<(FleetConfig, u64), JobError> {
    let revision = raft.current_config().await.ok_or(JobError::NoConfig)?;
    let config = revision
        .config()
        .map_err(|e| JobError::Config(e.to_string()))?;
    Ok((config, revision.revision))
}

/// A new unplaced run of `service`.
fn new_run(
    service: &str,
    cfg: &ServiceConfig,
    revision: u64,
    group: &str,
    trigger: JobTrigger,
    node: String,
) -> JobRun {
    JobRun {
        id: new_id(),
        service: service.to_string(),
        namespace: cfg.namespace.clone(),
        group: group.to_string(),
        trigger,
        version: version(cfg),
        revision,
        node,
        state: JobRunState::Pending,
        created_at: 0,
        started_at: None,
        finished_at: None,
        exit_code: None,
        attempts: 0,
        message: String::new(),
        params: BTreeMap::new(),
        payload: String::new(),
    }
}

/// Places job runs through the scheduler, around everything assigned to
/// each node now and every unfinished placed run.
struct Placer {
    machines: HashMap<String, crate::config::MachineConfig>,
    current: scheduler::CurrentPlacements,
    pools: HashMap<String, crate::config::NodePoolConfig>,
    fixed: Vec<FixedAllocation>,
}

impl Placer {
    async fn new(
        config: &FleetConfig,
        state: &FleetState,
        tracker: Option<&InstanceTracker>,
        raft: &FleetStateMachine,
        runs: &JobRuns,
    ) -> Self {
        let inputs = super::reconciler::scheduling_inputs(config, state, tracker, raft).await;
        let mut fixed = Vec::new();
        for node in state.assigned_nodes().await {
            let Some(assigned) = state.assigned_desired_state(&node).await else {
                continue;
            };
            for spec in assigned.services.iter().filter(|s| s.job.is_none()) {
                if let Some(cfg) = config.services.get(&spec.name) {
                    fixed.push(FixedAllocation {
                        service_name: spec.name.clone(),
                        machine_name: node.clone(),
                        requirements: ResourceRequirements::for_service(cfg),
                    });
                }
            }
        }
        for run in runs.runs.values() {
            if run.is_active()
                && !run.node.is_empty()
                && let Some(cfg) = config.services.get(&run.service)
            {
                fixed.push(FixedAllocation {
                    service_name: run.service.clone(),
                    machine_name: run.node.clone(),
                    requirements: ResourceRequirements::for_service(cfg),
                });
            }
        }
        Self {
            machines: inputs.machines,
            current: inputs.current_placements,
            pools: config.node_pools.clone(),
            fixed,
        }
    }

    /// Nodes for new runs of `service`: up to `count` for a batch job, every
    /// eligible node for a sysbatch job. Also why more could not be placed.
    fn place(
        &mut self,
        service: &str,
        cfg: &ServiceConfig,
        count: u32,
    ) -> (Vec<String>, Option<String>) {
        let mut job = cfg.clone();
        job.scheduling.replicas = count;
        let services = HashMap::from([(service.to_string(), job)]);
        let plan = scheduler::schedule_around(
            &services,
            &self.machines,
            &self.pools,
            &self.current,
            &self.fixed,
        );
        let nodes: Vec<String> = plan
            .placements
            .into_iter()
            .map(|p| p.machine_name)
            .collect();
        let reqs = ResourceRequirements::for_service(cfg);
        for node in &nodes {
            self.fixed.push(FixedAllocation {
                service_name: service.to_string(),
                machine_name: node.clone(),
                requirements: reqs.clone(),
            });
        }
        (nodes, plan.blocked.into_iter().next().map(|b| b.reason))
    }
}

/// When each periodic job is next due. Starts from the current time
/// whenever a term starts or a schedule changes: missed ticks are not
/// caught up.
#[derive(Default)]
pub(super) struct Periodic {
    next: HashMap<String, (String, u64)>,
}

impl Periodic {
    /// The tick of `service` due at `now`, if one is.
    fn due(&mut self, service: &str, periodic: &PeriodicConfig, now: u64) -> Option<u64> {
        let key = format!("{}\n{}", periodic.cron, periodic.time_zone);
        let schedule = periodic.schedule().ok()?;
        match self.next.get(service) {
            Some((known, next)) if *known == key => {
                if now < *next {
                    return None;
                }
                let due = *next;
                // One run for however many ticks went by.
                let after = schedule.next_after(now.max(due))?;
                self.next.insert(service.to_string(), (key, after));
                Some(due)
            }
            _ => {
                if let Some(next) = schedule.next_after(now) {
                    self.next.insert(service.to_string(), (key, next));
                }
                None
            }
        }
    }

    fn retain(&mut self, config: &FleetConfig) {
        self.next.retain(|service, _| {
            config
                .services
                .get(service)
                .is_some_and(|cfg| cfg.scheduling.periodic.is_some())
        });
    }
}

/// The leader's job loop (see the module docs).
pub struct JobDriver {
    pub raft: FleetStateMachine,
    pub state: FleetState,
    pub events: EventStore,
    pub instance_tracker: Option<InstanceTracker>,
}

impl JobDriver {
    pub fn spawn(self, term: CancellationToken) -> tokio::task::JoinHandle<()> {
        tokio::spawn(async move {
            let mut periodic = Periodic::default();
            let mut away = HashMap::new();
            let mut tick = tokio::time::interval(TICK);
            tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            loop {
                tokio::select! {
                    _ = term.cancelled() => return,
                    _ = tick.tick() => {}
                }
                match self.tick(&mut periodic, &mut away, now()).await {
                    Ok(()) | Err(JobError::NoConfig) => {}
                    Err(e) => tracing::warn!(error = %e, "Job driver tick failed"),
                }
            }
        })
    }

    /// One pass: end runs that cannot finish, start due runs, place
    /// pending ones, trim the history and update the nodes' desired
    /// state. `away` maps nodes to when they were first seen disconnected.
    pub(super) async fn tick(
        &self,
        periodic: &mut Periodic,
        away: &mut HashMap<String, u64>,
        now: u64,
    ) -> Result<(), JobError> {
        let (config, revision) = applied(&self.raft).await?;
        periodic.retain(&config);
        let runs = self.raft.job_runs().await;
        self.end_stranded(&config, &runs, away, now).await?;
        let runs = self.raft.job_runs().await;
        self.start(&config, revision, &runs, periodic, now).await?;
        let runs = self.raft.job_runs().await;
        let (ids, services) = to_forget(&config, &runs);
        if !ids.is_empty() || !services.is_empty() {
            self.raft
                .apply_next(Command::JobRunsForget { ids, services })
                .await?;
        }
        sync_assignments(&config, &self.state, &self.raft).await?;
        Ok(())
    }

    /// Cancel runs whose job went away or moved to a new version, and fail
    /// runs whose node has been away too long.
    async fn end_stranded(
        &self,
        config: &FleetConfig,
        runs: &JobRuns,
        away: &mut HashMap<String, u64>,
        now: u64,
    ) -> Result<(), JobError> {
        let connected: HashSet<String> = self.state.connected_nodes().await.into_iter().collect();
        away.retain(|node, _| !connected.contains(node));
        let mut ends: BTreeMap<(JobRunState, String), Vec<&JobRun>> = BTreeMap::new();
        for run in runs.runs.values().filter(|r| r.is_active()) {
            let cfg = config.services.get(&run.service).filter(|c| is_job(c));
            let end = match cfg {
                None => Some((
                    JobRunState::Cancelled,
                    "the job was removed from the configuration".to_string(),
                )),
                Some(cfg)
                    if run.trigger == JobTrigger::Apply
                        && apply_group(cfg).as_ref() != Some(&run.group) =>
                {
                    Some((
                        JobRunState::Cancelled,
                        "superseded by a new version of the job".to_string(),
                    ))
                }
                Some(_) if !run.node.is_empty() && !connected.contains(&run.node) => {
                    let since = *away.entry(run.node.clone()).or_insert(now);
                    (now.saturating_sub(since) >= NODE_LOST_GRACE_SECS).then(|| {
                        (
                            JobRunState::Failed,
                            format!("lost contact with node {}", run.node),
                        )
                    })
                }
                Some(_) => None,
            };
            if let Some(key) = end {
                ends.entry(key).or_default().push(run);
            }
        }
        for ((state, message), ended) in ends {
            let ids: Vec<String> = ended.iter().map(|r| r.id.clone()).collect();
            self.raft
                .apply_next(Command::JobRunsEnd {
                    ids,
                    state,
                    message: message.clone(),
                })
                .await?;
            for run in ended {
                let (kind, level) = match state {
                    JobRunState::Failed => ("job.failed", EventLevel::Error),
                    _ => ("job.cancelled", EventLevel::Warning),
                };
                self.event(
                    kind,
                    level,
                    run,
                    &format!("Run {} of {}: {message}", run.id, run.service),
                )
                .await;
            }
        }
        Ok(())
    }

    /// Create the runs due now and place pending ones.
    async fn start(
        &self,
        config: &FleetConfig,
        revision: u64,
        runs: &JobRuns,
        periodic: &mut Periodic,
        now: u64,
    ) -> Result<(), JobError> {
        let mut placer: Option<Placer> = None;
        let mut created: Vec<JobRun> = Vec::new();
        let mut names: Vec<&String> = config.services.keys().collect();
        names.sort();
        for name in names {
            let cfg = &config.services[name];
            if !is_job(cfg) {
                continue;
            }
            let of_job = || runs.runs.values().filter(move |r| &r.service == name);
            if let Some(group) = apply_group(cfg) {
                let current = runs.apply_groups.get(name) == Some(&group);
                // A new version runs from scratch; a sysbatch job's current
                // version also runs on nodes that became eligible since.
                if current && cfg.scheduling.job_type != JobType::Sysbatch {
                    continue;
                }
                let ran_on: HashSet<&str> = of_job()
                    .filter(|r| r.group == group)
                    .map(|r| r.node.as_str())
                    .collect();
                let placer = self.placer(&mut placer, config, runs).await;
                let fresh = match cfg.scheduling.job_type {
                    JobType::Sysbatch => placer
                        .place(name, cfg, 0)
                        .0
                        .into_iter()
                        .filter(|node| !ran_on.contains(node.as_str()))
                        .map(|node| new_run(name, cfg, revision, &group, JobTrigger::Apply, node))
                        .collect(),
                    _ => {
                        let count = cfg.scheduling.replicas;
                        let mut nodes = placer.place(name, cfg, count).0.into_iter();
                        (0..count)
                            .map(|_| {
                                let node = nodes.next().unwrap_or_default();
                                new_run(name, cfg, revision, &group, JobTrigger::Apply, node)
                            })
                            .collect::<Vec<_>>()
                    }
                };
                if !fresh.is_empty() {
                    self.announce(name, &fresh, "the applied configuration")
                        .await;
                }
                created.extend(fresh);
            } else if let Some(schedule) = &cfg.scheduling.periodic
                && let Some(tick) = periodic.due(name, schedule, now)
            {
                let group = format!("periodic:{tick}");
                if of_job().any(|r| r.group == group) {
                    continue;
                }
                if schedule.prohibit_overlap
                    && let Some(active) = of_job().find(|r| r.is_active())
                {
                    self.events
                        .emit_kind(
                            "job.skipped",
                            EventLevel::Warning,
                            EventCategory::Job,
                            Some(name),
                            None,
                            &format!(
                                "Skipped the {tick} tick of {name}: run {} is still {}",
                                active.id,
                                active.state.as_str()
                            ),
                        )
                        .await;
                    continue;
                }
                let placer = self.placer(&mut placer, config, runs).await;
                let trigger = JobTrigger::Periodic { tick };
                let fresh: Vec<JobRun> = match cfg.scheduling.job_type {
                    JobType::Sysbatch => placer
                        .place(name, cfg, 0)
                        .0
                        .into_iter()
                        .map(|node| new_run(name, cfg, revision, &group, trigger.clone(), node))
                        .collect(),
                    _ => {
                        let count = cfg.scheduling.replicas;
                        let mut nodes = placer.place(name, cfg, count).0.into_iter();
                        (0..count)
                            .map(|_| {
                                let node = nodes.next().unwrap_or_default();
                                new_run(name, cfg, revision, &group, trigger.clone(), node)
                            })
                            .collect()
                    }
                };
                if fresh.is_empty() {
                    self.events
                        .emit_kind(
                            "job.skipped",
                            EventLevel::Warning,
                            EventCategory::Job,
                            Some(name),
                            None,
                            &format!("Skipped the {tick} tick of {name}: no eligible node"),
                        )
                        .await;
                    continue;
                }
                self.announce(name, &fresh, "its schedule").await;
                created.extend(fresh);
            }
        }
        if !created.is_empty() {
            self.raft
                .apply_next(Command::JobRunsCreate { runs: created })
                .await?;
        }

        // Pending runs no node could take yet, oldest first.
        let runs = self.raft.job_runs().await;
        let mut unplaced: BTreeMap<&str, Vec<&JobRun>> = BTreeMap::new();
        for run in runs.runs.values() {
            if run.state == JobRunState::Pending && run.node.is_empty() {
                unplaced.entry(run.service.as_str()).or_default().push(run);
            }
        }
        let mut placements = Vec::new();
        for (service, mut waiting) in unplaced {
            let Some(cfg) = config.services.get(service) else {
                continue;
            };
            waiting.sort_by_key(|r| (r.created_at, r.id.clone()));
            let placer = self.placer(&mut placer, config, &runs).await;
            let (nodes, blocked) = placer.place(service, cfg, waiting.len() as u32);
            if let Some(reason) = blocked {
                tracing::debug!(service, reason = %reason, "Job runs wait for a node");
            }
            placements.extend(waiting.iter().map(|r| r.id.clone()).zip(nodes));
        }
        if !placements.is_empty() {
            self.raft
                .apply_next(Command::JobRunsPlace { placements })
                .await?;
        }
        Ok(())
    }

    async fn placer<'a>(
        &self,
        placer: &'a mut Option<Placer>,
        config: &FleetConfig,
        runs: &JobRuns,
    ) -> &'a mut Placer {
        if placer.is_none() {
            *placer = Some(
                Placer::new(
                    config,
                    &self.state,
                    self.instance_tracker.as_ref(),
                    &self.raft,
                    runs,
                )
                .await,
            );
        }
        placer.as_mut().expect("just set")
    }

    async fn announce(&self, service: &str, runs: &[JobRun], why: &str) {
        let waiting = runs.iter().filter(|r| r.node.is_empty()).count();
        let mut message = format!("Created {} run(s) of {service} for {why}", runs.len());
        if waiting > 0 {
            message.push_str(&format!("; {waiting} wait for a node"));
        }
        self.events
            .emit_kind(
                "job.created",
                EventLevel::Info,
                EventCategory::Job,
                Some(service),
                None,
                &message,
            )
            .await;
    }

    async fn event(&self, kind: &str, level: EventLevel, run: &JobRun, message: &str) {
        let node = (!run.node.is_empty()).then_some(run.node.as_str());
        self.events
            .emit_kind(
                kind,
                level,
                EventCategory::Job,
                Some(&run.service),
                node,
                message,
            )
            .await;
    }
}

/// Finished runs beyond each job's history, and the apply groups of jobs
/// that no longer run per version and have nothing unfinished.
fn to_forget(config: &FleetConfig, runs: &JobRuns) -> (Vec<String>, Vec<String>) {
    // (service, bucket) → finished runs, newest first.
    let mut buckets: BTreeMap<(&str, &str), Vec<&JobRun>> = BTreeMap::new();
    for run in runs.runs.values() {
        if !run.state.is_final() || runs.is_current_apply(run) {
            continue;
        }
        let bucket = match (&run.trigger, run.state) {
            (JobTrigger::Periodic { .. }, JobRunState::Succeeded) => "periodic-ok",
            (JobTrigger::Periodic { .. }, _) => "periodic-failed",
            (JobTrigger::Dispatch { .. }, _) => "dispatch",
            (JobTrigger::Apply, _) => "apply",
        };
        buckets
            .entry((run.service.as_str(), bucket))
            .or_default()
            .push(run);
    }
    let mut forget = Vec::new();
    for ((service, bucket), mut finished) in buckets {
        let periodic = config
            .services
            .get(service)
            .and_then(|c| c.scheduling.periodic.clone());
        let keep = match bucket {
            "periodic-ok" => periodic.map_or(3, |p| p.successful_jobs_history_limit as usize),
            "periodic-failed" => periodic.map_or(1, |p| p.failed_jobs_history_limit as usize),
            "dispatch" => DISPATCH_HISTORY,
            _ => APPLY_HISTORY,
        };
        finished.sort_by_key(|r| std::cmp::Reverse((r.finished_at, r.created_at)));
        forget.extend(finished.into_iter().skip(keep).map(|r| r.id.clone()));
    }
    let services = runs
        .apply_groups
        .keys()
        .filter(|service| {
            config
                .services
                .get(*service)
                .and_then(apply_group)
                .is_none()
                && !runs
                    .runs
                    .values()
                    .any(|r| &r.service == *service && r.is_active())
        })
        .cloned()
        .collect();
    (forget, services)
}

/// What applying `config` starts, as (job, description): every plain
/// batch or sysbatch job whose version has not run yet. Container images
/// are taken as pinned by `previous` when their reference is unchanged
/// (a plan resolves no tags).
pub fn planned_runs(
    config: &FleetConfig,
    previous: Option<&crate::raft::state::ConfigRevision>,
    runs: &JobRuns,
) -> Vec<(String, String)> {
    let previous_raw: Option<FleetConfig> =
        previous.and_then(|r| serde_json::from_str(&r.config_json).ok());
    let mut planned = Vec::new();
    for (name, cfg) in &config.services {
        let mut cfg = cfg.clone();
        if let (Some(container), Some(raw), Some(revision)) =
            (cfg.container.as_mut(), &previous_raw, previous)
            && let Some(pinned) = revision.images.get(name)
            && raw
                .services
                .get(name)
                .and_then(|s| s.container.as_ref())
                .is_some_and(|c| c.image == container.image)
        {
            container.image = pinned.clone();
        }
        let Some(group) = apply_group(&cfg) else {
            continue;
        };
        if runs.apply_groups.get(name) == Some(&group) {
            continue;
        }
        let what = match cfg.scheduling.job_type {
            JobType::Sysbatch => "batch job: runs once on every eligible node".to_string(),
            _ => format!(
                "batch job: runs once ({} run(s)) for this version",
                cfg.scheduling.replicas
            ),
        };
        planned.push((name.clone(), what));
    }
    planned.sort();
    planned
}

/// The service spec a node runs `run` with.
fn run_spec(run: &JobRun, cfg: &ServiceConfig) -> crate::proto::ServiceSpec {
    let mut spec = super::reconciler::service_config_to_spec(&run.service, cfg);
    spec.store_path = cfg.command.clone().unwrap_or_default();
    spec.environment
        .insert("EKAFLEET_JOB_RUN".to_string(), run.id.clone());
    if let JobTrigger::Dispatch { instance, .. } = &run.trigger {
        for (key, value) in &run.params {
            spec.environment.insert(
                format!("DISPATCH_{}", key.to_ascii_uppercase()),
                value.clone(),
            );
        }
        spec.environment
            .insert("DISPATCH_INSTANCE_ID".to_string(), instance.clone());
        spec.environment
            .insert("DISPATCH_PARENT_JOB".to_string(), run.service.clone());
        if !run.payload.is_empty() {
            spec.environment
                .insert("DISPATCH_PAYLOAD".to_string(), PAYLOAD_PATH.to_string());
        }
    }
    let payload = base64::engine::general_purpose::STANDARD
        .decode(&run.payload)
        .unwrap_or_default();
    spec.job = Some(crate::proto::JobRunSpec {
        run_id: run.id.clone(),
        restart_attempts: cfg.scheduling.restart_attempts,
        payload,
    });
    spec
}

/// The job runs each node should run now: every unfinished placed run of a
/// configured job, as node → specs.
pub(super) fn desired_specs(
    config: &FleetConfig,
    runs: &JobRuns,
) -> HashMap<String, Vec<crate::proto::ServiceSpec>> {
    let mut per_node: HashMap<String, Vec<crate::proto::ServiceSpec>> = HashMap::new();
    for run in runs.runs.values() {
        if !run.is_active() || run.node.is_empty() {
            continue;
        }
        let Some(cfg) = config.services.get(&run.service).filter(|c| is_job(c)) else {
            continue;
        };
        let specs = per_node.entry(run.node.clone()).or_default();
        // One unit per job per node: the oldest run goes first.
        if let Some(existing) = specs.iter_mut().find(|s| s.name == run.service) {
            let existing_run = existing.job.as_ref().map(|j| j.run_id.as_str());
            let older = existing_run
                .and_then(|id| runs.runs.get(id))
                .is_some_and(|r| (r.created_at, &r.id) <= (run.created_at, &run.id));
            if !older {
                *existing = run_spec(run, cfg);
            }
            continue;
        }
        specs.push(run_spec(run, cfg));
    }
    per_node
}

/// Re-send desired states whose job runs are out of date.
pub(super) async fn sync_assignments(
    config: &FleetConfig,
    state: &FleetState,
    raft: &FleetStateMachine,
) -> Result<(), RaftError> {
    let desired = desired_specs(config, &raft.job_runs().await);
    let key = |specs: &mut dyn Iterator<Item = &crate::proto::ServiceSpec>| -> BTreeSet<(String, String)> {
        specs
            .filter_map(|s| Some((s.name.clone(), s.job.as_ref()?.run_id.clone())))
            .collect()
    };
    let mut nodes: BTreeSet<String> = state.assigned_nodes().await.into_iter().collect();
    nodes.extend(desired.keys().cloned());
    for node in nodes {
        let want = key(&mut desired.get(&node).into_iter().flatten());
        let have = match state.assigned_desired_state(&node).await {
            Some(assigned) => key(&mut assigned.services.iter()),
            None => BTreeSet::new(),
        };
        if want != have {
            return super::reconciler::resend_with_jobs(config, state, raft).await;
        }
    }
    Ok(())
}

/// Validate dispatch parameters against the job's declaration: every
/// required one given, nothing undeclared, values without control
/// characters (they become environment variables).
fn validate_params(
    declared: &ParameterizedConfig,
    params: &BTreeMap<String, String>,
) -> Result<(), JobError> {
    let mut problems = Vec::new();
    for key in params.keys() {
        if !declared.required_params.contains(key) && !declared.optional_params.contains(key) {
            problems.push(format!("unknown parameter '{key}'"));
        }
    }
    for key in &declared.required_params {
        if !params.contains_key(key) {
            problems.push(format!("missing required parameter '{key}'"));
        }
    }
    for (key, value) in params {
        if value.len() > MAX_PARAM_BYTES {
            problems.push(format!(
                "parameter '{key}' is longer than {MAX_PARAM_BYTES} bytes"
            ));
        }
        if value.chars().any(char::is_control) {
            problems.push(format!("parameter '{key}' contains control characters"));
        }
    }
    if problems.is_empty() {
        return Ok(());
    }
    let mut accepted: Vec<String> = declared
        .required_params
        .iter()
        .map(|p| format!("{p} (required)"))
        .chain(declared.optional_params.iter().cloned())
        .collect();
    if accepted.is_empty() {
        accepted.push("none".into());
    }
    Err(JobError::InvalidDispatch(format!(
        "{}; the job takes: {}",
        problems.join("; "),
        accepted.join(", ")
    )))
}

/// A dispatch request, as checked by the caller's permissions.
pub struct Dispatch {
    pub service: String,
    pub params: BTreeMap<String, String>,
    pub payload: Vec<u8>,
    /// Who asked (audit actor).
    pub by: String,
}

/// Start a dispatched instance of a parameterized job: one run for a
/// batch job, one on every eligible node for a sysbatch job. Returns the
/// dispatch id and its runs.
pub async fn dispatch(
    raft: &FleetStateMachine,
    state: &FleetState,
    tracker: Option<&InstanceTracker>,
    events: &EventStore,
    request: Dispatch,
) -> Result<(String, Vec<JobRun>), JobError> {
    let (config, revision) = applied(raft).await?;
    let name = request.service.as_str();
    let cfg = config
        .services
        .get(name)
        .ok_or_else(|| JobError::UnknownService(name.to_string()))?;
    let declared = cfg
        .scheduling
        .parameterized
        .as_ref()
        .filter(|_| is_job(cfg))
        .ok_or_else(|| JobError::NotParameterized(name.to_string()))?;
    validate_params(declared, &request.params)?;
    if request.payload.len() > MAX_PAYLOAD_BYTES {
        return Err(JobError::InvalidDispatch(format!(
            "the payload is {} bytes; at most {MAX_PAYLOAD_BYTES} are allowed",
            request.payload.len()
        )));
    }
    let runs = raft.job_runs().await;
    let active = runs.runs.values().filter(|r| r.is_active()).count();
    if active >= MAX_ACTIVE_RUNS {
        return Err(JobError::TooManyActive(active));
    }

    let instance = new_id();
    let group = format!("dispatch:{instance}");
    let trigger = JobTrigger::Dispatch {
        instance: instance.clone(),
        by: request.by.clone(),
    };
    let mut placer = Placer::new(&config, state, tracker, raft, &runs).await;
    let nodes = match cfg.scheduling.job_type {
        JobType::Sysbatch => {
            let (nodes, blocked) = placer.place(name, cfg, 0);
            if nodes.is_empty() {
                tracing::info!(service = name, reason = ?blocked, "No node for a dispatch");
                return Err(JobError::Unplaceable(name.to_string()));
            }
            nodes
        }
        // A batch dispatch waits for a node if none can take it now.
        _ => vec![placer.place(name, cfg, 1).0.pop().unwrap_or_default()],
    };
    let payload = base64::engine::general_purpose::STANDARD.encode(&request.payload);
    let created: Vec<JobRun> = nodes
        .into_iter()
        .map(|node| {
            let mut run = new_run(name, cfg, revision, &group, trigger.clone(), node);
            run.params = request.params.clone();
            run.payload = payload.clone();
            run
        })
        .collect();
    let ids: Vec<String> = created.iter().map(|r| r.id.clone()).collect();
    raft.apply_next(Command::JobRunsCreate { runs: created })
        .await?;
    events
        .emit_kind(
            "job.dispatched",
            EventLevel::Info,
            EventCategory::Job,
            Some(name),
            None,
            &format!(
                "{} dispatched {name} as {instance} ({} run(s))",
                request.by,
                ids.len()
            ),
        )
        .await;
    sync_assignments(&config, state, raft).await?;
    let runs = raft.job_runs().await;
    let created = ids
        .iter()
        .filter_map(|id| runs.runs.get(id).cloned())
        .collect();
    Ok((instance, created))
}

/// Record a node's report on a run placed on it. `node` is the stream's
/// authenticated node; reports about runs on other nodes, of other
/// services, or after the run finished change nothing.
pub async fn record_report(
    raft: &FleetStateMachine,
    events: &EventStore,
    node: &str,
    report: crate::proto::JobRunReport,
) {
    let state = match report.state.as_str() {
        "running" => JobRunState::Running,
        "succeeded" => JobRunState::Succeeded,
        "failed" => JobRunState::Failed,
        other => {
            tracing::warn!(node, run = %report.run_id, state = other, "Ignoring job report with unknown state");
            return;
        }
    };
    let Some(run) = raft.job_run(&report.run_id).await else {
        tracing::debug!(node, run = %report.run_id, "Report on an unknown job run");
        return;
    };
    if run.service != report.service_name {
        tracing::warn!(node, run = %report.run_id, service = %report.service_name,
            "Ignoring job report naming another service");
        return;
    }
    let mut message = report.message;
    message.truncate(message.floor_char_boundary(1024));
    let update = JobRunUpdate {
        id: report.run_id,
        node: node.to_string(),
        state,
        exit_code: report.exit_code,
        attempts: report.attempts,
        message,
    };
    let after = match raft.report_job_run(update).await {
        Ok(Some(after)) => after,
        Ok(None) => return,
        Err(e) => {
            tracing::warn!(node, run = %run.id, error = %e, "Cannot record job report");
            return;
        }
    };
    let detail = |what: &str| {
        let mut text = format!(
            "Run {} of {} {what} on {node} after {} attempt(s)",
            after.id, after.service, after.attempts
        );
        if let Some(code) = after.exit_code {
            text.push_str(&format!(" (exit status {code})"));
        }
        if !after.message.is_empty() {
            text.push_str(&format!(": {}", after.message));
        }
        text
    };
    let (kind, level, message) = match after.state {
        JobRunState::Succeeded => ("job.succeeded", EventLevel::Info, detail("succeeded")),
        JobRunState::Failed => ("job.failed", EventLevel::Error, detail("failed")),
        JobRunState::Running if run.state == JobRunState::Pending => (
            "job.started",
            EventLevel::Info,
            format!("Run {} of {} started on {node}", after.id, after.service),
        ),
        _ => return,
    };
    tracing::info!(service = %after.service, run = %after.id, node, state = after.state.as_str(), "Job run update");
    events
        .emit_kind(
            kind,
            level,
            EventCategory::Job,
            Some(&after.service),
            Some(node),
            &message,
        )
        .await;
}

/// A run as the API shows it.
pub fn to_proto(run: &JobRun) -> crate::proto::JobRun {
    let (dispatch_id, dispatched_by, tick) = match &run.trigger {
        JobTrigger::Dispatch { instance, by } => (instance.clone(), by.clone(), 0),
        JobTrigger::Periodic { tick } => (String::new(), String::new(), *tick),
        JobTrigger::Apply => Default::default(),
    };
    crate::proto::JobRun {
        id: run.id.clone(),
        service_name: run.service.clone(),
        namespace: run.namespace.clone(),
        trigger: run.trigger.kind().to_string(),
        dispatch_id,
        node_id: run.node.clone(),
        state: run.state.as_str().to_string(),
        created_at: run.created_at,
        started_at: run.started_at.unwrap_or_default(),
        finished_at: run.finished_at.unwrap_or_default(),
        exit_code: run.exit_code,
        attempts: run.attempts,
        message: run.message.clone(),
        revision: run.revision,
        version: run.version.clone(),
        params: run.params.clone().into_iter().collect(),
        dispatched_by,
        tick,
    }
}

/// Runs, newest first, optionally of one service and visible to `scope`
/// (a namespace-scoped caller sees its namespace's runs only).
pub fn list(runs: &JobRuns, service: &str, scope: Option<&str>, limit: usize) -> Vec<JobRun> {
    let mut list: Vec<JobRun> = runs
        .runs
        .values()
        .filter(|r| service.is_empty() || r.service == service)
        .filter(|r| scope.is_none_or(|ns| super::rbac::effective_namespace(&r.namespace) == ns))
        .cloned()
        .collect();
    list.sort_by(|a, b| (b.created_at, &b.id).cmp(&(a.created_at, &a.id)));
    list.truncate(limit);
    list
}

/// The runs `id` names: the run with that id, or every run of the
/// dispatch with that id.
pub fn find(runs: &JobRuns, id: &str) -> Vec<JobRun> {
    if let Some(run) = runs.runs.get(id) {
        return vec![run.clone()];
    }
    let mut found: Vec<JobRun> = runs
        .runs
        .values()
        .filter(|r| matches!(&r.trigger, JobTrigger::Dispatch { instance, .. } if instance == id))
        .cloned()
        .collect();
    found.sort_by(|a, b| a.node.cmp(&b.node));
    found
}

#[cfg(test)]
mod tests;
