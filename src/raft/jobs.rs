//! Job runs: one execution of a batch or sysbatch job on one node.
//!
//! The leader creates runs (on apply, on a periodic tick, on dispatch),
//! places them on nodes, and ends runs it gives up on; the node a run is
//! placed on reports how it went. Every transition is applied here,
//! deterministically, so all servers agree on each run's state.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

/// The most job runs kept. Beyond it the oldest finished runs are dropped,
/// except those of each job's current apply group: those say on which
/// nodes the applied version already ran.
pub const MAX_JOB_RUNS: usize = 2000;

/// The largest dispatch payload, in bytes.
pub const MAX_PAYLOAD_BYTES: usize = 16 * 1024;

/// Where a run is in its life. `Succeeded`, `Failed` and `Cancelled` are
/// final.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum JobRunState {
    /// Waiting for a node, or for its node to start it.
    Pending,
    Running,
    Succeeded,
    Failed,
    /// Ended by the leader before it finished: its job changed or went away.
    Cancelled,
}

impl JobRunState {
    pub fn is_final(self) -> bool {
        matches!(self, Self::Succeeded | Self::Failed | Self::Cancelled)
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Running => "running",
            Self::Succeeded => "succeeded",
            Self::Failed => "failed",
            Self::Cancelled => "cancelled",
        }
    }
}

/// What started a run.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase", tag = "kind")]
pub enum JobTrigger {
    /// The job's configuration (or closure) was applied.
    Apply,
    /// A tick of the job's cron schedule, at `tick` (Unix seconds).
    Periodic { tick: u64 },
    /// `ekafleet job dispatch`: `instance` is the dispatch's id, `by` who
    /// asked.
    Dispatch { instance: String, by: String },
}

impl JobTrigger {
    pub fn kind(&self) -> &'static str {
        match self {
            Self::Apply => "apply",
            Self::Periodic { .. } => "periodic",
            Self::Dispatch { .. } => "dispatch",
        }
    }
}

/// One execution of a job on one node.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JobRun {
    pub id: String,
    pub service: String,
    pub namespace: String,
    /// Runs created together: `apply:<version>`, `periodic:<tick>` or
    /// `dispatch:<instance>`. Unique per service.
    pub group: String,
    pub trigger: JobTrigger,
    /// Digest of the job's configuration (closure included) the run runs.
    pub version: String,
    /// The configuration revision current when the run was created.
    pub revision: u64,
    /// The node it runs on; empty while unplaced.
    #[serde(default)]
    pub node: String,
    pub state: JobRunState,
    pub created_at: u64,
    #[serde(default)]
    pub started_at: Option<u64>,
    #[serde(default)]
    pub finished_at: Option<u64>,
    /// Exit status of the last attempt, when it exited.
    #[serde(default)]
    pub exit_code: Option<i32>,
    /// How many times it was started (1 + restarts).
    #[serde(default)]
    pub attempts: u32,
    #[serde(default)]
    pub message: String,
    /// Dispatch parameters (as given, not yet prefixed).
    #[serde(default)]
    pub params: BTreeMap<String, String>,
    /// Dispatch payload, base64; dropped once the run is final.
    #[serde(default)]
    pub payload: String,
}

impl JobRun {
    /// Still to finish: pending or running.
    pub fn is_active(&self) -> bool {
        !self.state.is_final()
    }
}

/// What a node reports about a run placed on it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JobRunUpdate {
    pub id: String,
    /// The reporting node (authenticated by its stream).
    pub node: String,
    pub state: JobRunState,
    #[serde(default)]
    pub exit_code: Option<i32>,
    #[serde(default)]
    pub attempts: u32,
    #[serde(default)]
    pub message: String,
}

/// The job runs and, per job, the apply group of the version last applied.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct JobRuns {
    #[serde(default)]
    pub runs: BTreeMap<String, JobRun>,
    /// service → apply group of the version applied last.
    #[serde(default)]
    pub apply_groups: BTreeMap<String, String>,
}

impl JobRuns {
    /// Record new runs (ids already known are left alone). Apply-triggered
    /// runs make their group the job's current apply group.
    pub fn create(&mut self, runs: Vec<JobRun>, now: u64) {
        for mut run in runs {
            if self.runs.contains_key(&run.id) {
                continue;
            }
            if run.trigger == JobTrigger::Apply {
                self.apply_groups
                    .insert(run.service.clone(), run.group.clone());
            }
            run.created_at = now;
            run.state = JobRunState::Pending;
            run.started_at = None;
            run.finished_at = None;
            self.runs.insert(run.id.clone(), run);
        }
        self.trim();
    }

    /// Place unplaced pending runs: (run id, node).
    pub fn place(&mut self, placements: Vec<(String, String)>) {
        for (id, node) in placements {
            if let Some(run) = self.runs.get_mut(&id)
                && run.state == JobRunState::Pending
                && run.node.is_empty()
                && !node.is_empty()
            {
                run.node = node;
            }
        }
    }

    /// A node's report. Ignored unless the run is placed on that node and
    /// not final; a final state is never left.
    pub fn report(&mut self, update: JobRunUpdate, now: u64) -> bool {
        let Some(run) = self.runs.get_mut(&update.id) else {
            return false;
        };
        if run.node != update.node || run.state.is_final() {
            return false;
        }
        match update.state {
            JobRunState::Pending | JobRunState::Cancelled => return false,
            JobRunState::Running => {
                if run.state == JobRunState::Running && run.attempts == update.attempts {
                    return false;
                }
                run.state = JobRunState::Running;
                run.started_at.get_or_insert(now);
                run.attempts = update.attempts;
            }
            JobRunState::Succeeded | JobRunState::Failed => {
                run.state = update.state;
                run.started_at.get_or_insert(now);
                run.finished_at = Some(now);
                run.exit_code = update.exit_code;
                run.attempts = update.attempts;
                run.message = update.message;
                run.payload.clear();
            }
        }
        true
    }

    /// End runs that have not finished yet, as `state` (failed or
    /// cancelled) because of `message`.
    pub fn end(&mut self, ids: &[String], state: JobRunState, message: &str, now: u64) {
        if !state.is_final() {
            return;
        }
        for id in ids {
            if let Some(run) = self.runs.get_mut(id)
                && run.is_active()
            {
                run.state = state;
                run.finished_at = Some(now);
                run.message = message.to_string();
                run.payload.clear();
            }
        }
    }

    /// Drop finished runs, and forget the apply groups of `services` (jobs
    /// no longer configured).
    pub fn forget(&mut self, ids: &[String], services: &[String]) {
        for id in ids {
            if self.runs.get(id).is_some_and(|r| r.state.is_final()) {
                self.runs.remove(id);
            }
        }
        for service in services {
            self.apply_groups.remove(service);
        }
    }

    /// Whether `run` belongs to its job's current apply group.
    pub fn is_current_apply(&self, run: &JobRun) -> bool {
        self.apply_groups.get(&run.service) == Some(&run.group)
    }

    /// Keep at most [`MAX_JOB_RUNS`]: drop the oldest finished runs outside
    /// the current apply groups.
    fn trim(&mut self) {
        let excess = self.runs.len().saturating_sub(MAX_JOB_RUNS);
        if excess == 0 {
            return;
        }
        let mut finished: Vec<(u64, String)> = self
            .runs
            .values()
            .filter(|r| r.state.is_final() && !self.is_current_apply(r))
            .map(|r| (r.finished_at.unwrap_or(r.created_at), r.id.clone()))
            .collect();
        finished.sort();
        let drop: BTreeSet<String> = finished
            .into_iter()
            .take(excess)
            .map(|(_, id)| id)
            .collect();
        self.runs.retain(|id, _| !drop.contains(id));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn run(id: &str, service: &str, group: &str, trigger: JobTrigger) -> JobRun {
        JobRun {
            id: id.into(),
            service: service.into(),
            namespace: "default".into(),
            group: group.into(),
            trigger,
            version: "v1".into(),
            revision: 1,
            node: String::new(),
            state: JobRunState::Pending,
            created_at: 0,
            started_at: None,
            finished_at: None,
            exit_code: None,
            attempts: 0,
            message: String::new(),
            params: BTreeMap::new(),
            payload: "cGF5bG9hZA==".into(),
        }
    }

    fn update(id: &str, node: &str, state: JobRunState, attempts: u32) -> JobRunUpdate {
        JobRunUpdate {
            id: id.into(),
            node: node.into(),
            state,
            exit_code: None,
            attempts,
            message: String::new(),
        }
    }

    #[test]
    fn runs_move_from_pending_through_running_to_a_final_state() {
        let mut jobs = JobRuns::default();
        jobs.create(vec![run("r1", "etl", "apply:v1", JobTrigger::Apply)], 10);
        assert_eq!(jobs.apply_groups["etl"], "apply:v1");
        let r = &jobs.runs["r1"];
        assert_eq!((r.state, r.created_at), (JobRunState::Pending, 10));

        // Unplaced: no node may report on it.
        assert!(!jobs.report(update("r1", "n1", JobRunState::Running, 1), 11));
        jobs.place(vec![("r1".into(), "n1".into())]);
        // Placed once only.
        jobs.place(vec![("r1".into(), "n2".into())]);
        assert_eq!(jobs.runs["r1"].node, "n1");

        // Only its node reports.
        assert!(!jobs.report(update("r1", "n2", JobRunState::Running, 1), 12));
        assert!(jobs.report(update("r1", "n1", JobRunState::Running, 1), 12));
        assert!(!jobs.report(update("r1", "n1", JobRunState::Running, 1), 13));
        assert!(jobs.report(update("r1", "n1", JobRunState::Running, 2), 14));
        let r = &jobs.runs["r1"];
        assert_eq!(
            (r.state, r.started_at, r.attempts),
            (JobRunState::Running, Some(12), 2)
        );

        let mut done = update("r1", "n1", JobRunState::Failed, 3);
        done.exit_code = Some(7);
        done.message = "exit-code".into();
        assert!(jobs.report(done, 20));
        let r = &jobs.runs["r1"];
        assert_eq!(r.state, JobRunState::Failed);
        assert_eq!(
            (r.finished_at, r.exit_code, r.attempts),
            (Some(20), Some(7), 3)
        );
        assert!(
            r.payload.is_empty(),
            "the payload goes once the run is final"
        );

        // Final is final.
        assert!(!jobs.report(update("r1", "n1", JobRunState::Succeeded, 3), 21));
        jobs.end(&["r1".into()], JobRunState::Cancelled, "gone", 22);
        assert_eq!(jobs.runs["r1"].state, JobRunState::Failed);
    }

    #[test]
    fn ending_and_forgetting_runs() {
        let mut jobs = JobRuns::default();
        let tick = JobTrigger::Periodic { tick: 60 };
        jobs.create(
            vec![
                run("a", "etl", "periodic:60", tick.clone()),
                run("b", "etl", "periodic:60", tick),
            ],
            1,
        );
        assert!(jobs.apply_groups.is_empty());
        // Active runs are never forgotten.
        jobs.forget(&["a".into()], &[]);
        assert!(jobs.runs.contains_key("a"));
        jobs.end(&["a".into()], JobRunState::Pending, "no", 2);
        assert!(jobs.runs["a"].is_active(), "only into a final state");
        jobs.end(&["a".into()], JobRunState::Cancelled, "superseded", 2);
        assert_eq!(jobs.runs["a"].state, JobRunState::Cancelled);
        assert_eq!(jobs.runs["a"].message, "superseded");
        jobs.forget(&["a".into(), "b".into()], &["etl".into()]);
        assert_eq!(jobs.runs.keys().collect::<Vec<_>>(), ["b"]);
    }

    #[test]
    fn history_is_bounded_but_keeps_the_current_apply_group() {
        let mut jobs = JobRuns::default();
        // A sysbatch apply group bigger than the bound's slack.
        let current: Vec<JobRun> = (0..10)
            .map(|i| run(&format!("cur{i}"), "sys", "apply:v2", JobTrigger::Apply))
            .collect();
        jobs.create(current, 1);
        for id in (0..10).map(|i| format!("cur{i}")) {
            jobs.place(vec![(id.clone(), format!("n{id}"))]);
            jobs.report(update(&id, &format!("n{id}"), JobRunState::Succeeded, 1), 2);
        }
        for i in 0..MAX_JOB_RUNS {
            let id = format!("old{i:05}");
            let trigger = JobTrigger::Dispatch {
                instance: id.clone(),
                by: "op".into(),
            };
            jobs.create(vec![run(&id, "etl", &format!("dispatch:{id}"), trigger)], 3);
            jobs.end(&[id], JobRunState::Failed, "x", 3 + i as u64);
        }
        assert_eq!(jobs.runs.len(), MAX_JOB_RUNS);
        assert!((0..10).all(|i| jobs.runs.contains_key(&format!("cur{i}"))));
        // The oldest dispatches went first.
        assert!(!jobs.runs.contains_key("old00000"));
        assert!(
            jobs.runs
                .contains_key(&format!("old{:05}", MAX_JOB_RUNS - 1))
        );
    }
}
