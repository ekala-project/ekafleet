//! Job runs on the agent.
//!
//! A job run arrives as a service spec carrying a [`JobRunSpec`]. The
//! supervisor runs it as a oneshot unit (`Type=oneshot`,
//! `RemainAfterExit=yes`) that systemd restarts on failure at most
//! `restart_attempts` times (`StartLimitBurst`), starts it once per run id,
//! and never restarts a run it already started, not even after the agent
//! restarts. The reporter here watches each assigned run's unit and tells
//! the server how it went ([`JobRunReport`]); the server then drops the
//! finished run from the node's desired state, which removes the unit.
//!
//! The outcome is also kept in `<data_dir>/jobs/<service>.json`, so a run
//! that finished before a reboot (which unloads the unit) still reports
//! its outcome rather than looking interrupted.
//!
//! [`JobRunSpec`]: crate::proto::JobRunSpec
//! [`JobRunReport`]: crate::proto::JobRunReport

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use tokio::sync::{RwLock, mpsc};
use tokio_util::sync::CancellationToken;

use super::supervisor::Supervisor;
use super::types::LocalState;
use crate::proto::agent_message::Payload;
use crate::proto::{AgentMessage, JobRunReport};

/// Where a dispatched run reads its payload (`DISPATCH_PAYLOAD`).
pub const PAYLOAD_PATH: &str = "/run/dispatch/payload";

/// Where the agent keeps dispatch payloads, one directory per job.
pub const PAYLOAD_DIR: &str = "/run/ekafleet/dispatch";

/// How long a started unit may stay inactive (start not yet run) before
/// the run counts as failed.
const START_GRACE: Duration = Duration::from_secs(60);

/// How often the reporter looks at the runs, and re-sends an unchanged
/// report.
const POLL: Duration = Duration::from_secs(2);
const RESEND: Duration = Duration::from_secs(30);

/// Where a run is, as the agent sees it.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Observation {
    /// `running`, `succeeded` or `failed`.
    pub state: String,
    pub exit_code: Option<i32>,
    /// Executions so far, including the current one.
    pub attempts: u32,
    pub message: String,
}

impl Observation {
    pub fn is_final(&self) -> bool {
        self.state != "running"
    }
}

/// What the agent remembers of the run a job's unit was started for.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct JobRecord {
    pub run_id: String,
    /// Set once the run finished.
    #[serde(default)]
    pub outcome: Option<Observation>,
}

impl JobRecord {
    fn path(dir: &Path, service: &str) -> PathBuf {
        dir.join(format!("{service}.json"))
    }

    pub async fn load(dir: &Path, service: &str) -> Option<Self> {
        let bytes = tokio::fs::read(Self::path(dir, service)).await.ok()?;
        serde_json::from_slice(&bytes).ok()
    }

    pub async fn save(&self, dir: &Path, service: &str) -> std::io::Result<()> {
        tokio::fs::create_dir_all(dir).await?;
        let bytes = serde_json::to_vec(self).map_err(std::io::Error::other)?;
        crate::fsutil::write_atomic(&Self::path(dir, service), &bytes, 0o600).await
    }

    pub async fn remove(dir: &Path, service: &str) {
        let _ = tokio::fs::remove_file(Self::path(dir, service)).await;
    }
}

/// The `systemctl show` properties a run's state comes from.
pub const UNIT_PROPERTIES: &str =
    "LoadState,ActiveState,SubState,Result,ExecMainCode,ExecMainStatus,NRestarts";

/// Parse `Key=Value` lines of `systemctl show`.
pub fn parse_properties(output: &str) -> HashMap<String, String> {
    output
        .lines()
        .filter_map(|line| line.split_once('='))
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .collect()
}

/// How the main process of the last execution ended.
fn last_exit(props: &HashMap<String, String>) -> (Option<i32>, String) {
    let status: i32 = props
        .get("ExecMainStatus")
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    // CLD_EXITED = 1, CLD_KILLED = 2, CLD_DUMPED = 3.
    match props.get("ExecMainCode").map(String::as_str) {
        Some("1") => (Some(status), format!("exited with status {status}")),
        Some("2") | Some("3") => (None, format!("killed by signal {status}")),
        _ => (None, String::new()),
    }
}

/// The state of a run from its unit's properties. `since_start` is how
/// long ago the agent started the unit; `None` while the start is pending.
pub fn observe(props: &HashMap<String, String>, since_start: Duration) -> Option<Observation> {
    let get = |key: &str| props.get(key).map(String::as_str).unwrap_or("");
    let restarts: u32 = get("NRestarts").parse().unwrap_or(0);
    let failed = |exit_code, attempts, message: String| {
        Some(Observation {
            state: "failed".into(),
            exit_code,
            attempts,
            message,
        })
    };
    if get("LoadState") != "loaded" {
        return failed(
            None,
            restarts.max(1),
            "interrupted: the job's unit is gone (the node restarted?)".into(),
        );
    }
    // Between a failed execution and its restart (systemd 254+).
    if get("SubState").ends_with("-before-auto-restart") {
        return Some(Observation {
            state: "running".into(),
            exit_code: None,
            attempts: restarts + 1,
            message: String::new(),
        });
    }
    match get("ActiveState") {
        "active" => {
            let (exit_code, _) = last_exit(props);
            Some(Observation {
                state: "succeeded".into(),
                exit_code: exit_code.or(Some(0)),
                attempts: restarts + 1,
                message: String::new(),
            })
        }
        "failed" => {
            let (exit_code, exit) = last_exit(props);
            let result = get("Result");
            // The restart after the last allowed attempt is refused, and
            // counted.
            let attempts = if result == "start-limit-hit" {
                restarts.max(1)
            } else {
                restarts + 1
            };
            let message = match result {
                "timeout" => "timed out".to_string(),
                "oom-kill" => "killed for running out of memory".to_string(),
                _ if !exit.is_empty() => exit,
                other => other.to_string(),
            };
            failed(exit_code, attempts, message)
        }
        "activating" | "deactivating" | "reloading" | "refreshing" => Some(Observation {
            state: "running".into(),
            exit_code: None,
            attempts: restarts + 1,
            message: String::new(),
        }),
        // Inactive: the start is still queued, or the unit was stopped.
        _ if since_start >= START_GRACE => failed(
            None,
            restarts.max(1),
            "the job's unit stopped before it finished".into(),
        ),
        _ => None,
    }
}

/// Watch the job runs assigned here and report each change of state to
/// the server, and every [`RESEND`] while a run stays assigned (a report
/// lost on a reconnect is sent again).
pub(super) fn spawn_reporter(
    node_id: Arc<str>,
    local_state: Arc<RwLock<LocalState>>,
    supervisor: Arc<RwLock<Supervisor>>,
    tx: mpsc::Sender<AgentMessage>,
    shutdown: CancellationToken,
) {
    tokio::spawn(async move {
        let mut sent: HashMap<String, (Observation, Instant)> = HashMap::new();
        let mut tick = tokio::time::interval(POLL);
        loop {
            tokio::select! {
                _ = shutdown.cancelled() => return,
                _ = tick.tick() => {}
            }
            let runs: Vec<(String, String)> = local_state
                .read()
                .await
                .desired_services
                .values()
                .filter_map(|s| Some((s.name.clone(), s.job.as_ref()?.run_id.clone())))
                .collect();
            sent.retain(|run, _| runs.iter().any(|(_, r)| r == run));
            for (service, run_id) in runs {
                let observed = supervisor.read().await.job_observation(&service).await;
                let Some((started, observation)) = observed else {
                    continue;
                };
                // The unit runs another run (the new one waits to start).
                if started != run_id {
                    continue;
                }
                let due = match sent.get(&run_id) {
                    Some((last, at)) => *last != observation || at.elapsed() >= RESEND,
                    None => true,
                };
                if !due {
                    continue;
                }
                tracing::debug!(node = %node_id, service = %service, run = %run_id, state = %observation.state, "Reporting job run");
                let msg = AgentMessage {
                    payload: Some(Payload::JobRun(JobRunReport {
                        run_id: run_id.clone(),
                        service_name: service.clone(),
                        state: observation.state.clone(),
                        exit_code: observation.exit_code,
                        attempts: observation.attempts,
                        message: observation.message.clone(),
                    })),
                };
                if tx.send(msg).await.is_err() {
                    return;
                }
                sent.insert(run_id, (observation, Instant::now()));
            }
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    fn props(pairs: &[(&str, &str)]) -> HashMap<String, String> {
        pairs
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect()
    }

    const NOW: Duration = Duration::from_secs(1);

    #[test]
    fn units_map_to_run_states() {
        let running = props(&[
            ("LoadState", "loaded"),
            ("ActiveState", "activating"),
            ("NRestarts", "1"),
        ]);
        let seen = observe(&running, NOW).unwrap();
        assert_eq!((seen.state.as_str(), seen.attempts), ("running", 2));

        let succeeded = props(&[
            ("LoadState", "loaded"),
            ("ActiveState", "active"),
            ("SubState", "exited"),
            ("Result", "success"),
            ("ExecMainCode", "1"),
            ("ExecMainStatus", "0"),
            ("NRestarts", "0"),
        ]);
        let seen = observe(&succeeded, NOW).unwrap();
        assert_eq!(
            seen,
            Observation {
                state: "succeeded".into(),
                exit_code: Some(0),
                attempts: 1,
                message: String::new(),
            }
        );

        // Two restarts allowed: three executions, then the refused restart.
        let exhausted = props(&[
            ("LoadState", "loaded"),
            ("ActiveState", "failed"),
            ("Result", "start-limit-hit"),
            ("ExecMainCode", "1"),
            ("ExecMainStatus", "3"),
            ("NRestarts", "3"),
        ]);
        let seen = observe(&exhausted, NOW).unwrap();
        assert_eq!(
            (seen.state.as_str(), seen.exit_code, seen.attempts),
            ("failed", Some(3), 3)
        );
        assert_eq!(seen.message, "exited with status 3");

        // No restarts allowed.
        let failed = props(&[
            ("LoadState", "loaded"),
            ("ActiveState", "failed"),
            ("Result", "signal"),
            ("ExecMainCode", "2"),
            ("ExecMainStatus", "9"),
            ("NRestarts", "0"),
        ]);
        let seen = observe(&failed, NOW).unwrap();
        assert_eq!((seen.exit_code, seen.attempts), (None, 1));
        assert_eq!(seen.message, "killed by signal 9");

        let gone = props(&[("LoadState", "not-found"), ("ActiveState", "inactive")]);
        assert_eq!(observe(&gone, NOW).unwrap().state, "failed");

        // Inactive right after the start: not yet started.
        let queued = props(&[("LoadState", "loaded"), ("ActiveState", "inactive")]);
        assert_eq!(observe(&queued, NOW), None);
        assert_eq!(observe(&queued, START_GRACE).unwrap().state, "failed");
    }

    #[test]
    fn show_output_parses() {
        let parsed = parse_properties("LoadState=loaded\nActiveState=active\nResult=success\n");
        assert_eq!(parsed["ActiveState"], "active");
        assert_eq!(parsed.len(), 3);
    }

    #[tokio::test]
    async fn records_round_trip() {
        let dir = tempfile::tempdir().unwrap();
        assert_eq!(JobRecord::load(dir.path(), "etl").await, None);
        let record = JobRecord {
            run_id: "r1".into(),
            outcome: Some(Observation {
                state: "succeeded".into(),
                exit_code: Some(0),
                attempts: 1,
                message: String::new(),
            }),
        };
        record.save(dir.path(), "etl").await.unwrap();
        assert_eq!(JobRecord::load(dir.path(), "etl").await, Some(record));
        JobRecord::remove(dir.path(), "etl").await;
        assert_eq!(JobRecord::load(dir.path(), "etl").await, None);
    }
}
