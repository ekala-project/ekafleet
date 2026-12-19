use super::*;

/// On a minute boundary (2027-01-15T08:00:00Z).
const T0: u64 = 1_800_000_000;

fn config(machines: &[&str], services: serde_json::Value) -> FleetConfig {
    let machines: serde_json::Map<String, serde_json::Value> = machines
        .iter()
        .map(|m| {
            (
                m.to_string(),
                serde_json::json!({
                    "targetHost": m,
                    "capacity": {"cpu": 4000, "memory": 8192, "disk": 0},
                }),
            )
        })
        .collect();
    serde_json::from_value(serde_json::json!({
        "name": "t",
        "domain": "fleet.test",
        "machines": machines,
        "services": services,
    }))
    .unwrap()
}

async fn apply(raft: &FleetStateMachine, config: &FleetConfig) {
    raft.apply_config(Command::ApplyConfig {
        flake_ref: "test".into(),
        config_json: serde_json::to_string(config).unwrap(),
        applied_at: 0,
        applied_by: "test".into(),
        rollback_of: None,
        closures: Default::default(),
        images: Default::default(),
        watch: None,
    })
    .await
    .unwrap();
}

struct Fleet {
    driver: JobDriver,
    periodic: Periodic,
    away: HashMap<String, u64>,
    connections: HashMap<String, u64>,
}

impl Fleet {
    async fn new(nodes: &[&str]) -> Self {
        let mut fleet = Self {
            driver: JobDriver {
                raft: FleetStateMachine::new(),
                state: FleetState::new(),
                events: EventStore::new(),
                instance_tracker: None,
            },
            periodic: Periodic::default(),
            away: HashMap::new(),
            connections: HashMap::new(),
        };
        for node in nodes {
            fleet.connect(node).await;
        }
        fleet
    }

    async fn connect(&mut self, node: &str) {
        let (id, _rx) = self
            .driver
            .state
            .register_agent_connection(node, "127.0.0.1:1".into(), "default".into())
            .await;
        self.connections.insert(node.to_string(), id);
    }

    async fn disconnect(&mut self, node: &str) {
        let id = self.connections.remove(node).unwrap();
        self.driver.state.deregister_agent(node, id).await;
    }

    async fn tick(&mut self, now: u64) {
        self.driver
            .tick(&mut self.periodic, &mut self.away, now)
            .await
            .unwrap();
    }

    async fn runs(&self, service: &str) -> Vec<JobRun> {
        let mut runs: Vec<JobRun> = self
            .driver
            .raft
            .job_runs()
            .await
            .runs
            .into_values()
            .filter(|r| r.service == service)
            .collect();
        // Creation times are wall-clock seconds; within one, by revision
        // and tick.
        let tick = |r: &JobRun| match r.trigger {
            JobTrigger::Periodic { tick } => tick,
            _ => 0,
        };
        runs.sort_by_key(|r| {
            (
                r.created_at,
                r.revision,
                tick(r),
                r.node.clone(),
                r.id.clone(),
            )
        });
        runs
    }

    /// The job runs assigned to `node`, as (service, run id).
    async fn assigned(&self, node: &str) -> Vec<(String, String)> {
        self.driver
            .state
            .assigned_desired_state(node)
            .await
            .map(|d| {
                d.services
                    .into_iter()
                    .filter_map(|s| Some((s.name, s.job?.run_id)))
                    .collect()
            })
            .unwrap_or_default()
    }

    async fn spec(&self, node: &str, service: &str) -> Option<crate::proto::ServiceSpec> {
        self.driver
            .state
            .assigned_desired_state(node)
            .await?
            .services
            .into_iter()
            .find(|s| s.name == service)
    }

    async fn report(&self, node: &str, run: &JobRun, state: &str, exit_code: Option<i32>) {
        record_report(
            &self.driver.raft,
            &self.driver.events,
            node,
            crate::proto::JobRunReport {
                run_id: run.id.clone(),
                service_name: run.service.clone(),
                state: state.into(),
                exit_code,
                attempts: 1,
                message: String::new(),
            },
        )
        .await;
    }

    async fn event_kinds(&self, service: &str) -> Vec<String> {
        self.driver
            .events
            .query(Some(EventCategory::Job), Some(service), 100)
            .await
            .into_iter()
            .map(|e| e.kind)
            .collect()
    }

    async fn dispatch(
        &self,
        service: &str,
        params: &[(&str, &str)],
        payload: &[u8],
    ) -> Result<(String, Vec<JobRun>), JobError> {
        dispatch(
            &self.driver.raft,
            &self.driver.state,
            None,
            &self.driver.events,
            Dispatch {
                service: service.into(),
                params: params
                    .iter()
                    .map(|(k, v)| (k.to_string(), v.to_string()))
                    .collect(),
                payload: payload.to_vec(),
                by: "operator".into(),
            },
        )
        .await
    }
}

fn every_minute(prohibit_overlap: bool) -> PeriodicConfig {
    PeriodicConfig {
        cron: "* * * * *".into(),
        time_zone: "UTC".into(),
        prohibit_overlap,
        successful_jobs_history_limit: 3,
        failed_jobs_history_limit: 1,
    }
}

#[test]
fn periodic_ticks_start_from_now_and_are_not_caught_up() {
    let schedule = every_minute(true);
    let mut periodic = Periodic::default();
    // First sight (a new term): nothing is due, however long ago the last
    // tick was.
    assert_eq!(periodic.due("cron", &schedule, T0 + 5), None);
    assert_eq!(periodic.due("cron", &schedule, T0 + 59), None);
    assert_eq!(periodic.due("cron", &schedule, T0 + 60), Some(T0 + 60));
    assert_eq!(periodic.due("cron", &schedule, T0 + 61), None);
    // Ten ticks went by (the loop was held up): one run, then on schedule.
    assert_eq!(periodic.due("cron", &schedule, T0 + 700), Some(T0 + 120));
    assert_eq!(periodic.due("cron", &schedule, T0 + 701), None);
    assert_eq!(periodic.due("cron", &schedule, T0 + 720), Some(T0 + 720));

    // A new leader starts over from its own clock.
    let mut next_term = Periodic::default();
    assert_eq!(next_term.due("cron", &schedule, T0 + 3600), None);
    assert_eq!(next_term.due("cron", &schedule, T0 + 3660), Some(T0 + 3660));
}

#[test]
fn a_changed_schedule_starts_over() {
    let mut periodic = Periodic::default();
    assert_eq!(periodic.due("cron", &every_minute(true), T0), None);
    let hourly = PeriodicConfig {
        cron: "0 * * * *".into(),
        ..every_minute(true)
    };
    // The minute tick no longer applies; the next hour does.
    assert_eq!(periodic.due("cron", &hourly, T0 + 60), None);
    assert_eq!(periodic.due("cron", &hourly, T0 + 120), None);
    assert_eq!(periodic.due("cron", &hourly, T0 + 3600), Some(T0 + 3600));

    // The time zone is part of the schedule.
    let berlin = PeriodicConfig {
        time_zone: "Europe/Berlin".into(),
        ..hourly.clone()
    };
    assert_eq!(periodic.due("cron", &berlin, T0 + 3600), None);
}

#[test]
fn dispatch_params_are_checked_against_the_declaration() {
    let declared = ParameterizedConfig {
        required_params: vec!["table".into()],
        optional_params: vec!["dry_run".into()],
    };
    let params = |pairs: &[(&str, &str)]| -> BTreeMap<String, String> {
        pairs
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect()
    };
    assert!(validate_params(&declared, &params(&[("table", "users")])).is_ok());
    assert!(
        validate_params(
            &declared,
            &params(&[("table", "users"), ("dry_run", "1 2 3")])
        )
        .is_ok()
    );

    let error = validate_params(&declared, &params(&[("dry_run", "1"), ("tabel", "x")]))
        .unwrap_err()
        .to_string();
    assert!(error.contains("unknown parameter 'tabel'"), "{error}");
    assert!(
        error.contains("missing required parameter 'table'"),
        "{error}"
    );
    assert!(
        error.contains("the job takes: table (required), dry_run"),
        "{error}"
    );

    let error = validate_params(&declared, &params(&[("table", "a\nb")]))
        .unwrap_err()
        .to_string();
    assert!(error.contains("control characters"), "{error}");
    let long = "x".repeat(MAX_PARAM_BYTES + 1);
    let error = validate_params(&declared, &params(&[("table", &long)]))
        .unwrap_err()
        .to_string();
    assert!(error.contains("longer than"), "{error}");

    let none = ParameterizedConfig {
        required_params: vec![],
        optional_params: vec![],
    };
    let error = validate_params(&none, &params(&[("x", "1")]))
        .unwrap_err()
        .to_string();
    assert!(error.ends_with("the job takes: none"), "{error}");
}

#[tokio::test]
async fn a_batch_job_runs_once_per_version() {
    let mut fleet = Fleet::new(&["alpha"]).await;
    let mut cfg = config(
        &["alpha"],
        serde_json::json!({
            "etl": {"command": "/nix/store/v1/bin/etl", "scheduling": {"type": "batch"}},
        }),
    );
    apply(&fleet.driver.raft, &cfg).await;
    fleet.tick(T0).await;
    let runs = fleet.runs("etl").await;
    assert_eq!(runs.len(), 1);
    let first = runs[0].clone();
    assert_eq!(first.node, "alpha");
    assert_eq!(first.trigger, JobTrigger::Apply);
    assert_eq!(first.state, JobRunState::Pending);
    assert_eq!(
        fleet.assigned("alpha").await,
        vec![("etl".to_string(), first.id.clone())]
    );
    let spec = fleet.spec("alpha", "etl").await.unwrap();
    assert_eq!(spec.store_path, "/nix/store/v1/bin/etl");
    assert_eq!(spec.environment["EKAFLEET_JOB_RUN"], first.id);
    assert_eq!(spec.job.as_ref().unwrap().restart_attempts, 3);

    // Running, then done: it leaves the node's desired state.
    fleet.report("alpha", &first, "running", None).await;
    fleet.tick(T0 + 2).await;
    assert_eq!(fleet.runs("etl").await[0].state, JobRunState::Running);
    fleet.report("alpha", &first, "succeeded", Some(0)).await;
    fleet.tick(T0 + 4).await;
    let runs = fleet.runs("etl").await;
    assert_eq!(runs.len(), 1);
    assert_eq!(runs[0].state, JobRunState::Succeeded);
    assert_eq!(runs[0].exit_code, Some(0));
    assert!(fleet.assigned("alpha").await.is_empty());
    let kinds = fleet.event_kinds("etl").await;
    assert!(kinds.contains(&"job.succeeded".to_string()), "{kinds:?}");
    assert!(kinds.contains(&"job.started".to_string()), "{kinds:?}");

    // Applying the same configuration again starts nothing.
    apply(&fleet.driver.raft, &cfg).await;
    fleet.tick(T0 + 6).await;
    assert_eq!(fleet.runs("etl").await.len(), 1);

    // A new closure is a new version: it runs again.
    cfg.services.get_mut("etl").unwrap().command = Some("/nix/store/v2/bin/etl".into());
    apply(&fleet.driver.raft, &cfg).await;
    fleet.tick(T0 + 8).await;
    let runs = fleet.runs("etl").await;
    assert_eq!(runs.len(), 2);
    assert_ne!(runs[1].version, first.version);
    assert_eq!(runs[1].revision, 3);
    fleet.tick(T0 + 10).await;
    assert_eq!(fleet.runs("etl").await.len(), 2);
}

#[tokio::test]
async fn a_new_version_cancels_unfinished_runs_and_removed_jobs_end() {
    let mut fleet = Fleet::new(&["alpha"]).await;
    let mut cfg = config(
        &["alpha"],
        serde_json::json!({
            "etl": {"command": "/v1", "scheduling": {"type": "batch"}},
        }),
    );
    apply(&fleet.driver.raft, &cfg).await;
    fleet.tick(T0).await;
    let old = fleet.runs("etl").await[0].clone();

    cfg.services.get_mut("etl").unwrap().command = Some("/v2".into());
    apply(&fleet.driver.raft, &cfg).await;
    fleet.tick(T0 + 2).await;
    let runs = fleet.runs("etl").await;
    assert_eq!(runs.len(), 2);
    let ended = runs.iter().find(|r| r.id == old.id).unwrap();
    assert_eq!(ended.state, JobRunState::Cancelled);
    assert_eq!(ended.message, "superseded by a new version of the job");
    let new = runs.iter().find(|r| r.id != old.id).unwrap().clone();
    // The new run takes the node once the old one is gone.
    assert_eq!(
        fleet.assigned("alpha").await,
        vec![("etl".to_string(), new.id.clone())]
    );
    // A late report about the cancelled run changes nothing.
    fleet.report("alpha", &old, "succeeded", Some(0)).await;
    assert_eq!(
        fleet.driver.raft.job_run(&old.id).await.unwrap().state,
        JobRunState::Cancelled
    );

    cfg.services.remove("etl");
    apply(&fleet.driver.raft, &cfg).await;
    fleet.tick(T0 + 4).await;
    let removed = fleet.driver.raft.job_run(&new.id).await.unwrap();
    assert_eq!(removed.state, JobRunState::Cancelled);
    assert_eq!(
        removed.message,
        "the job was removed from the configuration"
    );
    assert!(fleet.assigned("alpha").await.is_empty());
    assert!(fleet.driver.raft.job_runs().await.apply_groups.is_empty());
}

#[tokio::test]
async fn a_sysbatch_job_runs_once_on_every_node_including_new_ones() {
    let mut fleet = Fleet::new(&["alpha", "beta"]).await;
    let services = serde_json::json!({
        "scan": {"command": "/scan", "scheduling": {"type": "sysbatch"}},
    });
    apply(
        &fleet.driver.raft,
        &config(&["alpha", "beta", "gamma"], services.clone()),
    )
    .await;
    fleet.tick(T0).await;
    let nodes: Vec<String> = fleet
        .runs("scan")
        .await
        .into_iter()
        .map(|r| r.node)
        .collect();
    assert_eq!(nodes, ["alpha", "beta"]);
    for run in fleet.runs("scan").await {
        fleet.report(&run.node, &run, "succeeded", Some(0)).await;
    }
    fleet.tick(T0 + 2).await;
    assert_eq!(fleet.runs("scan").await.len(), 2);

    // gamma joins: only it runs the job.
    fleet.connect("gamma").await;
    fleet.tick(T0 + 4).await;
    let runs = fleet.runs("scan").await;
    assert_eq!(runs.len(), 3);
    assert_eq!(runs[2].node, "gamma");
    assert_eq!(runs[2].group, runs[0].group);
    fleet.tick(T0 + 6).await;
    assert_eq!(fleet.runs("scan").await.len(), 3);
}

#[tokio::test]
async fn a_periodic_job_skips_ticks_while_a_run_is_unfinished() {
    let mut fleet = Fleet::new(&["alpha"]).await;
    let cfg = config(
        &["alpha"],
        serde_json::json!({
            "cron": {"command": "/cron", "scheduling": {
                "type": "batch", "periodic": {"cron": "* * * * *"},
            }},
        }),
    );
    apply(&fleet.driver.raft, &cfg).await;
    fleet.tick(T0 + 1).await;
    assert!(fleet.runs("cron").await.is_empty());
    fleet.tick(T0 + 61).await;
    let runs = fleet.runs("cron").await;
    assert_eq!(runs.len(), 1);
    assert_eq!(runs[0].trigger, JobTrigger::Periodic { tick: T0 + 60 });
    assert_eq!(runs[0].node, "alpha");
    // The same tick seen again starts nothing.
    fleet.tick(T0 + 63).await;
    assert_eq!(fleet.runs("cron").await.len(), 1);

    // Still running at the next tick: skipped.
    fleet.report("alpha", &runs[0], "running", None).await;
    fleet.tick(T0 + 121).await;
    assert_eq!(fleet.runs("cron").await.len(), 1);
    assert!(
        fleet
            .event_kinds("cron")
            .await
            .contains(&"job.skipped".to_string())
    );

    fleet.report("alpha", &runs[0], "succeeded", Some(0)).await;
    fleet.tick(T0 + 181).await;
    let runs = fleet.runs("cron").await;
    assert_eq!(runs.len(), 2);
    assert_eq!(runs[1].trigger, JobTrigger::Periodic { tick: T0 + 180 });
}

#[tokio::test]
async fn overlapping_periodic_runs_wait_for_the_node_when_allowed() {
    let mut fleet = Fleet::new(&["alpha"]).await;
    let cfg = config(
        &["alpha"],
        serde_json::json!({
            "cron": {"command": "/cron", "scheduling": {
                "type": "batch",
                "periodic": {"cron": "* * * * *", "prohibitOverlap": false},
            }},
        }),
    );
    apply(&fleet.driver.raft, &cfg).await;
    fleet.tick(T0).await;
    fleet.tick(T0 + 60).await;
    fleet.tick(T0 + 120).await;
    let runs = fleet.runs("cron").await;
    assert_eq!(runs.len(), 2);
    // One run of a job per node: the second waits.
    assert_eq!(runs[0].node, "alpha");
    assert_eq!(runs[1].node, "");
    assert_eq!(
        fleet.assigned("alpha").await,
        vec![("cron".to_string(), runs[0].id.clone())]
    );
    fleet.report("alpha", &runs[0], "failed", Some(1)).await;
    fleet.tick(T0 + 122).await;
    let waiting = fleet.driver.raft.job_run(&runs[1].id).await.unwrap();
    assert_eq!(waiting.node, "alpha");
    assert_eq!(
        fleet.assigned("alpha").await,
        vec![("cron".to_string(), runs[1].id.clone())]
    );
}

#[tokio::test]
async fn dispatches_are_validated_and_carry_their_parameters() {
    let mut fleet = Fleet::new(&["alpha"]).await;
    assert!(matches!(
        fleet.dispatch("etl", &[], b"").await,
        Err(JobError::NoConfig)
    ));
    let cfg = config(
        &["alpha"],
        serde_json::json!({
            "etl": {"command": "/etl", "scheduling": {
                "type": "batch",
                "parameterized": {"requiredParams": ["table"], "optionalParams": ["dry_run"]},
            }},
            "web": {"command": "/web"},
            "batch": {"command": "/batch", "scheduling": {"type": "batch"}},
        }),
    );
    apply(&fleet.driver.raft, &cfg).await;
    // A parameterized job runs only when dispatched.
    fleet.tick(T0).await;
    assert!(fleet.runs("etl").await.is_empty());

    assert!(matches!(
        fleet.dispatch("nope", &[], b"").await,
        Err(JobError::UnknownService(_))
    ));
    for not_parameterized in ["web", "batch"] {
        assert!(matches!(
            fleet.dispatch(not_parameterized, &[], b"").await,
            Err(JobError::NotParameterized(_))
        ));
    }
    assert!(matches!(
        fleet.dispatch("etl", &[("dry_run", "1")], b"").await,
        Err(JobError::InvalidDispatch(_))
    ));
    let big = vec![0u8; MAX_PAYLOAD_BYTES + 1];
    assert!(matches!(
        fleet.dispatch("etl", &[("table", "users")], &big).await,
        Err(JobError::InvalidDispatch(_))
    ));
    assert!(fleet.runs("etl").await.is_empty());

    let (instance, runs) = fleet
        .dispatch(
            "etl",
            &[("table", "users"), ("dry_run", "yes please")],
            b"{}",
        )
        .await
        .unwrap();
    assert_eq!(runs.len(), 1);
    let run = &runs[0];
    assert_eq!(run.node, "alpha");
    assert_eq!(
        run.trigger,
        JobTrigger::Dispatch {
            instance: instance.clone(),
            by: "operator".into()
        }
    );
    let spec = fleet.spec("alpha", "etl").await.expect("assigned");
    assert_eq!(spec.environment["DISPATCH_TABLE"], "users");
    assert_eq!(spec.environment["DISPATCH_DRY_RUN"], "yes please");
    assert_eq!(spec.environment["DISPATCH_INSTANCE_ID"], instance);
    assert_eq!(spec.environment["DISPATCH_PARENT_JOB"], "etl");
    assert_eq!(spec.environment["DISPATCH_PAYLOAD"], PAYLOAD_PATH);
    assert_eq!(spec.job.as_ref().unwrap().payload, b"{}");
    assert_eq!(
        find(&fleet.driver.raft.job_runs().await, &instance).len(),
        1
    );
    assert!(
        fleet
            .event_kinds("etl")
            .await
            .contains(&"job.dispatched".to_string())
    );

    // The payload is dropped once the run is done.
    fleet.report("alpha", run, "failed", Some(2)).await;
    let done = fleet.driver.raft.job_run(&run.id).await.unwrap();
    assert_eq!(done.state, JobRunState::Failed);
    assert!(done.payload.is_empty());
    fleet.tick(T0 + 2).await;
    assert_eq!(fleet.spec("alpha", "etl").await, None);
    assert!(
        fleet
            .event_kinds("etl")
            .await
            .contains(&"job.failed".to_string())
    );
}

#[tokio::test]
async fn sysbatch_dispatches_need_a_node() {
    let fleet = Fleet::new(&[]).await;
    let cfg = config(
        &["alpha"],
        serde_json::json!({
            "etl": {"command": "/etl", "scheduling": {
                "type": "sysbatch", "parameterized": {},
            }},
        }),
    );
    apply(&fleet.driver.raft, &cfg).await;
    assert!(matches!(
        fleet.dispatch("etl", &[], b"").await,
        Err(JobError::Unplaceable(_))
    ));
}

#[tokio::test]
async fn reports_only_count_from_the_runs_node() {
    let mut fleet = Fleet::new(&["alpha", "beta"]).await;
    let cfg = config(
        &["alpha", "beta"],
        serde_json::json!({
            "etl": {"command": "/etl", "scheduling": {"type": "batch"}},
        }),
    );
    apply(&fleet.driver.raft, &cfg).await;
    fleet.tick(T0).await;
    let run = fleet.runs("etl").await[0].clone();
    let other = if run.node == "alpha" { "beta" } else { "alpha" };
    fleet.report(other, &run, "succeeded", Some(0)).await;
    assert_eq!(
        fleet.driver.raft.job_run(&run.id).await.unwrap().state,
        JobRunState::Pending
    );
    // Nor about another service, nor in an unknown state.
    let mut renamed = run.clone();
    renamed.service = "web".into();
    fleet
        .report(&run.node, &renamed, "succeeded", Some(0))
        .await;
    fleet.report(&run.node, &run, "exploded", None).await;
    assert_eq!(
        fleet.driver.raft.job_run(&run.id).await.unwrap().state,
        JobRunState::Pending
    );
}

#[tokio::test]
async fn runs_on_a_node_that_stays_away_fail() {
    let mut fleet = Fleet::new(&["alpha"]).await;
    let cfg = config(
        &["alpha"],
        serde_json::json!({
            "etl": {"command": "/etl", "scheduling": {"type": "batch"}},
        }),
    );
    apply(&fleet.driver.raft, &cfg).await;
    fleet.tick(T0).await;
    let run = fleet.runs("etl").await[0].clone();
    fleet.disconnect("alpha").await;
    fleet.tick(T0 + 10).await;
    fleet.tick(T0 + 10 + NODE_LOST_GRACE_SECS - 1).await;
    assert_eq!(
        fleet.driver.raft.job_run(&run.id).await.unwrap().state,
        JobRunState::Pending
    );
    fleet.tick(T0 + 10 + NODE_LOST_GRACE_SECS).await;
    let lost = fleet.driver.raft.job_run(&run.id).await.unwrap();
    assert_eq!(lost.state, JobRunState::Failed);
    assert_eq!(lost.message, "lost contact with node alpha");
    // Not retried.
    fleet.connect("alpha").await;
    fleet.tick(T0 + 20 + NODE_LOST_GRACE_SECS).await;
    assert_eq!(fleet.runs("etl").await.len(), 1);
}

#[test]
fn finished_runs_beyond_the_history_are_forgotten() {
    let cfg = config(
        &[],
        serde_json::json!({
            "cron": {"command": "/cron", "scheduling": {
                "type": "batch",
                "periodic": {"cron": "* * * * *", "successfulJobsHistoryLimit": 2},
            }},
            "etl": {"command": "/etl", "scheduling": {"type": "batch", "parameterized": {}}},
        }),
    );
    let finished = |id: usize, service: &str, trigger: JobTrigger, state: JobRunState| JobRun {
        id: format!("{service}-{id:03}"),
        service: service.into(),
        namespace: String::new(),
        group: format!("g{id}"),
        trigger,
        version: String::new(),
        revision: 1,
        node: "alpha".into(),
        state,
        created_at: id as u64,
        started_at: Some(id as u64),
        finished_at: Some(id as u64),
        exit_code: None,
        attempts: 1,
        message: String::new(),
        params: BTreeMap::new(),
        payload: String::new(),
    };
    let mut runs = JobRuns::default();
    for i in 0..5 {
        let run = finished(
            i,
            "cron",
            JobTrigger::Periodic { tick: i as u64 },
            JobRunState::Succeeded,
        );
        runs.runs.insert(run.id.clone(), run);
    }
    for i in 5..8 {
        let run = finished(
            i,
            "cron",
            JobTrigger::Periodic { tick: i as u64 },
            JobRunState::Failed,
        );
        runs.runs.insert(run.id.clone(), run);
    }
    for i in 0..(DISPATCH_HISTORY + 2) {
        let trigger = JobTrigger::Dispatch {
            instance: format!("d{i}"),
            by: "op".into(),
        };
        let run = finished(i, "etl", trigger, JobRunState::Succeeded);
        runs.runs.insert(run.id.clone(), run);
    }
    // A job that no longer exists keeps nothing of its apply group.
    runs.apply_groups.insert("gone".into(), "apply:x".into());

    let (mut ids, services) = to_forget(&cfg, &runs);
    ids.sort();
    assert_eq!(
        ids,
        [
            "cron-000", "cron-001", "cron-002", // beyond 2 succeeded
            "cron-005", "cron-006", // beyond 1 failed
            "etl-000", "etl-001", // beyond the dispatch history
        ]
    );
    assert_eq!(services, ["gone"]);
}

#[test]
fn versions_follow_the_configuration() {
    let cfg = config(
        &[],
        serde_json::json!({
            "etl": {"command": "/etl", "scheduling": {"type": "batch"}},
            "cron": {"command": "/c", "scheduling": {"type": "batch", "periodic": {"cron": "0 0 * * *"}}},
        }),
    );
    let etl = &cfg.services["etl"];
    assert_eq!(version(etl), version(&etl.clone()));
    let mut changed = etl.clone();
    changed.environment.insert("A".into(), "1".into());
    assert_ne!(version(etl), version(&changed));
    assert!(apply_group(etl).unwrap().starts_with("apply:"));
    assert_eq!(apply_group(&cfg.services["cron"]), None);
}
