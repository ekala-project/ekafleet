#![allow(dead_code)]

use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};

use crate::proto::ServiceSpec;

#[derive(Debug, thiserror::Error)]
pub enum SupervisorError {
    #[error("systemctl failed: {0}")]
    Systemctl(String),
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
}

/// Manages local services via systemd unit files.
///
/// Supports two execution modes:
/// - **Native process**: `ExecStart` points directly to a Nix store binary
/// - **OCI container**: `ExecStart` invokes `systemd-nspawn --oci-bundle`
///
/// Both modes produce `ekafleet-{name}.service` units under the same
/// cgroup hierarchy, preserving workload attestation, journald logging,
/// and lifecycle hook semantics.
pub struct Supervisor {
    unit_dir: PathBuf,
    /// Directory holding indirect Nix GC roots for deployed service closures,
    /// so `nix-collect-garbage` never reaps a store path a running service
    /// depends on. See [`Supervisor::add_gc_root`].
    gcroot_dir: PathBuf,
    /// Where service volumes live (see `super::storage`).
    volumes_dir: PathBuf,
    /// The OCI image store (see `super::images`).
    oci_dir: PathBuf,
    /// What each job's unit was started for (see `super::jobs`).
    jobs_dir: PathBuf,
    /// Dispatch payloads, one directory per job.
    payload_dir: PathBuf,
    managed_units: HashMap<String, UnitState>,
}

#[derive(Debug, Clone)]
struct UnitState {
    unit_name: String,
    /// For native services: the Nix store path.
    /// For container services: the resolved image digest.
    version_key: String,
    running: bool,
    /// For a job: the run the unit was started for, and when (by this
    /// agent process). A started run is never started again.
    job: Option<(String, std::time::Instant)>,
}

/// Where unit files are linked for systemd to load.
const SYSTEMD_RUNTIME_UNIT_DIR: &str = "/run/systemd/system";

impl Supervisor {
    pub fn new(data_dir: &Path) -> Self {
        let unit_dir = data_dir.join("units");
        let gcroot_dir = data_dir.join("gcroots");
        Self {
            unit_dir,
            gcroot_dir,
            volumes_dir: super::storage::volumes_dir(data_dir),
            oci_dir: super::images::oci_dir(data_dir),
            jobs_dir: data_dir.join("jobs"),
            payload_dir: PathBuf::from(super::jobs::PAYLOAD_DIR),
            managed_units: HashMap::new(),
        }
    }

    /// Rebuild in-memory `managed_units` state from the `ekafleet-*.service`
    /// unit files this agent previously installed. Called once at startup so a
    /// restarted agent re-adopts the services it was already running instead of
    /// treating them as unknown: matching versions are left untouched by the
    /// next reconcile, and units dropped from desired state are recognised as
    /// orphans and stopped rather than surviving indefinitely.
    ///
    /// The version key is recovered from the service's Nix GC root (native
    /// services) or, failing that, from the unit's `ExecStart` line, so an
    /// unchanged deployment does not trigger a spurious restart.
    pub async fn adopt_existing_units(&mut self) -> Result<Vec<String>, SupervisorError> {
        let mut adopted = Vec::new();

        let mut entries = match tokio::fs::read_dir(&self.unit_dir).await {
            Ok(e) => e,
            // No unit dir yet means nothing was ever deployed — clean start.
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(adopted),
            Err(e) => return Err(e.into()),
        };

        while let Some(entry) = entries.next_entry().await? {
            let file_name = entry.file_name();
            let Some(unit_name) = file_name.to_str() else {
                continue;
            };
            let Some(name) = service_name_from_unit(unit_name) else {
                continue;
            };
            // Do not clobber a unit we already track (e.g. adopted twice).
            if self.managed_units.contains_key(name) {
                continue;
            }

            let unit_path = entry.path();
            let version_key = self
                .recover_version_key(name, &unit_path)
                .await
                .unwrap_or_default();
            // A job's run stays started: it is watched, not started again.
            let job = tokio::fs::read_to_string(&unit_path)
                .await
                .ok()
                .and_then(|content| job_run_from_unit(&content))
                .map(|run| (run, std::time::Instant::now()));

            let running = matches!(
                query_unit_state(unit_name).await,
                crate::proto::ServiceState::ServiceRunning
                    | crate::proto::ServiceState::ServiceStarting
            );

            tracing::info!(
                service = %name,
                unit = %unit_name,
                running,
                "Re-adopting existing service unit after restart"
            );

            self.managed_units.insert(
                name.to_string(),
                UnitState {
                    unit_name: unit_name.to_string(),
                    version_key,
                    running,
                    job,
                },
            );
            adopted.push(name.to_string());
        }

        Ok(adopted)
    }

    /// Recover the version key (store path or container image) for an existing
    /// unit. Prefers the native GC-root symlink target; falls back to the
    /// unit's `ExecStart` value. Returns `None` if neither is available, in
    /// which case the next reconcile will restart the service to reassert its
    /// desired version.
    async fn recover_version_key(&self, name: &str, unit_path: &Path) -> Option<String> {
        if let Ok(content) = tokio::fs::read_to_string(unit_path).await
            && let Some(key) = version_key_from_unit(&content)
        {
            return Some(key);
        }
        // Native services: the GC root points at the deployed store path, which
        // is exactly the version key.
        let gc_root = self.gcroot_dir.join(name);
        if let Ok(target) = tokio::fs::read_link(&gc_root).await
            && let Some(s) = target.to_str()
            && !s.is_empty()
        {
            return Some(s.to_string());
        }

        // Fall back to the ExecStart command from the unit file.
        let content = tokio::fs::read_to_string(unit_path).await.ok()?;
        exec_start_from_unit(&content)
    }

    /// Reconcile local services with desired state.
    /// Starts new services, restarts changed ones, stops removed ones.
    ///
    /// Services in `keep` that are not desired are left exactly as they are
    /// (e.g. a container whose new image is still being pulled).
    pub async fn reconcile(
        &mut self,
        desired: &HashMap<String, ServiceSpec>,
        keep: &HashSet<String>,
    ) -> Result<Vec<SupervisorAction>, SupervisorError> {
        let mut actions = Vec::new();

        // Start or update desired services
        for (name, spec) in desired {
            let unit_name = format!("ekafleet-{name}.service");
            let version_key = version_key_for(spec);

            if let Some(job) = &spec.job {
                let started = self
                    .managed_units
                    .get(name)
                    .and_then(|u| u.job.as_ref())
                    .is_some_and(|(run, _)| *run == job.run_id);
                if started {
                    tracing::debug!(service = %name, run = %job.run_id, "Job run already started");
                } else if super::jobs::JobRecord::load(&self.jobs_dir, name)
                    .await
                    .is_some_and(|r| r.run_id == job.run_id)
                {
                    // Started before this agent restarted, and its unit is
                    // gone (a reboot): watched, never started twice.
                    tracing::info!(service = %name, run = %job.run_id, "Job run started before a restart");
                    self.managed_units.insert(
                        name.clone(),
                        UnitState {
                            unit_name: unit_name.clone(),
                            version_key,
                            running: false,
                            job: Some((job.run_id.clone(), std::time::Instant::now())),
                        },
                    );
                } else {
                    self.start_job(name, &unit_name, spec, version_key).await?;
                    actions.push(SupervisorAction::Started(name.clone()));
                }
                continue;
            }

            match self.managed_units.get(name) {
                Some(existing) if existing.version_key == version_key && existing.running => {
                    tracing::debug!(service = %name, "Already up-to-date");
                }
                Some(existing) if existing.version_key == version_key => {
                    // Adopted but not running, e.g. after a reboot cleared
                    // the runtime unit directory.
                    tracing::info!(service = %name, "Starting adopted service");
                    self.root_service_closure(name, spec).await;
                    self.write_unit_file(&unit_name, spec).await?;
                    systemctl(&["daemon-reload"]).await?;
                    systemctl(&["start", &unit_name]).await?;
                    if let Some(unit) = self.managed_units.get_mut(name) {
                        unit.running = true;
                    }
                    actions.push(SupervisorAction::Started(name.clone()));
                }
                Some(existing) => {
                    // Version changed — restart
                    tracing::info!(
                        service = %name,
                        old = %existing.version_key,
                        new = %version_key,
                        "Restarting service (version changed)"
                    );
                    self.root_service_closure(name, spec).await;
                    self.write_unit_file(&unit_name, spec).await?;
                    systemctl(&["daemon-reload"]).await?;
                    systemctl(&["restart", &unit_name]).await?;
                    self.managed_units.insert(
                        name.clone(),
                        UnitState {
                            unit_name: unit_name.clone(),
                            version_key,
                            running: true,
                            job: None,
                        },
                    );
                    actions.push(SupervisorAction::Restarted(name.clone()));
                }
                None => {
                    // New service
                    tracing::info!(service = %name, "Starting new service");
                    self.root_service_closure(name, spec).await;
                    self.write_unit_file(&unit_name, spec).await?;
                    systemctl(&["daemon-reload"]).await?;
                    systemctl(&["start", &unit_name]).await?;
                    self.managed_units.insert(
                        name.clone(),
                        UnitState {
                            unit_name: unit_name.clone(),
                            version_key,
                            running: true,
                            job: None,
                        },
                    );
                    actions.push(SupervisorAction::Started(name.clone()));
                }
            }
        }

        // Stop services no longer in desired state
        let to_remove: Vec<String> = self
            .managed_units
            .keys()
            .filter(|name| !desired.contains_key(*name) && !keep.contains(*name))
            .cloned()
            .collect();

        for name in to_remove {
            if let Some(state) = self.managed_units.remove(&name) {
                tracing::info!(service = %name, "Stopping removed service");
                // An orphan from before a reboot is no longer loaded.
                if let Err(e) = systemctl(&["stop", &state.unit_name]).await {
                    tracing::warn!(service = %name, error = %e, "Cannot stop removed service");
                }
                if state.job.is_some() {
                    // A failed run's unit would linger as failed.
                    let _ = systemctl(&["reset-failed", &state.unit_name]).await;
                    super::jobs::JobRecord::remove(&self.jobs_dir, &name).await;
                    let _ = tokio::fs::remove_dir_all(self.payload_dir.join(&name)).await;
                }
                self.remove_unit_file(&state.unit_name).await?;
                self.remove_gc_root(&name).await;
                actions.push(SupervisorAction::Stopped(name));
            }
        }

        Ok(actions)
    }

    /// Start a job's unit for the run in `spec`, stopping whatever run the
    /// unit had. The run starts once: systemd restarts it on failure, up to
    /// its restart attempts, and nothing here starts it again.
    async fn start_job(
        &mut self,
        name: &str,
        unit_name: &str,
        spec: &ServiceSpec,
        version_key: String,
    ) -> Result<(), SupervisorError> {
        let Some(job) = &spec.job else {
            return Ok(());
        };
        tracing::info!(service = %name, run = %job.run_id, "Starting job run");
        self.root_service_closure(name, spec).await;
        self.write_payload(name, &job.payload).await?;
        self.write_unit_file(unit_name, spec).await?;
        systemctl(&["daemon-reload"]).await?;
        if self.managed_units.contains_key(name)
            && let Err(e) = systemctl(&["stop", unit_name]).await
        {
            tracing::warn!(service = %name, error = %e, "Cannot stop the job's previous run");
        }
        // Clears the restart counter and start limit of a previous run.
        let _ = systemctl(&["reset-failed", unit_name]).await;
        super::jobs::JobRecord {
            run_id: job.run_id.clone(),
            outcome: None,
        }
        .save(&self.jobs_dir, name)
        .await?;
        self.managed_units.insert(
            name.to_string(),
            UnitState {
                unit_name: unit_name.to_string(),
                version_key,
                running: true,
                job: Some((job.run_id.clone(), std::time::Instant::now())),
            },
        );
        systemctl(&["start", "--no-block", unit_name]).await
    }

    /// Write a dispatch payload where the job's unit binds it from, or
    /// remove a previous run's.
    async fn write_payload(&self, name: &str, payload: &[u8]) -> Result<(), SupervisorError> {
        let dir = self.payload_dir.join(name);
        if payload.is_empty() {
            let _ = tokio::fs::remove_dir_all(&dir).await;
            return Ok(());
        }
        tokio::fs::create_dir_all(&dir).await?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            tokio::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).await?;
        }
        crate::fsutil::write_atomic(&dir.join("payload"), payload, 0o400).await?;
        Ok(())
    }

    /// The run a job's unit was started for and where it is, if `name` is a
    /// job this supervisor started. A finished run's outcome is kept, so it
    /// survives a reboot.
    pub async fn job_observation(&self, name: &str) -> Option<(String, super::jobs::Observation)> {
        let unit = self.managed_units.get(name)?;
        let (run, started) = unit.job.as_ref()?;
        let record = super::jobs::JobRecord::load(&self.jobs_dir, name).await;
        if let Some(super::jobs::JobRecord {
            run_id,
            outcome: Some(outcome),
        }) = &record
            && run_id == run
        {
            return Some((run.clone(), outcome.clone()));
        }
        let output = tokio::process::Command::new("systemctl")
            .args([
                "show",
                &unit.unit_name,
                "--property",
                super::jobs::UNIT_PROPERTIES,
            ])
            .output()
            .await
            .ok()?;
        if !output.status.success() {
            return None;
        }
        let props = super::jobs::parse_properties(&String::from_utf8_lossy(&output.stdout));
        let observation = super::jobs::observe(&props, started.elapsed())?;
        if observation.is_final() {
            let record = super::jobs::JobRecord {
                run_id: run.clone(),
                outcome: Some(observation.clone()),
            };
            if let Err(e) = record.save(&self.jobs_dir, name).await {
                tracing::warn!(service = %name, error = %e, "Cannot record the job run's outcome");
            }
        }
        Some((run.clone(), observation))
    }

    /// The image reference each managed container service runs, as
    /// `(service, image)`.
    pub fn container_images(&self) -> Vec<(String, String)> {
        self.managed_units
            .iter()
            .filter_map(|(name, unit)| {
                let image = unit.version_key.split('#').next()?;
                // Native services are keyed by store path.
                (!image.starts_with('/')).then(|| (name.clone(), image.to_string()))
            })
            .collect()
    }

    /// Generate a systemd unit file from a service spec.
    /// Dispatches to native or container unit generation based on the spec.
    async fn write_unit_file(
        &self,
        unit_name: &str,
        spec: &ServiceSpec,
    ) -> Result<(), SupervisorError> {
        if is_container_service(spec) {
            self.write_container_unit_file(unit_name, spec).await
        } else {
            self.write_native_unit_file(unit_name, spec).await
        }
    }

    /// Generate a systemd unit file for a native (Nix) process service.
    async fn write_native_unit_file(
        &self,
        unit_name: &str,
        spec: &ServiceSpec,
    ) -> Result<(), SupervisorError> {
        tokio::fs::create_dir_all(&self.unit_dir).await?;
        self.install_unit(
            unit_name,
            &native_unit_content(spec, &self.volumes_dir, &self.payload_dir),
        )
        .await
    }

    /// Generate a systemd unit file that runs an OCI container via systemd-nspawn.
    ///
    /// The unit wraps `systemd-nspawn --oci-bundle=<path> --machine=ekafleet-<name>`
    /// with bind mounts for the SPIFFE workload API socket and secrets.
    /// The container inherits the unit's cgroup, so attestation, journald
    /// logging, and resource controls work identically to native services.
    async fn write_container_unit_file(
        &self,
        unit_name: &str,
        spec: &ServiceSpec,
    ) -> Result<(), SupervisorError> {
        tokio::fs::create_dir_all(&self.unit_dir).await?;
        self.install_unit(
            unit_name,
            &container_unit_content(spec, &self.volumes_dir, &self.oci_dir, &self.payload_dir),
        )
        .await
    }

    /// Write unit file to disk and symlink into systemd.
    async fn install_unit(&self, unit_name: &str, content: &str) -> Result<(), SupervisorError> {
        let path = self.unit_dir.join(unit_name);
        tokio::fs::write(&path, content).await?;

        // Link into systemd's runtime unit directory: /etc/systemd/system is
        // read-only on NixOS, and the agent reinstalls its units after a
        // reboot anyway.
        let systemd_path = Path::new(SYSTEMD_RUNTIME_UNIT_DIR).join(unit_name);
        // Remove existing symlink if present
        let _ = tokio::fs::remove_file(&systemd_path).await;
        tokio::fs::symlink(&path, &systemd_path).await?;

        tracing::debug!(unit = %unit_name, path = %path.display(), "Unit file written");
        Ok(())
    }

    async fn remove_unit_file(&self, unit_name: &str) -> Result<(), SupervisorError> {
        let path = self.unit_dir.join(unit_name);
        let _ = tokio::fs::remove_file(&path).await;

        let systemd_path = Path::new(SYSTEMD_RUNTIME_UNIT_DIR).join(unit_name);
        let _ = tokio::fs::remove_file(&systemd_path).await;

        systemctl(&["daemon-reload"]).await?;
        Ok(())
    }

    /// Register an indirect GC root for a native service's store path, so
    /// `nix-collect-garbage` cannot reap a closure a running service depends
    /// on. Container services (which have no store path) are skipped.
    ///
    /// Failure to root is logged but not fatal: the service can still run;
    /// it is just exposed to GC until the next successful reconcile.
    async fn root_service_closure(&self, name: &str, spec: &ServiceSpec) {
        if is_container_service(spec) {
            return;
        }
        if !spec.store_paths.is_empty() {
            if let Err(e) = self.add_closure_roots(name, &spec.store_paths).await {
                tracing::warn!(
                    service = %name,
                    error = %e,
                    "Failed to register GC roots for service closure — paths are exposed to nix GC"
                );
            }
            return;
        }
        if spec.store_path.is_empty() {
            return;
        }
        if let Err(e) = self.add_gc_root(name, &spec.store_path).await {
            tracing::warn!(
                service = %name,
                store_path = %spec.store_path,
                error = %e,
                "Failed to register GC root for service closure — path is exposed to nix GC"
            );
        }
    }

    /// Create an indirect GC root at `{gcroot_dir}/<service>` pointing at
    /// `store_path` via `nix-store --add-root ... --realise`. The `--realise`
    /// also ensures the path is present in the local store.
    async fn add_gc_root(&self, name: &str, store_path: &str) -> Result<(), SupervisorError> {
        tokio::fs::create_dir_all(&self.gcroot_dir).await?;
        let root_link = self.gcroot_dir.join(name);
        let root_link_str = root_link
            .to_str()
            .ok_or_else(|| SupervisorError::Systemctl("invalid gcroot path".into()))?;

        let output = tokio::process::Command::new("nix-store")
            .args(["--add-root", root_link_str, "--realise", store_path])
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .output()
            .await?;

        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            return Err(SupervisorError::Systemctl(format!(
                "nix-store --add-root failed: {}",
                stderr.trim()
            )));
        }

        tracing::debug!(
            service = %name,
            store_path = %store_path,
            root = %root_link.display(),
            "Registered GC root for service closure"
        );
        Ok(())
    }

    /// Directory holding a service's closure roots (`root`, `root-2`, ...).
    fn closure_root_dir(&self, name: &str) -> PathBuf {
        self.gcroot_dir.join(format!("{name}.closure"))
    }

    /// Root every store path a service needs, replacing its previous roots.
    async fn add_closure_roots(&self, name: &str, paths: &[String]) -> Result<(), SupervisorError> {
        let dir = self.closure_root_dir(name);
        let _ = tokio::fs::remove_dir_all(&dir).await;
        tokio::fs::create_dir_all(&dir).await?;
        let root = dir.join("root");
        let output = tokio::process::Command::new("nix-store")
            .arg("--add-root")
            .arg(&root)
            .arg("--realise")
            .args(paths)
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .output()
            .await?;
        if !output.status.success() {
            return Err(SupervisorError::Systemctl(format!(
                "nix-store --add-root failed: {}",
                String::from_utf8_lossy(&output.stderr).trim()
            )));
        }
        tracing::debug!(service = %name, paths = paths.len(), "Registered GC roots for service closure");
        Ok(())
    }

    /// Remove the indirect GC root for a service, allowing its (now unused)
    /// closure to be collected by a future `nix-collect-garbage`.
    async fn remove_gc_root(&self, name: &str) {
        let _ = tokio::fs::remove_dir_all(self.closure_root_dir(name)).await;
        let root_link = self.gcroot_dir.join(name);
        if let Err(e) = tokio::fs::remove_file(&root_link).await
            && e.kind() != std::io::ErrorKind::NotFound
        {
            tracing::warn!(
                service = %name,
                error = %e,
                "Failed to remove GC root for stopped service"
            );
        }
    }

    /// Get list of currently managed service names.
    pub fn managed_services(&self) -> Vec<String> {
        self.managed_units.keys().cloned().collect()
    }

    /// Restart a managed service (its liveness probe failed). Services
    /// this supervisor does not run are left alone.
    pub async fn restart(&self, service_name: &str) -> Result<(), SupervisorError> {
        match self.managed_units.get(service_name) {
            // A job run is never started twice.
            Some(unit) if unit.job.is_none() => systemctl(&["restart", &unit.unit_name]).await,
            _ => Ok(()),
        }
    }

    /// Check if a specific service is running.
    pub async fn is_running(&self, service_name: &str) -> bool {
        if let Some(state) = self.managed_units.get(service_name) {
            let result = systemctl(&["is-active", "--quiet", &state.unit_name]).await;
            result.is_ok()
        } else {
            false
        }
    }

    /// Query the actual systemd state of a managed service.
    /// Returns `ServiceState::Unknown` if the service is not managed.
    pub async fn service_state(&self, service_name: &str) -> crate::proto::ServiceState {
        let Some(unit) = self.managed_units.get(service_name) else {
            return crate::proto::ServiceState::Unknown;
        };
        query_unit_state(&unit.unit_name).await
    }
}

/// Whether a ServiceSpec describes an OCI container service.
fn is_container_service(spec: &ServiceSpec) -> bool {
    !spec.container_image.is_empty()
}

/// How a unit runs its service: kept running, or (a job run) once to
/// completion.
struct UnitKind {
    /// Extra `[Unit]` lines.
    unit: String,
    /// `Type=` and friends.
    service: &'static str,
    /// `Restart=` and friends.
    restart: String,
    install: &'static str,
}

fn unit_kind(spec: &ServiceSpec) -> UnitKind {
    match &spec.job {
        None => UnitKind {
            unit: String::new(),
            service: "Type=simple",
            restart: "Restart=on-failure\nRestartSec=5\n".into(),
            install: "\n[Install]\nWantedBy=multi-user.target\n",
        },
        // Restarted on failure at most `restart_attempts` times: one start
        // plus that many restarts, ever (until `reset-failed`).
        Some(job) => UnitKind {
            unit: format!(
                "X-EkafleetJobRun={run}\nStartLimitIntervalSec=infinity\nStartLimitBurst={burst}\n",
                run = job.run_id,
                burst = job.restart_attempts.saturating_add(1),
            ),
            service: "Type=oneshot\nRemainAfterExit=yes\nTimeoutStartSec=infinity",
            restart: if job.restart_attempts == 0 {
                "Restart=no\n".into()
            } else {
                "Restart=on-failure\nRestartSec=5\n".into()
            },
            install: "",
        },
    }
}

/// (host file, path in the service) of a job run's dispatch payload.
fn payload_bind(spec: &ServiceSpec, payload_dir: &Path) -> Option<(String, String)> {
    let job = spec.job.as_ref().filter(|j| !j.payload.is_empty())?;
    if crate::secrets::validate_name("service", &spec.name).is_err() || job.run_id.is_empty() {
        return None;
    }
    Some((
        payload_dir
            .join(&spec.name)
            .join("payload")
            .display()
            .to_string(),
        super::jobs::PAYLOAD_PATH.to_string(),
    ))
}

/// The unit file of a native service.
fn native_unit_content(spec: &ServiceSpec, volumes_dir: &Path, payload_dir: &Path) -> String {
    let env_lines = build_env_lines(spec);
    let extra_lines = build_extra_directives(spec);
    let netns_line = build_netns_directive(spec);
    let kind = unit_kind(spec);
    let mut binds: String = volume_binds(spec, volumes_dir)
        .into_iter()
        .map(|(source, dest)| format!("BindPaths={source}:{dest}\n"))
        .collect();
    binds.extend(
        secrets_bind(spec)
            .into_iter()
            .chain(template_binds(spec))
            .chain(payload_bind(spec, payload_dir))
            .map(|(source, dest)| format!("BindReadOnlyPaths={source}:{dest}\n")),
    );

    let unit_content = format!(
        r#"[Unit]
Description=ekafleet managed: {name}
After=network.target
X-EkafleetVersion={version}
{unit}
[Service]
{service}
ExecStart={command}
{restart}{netns}{binds}{extra}
{env}
{install}"#,
        name = spec.name,
        command = spec.command,
        version = version_key_for(spec),
        unit = kind.unit,
        service = kind.service,
        restart = kind.restart,
        install = kind.install,
        netns = netns_line,
        extra = extra_lines,
        env = env_lines,
    );
    unit_content
}

/// The unit file of a container service.
fn container_unit_content(
    spec: &ServiceSpec,
    volumes_dir: &Path,
    oci_dir: &Path,
    payload_dir: &Path,
) -> String {
    let machine_name = format!("ekafleet-{}", spec.name);
    // Agents only start containers whose pinned bundle is unpacked.
    let bundle_path = super::images::bundle_path(oci_dir, spec)
        .unwrap_or_else(|| oci_dir.join("bundles").join(&spec.name).join("unpinned"));
    let bundle_path = bundle_path.display();

    // Build nspawn command with bind mounts
    let spiffe_socket = crate::spiffe::socket::DEFAULT_SOCKET_PATH;

    // Determine network namespace: non-default namespaces use their own
    // netns for isolation; default namespace uses host networking.
    let netns_path = if crate::agent::netns::is_default_namespace(&spec.namespace) {
        "/proc/1/ns/net".to_string()
    } else {
        format!("/run/netns/ekafleet-{}", spec.namespace)
    };

    let mut nspawn_args = vec![
        format!("--oci-bundle={bundle_path}"),
        format!("--machine={machine_name}"),
        format!("--network-namespace-path={netns_path}"),
        // Bind-mount SPIFFE workload API socket
        format!("--bind={spiffe_socket}"),
        // Register with machined for machinectl access
        "--register=yes".to_string(),
        // Keep unit running (don't daemonize)
        "--keep-unit".to_string(),
    ];

    for (source, dest) in volume_binds(spec, volumes_dir) {
        nspawn_args.push(format!("--bind={source}:{dest}"));
    }
    for (source, dest) in secrets_bind(spec)
        .into_iter()
        .chain(template_binds(spec))
        .chain(payload_bind(spec, payload_dir))
    {
        nspawn_args.push(format!("--bind-ro={source}:{dest}"));
    }

    for mount in container_bind_mounts(spec) {
        let flag = if mount.read_only {
            "--bind-ro"
        } else {
            "--bind"
        };
        nspawn_args.push(format!(
            "{flag}={}:{}",
            mount.host_path, mount.container_path
        ));
    }

    let nspawn_cmd = format!("systemd-nspawn {}", nspawn_args.join(" \\\n  "));

    let env_lines = build_env_lines(spec);
    let extra_lines = build_extra_directives(spec);
    let kind = unit_kind(spec);
    // A finished run's container is gone by the time its unit stops.
    let stop_prefix = if spec.job.is_some() { "-" } else { "" };

    let unit_content = format!(
        r#"[Unit]
Description=ekafleet container: {name}
After=network.target
Wants=machines.target
X-EkafleetVersion={version}
{unit}
[Service]
{service}
ExecStart={nspawn_cmd}
ExecStop={stop_prefix}machinectl terminate {machine}
{restart}KillMode=mixed
{extra}
{env}
{install}"#,
        name = spec.name,
        nspawn_cmd = nspawn_cmd,
        machine = machine_name,
        version = version_key_for(spec),
        unit = kind.unit,
        service = kind.service,
        restart = kind.restart,
        install = kind.install,
        extra = extra_lines,
        env = env_lines,
    );
    unit_content
}

/// Compute the version key used to detect when a service needs restarting.
/// For native services this is the Nix store path; for containers it's
/// the image reference (which should include a digest for pinning), plus
/// the set of template mounts.
fn version_key_for(spec: &ServiceSpec) -> String {
    let base = if is_container_service(spec) {
        spec.container_image.clone()
    } else {
        spec.store_path.clone()
    };
    // The set of template mounts and declared secrets is part of the unit;
    // their content is not (changes are applied by the template manager
    // and the secret handler).
    let mut key = base;
    let binds = template_binds(spec);
    if !binds.is_empty() {
        let dests: Vec<&str> = binds.iter().map(|(_, dest)| dest.as_str()).collect();
        key = format!("{key}#templates={}", dests.join(","));
    }
    if secrets_bind(spec).is_some() {
        key = format!("{key}#secrets={}", spec.secrets.join(","));
    }
    if is_container_service(spec) {
        // The container options and environment go into the bundle's
        // config.json and the nspawn command line: a change restarts it.
        key = format!("{key}#container={}", container_options_hash(spec));
    }
    let volumes = volume_binds(spec, Path::new(""));
    if !volumes.is_empty() {
        let mounts: Vec<String> = spec
            .volumes
            .iter()
            .filter(|v| volumes.iter().any(|(_, dest)| *dest == v.mount_path))
            .map(|v| format!("{}:{}", v.name, v.mount_path))
            .collect();
        key = format!("{key}#volumes={}", mounts.join(","));
    }
    if let Some(job) = &spec.job {
        key = format!("{key}#job={}", job.run_id);
    }
    key
}

/// The configured bind mounts of a container service. They are validated with
/// the fleet config; anything invalid that still arrives is left out.
fn container_bind_mounts(spec: &ServiceSpec) -> Vec<&crate::proto::ContainerBindMount> {
    spec.container
        .iter()
        .flat_map(|c| &c.bind_mounts)
        .filter(|m| {
            let plain = crate::config::is_plain_bind_path(&m.host_path)
                && crate::config::is_plain_bind_path(&m.container_path);
            if !plain {
                tracing::warn!(
                    service = %spec.name,
                    host_path = %m.host_path,
                    container_path = %m.container_path,
                    "Ignoring invalid bind mount"
                );
            }
            plain
        })
        .collect()
}

/// A short digest of what a container runs besides its image: the container
/// options and environment.
fn container_options_hash(spec: &ServiceSpec) -> String {
    use prost::Message;
    let mut ctx = ring::digest::Context::new(&ring::digest::SHA256);
    ctx.update(&spec.container.clone().unwrap_or_default().encode_to_vec());
    let mut env: Vec<_> = spec.environment.iter().collect();
    env.sort();
    for (k, v) in env {
        for part in [k.as_bytes(), b"\0", v.as_bytes(), b"\0"] {
            ctx.update(part);
        }
    }
    ctx.finish().as_ref()[..8]
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

/// (host directory, mount path) of each valid volume of `spec`, by mount
/// path. Names and paths are validated with the fleet config; anything
/// invalid that still arrives is left out rather than mounted.
fn volume_binds(spec: &ServiceSpec, volumes_dir: &Path) -> Vec<(String, String)> {
    if crate::secrets::validate_name("service", &spec.name).is_err() {
        return Vec::new();
    }
    let mut binds: Vec<(String, String)> = spec
        .volumes
        .iter()
        .filter(|v| {
            crate::secrets::validate_name("volume", &v.name).is_ok()
                && crate::config::validate_mount_path(&v.mount_path).is_ok()
        })
        .map(|v| {
            (
                volumes_dir
                    .join(&spec.name)
                    .join(&v.name)
                    .display()
                    .to_string(),
                v.mount_path.clone(),
            )
        })
        .collect();
    binds.sort_by(|a, b| a.1.cmp(&b.1));
    binds.dedup_by(|a, b| a.1 == b.1);
    binds
}

/// (agent directory, `/run/secrets`) for a service declaring static secrets.
fn secrets_bind(spec: &ServiceSpec) -> Option<(String, String)> {
    if spec.secrets.is_empty() || crate::secrets::validate_name("service", &spec.name).is_err() {
        return None;
    }
    Some((
        format!("{}/{}", crate::secrets::AGENT_SECRETS_DIR, spec.name),
        crate::secrets::SERVICE_SECRETS_DIR.to_string(),
    ))
}

/// (rendered file, destination) of each valid template of `spec`.
fn template_binds(spec: &ServiceSpec) -> Vec<(String, String)> {
    use crate::agent::templates;
    if crate::ca::validate_identity_name(&spec.name).is_err() {
        return Vec::new();
    }
    let mut binds: Vec<(String, String)> = spec
        .templates
        .iter()
        .filter(|t| templates::validate_dest(&t.dest_path).is_ok())
        .map(|t| {
            let source = templates::rendered_path(
                Path::new(templates::TEMPLATES_DIR),
                &spec.name,
                &t.dest_path,
            );
            (source.display().to_string(), t.dest_path.clone())
        })
        .collect();
    binds.sort_by(|a, b| a.1.cmp(&b.1));
    binds.dedup_by(|a, b| a.1 == b.1);
    binds
}

/// The version key recorded in a unit file this agent wrote.
fn version_key_from_unit(content: &str) -> Option<String> {
    content.lines().find_map(|line| {
        line.trim()
            .strip_prefix("X-EkafleetVersion=")
            .map(str::to_string)
            .filter(|v| !v.is_empty())
    })
}

/// The job run a unit file this agent wrote was started for.
fn job_run_from_unit(content: &str) -> Option<String> {
    content.lines().find_map(|line| {
        line.trim()
            .strip_prefix("X-EkafleetJobRun=")
            .map(str::to_string)
            .filter(|v| !v.is_empty())
    })
}

/// Extract the ekafleet service name from a unit file name, i.e. map
/// `ekafleet-<name>.service` → `<name>`. Returns `None` for any file that is
/// not an ekafleet-managed service unit.
fn service_name_from_unit(unit_name: &str) -> Option<&str> {
    unit_name
        .strip_prefix("ekafleet-")
        .and_then(|s| s.strip_suffix(".service"))
        .filter(|s| !s.is_empty())
}

/// Parse the `ExecStart=` value from a systemd unit file's contents. Used as a
/// fallback source for a service's version key when adopting existing units.
fn exec_start_from_unit(content: &str) -> Option<String> {
    content.lines().find_map(|line| {
        line.trim()
            .strip_prefix("ExecStart=")
            .map(|v| v.trim().to_string())
            .filter(|v| !v.is_empty())
    })
}

/// Build a `NetworkNamespacePath=` directive for non-default namespaces.
/// Returns an empty string for the default namespace (host networking).
fn build_netns_directive(spec: &ServiceSpec) -> String {
    if crate::agent::netns::is_default_namespace(&spec.namespace) {
        String::new()
    } else {
        // The namespace's DNS listener, when the agent runs one.
        format!(
            "NetworkNamespacePath=/run/netns/ekafleet-{ns}\n\
             BindReadOnlyPaths=-{resolv}:/etc/resolv.conf\n",
            ns = spec.namespace,
            resolv = crate::dns::agent::namespace_resolv_conf(&spec.namespace).display(),
        )
    }
}

/// One `Environment=` line, quoted when the value needs it. Names that are
/// not plain and values with control characters (which would end the
/// line, adding directives) are left out.
fn env_line(key: &str, value: &str) -> Option<String> {
    let plain_key = !key.is_empty()
        && key
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '.' || c == '-');
    if !plain_key || value.chars().any(char::is_control) {
        tracing::warn!(variable = %key, "Leaving out an environment variable systemd cannot take");
        return None;
    }
    let needs_quotes = value
        .chars()
        .any(|c| c.is_whitespace() || matches!(c, '"' | '\\' | '\'' | '%' | '$'));
    if !needs_quotes {
        return Some(format!("Environment={key}={value}"));
    }
    let mut quoted = String::with_capacity(value.len() + 2);
    for c in value.chars() {
        match c {
            '"' => quoted.push_str("\\\""),
            '\\' => quoted.push_str("\\\\"),
            // Specifiers.
            '%' => quoted.push_str("%%"),
            c => quoted.push(c),
        }
    }
    Some(format!("Environment=\"{key}={quoted}\""))
}

/// Build environment variable lines for a systemd unit file.
fn build_env_lines(spec: &ServiceSpec) -> String {
    let mut env: Vec<(&String, &String)> = spec.environment.iter().collect();
    env.sort();
    let mut env_entries: Vec<String> = env
        .into_iter()
        .filter_map(|(k, v)| env_line(k, v))
        .collect();

    // SPIFFE Workload API socket path
    env_entries.push(format!(
        "Environment=SPIFFE_ENDPOINT_SOCKET=unix://{}",
        crate::spiffe::socket::DEFAULT_SOCKET_PATH
    ));
    // Informational only: exposes the service name to the workload for its own
    // logging/config. NOT used for SPIFFE workload attestation — identity is
    // derived from the process's systemd cgroup, which is not workload-forgeable.
    env_entries.push(format!("Environment=EKAFLEET_SERVICE={}", spec.name));

    env_entries.join("\n")
}

/// Build extra systemd directives from lifecycle hooks and cgroup controls.
fn build_extra_directives(spec: &ServiceSpec) -> String {
    let lifecycle = spec.lifecycle.as_ref();
    let stop_signal = lifecycle
        .and_then(|l| {
            if l.stop_signal.is_empty() {
                None
            } else {
                Some(l.stop_signal.as_str())
            }
        })
        .unwrap_or("SIGTERM");
    let grace_period = lifecycle
        .map(|l| l.termination_grace_period_seconds)
        .unwrap_or(30);

    let mut extra_directives = Vec::new();

    // Post-start hook
    if let Some(lc) = lifecycle
        && !lc.post_start.is_empty()
    {
        extra_directives.push(format!("ExecStartPost={}", lc.post_start.join(" ")));
    }

    // Pre-stop hook
    if let Some(lc) = lifecycle
        && !lc.pre_stop.is_empty()
    {
        extra_directives.push(format!("ExecStop={}", lc.pre_stop.join(" ")));
    }

    // Custom kill signal and grace period
    extra_directives.push(format!("KillSignal={stop_signal}"));
    extra_directives.push(format!("TimeoutStopSec={grace_period}"));

    // Cgroup v2 resource controls
    if let Some(cg) = &spec.cgroup_controls {
        extra_directives.push("Slice=system-ekafleet.slice".to_string());
        if cg.cpu_weight > 0 {
            extra_directives.push(format!("CPUWeight={}", cg.cpu_weight));
        }
        if cg.cpu_quota_percent > 0 {
            extra_directives.push(format!("CPUQuota={}%", cg.cpu_quota_percent));
        }
        if cg.memory_high_mb > 0 {
            extra_directives.push(format!("MemoryHigh={}M", cg.memory_high_mb));
        }
        if cg.memory_max_mb > 0 {
            extra_directives.push(format!("MemoryMax={}M", cg.memory_max_mb));
        }
        if cg.io_weight > 0 {
            extra_directives.push(format!("IOWeight={}", cg.io_weight));
        }
        if cg.tasks_max > 0 {
            extra_directives.push(format!("TasksMax={}", cg.tasks_max));
        }
        if !cg.oom_policy.is_empty() {
            extra_directives.push(format!("OOMPolicy={}", cg.oom_policy));
        }
    }

    extra_directives.join("\n")
}

#[derive(Debug)]
pub enum SupervisorAction {
    Started(String),
    Restarted(String),
    Stopped(String),
}

async fn systemctl(args: &[&str]) -> Result<(), SupervisorError> {
    let output = tokio::process::Command::new("systemctl")
        .args(args)
        .output()
        .await
        .map_err(|e| match e.kind() {
            std::io::ErrorKind::NotFound => {
                SupervisorError::Systemctl("systemctl is not on the agent's PATH".into())
            }
            _ => e.into(),
        })?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(SupervisorError::Systemctl(format!(
            "systemctl {} failed: {}",
            args.join(" "),
            stderr.trim()
        )));
    }

    Ok(())
}

/// Query `systemctl is-active` for a unit and map the result to a
/// [`ServiceState`](crate::proto::ServiceState).
async fn query_unit_state(unit_name: &str) -> crate::proto::ServiceState {
    let output = tokio::process::Command::new("systemctl")
        .args(["is-active", unit_name])
        .output()
        .await;

    let stdout = match output {
        Ok(o) => String::from_utf8_lossy(&o.stdout).trim().to_string(),
        Err(_) => return crate::proto::ServiceState::Unknown,
    };

    match stdout.as_str() {
        "active" => crate::proto::ServiceState::ServiceRunning,
        "activating" => crate::proto::ServiceState::ServiceStarting,
        "failed" => crate::proto::ServiceState::ServiceFailed,
        // inactive, deactivating, etc.
        _ => crate::proto::ServiceState::ServiceStopped,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const VOLS: &str = "/var/lib/ekafleet/volumes";
    const OCI: &str = "/var/lib/ekafleet/oci";

    fn native_spec(name: &str, command: &str, store_path: &str) -> ServiceSpec {
        ServiceSpec {
            name: name.to_string(),
            command: command.to_string(),
            store_path: store_path.to_string(),
            container_image: String::new(),
            ..Default::default()
        }
    }

    fn container_spec(name: &str, image: &str) -> ServiceSpec {
        ServiceSpec {
            name: name.to_string(),
            container_image: image.to_string(),
            command: String::new(),
            store_path: String::new(),
            ..Default::default()
        }
    }

    #[test]
    fn is_container_service_detection() {
        let native = native_spec("web", "/nix/store/abc/bin/web", "/nix/store/abc");
        assert!(!is_container_service(&native));

        let container = container_spec("api", "ghcr.io/org/api:v1.0");
        assert!(is_container_service(&container));
    }

    #[tokio::test]
    async fn remove_gc_root_missing_is_noop() {
        let dir = tempfile::tempdir().unwrap();
        let sv = Supervisor::new(dir.path());
        // No root exists yet; this must not panic or leave an error path.
        sv.remove_gc_root("nonexistent").await;
    }

    #[tokio::test]
    async fn root_service_closure_skips_containers_and_empty() {
        let dir = tempfile::tempdir().unwrap();
        let sv = Supervisor::new(dir.path());

        // Container service: no store path, must be skipped (no nix-store call).
        let container = container_spec("api", "ghcr.io/org/api:v1.0");
        sv.root_service_closure("api", &container).await;

        // Native service with empty store path: also skipped.
        let empty = native_spec("web", "/bin/web", "");
        sv.root_service_closure("web", &empty).await;

        // gcroot dir should not have been populated for skipped services.
        assert!(!sv.gcroot_dir.join("api").exists());
        assert!(!sv.gcroot_dir.join("web").exists());
    }

    #[test]
    fn version_key_native() {
        let spec = native_spec("web", "/nix/store/abc/bin/web", "/nix/store/abc");
        assert_eq!(version_key_for(&spec), "/nix/store/abc");
    }

    #[test]
    fn service_name_from_unit_parses_managed_units() {
        assert_eq!(service_name_from_unit("ekafleet-web.service"), Some("web"));
        assert_eq!(
            service_name_from_unit("ekafleet-my-api.service"),
            Some("my-api")
        );
    }

    #[test]
    fn service_name_from_unit_rejects_foreign_units() {
        assert_eq!(service_name_from_unit("nginx.service"), None);
        assert_eq!(service_name_from_unit("ekafleet-.service"), None);
        assert_eq!(service_name_from_unit("ekafleet-web.timer"), None);
    }

    #[test]
    fn exec_start_from_unit_extracts_command() {
        let content =
            "[Service]\nType=simple\nExecStart=/nix/store/abc/bin/web --flag\nRestart=on-failure\n";
        assert_eq!(
            exec_start_from_unit(content),
            Some("/nix/store/abc/bin/web --flag".to_string())
        );
    }

    #[test]
    fn exec_start_from_unit_none_when_absent() {
        assert_eq!(exec_start_from_unit("[Service]\nType=simple\n"), None);
    }

    #[tokio::test]
    async fn adopt_existing_units_recovers_state_from_gc_root() {
        let dir = tempfile::tempdir().unwrap();
        let mut sv = Supervisor::new(dir.path());

        // Simulate a previously-deployed native service: a unit file plus a GC
        // root symlink pointing at its store path.
        tokio::fs::create_dir_all(&sv.unit_dir).await.unwrap();
        tokio::fs::create_dir_all(&sv.gcroot_dir).await.unwrap();
        tokio::fs::write(
            sv.unit_dir.join("ekafleet-web.service"),
            "[Service]\nExecStart=/nix/store/old/bin/web\n",
        )
        .await
        .unwrap();
        let store_path = dir.path().join("store-web");
        tokio::fs::write(&store_path, b"x").await.unwrap();
        tokio::fs::symlink(&store_path, sv.gcroot_dir.join("web"))
            .await
            .unwrap();

        let adopted = sv.adopt_existing_units().await.unwrap();
        assert_eq!(adopted, vec!["web".to_string()]);

        // The recovered version key must come from the GC root, not ExecStart.
        let state = sv.managed_units.get("web").expect("web adopted");
        assert_eq!(state.version_key, store_path.to_str().unwrap());
        assert_eq!(state.unit_name, "ekafleet-web.service");
    }

    #[tokio::test]
    async fn adopt_existing_units_falls_back_to_exec_start() {
        let dir = tempfile::tempdir().unwrap();
        let mut sv = Supervisor::new(dir.path());

        // A unit with no GC root (e.g. a container service) recovers its version
        // key from the ExecStart line.
        tokio::fs::create_dir_all(&sv.unit_dir).await.unwrap();
        tokio::fs::write(
            sv.unit_dir.join("ekafleet-db.service"),
            "[Service]\nExecStart=systemd-nspawn --oci-bundle=/var/lib/ekafleet/oci/bundles/db\n",
        )
        .await
        .unwrap();

        let adopted = sv.adopt_existing_units().await.unwrap();
        assert_eq!(adopted, vec!["db".to_string()]);
        let state = sv.managed_units.get("db").expect("db adopted");
        assert!(state.version_key.contains("oci-bundle"));
    }

    #[tokio::test]
    async fn adopt_existing_units_ignores_foreign_and_missing_dir() {
        let dir = tempfile::tempdir().unwrap();
        let mut sv = Supervisor::new(dir.path());

        // No unit dir yet — clean start, nothing adopted.
        assert!(sv.adopt_existing_units().await.unwrap().is_empty());

        // A foreign unit file must not be adopted.
        tokio::fs::create_dir_all(&sv.unit_dir).await.unwrap();
        tokio::fs::write(sv.unit_dir.join("nginx.service"), "[Service]\n")
            .await
            .unwrap();
        assert!(sv.adopt_existing_units().await.unwrap().is_empty());
        assert!(sv.managed_units.is_empty());
    }

    #[test]
    fn version_key_container() {
        let spec = container_spec("api", "ghcr.io/org/api:v1.0@sha256:abcdef");
        assert!(
            version_key_for(&spec).starts_with("ghcr.io/org/api:v1.0@sha256:abcdef#container=")
        );
    }

    #[test]
    fn build_env_lines_includes_spiffe() {
        let spec = native_spec("web", "/bin/web", "/nix/store/x");
        let lines = build_env_lines(&spec);
        assert!(lines.contains("SPIFFE_ENDPOINT_SOCKET"));
        assert!(lines.contains("EKAFLEET_SERVICE=web"));
    }

    #[test]
    fn build_env_lines_includes_custom_env() {
        let mut spec = native_spec("web", "/bin/web", "/nix/store/x");
        spec.environment
            .insert("MY_VAR".to_string(), "my_value".to_string());
        let lines = build_env_lines(&spec);
        assert!(lines.contains("Environment=MY_VAR=my_value"));
    }

    #[test]
    fn env_values_are_quoted_for_systemd() {
        let mut spec = native_spec("etl", "/bin/etl", "/nix/store/x");
        for (k, v) in [
            ("DISPATCH_PLAIN", "abc"),
            ("DISPATCH_SPACED", "two words"),
            ("DISPATCH_QUOTED", r#"say "hi" \ 100%"#),
            ("DISPATCH_NEWLINE", "a\nExecStartPre=/bin/evil"),
            ("BAD KEY", "x"),
        ] {
            spec.environment.insert(k.to_string(), v.to_string());
        }
        let lines = build_env_lines(&spec);
        assert!(lines.contains("Environment=DISPATCH_PLAIN=abc\n"));
        assert!(lines.contains(r#"Environment="DISPATCH_SPACED=two words""#));
        assert!(lines.contains(r#"Environment="DISPATCH_QUOTED=say \"hi\" \\ 100%%""#));
        // A value cannot add directives, nor can a name.
        assert!(!lines.contains("DISPATCH_NEWLINE"));
        assert!(!lines.contains("ExecStartPre"));
        assert!(!lines.contains("BAD KEY"));
    }

    fn job_spec(attempts: u32, payload: &[u8]) -> ServiceSpec {
        let mut spec = native_spec("etl", "/nix/store/abc/bin/etl", "/nix/store/abc");
        spec.job = Some(crate::proto::JobRunSpec {
            run_id: "0123abcd".into(),
            restart_attempts: attempts,
            payload: payload.to_vec(),
        });
        spec
    }

    const PAYLOADS: &str = "/run/ekafleet/dispatch";

    #[test]
    fn job_units_run_once_with_bounded_restarts() {
        let content = native_unit_content(&job_spec(3, b""), Path::new(VOLS), Path::new(PAYLOADS));
        for line in [
            "X-EkafleetJobRun=0123abcd\n",
            "StartLimitIntervalSec=infinity\n",
            "StartLimitBurst=4\n",
            "Type=oneshot\n",
            "RemainAfterExit=yes\n",
            "Restart=on-failure\n",
        ] {
            assert!(content.contains(line), "{line:?} missing from:\n{content}");
        }
        // Started by the agent only, never at boot.
        assert!(!content.contains("[Install]"));
        assert!(!content.contains("Type=simple"));
        assert!(!content.contains("/run/dispatch/payload"));
        assert_eq!(job_run_from_unit(&content).as_deref(), Some("0123abcd"));
        let start_limit = content.find("StartLimitBurst").unwrap();
        assert!(start_limit < content.find("[Service]").unwrap());

        let once = native_unit_content(&job_spec(0, b""), Path::new(VOLS), Path::new(PAYLOADS));
        assert!(once.contains("Restart=no\n"));
        assert!(once.contains("StartLimitBurst=1\n"));
        assert!(!once.contains("Restart=on-failure"));

        // A service's unit is unchanged.
        let service = native_spec("web", "/bin/web", "/nix/store/x");
        let content = native_unit_content(&service, Path::new(VOLS), Path::new(PAYLOADS));
        assert!(content.contains(
            "\n\n[Service]\nType=simple\nExecStart=/bin/web\nRestart=on-failure\nRestartSec=5\n"
        ));
        assert!(content.ends_with("\n\n[Install]\nWantedBy=multi-user.target\n"));
        assert_eq!(job_run_from_unit(&content), None);
    }

    #[test]
    fn job_payloads_are_bound_read_only() {
        let spec = job_spec(1, b"{\"x\":1}");
        let content = native_unit_content(&spec, Path::new(VOLS), Path::new(PAYLOADS));
        assert!(content.contains(
            "BindReadOnlyPaths=/run/ekafleet/dispatch/etl/payload:/run/dispatch/payload\n"
        ));

        let hex = "ab".repeat(32);
        let mut spec = container_spec("etl", &format!("ghcr.io/org/etl:v1@sha256:{hex}"));
        spec.job = job_spec(1, b"data").job;
        let content =
            container_unit_content(&spec, Path::new(VOLS), Path::new(OCI), Path::new(PAYLOADS));
        assert!(
            content.contains("--bind-ro=/run/ekafleet/dispatch/etl/payload:/run/dispatch/payload")
        );
        assert!(content.contains("Type=oneshot\n"));
        // The container of a finished run is gone already.
        assert!(content.contains("ExecStop=-machinectl terminate"));
    }

    #[test]
    fn each_job_run_has_its_own_version() {
        let first = job_spec(1, b"");
        let mut second = job_spec(1, b"");
        second.job.as_mut().unwrap().run_id = "4567".into();
        assert_ne!(version_key_for(&first), version_key_for(&second));
        assert!(version_key_for(&first).ends_with("#job=0123abcd"));
        let service = native_spec("etl", "/nix/store/abc/bin/etl", "/nix/store/abc");
        assert!(!version_key_for(&service).contains("#job="));
    }

    #[test]
    fn build_extra_directives_defaults() {
        let spec = native_spec("web", "/bin/web", "/nix/store/x");
        let extra = build_extra_directives(&spec);
        assert!(extra.contains("KillSignal=SIGTERM"));
        assert!(extra.contains("TimeoutStopSec=30"));
    }

    #[test]
    fn build_extra_directives_with_cgroup() {
        let mut spec = native_spec("web", "/bin/web", "/nix/store/x");
        spec.cgroup_controls = Some(crate::proto::CgroupControls {
            cpu_weight: 200,
            memory_high_mb: 512,
            memory_max_mb: 1024,
            io_weight: 100,
            tasks_max: 50,
            oom_policy: "stop".to_string(),
            cpu_quota_percent: 150,
        });
        let extra = build_extra_directives(&spec);
        assert!(extra.contains("Slice=system-ekafleet.slice"));
        assert!(extra.contains("CPUWeight=200"));
        assert!(extra.contains("CPUQuota=150%"));
        assert!(extra.contains("MemoryHigh=512M"));
        assert!(extra.contains("MemoryMax=1024M"));
        assert!(extra.contains("TasksMax=50"));
    }

    #[tokio::test]
    async fn write_native_unit_file() {
        let dir = tempfile::tempdir().unwrap();
        let supervisor = Supervisor::new(dir.path());

        let spec = native_spec("web", "/nix/store/abc/bin/web", "/nix/store/abc");

        // Write to a local test path (won't try to symlink into /etc)
        tokio::fs::create_dir_all(&supervisor.unit_dir)
            .await
            .unwrap();
        let unit_content = {
            let env_lines = build_env_lines(&spec);
            let extra_lines = build_extra_directives(&spec);
            format!(
                r#"[Unit]
Description=ekafleet managed: {name}
After=network.target

[Service]
Type=simple
ExecStart={command}
Restart=on-failure
RestartSec=5
{extra}
{env}

[Install]
WantedBy=multi-user.target
"#,
                name = spec.name,
                command = spec.command,
                extra = extra_lines,
                env = env_lines,
            )
        };

        let path = supervisor.unit_dir.join("ekafleet-web.service");
        tokio::fs::write(&path, &unit_content).await.unwrap();

        let content = tokio::fs::read_to_string(&path).await.unwrap();
        assert!(content.contains("ExecStart=/nix/store/abc/bin/web"));
        assert!(content.contains("Type=simple"));
        assert!(content.contains("EKAFLEET_SERVICE=web"));
    }

    #[test]
    fn container_units_run_the_pinned_bundle_with_nspawn() {
        let hex = "ab".repeat(32);
        let mut spec = container_spec("api", &format!("ghcr.io/org/api:v1.0@sha256:{hex}"));
        spec.container = Some(crate::proto::ContainerOptions {
            bind_mounts: vec![
                crate::proto::ContainerBindMount {
                    host_path: "/srv/data".into(),
                    container_path: "/data".into(),
                    read_only: false,
                },
                crate::proto::ContainerBindMount {
                    host_path: "/etc/ssl".into(),
                    container_path: "/etc/ssl".into(),
                    read_only: true,
                },
                crate::proto::ContainerBindMount {
                    host_path: "/srv/%n".into(),
                    container_path: "/x".into(),
                    read_only: false,
                },
            ],
            ..Default::default()
        });
        let content =
            container_unit_content(&spec, Path::new(VOLS), Path::new(OCI), Path::new(PAYLOADS));

        assert!(content.contains("systemd-nspawn"));
        assert!(content.contains(&format!("--oci-bundle={OCI}/bundles/api/{hex}")));
        assert!(content.contains("--machine=ekafleet-api"));
        assert!(content.contains("--network-namespace-path=/proc/1/ns/net"));
        assert!(content.contains(&format!(
            "--bind={}",
            crate::spiffe::socket::DEFAULT_SOCKET_PATH
        )));
        assert!(content.contains("--bind=/srv/data:/data"));
        assert!(content.contains("--bind-ro=/etc/ssl:/etc/ssl"));
        // Specifiers never reach the unit.
        assert!(!content.contains("%n"));
        assert!(content.contains("--register=yes"));
        assert!(content.contains("--keep-unit"));
        assert!(content.contains("Type=simple"));
        assert!(content.contains("ExecStop=machinectl terminate ekafleet-api"));
        assert!(content.contains("Wants=machines.target"));
        assert!(content.contains("KillMode=mixed"));
        assert!(content.contains("EKAFLEET_SERVICE=api"));
    }

    #[test]
    fn container_options_and_environment_are_part_of_the_version() {
        let mut spec = container_spec("api", "ghcr.io/org/api@sha256:00");
        let plain = version_key_for(&spec);
        assert!(plain.starts_with("ghcr.io/org/api@sha256:00#container="));
        spec.environment.insert("MODE".into(), "prod".into());
        let with_env = version_key_for(&spec);
        assert_ne!(plain, with_env);
        spec.container = Some(crate::proto::ContainerOptions {
            args: Some(crate::proto::StringList {
                items: vec!["--serve".into()],
            }),
            ..Default::default()
        });
        assert_ne!(with_env, version_key_for(&spec));
        // Native services are unaffected.
        let native = native_spec("web", "/bin/web", "/nix/store/x");
        assert_eq!(version_key_for(&native), "/nix/store/x");
    }

    #[tokio::test]
    async fn templates_are_bound_into_units_and_part_of_the_version() {
        let dir = tempfile::tempdir().unwrap();
        let supervisor = Supervisor::new(dir.path());
        let mut spec = native_spec("web", "/bin/web", "/nix/store/x");
        let plain_key = version_key_for(&spec);
        spec.templates = vec![
            crate::proto::TemplateSpec {
                dest_path: "/etc/web.conf".into(),
                source: "x".into(),
                ..Default::default()
            },
            crate::proto::TemplateSpec {
                dest_path: "/etc/../shadow".into(),
                source: "x".into(),
                ..Default::default()
            },
        ];
        let rendered = crate::agent::templates::rendered_path(
            Path::new(crate::agent::templates::TEMPLATES_DIR),
            "web",
            "/etc/web.conf",
        );
        assert_eq!(
            version_key_for(&spec),
            format!("{plain_key}#templates=/etc/web.conf")
        );

        let content = native_unit_content(&spec, Path::new(VOLS), Path::new(PAYLOADS));
        let unit_path = dir.path().join("ekafleet-web.service");
        std::fs::write(&unit_path, &content).unwrap();
        assert!(content.contains(&format!(
            "BindReadOnlyPaths={}:/etc/web.conf\n",
            rendered.display()
        )));
        // Invalid destinations never reach the unit.
        assert!(!content.contains("shadow"));
        // A restarted agent recovers the full key, so it does not restart
        // templated services needlessly.
        assert_eq!(
            supervisor.recover_version_key("web", &unit_path).await,
            Some(version_key_for(&spec))
        );

        spec.container_image = "ghcr.io/org/web:1".into();
        let content =
            container_unit_content(&spec, Path::new(VOLS), Path::new(OCI), Path::new(PAYLOADS));
        assert!(content.contains(&format!("--bind-ro={}:/etc/web.conf", rendered.display())));
    }

    #[test]
    fn declared_secrets_are_bound_at_run_secrets() {
        let mut spec = native_spec("web", "/bin/web", "/nix/store/x");
        assert!(
            !native_unit_content(&spec, Path::new(VOLS), Path::new(PAYLOADS))
                .contains("/run/secrets")
        );
        let plain_key = version_key_for(&spec);
        spec.secrets = vec!["api-key".into(), "token".into()];
        assert!(
            native_unit_content(&spec, Path::new(VOLS), Path::new(PAYLOADS))
                .contains("BindReadOnlyPaths=/run/ekafleet/secrets/web:/run/secrets\n")
        );
        assert_eq!(
            version_key_for(&spec),
            format!("{plain_key}#secrets=api-key,token")
        );
        spec.container_image = "ghcr.io/org/web:1".into();
        assert!(
            container_unit_content(&spec, Path::new(VOLS), Path::new(OCI), Path::new(PAYLOADS))
                .contains("--bind-ro=/run/ekafleet/secrets/web:/run/secrets")
        );
    }

    #[test]
    fn volumes_are_bound_read_write_and_part_of_the_version() {
        let mut spec = native_spec("db", "/bin/db", "/nix/store/x");
        let plain_key = version_key_for(&spec);
        let volume = |name: &str, mount: &str| crate::proto::VolumeMount {
            name: name.into(),
            mount_path: mount.into(),
            ..Default::default()
        };
        spec.volumes = vec![
            volume("data", "/var/lib/db"),
            volume("../escape", "/x"),
            volume("logs", "relative"),
        ];
        let content = native_unit_content(&spec, Path::new(VOLS), Path::new(PAYLOADS));
        assert!(content.contains(&format!("BindPaths={VOLS}/db/data:/var/lib/db\n")));
        assert!(!content.contains("escape") && !content.contains("relative"));
        assert_eq!(
            version_key_for(&spec),
            format!("{plain_key}#volumes=data:/var/lib/db")
        );
        spec.container_image = "ghcr.io/org/db:1".into();
        assert!(
            container_unit_content(&spec, Path::new(VOLS), Path::new(OCI), Path::new(PAYLOADS))
                .contains(&format!("--bind={VOLS}/db/data:/var/lib/db"))
        );
    }

    #[test]
    fn build_netns_directive_empty_for_default() {
        let spec = native_spec("web", "/bin/web", "/nix/store/x");
        assert!(build_netns_directive(&spec).is_empty());
    }

    #[test]
    fn build_netns_directive_set_for_namespace() {
        let mut spec = native_spec("web", "/bin/web", "/nix/store/x");
        spec.namespace = "customer-a".to_string();
        let directive = build_netns_directive(&spec);
        assert!(directive.contains("NetworkNamespacePath=/run/netns/ekafleet-customer-a"));
    }
}
