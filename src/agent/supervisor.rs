#![allow(dead_code)]

use std::collections::{BTreeSet, HashMap, HashSet};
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
///
/// A native service's sidecars run as `ekafleet-{name}@{sidecar}.service`
/// units bound to the main one (`BindsTo=`, `PartOf=`, `After=`), and the
/// main unit and its sidecars share a slice of their own,
/// [`service_slice_name`], which carries the service's resource limits.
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
    managed_units: HashMap<String, UnitState>,
}

#[derive(Debug, Clone)]
struct UnitState {
    unit_name: String,
    /// For native services: the Nix store path.
    /// For container services: the resolved image digest.
    version_key: String,
    running: bool,
    /// Names of the sidecars whose units are installed.
    sidecars: BTreeSet<String>,
    /// Whether the service's own slice unit is installed.
    slice: bool,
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

        let mut files = Vec::new();
        while let Some(entry) = entries.next_entry().await? {
            if let Some(unit_name) = entry.file_name().to_str() {
                files.push((unit_name.to_string(), entry.path()));
            }
        }
        files.sort();

        // Sidecar units belong to their service's main unit.
        let mut sidecars: HashMap<String, BTreeSet<String>> = HashMap::new();
        for (unit_name, _) in &files {
            if let Some((service, sidecar)) = sidecar_from_unit(unit_name) {
                sidecars
                    .entry(service.to_string())
                    .or_default()
                    .insert(sidecar.to_string());
            }
        }

        for (unit_name, unit_path) in &files {
            let unit_name = unit_name.as_str();
            let Some(name) = service_name_from_unit(unit_name) else {
                continue;
            };
            // Do not clobber a unit we already track (e.g. adopted twice).
            if self.managed_units.contains_key(name) {
                continue;
            }

            let version_key = self
                .recover_version_key(name, unit_path)
                .await
                .unwrap_or_default();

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

            let slice = tokio::fs::try_exists(self.unit_dir.join(service_slice_name(name)))
                .await
                .unwrap_or(false);
            self.managed_units.insert(
                name.to_string(),
                UnitState {
                    unit_name: unit_name.to_string(),
                    version_key,
                    running,
                    sidecars: sidecars.remove(name).unwrap_or_default(),
                    slice,
                },
            );
            adopted.push(name.to_string());
        }

        let services: HashSet<&str> = self.managed_units.keys().map(String::as_str).collect();
        let orphans = orphaned_units(
            files.iter().map(|(unit_name, _)| unit_name.as_str()),
            &services,
        );
        if !orphans.is_empty() {
            for unit in &orphans {
                tracing::info!(unit = %unit, "Removing a unit whose service is gone");
                if let Err(e) = systemctl(&["stop", unit]).await {
                    tracing::debug!(unit = %unit, error = %e, "Cannot stop orphaned unit");
                }
                self.unlink_unit(unit).await;
            }
            if let Err(e) = systemctl(&["daemon-reload"]).await {
                tracing::warn!(error = %e, "Cannot reload systemd after removing orphaned units");
            }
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
    /// Stops removed services, then restarts changed ones and starts new
    /// ones, so device instances a removed service held are free before
    /// the next holder starts.
    ///
    /// Services in `keep` that are not desired are left exactly as they are
    /// (e.g. a container whose new image is still being pulled).
    pub async fn reconcile(
        &mut self,
        desired: &HashMap<String, ServiceSpec>,
        keep: &HashSet<String>,
    ) -> Result<Vec<SupervisorAction>, SupervisorError> {
        let mut actions = Vec::new();

        // Stop services no longer in desired state
        let mut to_remove: Vec<String> = self
            .managed_units
            .keys()
            .filter(|name| !desired.contains_key(*name) && !keep.contains(*name))
            .cloned()
            .collect();
        to_remove.sort();
        for name in to_remove {
            if let Some(state) = self.managed_units.remove(&name) {
                tracing::info!(service = %name, "Stopping removed service");
                self.remove_service(&name, &state).await?;
                actions.push(SupervisorAction::Stopped(name));
            }
        }

        // Services already here first, then new ones.
        let mut order: Vec<(&String, &ServiceSpec)> = desired.iter().collect();
        order.sort_by_key(|(name, _)| (!self.managed_units.contains_key(*name), *name));
        for (name, spec) in order {
            if !is_service_name(name) {
                tracing::error!(service = %name, "Refusing to run a service whose name is not a unit name");
                continue;
            }
            let unit_name = format!("ekafleet-{name}.service");
            let version_key = version_key_for(spec);
            let sidecars: BTreeSet<String> = valid_sidecars(spec)
                .iter()
                .map(|s| s.name.clone())
                .collect();
            let slice = !sidecars.is_empty();

            match self.managed_units.get(name).cloned() {
                Some(existing) if existing.version_key == version_key && existing.running => {
                    tracing::debug!(service = %name, "Already up-to-date");
                }
                Some(existing) if existing.version_key == version_key => {
                    // Adopted but not running, e.g. after a reboot cleared
                    // the runtime unit directory.
                    tracing::info!(service = %name, "Starting adopted service");
                    self.root_service_closure(name, spec).await;
                    self.write_unit_file(&unit_name, spec).await?;
                    self.drop_stale_units(name, &existing, &sidecars).await;
                    systemctl(&["daemon-reload"]).await?;
                    systemctl(&["start", &unit_name]).await?;
                    if let Some(unit) = self.managed_units.get_mut(name) {
                        unit.running = true;
                        unit.sidecars = sidecars;
                        unit.slice = slice;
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
                    // A unit moves to another slice only once stopped.
                    let moves = existing.slice != slice;
                    if moves && let Err(e) = systemctl(&["stop", &unit_name]).await {
                        tracing::warn!(service = %name, error = %e, "Cannot stop service before it changes slice");
                    }
                    self.root_service_closure(name, spec).await;
                    self.write_unit_file(&unit_name, spec).await?;
                    self.drop_stale_units(name, &existing, &sidecars).await;
                    systemctl(&["daemon-reload"]).await?;
                    systemctl(&[if moves { "start" } else { "restart" }, &unit_name]).await?;
                    if existing.slice && !slice {
                        // The old slice is empty now.
                        let _ = systemctl(&["stop", &service_slice_name(name)]).await;
                    }
                    self.managed_units.insert(
                        name.clone(),
                        UnitState {
                            unit_name: unit_name.clone(),
                            version_key,
                            running: true,
                            sidecars,
                            slice,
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
                            sidecars,
                            slice,
                        },
                    );
                    actions.push(SupervisorAction::Started(name.clone()));
                }
            }
        }

        Ok(actions)
    }

    /// Stop and remove a service: its main unit (which takes its
    /// sidecars down with it), its sidecar units, its slice and its GC
    /// roots.
    async fn remove_service(&self, name: &str, state: &UnitState) -> Result<(), SupervisorError> {
        // An orphan from before a reboot is no longer loaded.
        if let Err(e) = systemctl(&["stop", &state.unit_name]).await {
            tracing::warn!(service = %name, error = %e, "Cannot stop removed service");
        }
        self.drop_stale_units(name, state, &BTreeSet::new()).await;
        self.remove_unit_file(&state.unit_name).await?;
        if state.slice {
            let _ = systemctl(&["stop", &service_slice_name(name)]).await;
        }
        self.remove_gc_root(name).await;
        Ok(())
    }

    /// Stop and unlink the sidecar units of `name` that are not in `keep`,
    /// and its slice unit when no sidecar is kept. The caller reloads
    /// systemd.
    async fn drop_stale_units(&self, name: &str, state: &UnitState, keep: &BTreeSet<String>) {
        for sidecar in state.sidecars.difference(keep) {
            let unit = sidecar_unit_name(name, sidecar);
            tracing::info!(service = %name, sidecar = %sidecar, "Removing sidecar");
            if let Err(e) = systemctl(&["stop", &unit]).await {
                tracing::debug!(unit = %unit, error = %e, "Cannot stop removed sidecar");
            }
            self.unlink_unit(&unit).await;
        }
        if state.slice && keep.is_empty() {
            self.unlink_unit(&service_slice_name(name)).await;
        }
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
        let sidecars = valid_sidecars(spec).len();
        if sidecars != spec.sidecars.len() {
            tracing::warn!(
                service = %spec.name,
                declared = spec.sidecars.len(),
                running = sidecars,
                "Ignoring sidecars that are invalid or belong to a container service"
            );
        }
        if is_container_service(spec) {
            self.write_container_unit_file(unit_name, spec).await
        } else {
            self.write_native_unit_file(unit_name, spec).await
        }
    }

    /// Generate a systemd unit file for a native (Nix) process service,
    /// with its sidecars' units and their shared slice first.
    async fn write_native_unit_file(
        &self,
        unit_name: &str,
        spec: &ServiceSpec,
    ) -> Result<(), SupervisorError> {
        tokio::fs::create_dir_all(&self.unit_dir).await?;
        let sidecars = valid_sidecars(spec);
        if !sidecars.is_empty() {
            self.install_unit(&service_slice_name(&spec.name), &slice_unit_content(spec))
                .await?;
        }
        for sidecar in sidecars {
            self.install_unit(
                &sidecar_unit_name(&spec.name, &sidecar.name),
                &sidecar_unit_content(spec, sidecar, &self.volumes_dir),
            )
            .await?;
        }
        self.install_unit(unit_name, &native_unit_content(spec, &self.volumes_dir))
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
            &container_unit_content(spec, &self.volumes_dir, &self.oci_dir),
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
        self.unlink_unit(unit_name).await;
        systemctl(&["daemon-reload"]).await?;
        Ok(())
    }

    /// Remove a unit file and its link, without reloading systemd.
    async fn unlink_unit(&self, unit_name: &str) {
        let _ = tokio::fs::remove_file(self.unit_dir.join(unit_name)).await;
        let systemd_path = Path::new(SYSTEMD_RUNTIME_UNIT_DIR).join(unit_name);
        // Only a link this agent made.
        if tokio::fs::symlink_metadata(&systemd_path)
            .await
            .is_ok_and(|m| m.file_type().is_symlink())
        {
            let _ = tokio::fs::remove_file(&systemd_path).await;
        }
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
            Some(unit) => systemctl(&["restart", &unit.unit_name]).await,
            None => Ok(()),
        }
    }

    /// Check if a specific service's main unit is running.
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
    ///
    /// A running service with sidecars is only as running as its
    /// sidecars: failed if one failed, starting while one is (re)starting.
    pub async fn service_state(&self, service_name: &str) -> crate::proto::ServiceState {
        use crate::proto::ServiceState;
        let Some(unit) = self.managed_units.get(service_name) else {
            return ServiceState::Unknown;
        };
        let main = query_unit_state(&unit.unit_name).await;
        let mut sidecars = Vec::with_capacity(unit.sidecars.len());
        if main == ServiceState::ServiceRunning {
            for sidecar in &unit.sidecars {
                sidecars.push(query_unit_state(&sidecar_unit_name(service_name, sidecar)).await);
            }
        }
        combined_state(main, &sidecars)
    }
}

/// The state of a service from its main unit's and its sidecars'.
fn combined_state(
    main: crate::proto::ServiceState,
    sidecars: &[crate::proto::ServiceState],
) -> crate::proto::ServiceState {
    use crate::proto::ServiceState;
    if main != ServiceState::ServiceRunning {
        return main;
    }
    if sidecars.contains(&ServiceState::ServiceFailed) {
        ServiceState::ServiceFailed
    } else if sidecars.iter().all(|s| *s == ServiceState::ServiceRunning) {
        ServiceState::ServiceRunning
    } else {
        ServiceState::ServiceStarting
    }
}

/// Whether a ServiceSpec describes an OCI container service.
fn is_container_service(spec: &ServiceSpec) -> bool {
    !spec.container_image.is_empty()
}

/// The unit file of a native service.
fn native_unit_content(spec: &ServiceSpec, volumes_dir: &Path) -> String {
    let env_lines = build_env_lines(spec);
    let extra_lines = build_extra_directives(spec);
    let netns_line = build_netns_directive(spec);
    let binds = native_binds(spec, volumes_dir);
    let devices = device_directives(spec, true);
    // Starting the service starts its sidecars (after it).
    let wants: String = valid_sidecars(spec)
        .iter()
        .map(|s| format!("Wants={}\n", sidecar_unit_name(&spec.name, &s.name)))
        .collect();

    let unit_content = format!(
        r#"[Unit]
Description=ekafleet managed: {name}
After=network.target
{wants}X-EkafleetVersion={version}

[Service]
Type=simple
ExecStart={command}
Restart=on-failure
RestartSec=5
{netns}{binds}{devices}{extra}
{env}

[Install]
WantedBy=multi-user.target
"#,
        name = spec.name,
        command = spec.command,
        version = version_key_for(spec),
        netns = netns_line,
        extra = extra_lines,
        env = env_lines,
    );
    unit_content
}

/// The volume, secret and template mounts of a native service's units.
fn native_binds(spec: &ServiceSpec, volumes_dir: &Path) -> String {
    let mut binds: String = volume_binds(spec, volumes_dir)
        .into_iter()
        .map(|(source, dest)| format!("BindPaths={source}:{dest}\n"))
        .collect();
    binds.extend(
        secrets_bind(spec)
            .into_iter()
            .chain(template_binds(spec))
            .map(|(source, dest)| format!("BindReadOnlyPaths={source}:{dest}\n")),
    );
    binds
}

/// The unit of one of a native service's sidecars: bound to the main
/// unit (started after it, stopped and restarted with it), in the same
/// slice, network namespace and mounts, with the same devices and the
/// service's environment under its own.
fn sidecar_unit_content(
    spec: &ServiceSpec,
    sidecar: &crate::proto::SidecarSpec,
    volumes_dir: &Path,
) -> String {
    let main = format!("ekafleet-{}.service", spec.name);
    let mut stop = stop_directives(spec);
    if let Some(cg) = &spec.cgroup_controls
        && !cg.oom_policy.is_empty()
    {
        stop.push(format!("OOMPolicy={}", cg.oom_policy));
    }
    let mut env: std::collections::BTreeMap<&str, &str> = spec
        .environment
        .iter()
        .map(|(k, v)| (k.as_str(), v.as_str()))
        .collect();
    env.extend(
        sidecar
            .environment
            .iter()
            .map(|(k, v)| (k.as_str(), v.as_str())),
    );
    let mut env_lines: Vec<String> = env.into_iter().map(|(k, v)| env_directive(k, v)).collect();
    env_lines.extend(identity_env(spec).iter().map(|(k, v)| env_directive(k, v)));
    env_lines.push(env_directive("EKAFLEET_SIDECAR", &sidecar.name));
    env_lines.extend(device_env(spec).iter().map(|(k, v)| env_directive(k, v)));

    format!(
        r#"[Unit]
Description=ekafleet sidecar: {sidecar} of {name}
BindsTo={main}
PartOf={main}
After={main}

[Service]
Type=simple
ExecStart={command}
Restart=always
RestartSec=5
Slice={slice}
{netns}{binds}{devices}{stop}
{env}
"#,
        sidecar = sidecar.name,
        name = spec.name,
        command = sidecar.command,
        slice = service_slice_name(&spec.name),
        netns = build_netns_directive(spec),
        binds = native_binds(spec, volumes_dir),
        devices = device_directives(spec, true),
        stop = stop.join("\n"),
        env = env_lines.join("\n"),
    )
}

/// The slice a service with sidecars and its sidecars run in, carrying
/// the service's resource limits for all of them.
fn slice_unit_content(spec: &ServiceSpec) -> String {
    let limits = spec
        .cgroup_controls
        .as_ref()
        .map(cgroup_limit_directives)
        .unwrap_or_default();
    format!(
        "[Unit]\nDescription=ekafleet service {name} and its sidecars\n\n[Slice]\n{limits}\n",
        name = spec.name,
        limits = limits.join("\n"),
    )
}

/// The sidecars of `spec` the agent runs: those of a native service with
/// a DNS-label name (once each) and a one-line command. The fleet config
/// is validated; anything else that still arrives is left out.
fn valid_sidecars(spec: &ServiceSpec) -> Vec<&crate::proto::SidecarSpec> {
    if spec.sidecars.is_empty() || is_container_service(spec) || !is_service_name(&spec.name) {
        return Vec::new();
    }
    let mut seen = HashSet::new();
    spec.sidecars
        .iter()
        .filter(|s| {
            crate::config::is_dns_label(&s.name)
                && !s.command.trim().is_empty()
                && !s.command.chars().any(char::is_control)
                && seen.insert(s.name.as_str())
        })
        .collect()
}

/// The unit of sidecar `sidecar` of `service`.
pub fn sidecar_unit_name(service: &str, sidecar: &str) -> String {
    format!("ekafleet-{service}@{sidecar}.service")
}

/// The slice of a service with sidecars: a child of
/// `system-ekafleet.slice`, so the service name is escaped the way
/// `systemd-escape` would ('-' would otherwise start another level).
pub fn service_slice_name(service: &str) -> String {
    let escaped: String = service
        .bytes()
        .map(|b| {
            if b.is_ascii_alphanumeric() || b == b'_' {
                char::from(b).to_string()
            } else {
                format!("\\x{b:02x}")
            }
        })
        .collect();
    format!("system-ekafleet-{escaped}.slice")
}

/// The cgroup, below the cgroup root `root`, holding every process of
/// `service`: its own slice when its main unit runs there (sidecars
/// included), else the main unit's — in `system-ekafleet.slice` with
/// resource controls, `system.slice` without.
pub fn service_cgroup_path(root: &Path, service: &str) -> Option<String> {
    if !is_service_name(service) {
        return None;
    }
    let unit = format!("ekafleet-{service}.service");
    let own = format!(
        "system.slice/system-ekafleet.slice/{}",
        service_slice_name(service)
    );
    if root.join(&own).join(&unit).is_dir() {
        return Some(own);
    }
    ["system.slice", "system.slice/system-ekafleet.slice"]
        .iter()
        .map(|slice| format!("{slice}/{unit}"))
        .find(|path| root.join(path).is_dir())
}

/// The sidecar and slice units among `unit_names` whose service has no
/// unit any more.
fn orphaned_units<'a>(
    unit_names: impl Iterator<Item = &'a str>,
    services: &HashSet<&str>,
) -> Vec<String> {
    let slices: HashSet<String> = services.iter().map(|s| service_slice_name(s)).collect();
    unit_names
        .filter(|unit_name| match sidecar_from_unit(unit_name) {
            Some((service, _)) => !services.contains(service),
            None => is_service_slice(unit_name) && !slices.contains(*unit_name),
        })
        .map(str::to_string)
        .collect()
}

/// Whether `unit_name` is a slice this agent makes for a service.
fn is_service_slice(unit_name: &str) -> bool {
    unit_name.starts_with("system-ekafleet-") && unit_name.ends_with(".slice")
}

/// Whether `name` can be a service's unit name: the characters systemd
/// allows, without '@' (which separates a service from its sidecars).
pub fn is_service_name(name: &str) -> bool {
    !name.is_empty()
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b':'))
}

/// `(service, sidecar)` of a sidecar unit name,
/// `ekafleet-<service>@<sidecar>.service`.
fn sidecar_from_unit(unit_name: &str) -> Option<(&str, &str)> {
    let (service, sidecar) = unit_name
        .strip_prefix("ekafleet-")?
        .strip_suffix(".service")?
        .split_once('@')?;
    (is_service_name(service) && crate::config::is_dns_label(sidecar)).then_some((service, sidecar))
}

/// Device nodes the service may open: its instances and their classes'
/// shared nodes, sorted. Paths are validated with the fleet config;
/// anything else that still arrives is left out.
fn granted_devices(spec: &ServiceSpec) -> Vec<String> {
    let mut paths: Vec<String> = spec
        .devices
        .iter()
        .filter(|d| crate::config::is_dns_label(&d.resource))
        .flat_map(|d| d.instances.iter().chain(&d.shared))
        .filter(|p| crate::config::is_device_path(p))
        .cloned()
        .collect();
    paths.sort();
    paths.dedup();
    paths
}

/// Device nodes of the machine the service must not reach, sorted.
fn withheld_devices(spec: &ServiceSpec) -> Vec<String> {
    let granted = granted_devices(spec);
    let mut paths: Vec<String> = spec
        .withheld_devices
        .iter()
        .filter(|p| crate::config::is_device_path(p) && !granted.contains(p))
        .cloned()
        .collect();
    paths.sort();
    paths.dedup();
    paths
}

/// The device policy of a service on a machine that declares devices
/// (nothing elsewhere): closed — the standard pseudo devices and
/// pseudo-terminals only — plus `DeviceAllow=` for each device node the
/// service holds. The cgroup checks the device numbers, so another
/// service's instance stays closed however it is reached. When
/// `hide_withheld` (native units, which see the host's /dev), every other
/// device node the machine declares is also made inaccessible.
fn device_directives(spec: &ServiceSpec, hide_withheld: bool) -> String {
    let granted = granted_devices(spec);
    let withheld = withheld_devices(spec);
    if granted.is_empty() && withheld.is_empty() {
        return String::new();
    }
    let mut out = String::from("DevicePolicy=closed\nDeviceAllow=char-pts rw\n");
    out.extend(
        granted
            .iter()
            .map(|path| format!("DeviceAllow={path} rw\n")),
    );
    if hide_withheld {
        out.extend(
            withheld
                .iter()
                .map(|path| format!("InaccessiblePaths=-{path}\n")),
        );
    }
    out
}

/// `EKAFLEET_DEVICES_<CLASS>` = the service's instances of each class,
/// comma separated.
pub fn device_env(spec: &ServiceSpec) -> Vec<(String, String)> {
    let mut env: Vec<(String, String)> = spec
        .devices
        .iter()
        .filter(|d| crate::config::is_dns_label(&d.resource))
        .filter_map(|d| {
            let instances: Vec<&str> = d
                .instances
                .iter()
                .filter(|p| crate::config::is_device_path(p))
                .map(String::as_str)
                .collect();
            (!instances.is_empty()).then(|| {
                (
                    crate::config::device_env_var(&d.resource),
                    instances.join(","),
                )
            })
        })
        .collect();
    env.sort();
    env
}

/// The workload API socket and the (informational) service name.
fn identity_env(spec: &ServiceSpec) -> [(String, String); 2] {
    [
        (
            "SPIFFE_ENDPOINT_SOCKET".to_string(),
            format!("unix://{}", crate::spiffe::socket::DEFAULT_SOCKET_PATH),
        ),
        // Informational only: exposes the service name to the workload for
        // its own logging/config. NOT used for SPIFFE workload attestation —
        // identity is derived from the process's systemd cgroup, which is not
        // workload-forgeable.
        ("EKAFLEET_SERVICE".to_string(), spec.name.clone()),
    ]
}

/// An `Environment=` line for `key=value`, quoted when the value needs
/// it so whitespace, quotes, '%' and control characters stay in the value.
fn env_directive(key: &str, value: &str) -> String {
    let assignment = format!("{key}={value}");
    let plain = assignment
        .chars()
        .all(|c| !c.is_whitespace() && !c.is_control() && !matches!(c, '"' | '\'' | '\\' | '%'));
    if plain {
        return format!("Environment={assignment}");
    }
    let mut quoted = String::with_capacity(assignment.len() + 2);
    for c in assignment.chars() {
        match c {
            '"' => quoted.push_str("\\\""),
            '\\' => quoted.push_str("\\\\"),
            '%' => quoted.push_str("%%"),
            '\n' => quoted.push_str("\\n"),
            '\t' => quoted.push_str("\\t"),
            c if c.is_control() => quoted.push_str(&format!("\\x{:02x}", u32::from(c) & 0xff)),
            c => quoted.push(c),
        }
    }
    format!("Environment=\"{quoted}\"")
}

/// The unit file of a container service.
fn container_unit_content(spec: &ServiceSpec, volumes_dir: &Path, oci_dir: &Path) -> String {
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
    for (source, dest) in secrets_bind(spec).into_iter().chain(template_binds(spec)) {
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
    // The container's /dev has only what nspawn puts there: held devices
    // are bound in, and the unit's device policy (which covers nspawn and
    // the container) allows them.
    for path in granted_devices(spec) {
        nspawn_args.push(format!("--bind={path}"));
    }

    let nspawn_cmd = format!("systemd-nspawn {}", nspawn_args.join(" \\\n  "));

    let env_lines = build_env_lines(spec);
    let extra_lines = build_extra_directives(spec);
    let devices = device_directives(spec, false);

    let unit_content = format!(
        r#"[Unit]
Description=ekafleet container: {name}
After=network.target
Wants=machines.target
X-EkafleetVersion={version}

[Service]
Type=simple
ExecStart={nspawn_cmd}
ExecStop=machinectl terminate {machine}
Restart=on-failure
RestartSec=5
KillMode=mixed
{devices}{extra}
{env}

[Install]
WantedBy=multi-user.target
"#,
        name = spec.name,
        nspawn_cmd = nspawn_cmd,
        machine = machine_name,
        version = version_key_for(spec),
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
    // Which devices the unit may open (and is kept from) is in the unit.
    let granted = granted_devices(spec);
    let withheld = withheld_devices(spec);
    if !granted.is_empty() || !withheld.is_empty() {
        let env = device_env(spec);
        let parts = env
            .iter()
            .flat_map(|(k, v)| [k.as_str(), v.as_str()])
            .chain(granted.iter().map(String::as_str))
            .chain(["\u{1}"])
            .chain(withheld.iter().map(String::as_str));
        key = format!("{key}#devices={}", short_digest(parts));
    }
    // Sidecars' commands and environment are in their units.
    let sidecars = valid_sidecars(spec);
    if !sidecars.is_empty() {
        let mut parts: Vec<&str> = Vec::new();
        for sidecar in sidecars {
            let mut env: Vec<_> = sidecar.environment.iter().collect();
            env.sort();
            parts.extend([sidecar.name.as_str(), sidecar.command.as_str()]);
            parts.extend(env.into_iter().flat_map(|(k, v)| [k.as_str(), v.as_str()]));
            parts.push("\u{1}");
        }
        key = format!("{key}#sidecars={}", short_digest(parts.into_iter()));
    }
    key
}

/// The first 8 bytes of the SHA-256 of `parts`, each NUL-terminated, in hex.
fn short_digest<'a>(parts: impl Iterator<Item = &'a str>) -> String {
    let mut ctx = ring::digest::Context::new(&ring::digest::SHA256);
    for part in parts {
        ctx.update(part.as_bytes());
        ctx.update(b"\0");
    }
    ctx.finish().as_ref()[..8]
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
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

/// Extract the ekafleet service name from a unit file name, i.e. map
/// `ekafleet-<name>.service` → `<name>`. Returns `None` for any file that is
/// not an ekafleet-managed service unit.
fn service_name_from_unit(unit_name: &str) -> Option<&str> {
    unit_name
        .strip_prefix("ekafleet-")
        .and_then(|s| s.strip_suffix(".service"))
        .filter(|s| is_service_name(s))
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

/// Build environment variable lines for a systemd unit file.
fn build_env_lines(spec: &ServiceSpec) -> String {
    let mut env: Vec<(&String, &String)> = spec.environment.iter().collect();
    env.sort();
    let mut env_entries: Vec<String> = env.into_iter().map(|(k, v)| env_directive(k, v)).collect();
    env_entries.extend(identity_env(spec).iter().map(|(k, v)| env_directive(k, v)));
    env_entries.extend(device_env(spec).iter().map(|(k, v)| env_directive(k, v)));
    env_entries.join("\n")
}

/// How the service's processes are stopped: signal and grace period.
fn stop_directives(spec: &ServiceSpec) -> Vec<String> {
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
    vec![
        format!("KillSignal={stop_signal}"),
        format!("TimeoutStopSec={grace_period}"),
    ]
}

/// Cgroup v2 resource limits, for a service's unit or its slice.
fn cgroup_limit_directives(cg: &crate::proto::CgroupControls) -> Vec<String> {
    let mut out = Vec::new();
    if cg.cpu_weight > 0 {
        out.push(format!("CPUWeight={}", cg.cpu_weight));
    }
    if cg.cpu_quota_percent > 0 {
        out.push(format!("CPUQuota={}%", cg.cpu_quota_percent));
    }
    if cg.memory_high_mb > 0 {
        out.push(format!("MemoryHigh={}M", cg.memory_high_mb));
    }
    if cg.memory_max_mb > 0 {
        out.push(format!("MemoryMax={}M", cg.memory_max_mb));
    }
    if cg.io_weight > 0 {
        out.push(format!("IOWeight={}", cg.io_weight));
    }
    if cg.tasks_max > 0 {
        out.push(format!("TasksMax={}", cg.tasks_max));
    }
    out
}

/// Build extra systemd directives from lifecycle hooks and cgroup controls.
fn build_extra_directives(spec: &ServiceSpec) -> String {
    let lifecycle = spec.lifecycle.as_ref();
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
    extra_directives.extend(stop_directives(spec));

    // Cgroup v2 resource controls
    if !valid_sidecars(spec).is_empty() {
        // The service's own slice holds its limits, shared with its
        // sidecars.
        extra_directives.push(format!("Slice={}", service_slice_name(&spec.name)));
        if let Some(cg) = &spec.cgroup_controls
            && !cg.oom_policy.is_empty()
        {
            extra_directives.push(format!("OOMPolicy={}", cg.oom_policy));
        }
    } else if let Some(cg) = &spec.cgroup_controls {
        extra_directives.push("Slice=system-ekafleet.slice".to_string());
        extra_directives.extend(cgroup_limit_directives(cg));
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
        let content = container_unit_content(&spec, Path::new(VOLS), Path::new(OCI));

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

        let content = native_unit_content(&spec, Path::new(VOLS));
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
        let content = container_unit_content(&spec, Path::new(VOLS), Path::new(OCI));
        assert!(content.contains(&format!("--bind-ro={}:/etc/web.conf", rendered.display())));
    }

    #[test]
    fn declared_secrets_are_bound_at_run_secrets() {
        let mut spec = native_spec("web", "/bin/web", "/nix/store/x");
        assert!(!native_unit_content(&spec, Path::new(VOLS)).contains("/run/secrets"));
        let plain_key = version_key_for(&spec);
        spec.secrets = vec!["api-key".into(), "token".into()];
        assert!(
            native_unit_content(&spec, Path::new(VOLS))
                .contains("BindReadOnlyPaths=/run/ekafleet/secrets/web:/run/secrets\n")
        );
        assert_eq!(
            version_key_for(&spec),
            format!("{plain_key}#secrets=api-key,token")
        );
        spec.container_image = "ghcr.io/org/web:1".into();
        assert!(
            container_unit_content(&spec, Path::new(VOLS), Path::new(OCI))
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
        let content = native_unit_content(&spec, Path::new(VOLS));
        assert!(content.contains(&format!("BindPaths={VOLS}/db/data:/var/lib/db\n")));
        assert!(!content.contains("escape") && !content.contains("relative"));
        assert_eq!(
            version_key_for(&spec),
            format!("{plain_key}#volumes=data:/var/lib/db")
        );
        spec.container_image = "ghcr.io/org/db:1".into();
        assert!(
            container_unit_content(&spec, Path::new(VOLS), Path::new(OCI))
                .contains(&format!("--bind={VOLS}/db/data:/var/lib/db"))
        );
    }

    fn sidecar(name: &str, command: &str) -> crate::proto::SidecarSpec {
        crate::proto::SidecarSpec {
            name: name.into(),
            command: command.into(),
            environment: HashMap::new(),
        }
    }

    fn gpu(instances: &[&str]) -> crate::proto::DeviceAssignment {
        crate::proto::DeviceAssignment {
            resource: "gpu".into(),
            instances: instances.iter().map(|i| i.to_string()).collect(),
            shared: vec!["/dev/nvidiactl".into()],
        }
    }

    #[test]
    fn sidecar_units_are_bound_to_the_service_and_share_its_context() {
        let mut spec = native_spec("web", "/nix/store/w/bin/web", "/nix/store/w");
        spec.namespace = "tenant".into();
        spec.secrets = vec!["token".into()];
        spec.templates = vec![crate::proto::TemplateSpec {
            dest_path: "/etc/web.conf".into(),
            source: "x".into(),
            ..Default::default()
        }];
        spec.volumes = vec![crate::proto::VolumeMount {
            name: "data".into(),
            mount_path: "/var/lib/web".into(),
            ..Default::default()
        }];
        spec.environment.insert("MODE".into(), "prod".into());
        spec.environment.insert("LEVEL".into(), "info".into());
        spec.devices = vec![gpu(&["/dev/nvidia1"])];
        spec.withheld_devices = vec!["/dev/nvidia0".into()];
        spec.cgroup_controls = Some(crate::proto::CgroupControls {
            cpu_weight: 200,
            memory_max_mb: 1024,
            tasks_max: 50,
            oom_policy: "stop".into(),
            ..Default::default()
        });
        let mut shipper = sidecar("log-shipper", "/nix/store/s/bin/ship --to collector");
        shipper.environment.insert("LEVEL".into(), "debug".into());
        shipper.environment.insert("TARGET".into(), "a b".into());
        spec.sidecars = vec![shipper.clone()];

        let main = native_unit_content(&spec, Path::new(VOLS));
        assert!(
            main.contains("Wants=ekafleet-web@log-shipper.service\n"),
            "{main}"
        );
        assert!(main.contains("Slice=system-ekafleet-web.slice\n"), "{main}");
        // The limits are the slice's, shared with the sidecars.
        assert!(
            !main.contains("CPUWeight") && !main.contains("MemoryMax"),
            "{main}"
        );
        assert!(main.contains("OOMPolicy=stop"));

        let unit = sidecar_unit_content(&spec, &shipper, Path::new(VOLS));
        for line in [
            "BindsTo=ekafleet-web.service\n",
            "PartOf=ekafleet-web.service\n",
            "After=ekafleet-web.service\n",
            "ExecStart=/nix/store/s/bin/ship --to collector\n",
            "Restart=always\n",
            "Slice=system-ekafleet-web.slice\n",
            "NetworkNamespacePath=/run/netns/ekafleet-tenant\n",
            &format!("BindPaths={VOLS}/web/data:/var/lib/web\n"),
            "BindReadOnlyPaths=/run/ekafleet/secrets/web:/run/secrets\n",
            "DeviceAllow=/dev/nvidia1 rw\n",
            "DeviceAllow=/dev/nvidiactl rw\n",
            "InaccessiblePaths=-/dev/nvidia0\n",
            "KillSignal=SIGTERM\n",
            "OOMPolicy=stop\n",
            "Environment=MODE=prod\n",
            "Environment=LEVEL=debug\n",
            "Environment=\"TARGET=a b\"\n",
            "Environment=EKAFLEET_SERVICE=web\n",
            "Environment=EKAFLEET_SIDECAR=log-shipper\n",
            "Environment=EKAFLEET_DEVICES_GPU=/dev/nvidia1",
        ] {
            assert!(unit.contains(line), "{line}: {unit}");
        }
        let rendered = crate::agent::templates::rendered_path(
            Path::new(crate::agent::templates::TEMPLATES_DIR),
            "web",
            "/etc/web.conf",
        );
        assert!(unit.contains(&format!(
            "BindReadOnlyPaths={}:/etc/web.conf\n",
            rendered.display()
        )));
        assert!(!unit.contains("LEVEL=info") && !unit.contains("[Install]"));
        // The main process's hooks are its own.
        assert!(!unit.contains("ExecStartPost") && !unit.contains("X-EkafleetVersion"));

        let slice = slice_unit_content(&spec);
        assert!(
            slice.contains("[Slice]\nCPUWeight=200\nMemoryMax=1024M\nTasksMax=50\n"),
            "{slice}"
        );
    }

    #[test]
    fn service_slices_are_children_of_the_ekafleet_slice() {
        assert_eq!(service_slice_name("web"), "system-ekafleet-web.slice");
        assert_eq!(
            service_slice_name("my-api.v2"),
            "system-ekafleet-my\\x2dapi\\x2ev2.slice"
        );
        assert!(is_service_slice(&service_slice_name("my-api")));
        assert!(!is_service_slice("system-ekafleet.slice"));
    }

    #[test]
    fn only_valid_sidecars_of_native_services_run() {
        let mut spec = native_spec("web", "/bin/web", "/nix/store/x");
        spec.sidecars = vec![
            sidecar("proxy", "/bin/proxy"),
            sidecar("proxy", "/bin/other"),
            sidecar("Bad", "/bin/bad"),
            sidecar("blank", "  "),
            sidecar("inject", "/bin/x\nExecStartPre=/bin/evil"),
        ];
        let names: Vec<&str> = valid_sidecars(&spec)
            .iter()
            .map(|s| s.name.as_str())
            .collect();
        assert_eq!(names, ["proxy"]);
        let main = native_unit_content(&spec, Path::new(VOLS));
        assert!(!main.contains("evil") && !main.contains("Bad"));

        // Containers run their own processes.
        let mut container = container_spec("api", "ghcr.io/org/api@sha256:00");
        container.sidecars = vec![sidecar("proxy", "/bin/proxy")];
        assert!(valid_sidecars(&container).is_empty());
        let unit = container_unit_content(&container, Path::new(VOLS), Path::new(OCI));
        assert!(!unit.contains("proxy") && !unit.contains("Slice="));
    }

    #[test]
    fn sidecars_and_devices_are_part_of_the_version() {
        let mut spec = native_spec("web", "/bin/web", "/nix/store/x");
        assert_eq!(version_key_for(&spec), "/nix/store/x");
        spec.sidecars = vec![sidecar("proxy", "/bin/proxy")];
        let with_sidecar = version_key_for(&spec);
        assert!(with_sidecar.starts_with("/nix/store/x#sidecars="));
        spec.sidecars[0].environment.insert("A".into(), "1".into());
        let with_env = version_key_for(&spec);
        assert_ne!(with_sidecar, with_env);

        spec.devices = vec![gpu(&["/dev/nvidia0"])];
        let with_device = version_key_for(&spec);
        assert!(with_device.contains("#devices="));
        spec.devices = vec![gpu(&["/dev/nvidia1"])];
        assert_ne!(version_key_for(&spec), with_device);
        // Being kept from devices is part of the unit too.
        let mut plain = native_spec("api", "/bin/api", "/nix/store/y");
        plain.withheld_devices = vec!["/dev/nvidia0".into()];
        assert!(version_key_for(&plain).contains("#devices="));
    }

    #[test]
    fn units_open_only_the_devices_they_hold() {
        let mut spec = native_spec("train", "/bin/train", "/nix/store/x");
        spec.devices = vec![
            gpu(&[
                "/dev/nvidia1",
                "/dev/nvidia2",
                "/etc/shadow",
                "/dev/../etc/x",
            ]),
            crate::proto::DeviceAssignment {
                resource: "Bad Class".into(),
                instances: vec!["/dev/fpga0".into()],
                shared: vec![],
            },
        ];
        spec.withheld_devices = vec![
            "/dev/nvidia0".into(),
            "/dev/nvidia1".into(),
            "/dev/fpga0".into(),
            "/dev/%n".into(),
        ];
        let unit = native_unit_content(&spec, Path::new(VOLS));
        assert!(unit.contains("DevicePolicy=closed\n"));
        let allowed: Vec<&str> = unit
            .lines()
            .filter_map(|l| l.strip_prefix("DeviceAllow="))
            .collect();
        assert_eq!(
            allowed,
            [
                "char-pts rw",
                "/dev/nvidia1 rw",
                "/dev/nvidia2 rw",
                "/dev/nvidiactl rw"
            ]
        );
        let hidden: Vec<&str> = unit
            .lines()
            .filter_map(|l| l.strip_prefix("InaccessiblePaths="))
            .collect();
        assert_eq!(hidden, ["-/dev/fpga0", "-/dev/nvidia0"]);
        assert!(unit.contains("Environment=EKAFLEET_DEVICES_GPU=/dev/nvidia1,/dev/nvidia2\n"));
        assert!(!unit.contains("shadow") && !unit.contains("%n") && !unit.contains("Bad"));

        // A service holding nothing on the machine opens none of them.
        let mut web = native_spec("web", "/bin/web", "/nix/store/y");
        web.withheld_devices = vec!["/dev/nvidia0".into()];
        let unit = native_unit_content(&web, Path::new(VOLS));
        assert!(unit.contains(
            "DevicePolicy=closed\nDeviceAllow=char-pts rw\nInaccessiblePaths=-/dev/nvidia0\n"
        ));
        assert!(!unit.contains("EKAFLEET_DEVICES"));

        // Elsewhere, nothing changes.
        let plain = native_unit_content(&native_spec("web", "/bin/web", "/y"), Path::new(VOLS));
        assert!(!plain.contains("Device") && !plain.contains("InaccessiblePaths"));
    }

    #[test]
    fn containers_get_their_devices_bound_in() {
        let mut spec = container_spec("infer", "ghcr.io/org/infer@sha256:00");
        spec.devices = vec![gpu(&["/dev/nvidia1"])];
        spec.withheld_devices = vec!["/dev/nvidia0".into()];
        let unit = container_unit_content(&spec, Path::new(VOLS), Path::new(OCI));
        assert!(unit.contains("--bind=/dev/nvidia1 \\\n"), "{unit}");
        assert!(unit.contains("--bind=/dev/nvidiactl"));
        assert!(unit.contains("DevicePolicy=closed\nDeviceAllow=char-pts rw\n"));
        assert!(unit.contains("DeviceAllow=/dev/nvidia1 rw\n"));
        assert!(unit.contains("DeviceAllow=/dev/nvidiactl rw\n"));
        // Its /dev never had the others.
        assert!(!unit.contains("nvidia0"));
    }

    #[tokio::test]
    async fn sidecar_units_are_adopted_with_their_service() {
        let dir = tempfile::tempdir().unwrap();
        let mut sv = Supervisor::new(dir.path());
        tokio::fs::create_dir_all(&sv.unit_dir).await.unwrap();
        for (file, content) in [
            (
                "ekafleet-web.service",
                "[Unit]\nX-EkafleetVersion=/nix/store/w#sidecars=00\n",
            ),
            ("ekafleet-web@proxy.service", "[Service]\n"),
            ("ekafleet-web@log.service", "[Service]\n"),
            ("system-ekafleet-web.slice", "[Slice]\n"),
        ] {
            tokio::fs::write(sv.unit_dir.join(file), content)
                .await
                .unwrap();
        }

        let adopted = sv.adopt_existing_units().await.unwrap();
        assert_eq!(adopted, ["web"]);
        let web = &sv.managed_units["web"];
        assert_eq!(web.version_key, "/nix/store/w#sidecars=00");
        assert_eq!(
            web.sidecars.iter().map(String::as_str).collect::<Vec<_>>(),
            ["log", "proxy"]
        );
        assert!(web.slice);
        assert!(sv.unit_dir.join("ekafleet-web@proxy.service").exists());
    }

    #[test]
    fn units_of_a_service_that_is_gone_are_orphans() {
        let units = [
            "ekafleet-web.service",
            "ekafleet-web@proxy.service",
            "system-ekafleet-web.slice",
            "ekafleet-gone@proxy.service",
            "system-ekafleet-gone.slice",
            "system-ekafleet-my\\x2dapi.slice",
            "ekafleet-my-api.service",
            "ekafleet-my-api@log.service",
            "system-ekafleet.slice",
            "sshd.service",
        ];
        let services: HashSet<&str> = ["web", "my-api"].into();
        assert_eq!(
            orphaned_units(units.into_iter(), &services),
            ["ekafleet-gone@proxy.service", "system-ekafleet-gone.slice"]
        );
    }

    #[test]
    fn sidecar_unit_names_never_read_as_services() {
        assert_eq!(service_name_from_unit("ekafleet-web@proxy.service"), None);
        assert_eq!(
            sidecar_from_unit("ekafleet-web@proxy.service"),
            Some(("web", "proxy"))
        );
        assert_eq!(sidecar_from_unit("ekafleet-web.service"), None);
        assert_eq!(sidecar_from_unit("ekafleet-@proxy.service"), None);
        assert_eq!(sidecar_from_unit("ekafleet-web@Proxy.service"), None);
        assert!(!is_service_name("web@proxy"));
        assert!(!is_service_name("a/b"));
    }

    #[test]
    fn sidecars_make_the_service_state() {
        use crate::proto::ServiceState::*;
        assert_eq!(combined_state(ServiceRunning, &[]), ServiceRunning);
        assert_eq!(
            combined_state(ServiceRunning, &[ServiceRunning, ServiceRunning]),
            ServiceRunning
        );
        assert_eq!(
            combined_state(ServiceRunning, &[ServiceRunning, ServiceStarting]),
            ServiceStarting
        );
        assert_eq!(
            combined_state(ServiceRunning, &[ServiceStopped]),
            ServiceStarting
        );
        assert_eq!(
            combined_state(ServiceRunning, &[ServiceStarting, ServiceFailed]),
            ServiceFailed
        );
        assert_eq!(
            combined_state(ServiceFailed, &[ServiceRunning]),
            ServiceFailed
        );
        assert_eq!(combined_state(ServiceStopped, &[]), ServiceStopped);
    }

    #[test]
    fn environment_values_stay_values() {
        assert_eq!(env_directive("A", "b"), "Environment=A=b");
        assert_eq!(env_directive("A", "b c"), "Environment=\"A=b c\"");
        assert_eq!(
            env_directive("A", "say \"hi\" 50% \\o/"),
            "Environment=\"A=say \\\"hi\\\" 50%% \\\\o/\""
        );
        assert_eq!(
            env_directive("A", "x\nExecStartPre=/bin/evil"),
            "Environment=\"A=x\\nExecStartPre=/bin/evil\""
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
