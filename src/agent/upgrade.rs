//! Upgrading this host's ekafleet on the server's command.
//!
//! The agent fetches the closure from the server's binary cache, checks
//! that its signed narinfo verifies against the fleet cache key and that
//! the local copy matches the signed NAR hash, and that `bin/ekafleet` runs.
//! It then arms a rollback timer (running the binary it is replacing),
//! points [`crate::upgrade::PROFILE`] at the closure, answers the server,
//! and has systemd restart the host's ekafleet units a moment later. The
//! server confirms once the host reconnects on the new binary; unconfirmed,
//! the timer puts the previous generation back.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use tokio::sync::mpsc;

use crate::proto::agent_command_response::Result as CmdResult;
use crate::proto::{
    AgentMessage, CacheNarInfoRequest, UpgradeCapability, UpgradeCommand, UpgradeConfirm,
    UpgradeResult,
};
use crate::upgrade::{
    self, GUARD_UNIT_PREFIX, GuardArgs, Profile, RESTART_UNIT_PREFIX, Runner, UpgradeError,
};

use super::closures::AgentClient;
use super::types::AgentConfig;

/// Bounds on the rollback window an upgrade command may ask for.
const MIN_ROLLBACK_AFTER_SECS: u64 = 10;
const MAX_ROLLBACK_AFTER_SECS: u64 = 4 * 3600;

/// Generations of the profile kept once an upgrade is confirmed: the
/// current one and the one before it.
const KEEP_GENERATIONS: usize = 2;

/// Seconds between answering the server and restarting the units, so the
/// answer goes out first.
const RESTART_DELAY_SECS: u64 = 2;

/// Unit states worth restarting: a stopped unit stays stopped.
const RUNNING_STATES: &[&str] = &["active", "activating", "reloading", "refreshing"];

/// The programs an upgrade runs, by absolute path.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Tools {
    pub systemctl: String,
    pub systemd_run: String,
    pub nix_store: String,
}

/// Switches this host's ekafleet profile on the server's command.
pub struct Upgrader {
    /// The running binary (canonical), which the rollback guard runs.
    binary: String,
    /// Why this host cannot be upgraded; empty when it can.
    unsupported: String,
    units: Vec<String>,
    local_server_id: u64,
    tools: Tools,
    profile: Profile,
    /// Rollback markers and temporary GC roots.
    state_dir: PathBuf,
    /// Where store paths are looked up on disk: `/`, or a test's tempdir.
    fs_root: PathBuf,
    runner: Arc<dyn Runner>,
    busy: tokio::sync::Mutex<()>,
}

/// The unit a process runs in, from `/proc/<pid>/cgroup`: the innermost
/// `.service` of its (unified hierarchy) cgroup path.
pub fn unit_from_cgroup(cgroup: &str) -> Option<String> {
    let path = cgroup
        .lines()
        .find_map(|l| l.strip_prefix("0::"))
        .or_else(|| cgroup.lines().find_map(|l| l.splitn(3, ':').nth(2)))?;
    path.rsplit('/')
        .find(|c| c.ends_with(".service"))
        .filter(|c| upgrade::valid_unit_name(c))
        .map(str::to_string)
}

impl Upgrader {
    /// Inspect this host: the running binary, the units to restart, and
    /// the tools an upgrade needs.
    pub fn detect(config: &AgentConfig) -> Self {
        let binary = upgrade::running_binary();
        let units = if config.upgrade_units.is_empty() {
            std::fs::read_to_string("/proc/self/cgroup")
                .ok()
                .and_then(|c| unit_from_cgroup(&c))
                .into_iter()
                .collect()
        } else {
            config.upgrade_units.clone()
        };
        let find = |p: &str| upgrade::find_program(p).map(|p| p.display().to_string());
        let found = (find("systemctl"), find("systemd-run"), find("nix-store"));
        let profile = Profile::new(upgrade::PROFILE);
        // SAFETY: geteuid has no preconditions and cannot fail.
        let root = unsafe { libc::geteuid() } == 0;
        let profiles_dir = profile.path().parent().is_some_and(Path::is_dir);
        let unsupported = if upgrade::store_path_of(&binary).is_none() {
            format!("ekafleet does not run from the Nix store ({binary})")
        } else if !root {
            "the agent does not run as root".to_string()
        } else if found.0.is_none() || found.1.is_none() {
            "systemctl and systemd-run are not on the agent's PATH".to_string()
        } else if found.2.is_none() {
            "nix-store is not on the agent's PATH".to_string()
        } else if units.is_empty() {
            "the agent does not run in a systemd service; pass --upgrade-units".to_string()
        } else if let Some(bad) = units.iter().find(|u| !upgrade::valid_unit_name(u)) {
            format!("invalid unit name {bad:?} in --upgrade-units")
        } else if !profiles_dir {
            format!(
                "{} does not exist",
                profile.path().parent().unwrap_or(Path::new("/")).display()
            )
        } else {
            String::new()
        };
        if !unsupported.is_empty() {
            tracing::info!(reason = %unsupported, "This host cannot be upgraded by `ekafleet upgrade`");
        }
        let (systemctl, systemd_run, nix_store) = found;
        Self {
            binary,
            unsupported,
            units,
            local_server_id: config.local_server_id,
            tools: Tools {
                systemctl: systemctl.unwrap_or_default(),
                systemd_run: systemd_run.unwrap_or_default(),
                nix_store: nix_store.unwrap_or_default(),
            },
            profile,
            state_dir: config.data_dir.join("upgrade"),
            fs_root: PathBuf::from("/"),
            runner: Arc::new(upgrade::System),
            busy: tokio::sync::Mutex::new(()),
        }
    }

    /// The running binary, reported in heartbeats.
    pub fn binary(&self) -> &str {
        &self.binary
    }

    /// What heartbeats report about upgrading this host.
    pub fn capability(&self) -> UpgradeCapability {
        UpgradeCapability {
            unsupported: self.unsupported.clone(),
            units: self.units.clone(),
            local_server_id: self.local_server_id,
        }
    }

    /// `path` (absolute) as seen on disk.
    fn on_disk(&self, path: &str) -> PathBuf {
        self.fs_root.join(path.trim_start_matches('/'))
    }

    async fn run(&self, program: &str, args: &[String]) -> Result<upgrade::Output, UpgradeError> {
        let output = self
            .runner
            .run(program, args)
            .await
            .map_err(|e| UpgradeError::Command {
                program: program.to_string(),
                message: e.to_string(),
            })?;
        output.check(program)
    }

    fn guard_unit(id: &str) -> String {
        format!("{GUARD_UNIT_PREFIX}{id}")
    }

    fn marker(&self, id: &str) -> PathBuf {
        self.state_dir.join(format!("{id}.confirmed"))
    }

    /// Refuse commands this host cannot or must not carry out.
    fn check(&self, cmd: &UpgradeCommand) -> Result<(), UpgradeError> {
        let invalid = |m: String| Err(UpgradeError::Invalid(m));
        if !self.unsupported.is_empty() {
            return Err(UpgradeError::Unsupported(self.unsupported.clone()));
        }
        if !upgrade::valid_upgrade_id(&cmd.upgrade_id) {
            return invalid(format!("invalid upgrade id {:?}", cmd.upgrade_id));
        }
        if !upgrade::is_store_path(&cmd.store_path) {
            return invalid(format!("{:?} is not a store path", cmd.store_path));
        }
        if upgrade::store_path_of(&cmd.binary).is_none() {
            return invalid(format!("{:?} is not in the Nix store", cmd.binary));
        }
        if cmd.cache_public_key.is_empty() {
            return invalid("the server sent no binary cache key".into());
        }
        if !(MIN_ROLLBACK_AFTER_SECS..=MAX_ROLLBACK_AFTER_SECS).contains(&cmd.rollback_after_secs) {
            return invalid(format!(
                "rollback window {}s is outside {MIN_ROLLBACK_AFTER_SECS}..={MAX_ROLLBACK_AFTER_SECS}s",
                cmd.rollback_after_secs
            ));
        }
        Ok(())
    }

    /// Carry out `cmd`: fetch and verify the closure, then [`Self::install`].
    pub async fn upgrade(
        &self,
        client: &AgentClient,
        cmd: &UpgradeCommand,
    ) -> Result<UpgradeResult, UpgradeError> {
        let _busy = self.busy.try_lock().map_err(|_| {
            UpgradeError::Invalid("another upgrade is in progress on this host".into())
        })?;
        self.check(cmd)?;
        let hash_part = crate::server::cache::hash_part(&cmd.store_path)
            .unwrap_or_default()
            .to_string();
        let narinfo = client
            .clone()
            .cache_nar_info(CacheNarInfoRequest { hash_part })
            .await
            .map_err(|s| UpgradeError::Command {
                program: "the binary cache".into(),
                message: s.message().to_string(),
            })?
            .into_inner();
        if !narinfo.found {
            return Err(UpgradeError::Signature(format!(
                "the server's binary cache does not serve {}",
                cmd.store_path
            )));
        }
        let nar_hash =
            upgrade::verify_narinfo(&narinfo.narinfo, &cmd.store_path, &cmd.cache_public_key)?;
        super::closures::ensure_closures(
            client,
            std::slice::from_ref(&cmd.store_path),
            &cmd.cache_public_key,
        )
        .await
        .map_err(|e| UpgradeError::Command {
            program: "nix copy".into(),
            message: e.to_string(),
        })?;
        self.install(cmd, &nar_hash).await
    }

    /// Switch to the closure of `cmd`, already in the local store, whose
    /// signed NAR hash is `nar_hash`: check it, arm the rollback guard,
    /// switch the profile, and schedule the restart of the units.
    pub async fn install(
        &self,
        cmd: &UpgradeCommand,
        nar_hash: &str,
    ) -> Result<UpgradeResult, UpgradeError> {
        self.check(cmd)?;
        tokio::fs::create_dir_all(&self.state_dir).await?;
        // Keep the closure alive while it is checked; the profile roots it
        // once switched.
        let root = self.state_dir.join(format!("{}.root", cmd.upgrade_id));
        let rooted = self
            .run(
                &self.tools.nix_store,
                &[
                    "--add-root".into(),
                    root.display().to_string(),
                    "--realise".into(),
                    cmd.store_path.clone(),
                ],
            )
            .await;
        let result = match rooted {
            Ok(_) => self.install_rooted(cmd, nar_hash).await,
            Err(e) => Err(e),
        };
        let _ = tokio::fs::remove_file(&root).await;
        result
    }

    async fn install_rooted(
        &self,
        cmd: &UpgradeCommand,
        nar_hash: &str,
    ) -> Result<UpgradeResult, UpgradeError> {
        let (id, store_path) = (&cmd.upgrade_id, &cmd.store_path);

        // The local copy is the one the fleet cache signed.
        let local = self
            .run(
                &self.tools.nix_store,
                &["--query".into(), "--hash".into(), store_path.clone()],
            )
            .await?;
        let local = crate::server::cache::normalise_hash(local.stdout.trim())
            .map_err(|e| UpgradeError::Signature(e.to_string()))?;
        if local != nar_hash {
            return Err(UpgradeError::Signature(format!(
                "the local copy of {store_path} does not match its signed NAR hash"
            )));
        }

        // It holds the ekafleet binary the server named, and it runs.
        let program = self.on_disk(&format!("{store_path}/bin/ekafleet"));
        if !upgrade::is_executable(&program) {
            return Err(UpgradeError::Invalid(format!(
                "{store_path} has no executable bin/ekafleet"
            )));
        }
        let canonical = std::fs::canonicalize(&program)?;
        if canonical != self.on_disk(&cmd.binary) {
            return Err(UpgradeError::Invalid(format!(
                "{store_path}/bin/ekafleet is not {}",
                cmd.binary
            )));
        }
        let version = self
            .run(&canonical.display().to_string(), &["--version".into()])
            .await?;
        if !version.stdout.starts_with("ekafleet ") {
            return Err(UpgradeError::Invalid(format!(
                "{store_path}/bin/ekafleet --version printed {:?}",
                version.stdout.trim()
            )));
        }

        // Restart only what runs now.
        let states = self
            .runner
            .run(
                &self.tools.systemctl,
                &std::iter::once("is-active".to_string())
                    .chain(self.units.iter().cloned())
                    .collect::<Vec<_>>(),
            )
            .await?;
        let units: Vec<String> = self
            .units
            .iter()
            .zip(states.stdout.lines())
            .filter(|(_, state)| RUNNING_STATES.contains(&state.trim()))
            .map(|(unit, _)| unit.clone())
            .collect();
        if units.is_empty() {
            return Err(UpgradeError::Invalid(format!(
                "none of {} is running",
                self.units.join(", ")
            )));
        }

        let previous = self.profile.current_generation().unwrap_or(0);
        let guard = Self::guard_unit(id);
        let marker = self.marker(id);
        let _ = std::fs::remove_file(&marker);
        let guard_args = GuardArgs {
            profile: self.profile.path().to_path_buf(),
            expect: store_path.clone(),
            previous_generation: previous,
            marker,
            systemctl: self.tools.systemctl.clone(),
            units: units.clone(),
        };
        let mut arm = vec![
            format!("--unit={guard}"),
            format!("--description=Roll back ekafleet upgrade {id} unless confirmed"),
            format!("--on-active={}s", cmd.rollback_after_secs),
            "--timer-property=AccuracySec=1s".into(),
            "--timer-property=RemainAfterElapse=no".into(),
            "--collect".into(),
            self.binary.clone(),
        ];
        arm.extend(guard_args.to_args());
        self.run(&self.tools.systemd_run, &arm).await?;

        let generation = match self.profile.switch(store_path) {
            Ok(generation) => generation,
            Err(e) => {
                self.disarm(&guard).await;
                return Err(e);
            }
        };

        let mut restart = vec![
            format!("--unit={RESTART_UNIT_PREFIX}{id}"),
            format!("--description=Restart ekafleet on upgrade {id}"),
            format!("--on-active={RESTART_DELAY_SECS}s"),
            "--timer-property=AccuracySec=100ms".into(),
            "--timer-property=RemainAfterElapse=no".into(),
            "--collect".into(),
            self.tools.systemctl.clone(),
            "restart".into(),
        ];
        restart.extend(units.iter().cloned());
        if let Err(e) = self.run(&self.tools.systemd_run, &restart).await {
            let previous = (previous > 0).then_some(previous);
            if let Err(revert) = self
                .profile
                .point_at(previous)
                .and_then(|()| self.profile.remove_generation(generation))
            {
                tracing::error!(error = %revert, "Could not put the previous profile back");
            }
            self.disarm(&guard).await;
            return Err(e);
        }

        tracing::info!(
            upgrade = %id,
            store_path = %store_path,
            generation,
            previous_generation = previous,
            units = ?units,
            rollback_after_secs = cmd.rollback_after_secs,
            "Switched the ekafleet profile; restarting"
        );
        Ok(UpgradeResult {
            previous_generation: previous,
            units,
        })
    }

    /// Stop an armed rollback guard.
    async fn disarm(&self, guard: &str) -> bool {
        let stopped = self
            .run(
                &self.tools.systemctl,
                &["stop".into(), format!("{guard}.timer")],
            )
            .await;
        if let Err(e) = &stopped {
            tracing::warn!(unit = %guard, error = %e, "Could not stop the upgrade rollback timer");
        }
        stopped.is_ok()
    }

    /// The server saw this host back on the new binary: keep it.
    pub async fn confirm(&self, cmd: &UpgradeConfirm) -> Result<(), UpgradeError> {
        if !upgrade::valid_upgrade_id(&cmd.upgrade_id) {
            return Err(UpgradeError::Invalid(format!(
                "invalid upgrade id {:?}",
                cmd.upgrade_id
            )));
        }
        if !upgrade::same_build(&self.binary, &cmd.binary) {
            return Err(UpgradeError::Invalid(format!(
                "this host runs {}, not {}",
                self.binary, cmd.binary
            )));
        }
        // Written first: a guard already starting sees it and keeps the
        // upgrade.
        tokio::fs::create_dir_all(&self.state_dir).await?;
        let marker = self.marker(&cmd.upgrade_id);
        crate::fsutil::write_atomic(&marker, b"", 0o600).await?;
        if self.disarm(&Self::guard_unit(&cmd.upgrade_id)).await {
            let _ = tokio::fs::remove_file(&marker).await;
        }
        match self.profile.prune(KEEP_GENERATIONS) {
            Ok(removed) if !removed.is_empty() => {
                tracing::info!(generations = ?removed, "Removed old ekafleet profile generations");
            }
            Ok(_) => {}
            Err(e) => tracing::warn!(error = %e, "Could not prune the ekafleet profile"),
        }
        tracing::info!(upgrade = %cmd.upgrade_id, binary = %self.binary, "Upgrade confirmed");
        Ok(())
    }

    /// Carry out `cmd` in the background and answer on `tx`.
    pub fn spawn_upgrade(
        self: &Arc<Self>,
        client: AgentClient,
        cmd: UpgradeCommand,
        tx: mpsc::Sender<AgentMessage>,
    ) {
        let this = self.clone();
        tokio::spawn(async move {
            tracing::info!(upgrade = %cmd.upgrade_id, store_path = %cmd.store_path, "Upgrading ekafleet");
            let (error, result) = match this.upgrade(&client, &cmd).await {
                Ok(result) => (String::new(), Some(CmdResult::UpgradeResult(result))),
                Err(e) => {
                    tracing::warn!(upgrade = %cmd.upgrade_id, error = %e, "Upgrade refused");
                    (e.to_string(), None)
                }
            };
            super::handlers::respond(&tx, cmd.correlation_id, error, result).await;
        });
    }

    /// Confirm in the background and answer on `tx`.
    pub fn spawn_confirm(self: &Arc<Self>, cmd: UpgradeConfirm, tx: mpsc::Sender<AgentMessage>) {
        let this = self.clone();
        tokio::spawn(async move {
            let error = match this.confirm(&cmd).await {
                Ok(()) => String::new(),
                Err(e) => {
                    tracing::warn!(upgrade = %cmd.upgrade_id, error = %e, "Upgrade confirmation refused");
                    e.to_string()
                }
            };
            super::handlers::respond(&tx, cmd.correlation_id, error, None).await;
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::upgrade::Output;
    use crate::upgrade::testing::Recorder;

    const HASH: &str = "sha256:1n71v0lypd23hmqq1zbhzcd9v49r8g6n2f0hsyfv99pkgmajraw2";
    const OLD: &str = "/nix/store/0123456789abcdfghijklmnpqrsvwxyz-ekaos-fleet-0.1.0/bin/ekafleet";
    const NEW: &str = "/nix/store/zyxwvsrqpnmlkjihgfdcba9876543210-ekaos-fleet-0.2.0";

    struct Host {
        dir: tempfile::TempDir,
        runner: Arc<Recorder>,
        upgrader: Upgrader,
    }

    /// A host whose filesystem is a tempdir holding the new closure (an
    /// executable `bin/ekafleet`) and whose commands are recorded.
    fn host() -> Host {
        let dir = tempfile::tempdir().unwrap();
        let bin = dir.path().join(NEW.trim_start_matches('/')).join("bin");
        std::fs::create_dir_all(&bin).unwrap();
        std::fs::write(bin.join("ekafleet"), "#!/bin/sh\n").unwrap();
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(bin.join("ekafleet"), std::fs::Permissions::from_mode(0o755))
            .unwrap();
        std::fs::create_dir_all(dir.path().join("profiles")).unwrap();
        let runner = Arc::new(Recorder::default());
        let upgrader = Upgrader {
            binary: OLD.into(),
            unsupported: String::new(),
            units: vec![
                "ekafleet-agent.service".into(),
                "ekafleet-proxy.service".into(),
                "ekafleet-extra.service".into(),
            ],
            local_server_id: 0,
            tools: Tools {
                systemctl: "/bin/systemctl".into(),
                systemd_run: "/bin/systemd-run".into(),
                nix_store: "/bin/nix-store".into(),
            },
            profile: Profile::new(dir.path().join("profiles/ekafleet")),
            state_dir: dir.path().join("state/upgrade"),
            fs_root: dir.path().to_path_buf(),
            runner: runner.clone(),
            busy: tokio::sync::Mutex::new(()),
        };
        Host {
            dir,
            runner,
            upgrader,
        }
    }

    fn command() -> UpgradeCommand {
        UpgradeCommand {
            correlation_id: "c".into(),
            upgrade_id: "u1".into(),
            store_path: NEW.into(),
            binary: format!("{NEW}/bin/ekafleet"),
            cache_public_key: "ekafleet-fleet.internal-1:AAAA".into(),
            rollback_after_secs: 240,
        }
    }

    fn ok(stdout: &str) -> Output {
        Output {
            success: true,
            stdout: stdout.into(),
            stderr: String::new(),
        }
    }

    fn script(runner: &Recorder) {
        runner.answer("nix-store --query --hash", ok(&format!("{HASH}\n")));
        runner.answer("ekafleet --version", ok("ekafleet 0.2.0\n"));
        runner.answer("systemctl is-active", ok("active\nactive\ninactive\n"));
    }

    #[test]
    fn the_unit_comes_from_the_unified_cgroup() {
        assert_eq!(
            unit_from_cgroup("0::/system.slice/ekafleet-agent.service\n").as_deref(),
            Some("ekafleet-agent.service")
        );
        assert_eq!(
            unit_from_cgroup("0::/system.slice/ekafleet-server.service/payload\n").as_deref(),
            Some("ekafleet-server.service")
        );
        assert_eq!(
            unit_from_cgroup("0::/user.slice/user-1000.slice/session-2.scope\n"),
            None
        );
        assert_eq!(
            unit_from_cgroup("1:name=systemd:/system.slice/a.service\n").as_deref(),
            Some("a.service")
        );
    }

    #[tokio::test]
    async fn install_arms_the_guard_switches_the_profile_and_schedules_the_restart() {
        let Host {
            dir,
            runner,
            upgrader,
        } = host();
        let old = dir.path().join("old");
        upgrader.profile.switch(&old.display().to_string()).unwrap();
        script(&runner);

        let result = upgrader.install(&command(), HASH).await.unwrap();
        assert_eq!(result.previous_generation, 1);
        assert_eq!(
            result.units,
            vec!["ekafleet-agent.service", "ekafleet-proxy.service"],
            "the stopped unit stays stopped"
        );
        assert_eq!(upgrader.profile.current_generation(), Some(2));
        assert_eq!(
            upgrader.profile.generation_target(2),
            Some(PathBuf::from(NEW))
        );

        let lines = runner.lines();
        let root = dir.path().join("state/upgrade/u1.root");
        assert_eq!(
            lines[0],
            format!("nix-store --add-root {} --realise {NEW}", root.display())
        );
        assert_eq!(lines[1], format!("nix-store --query --hash {NEW}"));
        assert_eq!(lines[2], "ekafleet --version");
        assert!(lines[3].starts_with("systemctl is-active ekafleet-agent.service"));
        let guard = &runner.calls()[4];
        assert_eq!(guard.0, "/bin/systemd-run");
        assert!(
            guard
                .1
                .contains(&"--unit=ekafleet-upgrade-guard-u1".to_string())
        );
        assert!(guard.1.contains(&"--on-active=240s".to_string()));
        // The guard runs the binary being replaced.
        let at = guard.1.iter().position(|a| a == OLD).unwrap();
        assert_eq!(guard.1[at + 1], "upgrade-guard");
        assert!(guard.1.contains(&"--previous-generation".to_string()));
        assert!(
            guard
                .1
                .contains(&"ekafleet-agent.service,ekafleet-proxy.service".to_string())
        );
        assert_eq!(
            lines[5],
            "systemd-run --unit=ekafleet-upgrade-restart-u1 \
             --description=Restart ekafleet on upgrade u1 --on-active=2s \
             --timer-property=AccuracySec=100ms --timer-property=RemainAfterElapse=no \
             --collect /bin/systemctl restart ekafleet-agent.service ekafleet-proxy.service"
        );
        assert_eq!(lines.len(), 6);
        assert!(!root.exists(), "the temporary root is removed");
    }

    #[tokio::test]
    async fn a_closure_not_matching_its_signed_hash_is_refused_before_anything_changes() {
        let Host {
            dir: _dir,
            runner,
            upgrader,
        } = host();
        runner.answer(
            "nix-store --query --hash",
            ok("sha256:0000000000000000000000000000000000000000000000000000\n"),
        );
        let err = upgrader.install(&command(), HASH).await.unwrap_err();
        assert!(matches!(err, UpgradeError::Signature(_)), "{err}");
        assert_eq!(upgrader.profile.current_generation(), None);
        assert_eq!(runner.lines().len(), 2);
    }

    #[tokio::test]
    async fn a_binary_that_does_not_run_or_is_not_the_named_one_is_refused() {
        let Host {
            dir: _dir,
            runner,
            upgrader,
        } = host();
        runner.answer("nix-store --query --hash", ok(HASH));
        runner.answer(
            "ekafleet --version",
            Output {
                success: false,
                stderr: "exec format error".into(),
                ..Default::default()
            },
        );
        let err = upgrader.install(&command(), HASH).await.unwrap_err();
        assert!(err.to_string().contains("exec format error"), "{err}");

        runner.answer("nix-store --query --hash", ok(HASH));
        let mut other = command();
        other.binary = format!("{NEW}/bin/other");
        let err = upgrader.install(&other, HASH).await.unwrap_err();
        assert!(err.to_string().contains("is not"), "{err}");
        assert_eq!(upgrader.profile.current_generation(), None);
        assert!(
            !runner.lines().iter().any(|l| l.starts_with("systemd-run")),
            "nothing was armed"
        );
    }

    #[tokio::test]
    async fn a_failed_restart_schedule_restores_the_profile_and_disarms_the_guard() {
        let Host {
            dir,
            runner,
            upgrader,
        } = host();
        upgrader
            .profile
            .switch(&dir.path().join("old").display().to_string())
            .unwrap();
        script(&runner);
        runner.answer(
            "systemd-run --unit=ekafleet-upgrade-restart",
            Output {
                success: false,
                stderr: "Unit already exists".into(),
                ..Default::default()
            },
        );
        let err = upgrader.install(&command(), HASH).await.unwrap_err();
        assert!(err.to_string().contains("already exists"), "{err}");
        assert_eq!(upgrader.profile.current_generation(), Some(1));
        assert_eq!(upgrader.profile.generations().unwrap(), vec![1]);
        assert_eq!(
            runner.lines().last().unwrap(),
            "systemctl stop ekafleet-upgrade-guard-u1.timer"
        );
    }

    #[tokio::test]
    async fn commands_this_host_must_not_carry_out_are_refused() {
        let Host {
            runner,
            mut upgrader,
            ..
        } = host();
        let mut bad = command();
        bad.upgrade_id = "../../etc".into();
        assert!(upgrader.install(&bad, HASH).await.is_err());
        let mut bad = command();
        bad.store_path = "/tmp/evil".into();
        assert!(upgrader.install(&bad, HASH).await.is_err());
        let mut bad = command();
        bad.rollback_after_secs = 1;
        assert!(upgrader.install(&bad, HASH).await.is_err());
        let mut bad = command();
        bad.cache_public_key.clear();
        assert!(upgrader.install(&bad, HASH).await.is_err());
        upgrader.unsupported = "the agent does not run as root".into();
        let err = upgrader.install(&command(), HASH).await.unwrap_err();
        assert!(matches!(err, UpgradeError::Unsupported(_)), "{err}");
        assert!(runner.calls().is_empty());
    }

    #[tokio::test]
    async fn confirming_needs_the_new_binary_then_disarms_and_prunes() {
        let Host {
            dir,
            runner,
            mut upgrader,
        } = host();
        for n in 0..3 {
            upgrader
                .profile
                .switch(&dir.path().join(format!("p{n}")).display().to_string())
                .unwrap();
        }
        let confirm = UpgradeConfirm {
            correlation_id: "c".into(),
            upgrade_id: "u1".into(),
            binary: format!("{NEW}/bin/ekafleet"),
        };
        // Still on the old binary (e.g. rolled back): refused.
        assert!(upgrader.confirm(&confirm).await.is_err());
        assert!(runner.calls().is_empty());

        upgrader.binary = format!("{NEW}/bin/ekafleet");
        upgrader.confirm(&confirm).await.unwrap();
        assert_eq!(
            runner.lines(),
            vec!["systemctl stop ekafleet-upgrade-guard-u1.timer"]
        );
        assert!(!upgrader.marker("u1").exists());
        assert_eq!(upgrader.profile.generations().unwrap(), vec![2, 3]);

        // A timer that cannot be stopped leaves the marker for the guard.
        runner.answer(
            "systemctl stop",
            Output {
                success: false,
                ..Default::default()
            },
        );
        upgrader.confirm(&confirm).await.unwrap();
        assert!(upgrader.marker("u1").exists());
    }
}
