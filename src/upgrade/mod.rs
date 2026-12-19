//! Rolling upgrades of ekafleet itself: what the server and agents share.
//!
//! A host runs ekafleet from the profile [`PROFILE`] when it holds an
//! executable `bin/ekafleet` (the NixOS module's units and the standalone
//! unit file do), else from the package it was installed with. Upgrading a
//! host points that profile at a new closure and restarts the units that run
//! from it. Before switching, the agent arms a timer that runs
//! [`run_guard`] from the binary it is replacing: unless the server has
//! confirmed the upgrade by then, the guard puts the previous generation
//! back and restarts the units again.
//!
//! Generations are managed the way `nix-env` does it (`<name>-<N>-link`
//! symlinks next to the profile, which is swapped atomically), so hosts
//! without `nix-env` work too. The profile directory is a GC root.

use std::future::Future;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::time::Duration;

/// The profile ekafleet's units run from when it exists.
pub const PROFILE: &str = "/nix/var/nix/profiles/ekafleet";

/// The store directory every upgrade closure lives in.
const STORE_DIR: &str = "/nix/store/";

/// Prefix of the transient units an upgrade creates on a host.
pub const GUARD_UNIT_PREFIX: &str = "ekafleet-upgrade-guard-";
pub const RESTART_UNIT_PREFIX: &str = "ekafleet-upgrade-restart-";

#[derive(Debug, thiserror::Error)]
pub enum UpgradeError {
    #[error("{0}")]
    Invalid(String),
    #[error("this host cannot be upgraded: {0}")]
    Unsupported(String),
    #[error("{program} failed: {message}")]
    Command { program: String, message: String },
    #[error("the closure's signature does not verify: {0}")]
    Signature(String),
    #[error("profile {}: {message}", path.display())]
    Profile { path: PathBuf, message: String },
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
}

/// Canonical path of the running executable, as reported to the server;
/// empty if it cannot be resolved.
pub fn running_binary() -> String {
    std::fs::canonicalize("/proc/self/exe")
        .map(|p| p.display().to_string())
        .unwrap_or_default()
}

/// The store path (`/nix/store/<hash>-<name>`) that `path` lies in.
pub fn store_path_of(path: &str) -> Option<&str> {
    let rest = path.strip_prefix(STORE_DIR)?;
    let end = rest.find('/').map_or(path.len(), |i| STORE_DIR.len() + i);
    let store_path = &path[..end];
    is_store_path(store_path).then_some(store_path)
}

/// Whether two binaries are the same ekafleet build: the same store path
/// (a wrapper and the program it wraps, or a profile's symlink and its
/// target, count as one build), or the same path outside the store.
pub fn same_build(a: &str, b: &str) -> bool {
    if a.is_empty() || b.is_empty() {
        return false;
    }
    match (store_path_of(a), store_path_of(b)) {
        (Some(a), Some(b)) => a == b,
        _ => a == b,
    }
}

const NIX32: &[u8] = b"0123456789abcdfghijklmnpqrsvwxyz";

/// Whether `path` is exactly a store path: `/nix/store/` followed by a
/// 32-character hash, a dash and a name, with nothing below it.
pub fn is_store_path(path: &str) -> bool {
    let Some(base) = path.strip_prefix(STORE_DIR) else {
        return false;
    };
    let (Some(hash), Some(name)) = (base.get(..32), base.get(33..)) else {
        return false;
    };
    hash.bytes().all(|b| NIX32.contains(&b))
        && base.as_bytes()[32] == b'-'
        && !name.is_empty()
        && name.len() <= 211
        && !name.starts_with('.')
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"+-._?=".contains(&b))
}

/// Whether `id` may name an upgrade: it becomes part of unit and file
/// names on every host.
pub fn valid_upgrade_id(id: &str) -> bool {
    (1..=64).contains(&id.len())
        && id
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

/// Whether `unit` is a plain systemd unit name (no option-like or
/// separator characters).
pub fn valid_unit_name(unit: &str) -> bool {
    (1..=255).contains(&unit.len())
        && !unit.starts_with('-')
        && unit.contains('.')
        && unit
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"@._:-\\".contains(&b))
}

/// Check that `narinfo` describes `store_path` and carries a valid
/// signature by `public_key` (Nix's `name:base64` form). Returns the signed
/// NAR hash (`sha256:<nix32>`), which the local copy must match.
pub fn verify_narinfo(
    narinfo: &str,
    store_path: &str,
    public_key: &str,
) -> Result<String, UpgradeError> {
    use base64::Engine;
    use base64::engine::general_purpose::STANDARD as B64;
    let bad = |m: &str| UpgradeError::Signature(m.to_string());

    let (key_name, key) = public_key
        .split_once(':')
        .ok_or_else(|| bad("the cache public key is not `name:base64`"))?;
    let key = B64
        .decode(key)
        .map_err(|_| bad("the cache public key is not base64"))?;
    let field = |name: &str| {
        narinfo
            .lines()
            .find_map(|l| l.strip_prefix(name)?.strip_prefix(": "))
            .map(str::trim)
    };
    if field("StorePath") != Some(store_path) {
        return Err(bad("the narinfo is for another store path"));
    }
    let nar_hash = crate::server::cache::normalise_hash(
        field("NarHash").ok_or_else(|| bad("the narinfo has no NarHash"))?,
    )
    .map_err(|e| bad(&e.to_string()))?;
    let nar_size: u64 = field("NarSize")
        .and_then(|s| s.parse().ok())
        .ok_or_else(|| bad("the narinfo has no NarSize"))?;
    let references: Vec<String> = field("References")
        .unwrap_or_default()
        .split_whitespace()
        .map(|r| format!("{STORE_DIR}{r}"))
        .collect();
    let info = crate::server::cache::PathInfo {
        path: store_path.to_string(),
        nar_hash: nar_hash.clone(),
        nar_size,
        deriver: None,
        references,
    };
    let fingerprint = info.fingerprint();
    let verified = narinfo
        .lines()
        .filter_map(|l| l.strip_prefix("Sig: "))
        .filter_map(|sig| sig.trim().split_once(':'))
        .filter(|(name, _)| *name == key_name)
        .filter_map(|(_, sig)| B64.decode(sig).ok())
        .any(|sig| {
            ring::signature::UnparsedPublicKey::new(&ring::signature::ED25519, &key)
                .verify(fingerprint.as_bytes(), &sig)
                .is_ok()
        });
    if !verified {
        return Err(bad(&format!("no valid signature by {key_name}")));
    }
    Ok(nar_hash)
}

/// What a command printed, and whether it succeeded.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Output {
    pub success: bool,
    pub stdout: String,
    pub stderr: String,
}

impl Output {
    /// Fail with `program`'s stderr unless it succeeded.
    pub fn check(self, program: &str) -> Result<Self, UpgradeError> {
        if self.success {
            return Ok(self);
        }
        let message = match self.stderr.trim() {
            "" => "exited unsuccessfully".to_string(),
            stderr => stderr.to_string(),
        };
        Err(UpgradeError::Command {
            program: program.to_string(),
            message,
        })
    }
}

pub type RunFuture<'a> = Pin<Box<dyn Future<Output = std::io::Result<Output>> + Send + 'a>>;

/// Runs the commands an upgrade needs (`systemctl`, `systemd-run`,
/// `nix-store`, the new binary); tests substitute a recorder.
pub trait Runner: Send + Sync {
    fn run<'a>(&'a self, program: &'a str, args: &'a [String]) -> RunFuture<'a>;
}

/// Runs commands for real, each bounded by [`COMMAND_TIMEOUT`].
pub struct System;

/// Longest any one upgrade command may take.
const COMMAND_TIMEOUT: Duration = Duration::from_secs(120);

impl Runner for System {
    fn run<'a>(&'a self, program: &'a str, args: &'a [String]) -> RunFuture<'a> {
        Box::pin(async move {
            let output = tokio::process::Command::new(program)
                .args(args)
                .stdin(std::process::Stdio::null())
                .kill_on_drop(true)
                .output();
            let output = tokio::time::timeout(COMMAND_TIMEOUT, output)
                .await
                .map_err(|_| {
                    std::io::Error::new(
                        std::io::ErrorKind::TimedOut,
                        format!("{program} did not finish in {COMMAND_TIMEOUT:?}"),
                    )
                })??;
            Ok(Output {
                success: output.status.success(),
                stdout: String::from_utf8_lossy(&output.stdout).into_owned(),
                stderr: String::from_utf8_lossy(&output.stderr).into_owned(),
            })
        })
    }
}

/// `program`'s absolute path on `PATH`, if it is there.
pub fn find_program(program: &str) -> Option<PathBuf> {
    let path = std::env::var_os("PATH")?;
    std::env::split_paths(&path)
        .map(|dir| dir.join(program))
        .find(|candidate| is_executable(candidate))
}

/// Whether `path` is (or links to) an executable regular file.
pub fn is_executable(path: &Path) -> bool {
    use std::os::unix::fs::PermissionsExt;
    std::fs::metadata(path).is_ok_and(|m| m.is_file() && m.permissions().mode() & 0o111 != 0)
}

/// A Nix profile and its generations.
#[derive(Debug, Clone)]
pub struct Profile {
    path: PathBuf,
}

impl Profile {
    pub fn new(path: impl Into<PathBuf>) -> Self {
        Self { path: path.into() }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    fn dir(&self) -> &Path {
        self.path.parent().unwrap_or(Path::new("/"))
    }

    fn name(&self) -> String {
        self.path
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default()
    }

    fn error(&self, message: impl Into<String>) -> UpgradeError {
        UpgradeError::Profile {
            path: self.path.clone(),
            message: message.into(),
        }
    }

    /// The link of generation `n` (`<name>-<n>-link`, next to the profile).
    pub fn generation_link(&self, n: u64) -> PathBuf {
        self.dir().join(format!("{}-{n}-link", self.name()))
    }

    /// The generation number a link file name stands for.
    fn generation_of(&self, file_name: &str) -> Option<u64> {
        file_name
            .strip_prefix(&self.name())?
            .strip_prefix('-')?
            .strip_suffix("-link")?
            .parse()
            .ok()
            .filter(|&n| n > 0)
    }

    /// The generation the profile points at; `None` without a profile.
    pub fn current_generation(&self) -> Option<u64> {
        let target = std::fs::read_link(&self.path).ok()?;
        self.generation_of(&target.file_name()?.to_string_lossy())
    }

    /// Every generation on disk, oldest first.
    pub fn generations(&self) -> std::io::Result<Vec<u64>> {
        let mut generations: Vec<u64> = match std::fs::read_dir(self.dir()) {
            Ok(entries) => entries
                .filter_map(Result::ok)
                .filter_map(|e| self.generation_of(&e.file_name().to_string_lossy()))
                .collect(),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Vec::new(),
            Err(e) => return Err(e),
        };
        generations.sort_unstable();
        Ok(generations)
    }

    /// The store path generation `n` holds.
    pub fn generation_target(&self, n: u64) -> Option<PathBuf> {
        std::fs::read_link(self.generation_link(n)).ok()
    }

    /// Make `store_path` a new generation and point the profile at it.
    /// Returns the new generation's number.
    pub fn switch(&self, store_path: &str) -> Result<u64, UpgradeError> {
        let next = self.generations()?.last().copied().unwrap_or(0) + 1;
        let link = self.generation_link(next);
        std::os::unix::fs::symlink(store_path, &link)
            .map_err(|e| self.error(format!("cannot create {}: {e}", link.display())))?;
        if let Err(e) = self.point_at(Some(next)) {
            let _ = std::fs::remove_file(&link);
            return Err(e);
        }
        Ok(next)
    }

    /// Point the profile at generation `n` (swapping the link atomically),
    /// or remove the profile for `None`.
    pub fn point_at(&self, generation: Option<u64>) -> Result<(), UpgradeError> {
        let Some(n) = generation else {
            return match std::fs::remove_file(&self.path) {
                Ok(()) => Ok(()),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
                Err(e) => Err(self.error(format!("cannot remove it: {e}"))),
            };
        };
        let link = self.generation_link(n);
        if std::fs::symlink_metadata(&link).is_err() {
            return Err(self.error(format!("generation {n} does not exist")));
        }
        // Relative, as nix-env makes it.
        let target = link.file_name().unwrap_or_default();
        let tmp = self
            .dir()
            .join(format!(".{}-{}.tmp", self.name(), uuid::Uuid::new_v4()));
        std::os::unix::fs::symlink(target, &tmp)
            .map_err(|e| self.error(format!("cannot create {}: {e}", tmp.display())))?;
        std::fs::rename(&tmp, &self.path).map_err(|e| {
            let _ = std::fs::remove_file(&tmp);
            self.error(format!("cannot switch to generation {n}: {e}"))
        })
    }

    /// Remove generation `n` (never the current one).
    pub fn remove_generation(&self, n: u64) -> Result<(), UpgradeError> {
        if self.current_generation() == Some(n) {
            return Err(self.error(format!("generation {n} is current")));
        }
        match std::fs::remove_file(self.generation_link(n)) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(self.error(format!("cannot remove generation {n}: {e}"))),
        }
    }

    /// Remove all but the newest `keep` generations, and never the current
    /// one. Returns the generations removed.
    pub fn prune(&self, keep: usize) -> Result<Vec<u64>, UpgradeError> {
        let generations = self.generations()?;
        let current = self.current_generation();
        let old = generations.len().saturating_sub(keep);
        let mut removed = Vec::new();
        for &n in &generations[..old] {
            if Some(n) != current {
                self.remove_generation(n)?;
                removed.push(n);
            }
        }
        Ok(removed)
    }
}

/// What the rollback guard was told when the upgrade was armed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GuardArgs {
    pub profile: PathBuf,
    /// The closure the upgrade switched to.
    pub expect: String,
    /// The generation to return to; 0 removes the profile.
    pub previous_generation: u64,
    /// Written by the upgraded agent when the server confirms.
    pub marker: PathBuf,
    pub systemctl: String,
    pub units: Vec<String>,
}

impl GuardArgs {
    /// The `ekafleet upgrade-guard` arguments that reproduce these.
    pub fn to_args(&self) -> Vec<String> {
        vec![
            "upgrade-guard".into(),
            "--profile".into(),
            self.profile.display().to_string(),
            "--expect".into(),
            self.expect.clone(),
            "--previous-generation".into(),
            self.previous_generation.to_string(),
            "--marker".into(),
            self.marker.display().to_string(),
            "--systemctl".into(),
            self.systemctl.clone(),
            "--units".into(),
            self.units.join(","),
        ]
    }
}

/// What the guard found when it ran.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GuardOutcome {
    /// The server confirmed the upgrade: nothing to do.
    Confirmed,
    /// The profile no longer points at the upgrade's closure (another
    /// upgrade, or an operator, moved it): nothing to undo.
    MovedOn,
    /// The previous generation was put back and the units restarted.
    RolledBack,
}

/// Undo an unconfirmed upgrade: unless `args.marker` exists or the profile
/// moved on, point the profile back at the previous generation (or remove
/// it), drop the upgrade's generation, and restart the units.
pub async fn run_guard(
    args: &GuardArgs,
    runner: &dyn Runner,
) -> Result<GuardOutcome, UpgradeError> {
    if args.marker.exists() {
        let _ = std::fs::remove_file(&args.marker);
        tracing::info!(store_path = %args.expect, "Upgrade confirmed; keeping it");
        return Ok(GuardOutcome::Confirmed);
    }
    let profile = Profile::new(&args.profile);
    let Some(current) = profile.current_generation() else {
        tracing::info!(profile = %args.profile.display(), "No profile; nothing to roll back");
        return Ok(GuardOutcome::MovedOn);
    };
    if profile.generation_target(current).as_deref() != Some(Path::new(&args.expect)) {
        tracing::info!(store_path = %args.expect, "The profile moved on; nothing to roll back");
        return Ok(GuardOutcome::MovedOn);
    }
    let previous = (args.previous_generation > 0).then_some(args.previous_generation);
    profile.point_at(previous)?;
    profile.remove_generation(current)?;
    tracing::warn!(
        store_path = %args.expect,
        previous_generation = args.previous_generation,
        units = ?args.units,
        "Upgrade not confirmed in time; rolled the profile back"
    );
    if !args.units.is_empty() {
        // A unit crash-looping on the new binary may have hit its start
        // limit; restart exactly the units the upgrade restarted.
        let mut reset = vec!["reset-failed".to_string()];
        reset.extend(args.units.iter().cloned());
        let _ = runner.run(&args.systemctl, &reset).await;
        let mut restart = vec!["restart".to_string(), "--no-block".to_string()];
        restart.extend(args.units.iter().cloned());
        runner
            .run(&args.systemctl, &restart)
            .await?
            .check(&args.systemctl)?;
    }
    Ok(GuardOutcome::RolledBack)
}

#[cfg(test)]
pub(crate) mod testing {
    use super::*;
    use std::sync::Mutex;

    /// Records every command and answers from a script of canned outputs
    /// (by program basename and first argument), succeeding by default.
    #[derive(Default)]
    pub struct Recorder {
        pub calls: Mutex<Vec<(String, Vec<String>)>>,
        pub answers: Mutex<Vec<(String, Output)>>,
    }

    impl Recorder {
        /// Answer the next call whose `program arg0` starts with `key`.
        pub fn answer(&self, key: &str, output: Output) {
            self.answers.lock().unwrap().push((key.to_string(), output));
        }

        pub fn calls(&self) -> Vec<(String, Vec<String>)> {
            self.calls.lock().unwrap().clone()
        }

        /// The calls as `basename arg arg ...` lines.
        pub fn lines(&self) -> Vec<String> {
            self.calls()
                .into_iter()
                .map(|(program, args)| {
                    let base = program.rsplit('/').next().unwrap_or(&program).to_string();
                    std::iter::once(base)
                        .chain(args)
                        .collect::<Vec<_>>()
                        .join(" ")
                })
                .collect()
        }
    }

    impl Runner for Recorder {
        fn run<'a>(&'a self, program: &'a str, args: &'a [String]) -> RunFuture<'a> {
            let base = program.rsplit('/').next().unwrap_or(program);
            let line = std::iter::once(base.to_string())
                .chain(args.iter().cloned())
                .collect::<Vec<_>>()
                .join(" ");
            self.calls
                .lock()
                .unwrap()
                .push((program.to_string(), args.to_vec()));
            let mut answers = self.answers.lock().unwrap();
            let found = answers.iter().position(|(key, _)| line.starts_with(key));
            let output = found.map(|i| answers.remove(i).1).unwrap_or(Output {
                success: true,
                ..Default::default()
            });
            Box::pin(async move { Ok(output) })
        }
    }
}

#[cfg(test)]
mod tests {
    use super::testing::Recorder;
    use super::*;

    const P1: &str = "/nix/store/0123456789abcdfghijklmnpqrsvwxyz-ekaos-fleet-0.1.0";
    const P2: &str = "/nix/store/zyxwvsrqpnmlkjihgfdcba9876543210-ekaos-fleet-0.2.0";

    #[test]
    fn store_paths_are_recognised_exactly() {
        assert!(is_store_path(P1));
        assert!(!is_store_path(&format!("{P1}/bin/ekafleet")));
        assert!(!is_store_path("/nix/store/short-name"));
        assert!(!is_store_path(
            "/nix/store/0123456789abcdfghijklmnpqrsvwxyz-"
        ));
        assert!(!is_store_path(
            "/nix/store/0123456789abcdfghijklmnpqrsvwxyz-a b"
        ));
        assert!(!is_store_path(
            "/nix/store/0123456789abcdfghijklmnpqrsvwxyz-.hidden"
        ));
        assert!(!is_store_path("/tmp/0123456789abcdfghijklmnpqrsvwxyz-x"));
        assert_eq!(store_path_of(&format!("{P1}/bin/ekafleet")), Some(P1));
        assert_eq!(store_path_of(P1), Some(P1));
        assert_eq!(store_path_of("/usr/bin/ekafleet"), None);
        assert!(same_build(
            &format!("{P1}/bin/ekafleet"),
            &format!("{P1}/bin/.ekafleet-wrapped")
        ));
        assert!(!same_build(
            &format!("{P1}/bin/ekafleet"),
            &format!("{P2}/bin/ekafleet")
        ));
        assert!(same_build("/usr/bin/ekafleet", "/usr/bin/ekafleet"));
        assert!(!same_build("", ""));
    }

    fn signed_narinfo(path: &str) -> (String, String) {
        use ring::signature::Ed25519KeyPair;
        let doc = Ed25519KeyPair::generate_pkcs8(&ring::rand::SystemRandom::new()).unwrap();
        let cache =
            crate::server::cache::BinaryCache::from_pkcs8(doc.as_ref(), "fleet.internal").unwrap();
        let info = crate::server::cache::PathInfo {
            path: path.into(),
            nar_hash: "sha256:1n71v0lypd23hmqq1zbhzcd9v49r8g6n2f0hsyfv99pkgmajraw2".into(),
            nar_size: 1234,
            deriver: None,
            references: vec![P2.into(), path.into()],
        };
        (cache.narinfo(&info), cache.public_key())
    }

    #[test]
    fn narinfo_signatures_are_checked_against_the_cache_key() {
        let (narinfo, key) = signed_narinfo(P1);
        assert_eq!(
            verify_narinfo(&narinfo, P1, &key).unwrap(),
            "sha256:1n71v0lypd23hmqq1zbhzcd9v49r8g6n2f0hsyfv99pkgmajraw2"
        );
        // Another path's narinfo, another key, or a tampered field fail.
        assert!(verify_narinfo(&narinfo, P2, &key).is_err());
        let (_, other_key) = signed_narinfo(P1);
        assert!(verify_narinfo(&narinfo, P1, &other_key).is_err());
        let tampered = narinfo.replace("NarSize: 1234", "NarSize: 1235");
        assert!(verify_narinfo(&tampered, P1, &key).is_err());
        let unsigned: String = narinfo
            .lines()
            .filter(|l| !l.starts_with("Sig: "))
            .map(|l| format!("{l}\n"))
            .collect();
        assert!(verify_narinfo(&unsigned, P1, &key).is_err());
        assert!(verify_narinfo(&narinfo, P1, "no-colon").is_err());
    }

    #[test]
    fn upgrade_ids_and_unit_names_are_plain() {
        assert!(valid_upgrade_id("2f6c1b9e-6c2e-4a43-9d56-7f1d2e3c4b5a"));
        assert!(!valid_upgrade_id(""));
        assert!(!valid_upgrade_id("../x"));
        assert!(!valid_upgrade_id("A"));
        assert!(valid_unit_name("ekafleet-agent.service"));
        assert!(valid_unit_name("ekafleet@1.service"));
        assert!(!valid_unit_name("--now"));
        assert!(!valid_unit_name("a,b.service"));
        assert!(!valid_unit_name("noextension"));
        assert!(!valid_unit_name("a b.service"));
    }

    #[test]
    fn switching_adds_a_generation_and_rolling_back_restores_the_previous() {
        let dir = tempfile::tempdir().unwrap();
        let profile = Profile::new(dir.path().join("ekafleet"));
        assert_eq!(profile.current_generation(), None);
        assert!(profile.generations().unwrap().is_empty());

        assert_eq!(profile.switch(P1).unwrap(), 1);
        assert_eq!(profile.current_generation(), Some(1));
        assert_eq!(
            std::fs::read_link(profile.path()).unwrap(),
            PathBuf::from("ekafleet-1-link")
        );
        assert_eq!(profile.generation_target(1), Some(PathBuf::from(P1)));

        assert_eq!(profile.switch(P2).unwrap(), 2);
        assert_eq!(profile.current_generation(), Some(2));
        assert_eq!(profile.generations().unwrap(), vec![1, 2]);

        profile.point_at(Some(1)).unwrap();
        assert_eq!(profile.current_generation(), Some(1));
        profile.remove_generation(2).unwrap();
        assert!(profile.remove_generation(1).is_err(), "current is kept");
        assert_eq!(profile.generations().unwrap(), vec![1]);

        // A new generation is numbered past the highest one on disk.
        assert_eq!(profile.switch(P2).unwrap(), 2);
        profile.point_at(None).unwrap();
        assert_eq!(profile.current_generation(), None);
        assert!(profile.point_at(Some(9)).is_err());
    }

    #[test]
    fn pruning_keeps_the_newest_and_the_current_generation() {
        let dir = tempfile::tempdir().unwrap();
        let profile = Profile::new(dir.path().join("ekafleet"));
        for _ in 0..4 {
            profile.switch(P1).unwrap();
        }
        assert_eq!(profile.prune(2).unwrap(), vec![1, 2]);
        assert_eq!(profile.generations().unwrap(), vec![3, 4]);
        profile.point_at(Some(3)).unwrap();
        profile.switch(P2).unwrap();
        profile.point_at(Some(3)).unwrap();
        // 3 is current and old: it stays.
        assert_eq!(profile.prune(1).unwrap(), vec![4]);
        assert_eq!(profile.generations().unwrap(), vec![3, 5]);
        // Unrelated files next to the profile are left alone.
        std::fs::write(dir.path().join("other-1-link"), "").unwrap();
        assert_eq!(profile.generations().unwrap(), vec![3, 5]);
    }

    fn guard(dir: &Path, previous_generation: u64) -> GuardArgs {
        GuardArgs {
            profile: dir.join("ekafleet"),
            expect: P2.into(),
            previous_generation,
            marker: dir.join("confirmed"),
            systemctl: "/run/current-system/sw/bin/systemctl".into(),
            units: vec![
                "ekafleet-agent.service".into(),
                "ekafleet-proxy.service".into(),
            ],
        }
    }

    #[tokio::test]
    async fn the_guard_rolls_an_unconfirmed_upgrade_back_and_restarts_the_units() {
        let dir = tempfile::tempdir().unwrap();
        let profile = Profile::new(dir.path().join("ekafleet"));
        profile.switch(P1).unwrap();
        profile.switch(P2).unwrap();
        let runner = Recorder::default();
        let outcome = run_guard(&guard(dir.path(), 1), &runner).await.unwrap();
        assert_eq!(outcome, GuardOutcome::RolledBack);
        assert_eq!(profile.current_generation(), Some(1));
        assert_eq!(profile.generations().unwrap(), vec![1]);
        assert_eq!(
            runner.lines(),
            vec![
                "systemctl reset-failed ekafleet-agent.service ekafleet-proxy.service",
                "systemctl restart --no-block ekafleet-agent.service ekafleet-proxy.service",
            ]
        );
    }

    #[tokio::test]
    async fn the_guard_removes_a_profile_the_upgrade_created() {
        let dir = tempfile::tempdir().unwrap();
        let profile = Profile::new(dir.path().join("ekafleet"));
        profile.switch(P2).unwrap();
        let runner = Recorder::default();
        let outcome = run_guard(&guard(dir.path(), 0), &runner).await.unwrap();
        assert_eq!(outcome, GuardOutcome::RolledBack);
        assert_eq!(profile.current_generation(), None);
        assert!(profile.generations().unwrap().is_empty());
        assert_eq!(runner.calls().len(), 2);
    }

    #[tokio::test]
    async fn the_guard_keeps_a_confirmed_upgrade_and_one_that_moved_on() {
        let dir = tempfile::tempdir().unwrap();
        let profile = Profile::new(dir.path().join("ekafleet"));
        profile.switch(P1).unwrap();
        profile.switch(P2).unwrap();
        let args = guard(dir.path(), 1);
        std::fs::write(&args.marker, "").unwrap();
        let runner = Recorder::default();
        assert_eq!(
            run_guard(&args, &runner).await.unwrap(),
            GuardOutcome::Confirmed
        );
        assert!(!args.marker.exists(), "the marker is consumed");
        assert_eq!(profile.current_generation(), Some(2));

        // Another upgrade switched the profile since.
        profile.switch(P1).unwrap();
        assert_eq!(
            run_guard(&args, &runner).await.unwrap(),
            GuardOutcome::MovedOn
        );
        assert_eq!(profile.current_generation(), Some(3));
        assert!(runner.calls().is_empty());
    }

    #[tokio::test]
    async fn a_failing_restart_is_reported_after_the_profile_is_restored() {
        let dir = tempfile::tempdir().unwrap();
        let profile = Profile::new(dir.path().join("ekafleet"));
        profile.switch(P1).unwrap();
        profile.switch(P2).unwrap();
        let runner = Recorder::default();
        runner.answer(
            "systemctl restart",
            Output {
                success: false,
                stderr: "Unit ekafleet-proxy.service not found.".into(),
                ..Default::default()
            },
        );
        let err = run_guard(&guard(dir.path(), 1), &runner).await.unwrap_err();
        assert!(err.to_string().contains("not found"), "{err}");
        assert_eq!(profile.current_generation(), Some(1));
    }

    #[test]
    fn guard_arguments_round_trip_to_the_command_line() {
        let args = guard(Path::new("/var/lib/ekafleet/upgrade"), 3).to_args();
        assert_eq!(args[0], "upgrade-guard");
        assert!(
            args.windows(2)
                .any(|w| w[0] == "--units"
                    && w[1] == "ekafleet-agent.service,ekafleet-proxy.service")
        );
        assert!(
            args.windows(2)
                .any(|w| w[0] == "--previous-generation" && w[1] == "3")
        );
    }
}
