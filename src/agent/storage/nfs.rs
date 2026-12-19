//! NFS volumes (a `storageClasses` entry of `type = "nfs"`).
//!
//! A volume is the directory `<path>/<service>/<volume>` of the class's
//! export, mounted by the agent at `<data dir>/nfs-volumes/<service>/<volume>`
//! (always `nosuid,nodev`) and bind-mounted into the service's unit like any
//! volume, so only that unit sees it. The directory is created on first use
//! through a short-lived mount of the export. Every node mounts the same
//! directory: the data never moves, and ekafleet never deletes it (it is
//! unmounted once the service is no longer assigned here). NFS volumes have
//! no snapshots.
//!
//! Server, path and options are validated with the fleet config and again
//! here; mount arguments never start with `-` and the subdirectory never
//! leaves the export.

use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use super::runner::{CommandError, CommandRunner};
use super::{VolumeError, create_private_dir, remove_empty_dir, validate};
use crate::proto::NfsVolumeSource;

/// Options the agent always mounts with; their opposites are refused.
const FORCED_OPTIONS: [&str; 2] = ["nosuid", "nodev"];

/// Check an NFS server: a host name or an IP address.
pub fn validate_server(server: &str) -> Result<(), String> {
    if server.parse::<std::net::IpAddr>().is_ok() {
        return Ok(());
    }
    let label_ok = |l: &str| {
        !l.is_empty()
            && l.len() <= 63
            && !l.starts_with('-')
            && !l.ends_with('-')
            && l.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
    };
    if server.is_empty() || server.len() > 253 || !server.split('.').all(label_ok) {
        return Err(format!(
            "invalid NFS server '{server}': use a host name or an IP address"
        ));
    }
    Ok(())
}

/// Check an export path: absolute and normalized, of `[A-Za-z0-9._/-]`.
pub fn validate_export_path(path: &str) -> Result<(), String> {
    let invalid = |why: &str| Err(format!("invalid NFS export path '{path}': {why}"));
    if !path.starts_with('/') {
        return invalid("must be absolute");
    }
    if path.len() > 1024 {
        return invalid("too long");
    }
    if !path
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b'/'))
    {
        return invalid("use only letters, digits, '.', '_', '-' and '/'");
    }
    if path != "/"
        && path[1..]
            .split('/')
            .any(|c| c.is_empty() || c == "." || c == "..")
    {
        return invalid("must be normalized (no '.', '..', '//' or trailing '/')");
    }
    Ok(())
}

/// Check one mount option (`vers=4.2`, `soft`, ...).
pub fn validate_option(option: &str) -> Result<(), String> {
    let plain = !option.is_empty()
        && option.len() <= 128
        && option.as_bytes()[0].is_ascii_alphanumeric()
        && option
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'=' | b'.' | b'_' | b'-' | b':'));
    if !plain {
        return Err(format!(
            "invalid NFS mount option '{option}': one option per entry, of letters, digits and '=._-:'"
        ));
    }
    if matches!(option, "suid" | "dev") {
        return Err(format!(
            "NFS mount option '{option}' is not allowed: volumes are always mounted nosuid,nodev"
        ));
    }
    Ok(())
}

/// Where and how a volume's export is mounted.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NfsSource {
    pub server: String,
    pub path: String,
    pub options: Vec<String>,
}

impl NfsSource {
    pub fn from_proto(source: &NfsVolumeSource) -> Result<Self, VolumeError> {
        validate_server(&source.server).map_err(VolumeError::InvalidName)?;
        validate_export_path(&source.path).map_err(VolumeError::InvalidName)?;
        for option in &source.options {
            validate_option(option).map_err(VolumeError::InvalidName)?;
        }
        Ok(Self {
            server: source.server.clone(),
            path: source.path.clone(),
            options: source.options.clone(),
        })
    }

    fn host(&self) -> String {
        if self.server.contains(':') {
            format!("[{}]", self.server)
        } else {
            self.server.clone()
        }
    }

    /// `server:/path`: the export itself.
    fn export(&self) -> String {
        format!("{}:{}", self.host(), self.path)
    }

    /// `server:/path/<service>/<volume>`.
    pub fn volume_source(&self, service: &str, volume: &str) -> String {
        format!(
            "{}:{}/{service}/{volume}",
            self.host(),
            self.path.trim_end_matches('/')
        )
    }

    fn mount_options(&self) -> String {
        self.options
            .iter()
            .map(String::as_str)
            .filter(|o| !FORCED_OPTIONS.contains(o))
            .chain(FORCED_OPTIONS)
            .collect::<Vec<_>>()
            .join(",")
    }
}

/// A mount from `/proc/self/mountinfo`.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Mount {
    target: PathBuf,
    fstype: String,
    source: String,
}

fn unescape(field: &str) -> String {
    let bytes = field.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'\\'
            && i + 3 < bytes.len()
            && let Ok(b) = u8::from_str_radix(&field[i + 1..i + 4], 8)
        {
            out.push(b);
            i += 4;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn parse_mountinfo(content: &str) -> Vec<Mount> {
    content
        .lines()
        .filter_map(|line| {
            let (left, right) = line.split_once(" - ")?;
            let target = left.split(' ').nth(4)?;
            let mut right = right.split(' ');
            Some(Mount {
                target: PathBuf::from(unescape(target)),
                fstype: right.next()?.to_string(),
                source: unescape(right.next()?),
            })
        })
        .collect()
}

pub struct Nfs {
    mounts: PathBuf,
    runner: Arc<dyn CommandRunner>,
    mountinfo: PathBuf,
}

impl Nfs {
    pub fn new(data_dir: &Path, runner: Arc<dyn CommandRunner>) -> Self {
        Self {
            mounts: mounts_dir(data_dir),
            runner,
            mountinfo: PathBuf::from("/proc/self/mountinfo"),
        }
    }

    #[cfg(test)]
    fn with_mountinfo(mut self, path: &Path) -> Self {
        self.mountinfo = path.to_path_buf();
        self
    }

    /// Where the volume is mounted.
    pub fn mountpoint(&self, service: &str, volume: &str) -> PathBuf {
        self.mounts.join(service).join(volume)
    }

    async fn current_mounts(&self) -> Result<Vec<Mount>, VolumeError> {
        Ok(parse_mountinfo(
            &tokio::fs::read_to_string(&self.mountinfo).await?,
        ))
    }

    /// What is mounted at `target` (the topmost mount).
    async fn mounted_at(&self, target: &Path) -> Result<Option<Mount>, VolumeError> {
        Ok(self
            .current_mounts()
            .await?
            .into_iter()
            .rfind(|m| m.target == target))
    }

    async fn mount(&self, source: &str, target: &Path, options: &str) -> Result<(), CommandError> {
        let args = vec![
            source.to_string(),
            target.display().to_string(),
            "-o".to_string(),
            options.to_string(),
        ];
        self.runner.run("mount.nfs", &args).await.map(|_| ())
    }

    async fn unmount(&self, target: &Path) -> Result<(), CommandError> {
        let args = vec![target.display().to_string()];
        self.runner.run("umount", &args).await.map(|_| ())
    }

    /// Mount the volume's directory of the export, creating it first if
    /// the export does not have it. A mount of another source is replaced.
    pub async fn provision(
        &self,
        service: &str,
        volume: &str,
        source: &NfsSource,
    ) -> Result<(), VolumeError> {
        validate(service, volume)?;
        let target = self.mountpoint(service, volume);
        let wanted = source.volume_source(service, volume);
        if let Some(mount) = self.mounted_at(&target).await? {
            if mount.source == wanted && mount.fstype.starts_with("nfs") {
                return Ok(());
            }
            tracing::info!(service, volume, from = %mount.source, to = %wanted, "Replacing the NFS volume mount");
            self.unmount(&target).await?;
        }
        create_private_dir(&self.mounts).await?;
        create_private_dir(&self.mounts.join(service)).await?;
        create_private_dir(&target).await?;
        let options = source.mount_options();
        if let Err(first) = self.mount(&wanted, &target, &options).await {
            tracing::info!(service, volume, error = %first, "Creating the volume's directory on the NFS export");
            self.create_directory(service, volume, source, &options)
                .await?;
            self.mount(&wanted, &target, &options).await?;
        }
        tracing::info!(service, volume, source = %wanted, "NFS volume mounted");
        Ok(())
    }

    /// Create `<path>/<service>/<volume>` through a temporary mount of the
    /// export.
    async fn create_directory(
        &self,
        service: &str,
        volume: &str,
        source: &NfsSource,
        options: &str,
    ) -> Result<(), VolumeError> {
        let setup = self.mounts.join(format!(".setup-{service}-{volume}"));
        if self.mounted_at(&setup).await?.is_some() {
            self.unmount(&setup).await?;
        }
        create_private_dir(&setup).await?;
        self.mount(&source.export(), &setup, options).await?;
        let dir = setup.join(service).join(volume);
        // Like local volumes: the service's directory is private, the
        // volume gets the default mode.
        let created = async {
            match tokio::fs::create_dir(setup.join(service)).await {
                Ok(()) => super::set_private(&setup.join(service)).await?,
                Err(e) if e.kind() != std::io::ErrorKind::AlreadyExists => return Err(e),
                Err(_) => {}
            }
            match tokio::fs::create_dir(&dir).await {
                Err(e) if e.kind() != std::io::ErrorKind::AlreadyExists => Err(e),
                _ => Ok(()),
            }
        }
        .await;
        let unmounted = self.unmount(&setup).await;
        remove_empty_dir(&setup).await;
        created.map_err(|e| {
            VolumeError::Io(std::io::Error::new(
                e.kind(),
                format!(
                    "cannot create {service}/{volume} on {}: {e} (the export must let root create directories, or have it already)",
                    source.export()
                ),
            ))
        })?;
        unmounted?;
        Ok(())
    }

    /// Unmount the volumes no assigned service declares, unless
    /// `keep(service)`. The data stays on the export.
    pub async fn unmount_unused(
        &self,
        declared: &HashSet<(&str, &str)>,
        keep: impl Fn(&str) -> bool,
    ) -> Result<(), VolumeError> {
        let mounts = match self.current_mounts().await {
            Ok(mounts) => mounts,
            Err(VolumeError::Io(e)) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(e) => return Err(e),
        };
        let mut seen = HashSet::new();
        for mount in mounts.iter().rev() {
            let Ok(rest) = mount.target.strip_prefix(&self.mounts) else {
                continue;
            };
            let parts: Vec<&str> = rest.iter().filter_map(|p| p.to_str()).collect();
            let stale = match parts.as_slice() {
                [setup] => setup.starts_with(".setup-"),
                [service, volume] => !declared.contains(&(*service, *volume)) && !keep(service),
                _ => false,
            };
            if !stale || !seen.insert(mount.target.clone()) {
                continue;
            }
            match self.unmount(&mount.target).await {
                Ok(()) => {
                    tracing::info!(path = %mount.target.display(), "NFS volume unmounted (no longer assigned)");
                    remove_empty_dir(&mount.target).await;
                    if let Some(parent) = mount.target.parent() {
                        remove_empty_dir(parent).await;
                    }
                }
                Err(e) => {
                    tracing::warn!(path = %mount.target.display(), error = %e, "Cannot unmount an NFS volume")
                }
            }
        }
        Ok(())
    }
}

/// The directory NFS volumes are mounted under.
pub fn mounts_dir(data_dir: &Path) -> PathBuf {
    data_dir.join("nfs-volumes")
}

/// Whether this agent can mount NFS exports: it runs as root and finds
/// `mount.nfs` on its PATH.
pub fn available() -> bool {
    // SAFETY: geteuid has no preconditions and cannot fail.
    if unsafe { libc::geteuid() } != 0 {
        return false;
    }
    std::env::var_os("PATH").is_some_and(|path| {
        std::env::split_paths(&path).any(|dir| {
            use std::os::unix::fs::PermissionsExt;
            std::fs::metadata(dir.join("mount.nfs"))
                .is_ok_and(|m| m.is_file() && m.permissions().mode() & 0o111 != 0)
        })
    })
}

#[cfg(test)]
mod tests {
    use super::super::runner::mock::MockRunner;
    use super::*;

    fn source(server: &str, path: &str, options: &[&str]) -> NfsSource {
        NfsSource::from_proto(&NfsVolumeSource {
            server: server.into(),
            path: path.into(),
            options: options.iter().map(|o| o.to_string()).collect(),
        })
        .unwrap()
    }

    #[test]
    fn servers_paths_and_options_are_strict() {
        for ok in ["nfs", "nfs.example.com", "10.0.0.5", "fd00::5", "a-b.c1"] {
            assert!(validate_server(ok).is_ok(), "{ok}");
        }
        for bad in ["", "-o", "a b", "a,b", "host:/x", "a..b", "-x.com", "x_y"] {
            assert!(validate_server(bad).is_err(), "{bad:?}");
        }
        for ok in ["/", "/export", "/srv/nfs/fleet-1"] {
            assert!(validate_export_path(ok).is_ok(), "{ok}");
        }
        for bad in [
            "", "export", "/a/", "/a//b", "/a/../b", "/a/./b", "/a b", "/a,b", "/a:b",
        ] {
            assert!(validate_export_path(bad).is_err(), "{bad:?}");
        }
        for ok in ["vers=4.2", "soft", "timeo=600", "clientaddr=fd00::1"] {
            assert!(validate_option(ok).is_ok(), "{ok}");
        }
        for bad in ["", "-o", "a,b", "a b", "suid", "dev", "x;y"] {
            assert!(validate_option(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn volume_sources_stay_inside_the_export() {
        let s = source("10.0.0.5", "/export", &["vers=4.2", "nosuid"]);
        assert_eq!(s.volume_source("db", "data"), "10.0.0.5:/export/db/data");
        assert_eq!(s.mount_options(), "vers=4.2,nosuid,nodev");
        assert_eq!(
            source("fd00::5", "/", &[]).volume_source("db", "data"),
            "[fd00::5]:/db/data"
        );
        assert!(
            NfsSource::from_proto(&NfsVolumeSource {
                server: "-oexec".into(),
                path: "/x".into(),
                options: vec![],
            })
            .is_err()
        );
    }

    #[test]
    fn mountinfo_is_parsed_with_escapes() {
        let info = "36 35 98:0 / /var/lib/a\\040b rw,noatime master:1 - ext4 /dev/vda rw\n\
                    40 35 0:50 / /var/lib/ekafleet/nfs-volumes/db/data rw,nosuid,nodev - nfs4 10.0.0.5:/export/db/data rw,vers=4.2\n";
        let mounts = parse_mountinfo(info);
        assert_eq!(mounts[0].target, PathBuf::from("/var/lib/a b"));
        assert_eq!(mounts[1].fstype, "nfs4");
        assert_eq!(mounts[1].source, "10.0.0.5:/export/db/data");
    }

    #[tokio::test]
    async fn volumes_are_mounted_once_and_unmounted_when_unused() {
        let tmp = tempfile::tempdir().unwrap();
        let info = tmp.path().join("mountinfo");
        std::fs::write(&info, "").unwrap();
        let runner = Arc::new(MockRunner::new(|_| Ok(String::new())));
        let nfs = Nfs::new(tmp.path(), runner.clone()).with_mountinfo(&info);
        let s = source("nfs.test", "/export", &["vers=4.2"]);
        nfs.provision("db", "data", &s).await.unwrap();
        let target = nfs.mountpoint("db", "data");
        assert_eq!(
            runner.calls(),
            vec![format!(
                "mount.nfs nfs.test:/export/db/data {} -o vers=4.2,nosuid,nodev",
                target.display()
            )]
        );
        // Mounted already: nothing to do.
        std::fs::write(
            &info,
            format!(
                "40 35 0:50 / {} rw - nfs4 nfs.test:/export/db/data rw\n",
                target.display()
            ),
        )
        .unwrap();
        nfs.provision("db", "data", &s).await.unwrap();
        assert_eq!(runner.calls().len(), 1);

        let declared: HashSet<(&str, &str)> = [("db", "data")].into();
        nfs.unmount_unused(&declared, |_| false).await.unwrap();
        assert_eq!(runner.calls().len(), 1);
        nfs.unmount_unused(&HashSet::new(), |s| s == "db")
            .await
            .unwrap();
        assert_eq!(runner.calls().len(), 1);
        nfs.unmount_unused(&HashSet::new(), |_| false)
            .await
            .unwrap();
        assert_eq!(
            runner.calls().last().unwrap(),
            &format!("umount {}", target.display())
        );
    }

    #[tokio::test]
    async fn a_missing_directory_is_created_through_the_export() {
        let tmp = tempfile::tempdir().unwrap();
        let info = tmp.path().join("mountinfo");
        std::fs::write(&info, "").unwrap();
        let attempts = std::sync::Mutex::new(0);
        let runner = Arc::new(MockRunner::new(move |cmd| {
            if cmd.starts_with("mount.nfs nfs.test:/export/db/data") {
                let mut n = attempts.lock().unwrap();
                *n += 1;
                if *n == 1 {
                    return Err("mount.nfs: mounting failed, reason given by server: No such file or directory".into());
                }
            }
            Ok(String::new())
        }));
        let nfs = Nfs::new(tmp.path(), runner.clone()).with_mountinfo(&info);
        nfs.provision("db", "data", &source("nfs.test", "/export", &[]))
            .await
            .unwrap();
        let setup = mounts_dir(tmp.path()).join(".setup-db-data");
        let calls = runner.calls();
        assert_eq!(calls.len(), 4, "{calls:?}");
        assert_eq!(
            calls[1],
            format!(
                "mount.nfs nfs.test:/export {} -o nosuid,nodev",
                setup.display()
            )
        );
        assert_eq!(calls[2], format!("umount {}", setup.display()));
        assert!(calls[3].starts_with("mount.nfs nfs.test:/export/db/data "));
        // The mock mounts nothing: the directory landed under the setup
        // mountpoint, which is removed with what it holds only if empty.
        assert!(setup.join("db/data").is_dir());
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(setup.join("db"))
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o700);
    }
}
