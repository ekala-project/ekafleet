//! ZFS volumes (`storageClass = "zfs"`).
//!
//! Each (service, volume) is a dataset `<parent>/<service>/<volume>` under
//! the node's parent dataset (`--zfs-parent-dataset`), with a `quota` of the
//! volume's `sizeMb`, mounted at `<data dir>/zfs-volumes/<service>/<volume>`.
//! `<parent>/<service>` is a container (`canmount=off`, `mountpoint=none`).
//! Volumes declared without `reclaimRetain` carry the user property
//! `ekafleet:reclaim=on` and are destroyed (`zfs destroy -r`) once their
//! service is no longer assigned here.
//!
//! Snapshots are ZFS snapshots named like local ones
//! (`YYYYMMDDTHHMMSSZ[-n]`); moves keep one `move-<stamp>` snapshot on each
//! side as the base of the next incremental send, and these are not listed.
//!
//! Every name passed to `zfs` starts with the validated parent dataset, so
//! no argument can be taken for an option, and service and volume names
//! are validated (`[A-Za-z0-9._-]`, no leading dot): a dataset never
//! escapes `<parent>/<service>`.

use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::SystemTime;

use super::runner::{CommandError, CommandRunner, PipedRead, PipedWrite};
use super::{VolumeError, create_private_dir, remove_empty_dir, snapshot_stamp, validate};
use crate::proto::{VolumeMount, VolumeSnapshotInfo, ZfsCapability};

/// User property marking datasets deleted once unassigned.
pub const RECLAIM_PROPERTY: &str = "ekafleet:reclaim";
/// Prefix of the snapshots moves send from.
const MOVE_PREFIX: &str = "move-";
/// Suffix of the dataset a full stream is received into before it
/// replaces the volume (`:` never appears in service or volume names).
const STAGING_SUFFIX: &str = ":incoming";
/// Longest dataset name ZFS accepts, less room for snapshot names.
const MAX_DATASET_LEN: usize = 255 - 40;
const MIB: u64 = 1024 * 1024;

/// Check a parent dataset name: `pool[/dataset...]`, components of
/// `[A-Za-z0-9_.-]` starting with a letter or digit, the pool with a letter.
pub fn validate_parent_dataset(name: &str) -> Result<(), String> {
    let invalid = |why: &str| Err(format!("invalid ZFS parent dataset '{name}': {why}"));
    if name.is_empty() {
        return invalid("empty");
    }
    if name.len() > 100 {
        return invalid("longer than 100 characters");
    }
    for (i, component) in name.split('/').enumerate() {
        let Some(first) = component.chars().next() else {
            return invalid("empty component");
        };
        if !component
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '-'))
        {
            return invalid("use only letters, digits, '_', '.' and '-'");
        }
        if i == 0 && !first.is_ascii_alphabetic() {
            return invalid("the pool name must start with a letter");
        }
        if !first.is_ascii_alphanumeric() {
            return invalid("components must start with a letter or digit");
        }
    }
    Ok(())
}

/// A user-visible snapshot id: `YYYYMMDDTHHMMSSZ` with an optional `-<n>`.
fn is_user_snapshot(id: &str) -> bool {
    let b = id.as_bytes();
    if b.len() < 16 {
        return false;
    }
    let stamp = b[..8].iter().all(u8::is_ascii_digit)
        && b[8] == b'T'
        && b[9..15].iter().all(u8::is_ascii_digit)
        && b[15] == b'Z';
    let suffix = match &id[16..] {
        "" => true,
        rest => rest.strip_prefix('-').is_some_and(|n| {
            !n.is_empty() && n.len() <= 6 && n.bytes().all(|c| c.is_ascii_digit())
        }),
    };
    stamp && suffix
}

/// One of our datasets as `zfs list` reports it.
#[derive(Debug, Clone)]
struct Dataset {
    name: String,
    quota: u64,
    mountpoint: String,
    mounted: bool,
    reclaim: bool,
}

/// A snapshot of one dataset.
#[derive(Debug, Clone)]
struct Snapshot {
    dataset: String,
    id: String,
    guid: String,
    creation: u64,
    referenced: u64,
}

pub struct Zfs {
    parent: String,
    mounts: PathBuf,
    runner: Arc<dyn CommandRunner>,
}

impl Zfs {
    pub fn new(
        parent: &str,
        data_dir: &Path,
        runner: Arc<dyn CommandRunner>,
    ) -> Result<Self, VolumeError> {
        validate_parent_dataset(parent).map_err(VolumeError::InvalidName)?;
        Ok(Self {
            parent: parent.to_string(),
            mounts: mounts_dir(data_dir),
            runner,
        })
    }

    pub fn parent(&self) -> &str {
        &self.parent
    }

    fn service_dataset(&self, service: &str) -> Result<String, VolumeError> {
        super::validate_service(service)?;
        Ok(format!("{}/{service}", self.parent))
    }

    /// `<parent>/<service>/<volume>`.
    pub fn dataset(&self, service: &str, volume: &str) -> Result<String, VolumeError> {
        validate(service, volume)?;
        let name = format!("{}/{service}/{volume}", self.parent);
        if name.len() > MAX_DATASET_LEN {
            return Err(VolumeError::InvalidName(format!(
                "ZFS dataset name for {service}/{volume} is too long"
            )));
        }
        Ok(name)
    }

    /// Where the volume's dataset is mounted.
    pub fn mountpoint(&self, service: &str, volume: &str) -> PathBuf {
        self.mounts.join(service).join(volume)
    }

    async fn zfs(&self, args: &[&str]) -> Result<String, CommandError> {
        let args: Vec<String> = args.iter().map(|a| a.to_string()).collect();
        self.runner.run("zfs", &args).await
    }

    /// The filesystems at and below `root` (none if it does not exist).
    async fn list(&self, root: &str, depth: Option<u32>) -> Result<Vec<Dataset>, VolumeError> {
        let depth = depth.map(|d| d.to_string());
        let mut args = vec!["list", "-H", "-p", "-t", "filesystem", "-o"];
        let columns = format!("name,quota,mountpoint,mounted,{RECLAIM_PROPERTY}");
        args.push(&columns);
        args.push("-r");
        if let Some(depth) = &depth {
            args.extend(["-d", depth]);
        }
        args.push(root);
        let out = match self.zfs(&args).await {
            Ok(out) => out,
            Err(e) if missing(&e) => return Ok(Vec::new()),
            Err(e) => return Err(e.into()),
        };
        Ok(out
            .lines()
            .filter_map(|line| {
                let mut f = line.split('\t');
                Some(Dataset {
                    name: f.next()?.to_string(),
                    quota: f.next()?.parse().unwrap_or(0),
                    mountpoint: f.next()?.to_string(),
                    mounted: f.next()? == "yes",
                    reclaim: f.next()? == "on",
                })
            })
            .collect())
    }

    async fn find(&self, dataset: &str) -> Result<Option<Dataset>, VolumeError> {
        Ok(self
            .list(dataset, Some(0))
            .await?
            .into_iter()
            .find(|d| d.name == dataset))
    }

    /// The snapshots of `root` (and its descendants with `recursive`),
    /// oldest first.
    async fn snapshots(&self, root: &str, recursive: bool) -> Result<Vec<Snapshot>, VolumeError> {
        let mut args = vec![
            "list",
            "-H",
            "-p",
            "-t",
            "snapshot",
            "-o",
            "name,guid,creation,referenced",
            "-s",
            "createtxg",
            "-r",
        ];
        if !recursive {
            args.extend(["-d", "1"]);
        }
        args.push(root);
        let out = match self.zfs(&args).await {
            Ok(out) => out,
            Err(e) if missing(&e) => return Ok(Vec::new()),
            Err(e) => return Err(e.into()),
        };
        Ok(out
            .lines()
            .filter_map(|line| {
                let mut f = line.split('\t');
                let (dataset, id) = f.next()?.split_once('@')?;
                Some(Snapshot {
                    dataset: dataset.to_string(),
                    id: id.to_string(),
                    guid: f.next()?.to_string(),
                    creation: f.next()?.parse().unwrap_or(0),
                    referenced: f.next()?.parse().unwrap_or(0),
                })
            })
            .collect())
    }

    /// Whether the parent dataset is usable, and how much room it has.
    pub async fn capability(&self) -> ZfsCapability {
        let mut capability = ZfsCapability {
            parent_dataset: self.parent.clone(),
            ..Default::default()
        };
        match self
            .zfs(&[
                "get",
                "-H",
                "-p",
                "-o",
                "value",
                "type,available,used",
                &self.parent,
            ])
            .await
        {
            Ok(out) => {
                let values: Vec<&str> = out.lines().map(str::trim).collect();
                match values.as_slice() {
                    ["filesystem", available, used] => {
                        let available: u64 = available.parse().unwrap_or(0);
                        let used: u64 = used.parse().unwrap_or(0);
                        capability.free_mb = available / MIB;
                        capability.capacity_mb = (available + used) / MIB;
                    }
                    [kind, ..] => {
                        capability.error = format!("{} is a {kind}, not a filesystem", self.parent)
                    }
                    [] => capability.error = format!("zfs reported nothing for {}", self.parent),
                }
            }
            Err(e) => capability.error = e.to_string(),
        }
        capability
    }

    /// Create `<parent>/<service>` if needed.
    async fn ensure_service_dataset(&self, service: &str) -> Result<(), VolumeError> {
        let dataset = self.service_dataset(service)?;
        match self
            .zfs(&[
                "create",
                "-o",
                "canmount=off",
                "-o",
                "mountpoint=none",
                &dataset,
            ])
            .await
        {
            Ok(_) => Ok(()),
            Err(e) if e.stderr().contains("already exists") => Ok(()),
            Err(e) => Err(e.into()),
        }
    }

    /// Create the volume's dataset, or bring an existing one in line with
    /// the declaration (quota, reclaim, mountpoint) and mount it.
    pub async fn provision(&self, service: &str, volume: &VolumeMount) -> Result<(), VolumeError> {
        let dataset = self.dataset(service, &volume.name)?;
        let mountpoint = self.mountpoint(service, &volume.name);
        let mountpoint_arg = mountpoint.display().to_string();
        let quota = quota_arg(volume.size_mb);
        let reclaim = if volume.reclaim_retain { "off" } else { "on" };
        match self.find(&dataset).await? {
            None => {
                self.ensure_service_dataset(service).await?;
                create_private_dir(&self.mounts).await?;
                create_private_dir(&self.mounts.join(service)).await?;
                self.zfs(&[
                    "create",
                    "-o",
                    &format!("mountpoint={mountpoint_arg}"),
                    "-o",
                    &format!("quota={quota}"),
                    "-o",
                    &format!("{RECLAIM_PROPERTY}={reclaim}"),
                    &dataset,
                ])
                .await?;
                tracing::info!(
                    service,
                    volume = %volume.name,
                    dataset = %dataset,
                    quota_mb = volume.size_mb,
                    "ZFS volume provisioned"
                );
            }
            Some(existing) => {
                if existing.mountpoint != mountpoint_arg {
                    create_private_dir(&self.mounts.join(service)).await?;
                    self.zfs(&["set", &format!("mountpoint={mountpoint_arg}"), &dataset])
                        .await?;
                }
                if existing.quota != volume.size_mb * MIB {
                    // A quota below what the volume already holds is refused;
                    // the volume keeps working with its old quota.
                    match self
                        .zfs(&["set", &format!("quota={quota}"), &dataset])
                        .await
                    {
                        Ok(_) => {
                            tracing::info!(service, volume = %volume.name, quota_mb = volume.size_mb, "ZFS volume quota changed")
                        }
                        Err(e) => {
                            tracing::warn!(service, volume = %volume.name, error = %e, "Cannot change the ZFS volume quota")
                        }
                    }
                }
                if existing.reclaim == volume.reclaim_retain {
                    self.zfs(&["set", &format!("{RECLAIM_PROPERTY}={reclaim}"), &dataset])
                        .await?;
                }
                if !self.find(&dataset).await?.is_some_and(|d| d.mounted) {
                    self.zfs(&["mount", &dataset]).await?;
                }
            }
        }
        Ok(())
    }

    /// Whether the volume's dataset exists here.
    pub async fn has_volume(&self, service: &str, volume: &str) -> Result<bool, VolumeError> {
        Ok(self.find(&self.dataset(service, volume)?).await?.is_some())
    }

    /// The volumes (datasets) of `service` here.
    pub async fn service_volumes(&self, service: &str) -> Result<Vec<String>, VolumeError> {
        let root = self.service_dataset(service)?;
        let prefix = format!("{root}/");
        Ok(self
            .list(&root, Some(1))
            .await?
            .into_iter()
            .filter_map(|d| d.name.strip_prefix(&prefix).map(str::to_string))
            .filter(|v| validate(service, v).is_ok())
            .collect())
    }

    /// Destroy the datasets marked for reclaim that no assigned service
    /// declares, unless `keep(service)`.
    pub async fn reclaim(
        &self,
        declared: &HashSet<(&str, &str)>,
        keep: impl Fn(&str) -> bool,
    ) -> Result<(), VolumeError> {
        let datasets = self.list(&self.parent, Some(2)).await?;
        let prefix = format!("{}/", self.parent);
        let mut services_left: HashSet<String> = HashSet::new();
        let mut services: HashSet<String> = HashSet::new();
        for dataset in &datasets {
            let Some(rest) = dataset.name.strip_prefix(&prefix) else {
                continue;
            };
            let Some((service, volume)) = rest.split_once('/') else {
                services.insert(rest.to_string());
                continue;
            };
            let removable = dataset.reclaim
                && validate(service, volume).is_ok()
                && !declared.contains(&(service, volume))
                && !keep(service);
            if !removable {
                services_left.insert(service.to_string());
                continue;
            }
            self.zfs(&["destroy", "-r", &dataset.name]).await?;
            remove_empty_dir(&self.mountpoint(service, volume)).await;
            tracing::info!(service, volume, dataset = %dataset.name, "ZFS volume destroyed (not retained)");
        }
        // Drop the containers of services without volumes left.
        for service in services.difference(&services_left) {
            if super::validate_service(service).is_err() || keep(service) {
                continue;
            }
            if declared.iter().any(|(s, _)| *s == service.as_str()) {
                continue;
            }
            let dataset = format!("{prefix}{service}");
            if let Err(e) = self.zfs(&["destroy", &dataset]).await {
                tracing::debug!(dataset = %dataset, error = %e, "Keeping the service dataset");
            }
            remove_empty_dir(&self.mounts.join(service)).await;
        }
        Ok(())
    }

    /// Destroy all of `service`'s datasets here (a copy a move left
    /// behind), snapshots included. Whether there was anything.
    pub async fn discard_service(&self, service: &str) -> Result<bool, VolumeError> {
        let root = self.service_dataset(service)?;
        if self.find(&root).await?.is_none() {
            return Ok(false);
        }
        self.zfs(&["destroy", "-r", &root]).await?;
        let _ = tokio::fs::remove_dir_all(self.mounts.join(service)).await;
        Ok(true)
    }

    fn info(service: &str, volume: &str, s: &Snapshot) -> VolumeSnapshotInfo {
        VolumeSnapshotInfo {
            node: String::new(),
            service_name: service.to_string(),
            volume_name: volume.to_string(),
            snapshot_id: s.id.clone(),
            created_at: s.creation,
            size_bytes: s.referenced,
        }
    }

    /// The (user) snapshots of one volume, or of all of `service`'s volumes
    /// when `volume` is empty.
    pub async fn list_snapshots(
        &self,
        service: &str,
        volume: &str,
    ) -> Result<Vec<VolumeSnapshotInfo>, VolumeError> {
        let root = if volume.is_empty() {
            self.service_dataset(service)?
        } else {
            self.dataset(service, volume)?
        };
        let prefix = format!("{}/", self.service_dataset(service)?);
        Ok(self
            .snapshots(&root, volume.is_empty())
            .await?
            .iter()
            .filter(|s| is_user_snapshot(&s.id))
            .filter_map(|s| {
                let volume = s.dataset.strip_prefix(&prefix)?;
                validate(service, volume).ok()?;
                Some(Self::info(service, volume, s))
            })
            .collect())
    }

    async fn existing(&self, service: &str, volume: &str) -> Result<String, VolumeError> {
        let dataset = self.dataset(service, volume)?;
        if self.find(&dataset).await?.is_none() {
            return Err(VolumeError::NotFound(format!(
                "volume {service}/{volume} does not exist on this node"
            )));
        }
        Ok(dataset)
    }

    pub async fn create_snapshot(
        &self,
        service: &str,
        volume: &str,
    ) -> Result<VolumeSnapshotInfo, VolumeError> {
        let dataset = self.existing(service, volume).await?;
        let taken: HashSet<String> = self
            .snapshots(&dataset, false)
            .await?
            .into_iter()
            .map(|s| s.id)
            .collect();
        let stamp = snapshot_stamp(SystemTime::now());
        let mut id = stamp.clone();
        let mut n = 1;
        while taken.contains(&id) {
            n += 1;
            id = format!("{stamp}-{n}");
        }
        self.zfs(&["snapshot", &format!("{dataset}@{id}")]).await?;
        tracing::info!(service, volume, snapshot = %id, "ZFS volume snapshot created");
        self.snapshot(service, volume, &dataset, &id).await
    }

    async fn snapshot(
        &self,
        service: &str,
        volume: &str,
        dataset: &str,
        id: &str,
    ) -> Result<VolumeSnapshotInfo, VolumeError> {
        self.snapshots(dataset, false)
            .await?
            .iter()
            .find(|s| s.id == id)
            .map(|s| Self::info(service, volume, s))
            .ok_or_else(|| {
                VolumeError::NotFound(format!(
                    "no snapshot {id} of {service}/{volume} on this node"
                ))
            })
    }

    fn check_id(id: &str) -> Result<(), VolumeError> {
        crate::secrets::validate_name("snapshot", id).map_err(VolumeError::InvalidName)?;
        if !is_user_snapshot(id) {
            return Err(VolumeError::InvalidName(format!(
                "invalid snapshot id '{id}' (expected YYYYMMDDTHHMMSSZ)"
            )));
        }
        Ok(())
    }

    /// Roll the volume back to snapshot `id`. Refused while newer snapshots
    /// exist (a rollback would destroy them); the newer internal move
    /// snapshots are destroyed. The caller holds (stops) the service.
    pub async fn restore_snapshot(
        &self,
        service: &str,
        volume: &str,
        id: &str,
    ) -> Result<VolumeSnapshotInfo, VolumeError> {
        Self::check_id(id)?;
        let dataset = self.existing(service, volume).await?;
        let snapshots = self.snapshots(&dataset, false).await?;
        let Some(at) = snapshots.iter().position(|s| s.id == id) else {
            return Err(VolumeError::NotFound(format!(
                "no snapshot {id} of {service}/{volume} on this node"
            )));
        };
        let newer: Vec<&str> = snapshots[at + 1..]
            .iter()
            .filter(|s| is_user_snapshot(&s.id))
            .map(|s| s.id.as_str())
            .collect();
        if !newer.is_empty() {
            return Err(VolumeError::Refused(format!(
                "{service}/{volume} is on ZFS, which only rolls back to its latest snapshot; delete the newer snapshots first: {}",
                newer.join(", ")
            )));
        }
        self.zfs(&["rollback", "-r", &format!("{dataset}@{id}")])
            .await?;
        tracing::info!(service, volume, snapshot = %id, "ZFS volume rolled back to snapshot");
        Ok(Self::info(service, volume, &snapshots[at]))
    }

    pub async fn delete_snapshot(
        &self,
        service: &str,
        volume: &str,
        id: &str,
    ) -> Result<VolumeSnapshotInfo, VolumeError> {
        Self::check_id(id)?;
        let dataset = self.existing(service, volume).await?;
        let info = self.snapshot(service, volume, &dataset, id).await?;
        self.zfs(&["destroy", &format!("{dataset}@{id}")]).await?;
        tracing::info!(service, volume, snapshot = %id, "ZFS volume snapshot deleted");
        Ok(info)
    }

    /// The GUID of the volume's latest snapshot here: what a source may
    /// send an incremental stream from.
    pub async fn latest_guid(
        &self,
        service: &str,
        volume: &str,
    ) -> Result<Option<String>, VolumeError> {
        let dataset = self.dataset(service, volume)?;
        Ok(self.snapshots(&dataset, false).await?.pop().map(|s| s.guid))
    }

    /// Snapshot the volume and start `zfs send`: incremental from the
    /// snapshot with GUID `base_guid` when this dataset has it, else a full
    /// stream. `None` if the volume does not exist here.
    pub async fn send(
        &self,
        service: &str,
        volume: &str,
        base_guid: Option<&str>,
    ) -> Result<Option<ZfsSend>, VolumeError> {
        let dataset = self.dataset(service, volume)?;
        if self.find(&dataset).await?.is_none() {
            return Ok(None);
        }
        let snapshots = self.snapshots(&dataset, false).await?;
        let base = base_guid
            .filter(|g| !g.is_empty())
            .and_then(|guid| snapshots.iter().find(|s| s.guid == guid))
            .map(|s| format!("{dataset}@{}", s.id));
        let taken: HashSet<&str> = snapshots.iter().map(|s| s.id.as_str()).collect();
        let stamp = snapshot_stamp(SystemTime::now());
        let mut id = format!("{MOVE_PREFIX}{stamp}");
        let mut n = 1;
        while taken.contains(id.as_str()) {
            n += 1;
            id = format!("{MOVE_PREFIX}{stamp}-{n}");
        }
        let snapshot = format!("{dataset}@{id}");
        self.zfs(&["snapshot", &snapshot]).await?;
        let mut args = vec!["send".to_string()];
        if let Some(base) = &base {
            args.extend(["-i".to_string(), base.clone()]);
        }
        args.push(snapshot.clone());
        let stream = self.runner.spawn_reader("zfs", &args)?;
        Ok(Some(ZfsSend {
            stream,
            incremental: base.is_some(),
            snapshot: id,
        }))
    }

    /// After a send went through: keep only its snapshot among the move
    /// snapshots, as the base of the next move.
    pub async fn finish_send(&self, service: &str, volume: &str, snapshot: &str) {
        if let Ok(dataset) = self.dataset(service, volume) {
            self.prune_moves(&dataset, Some(snapshot)).await;
        }
    }

    /// Destroy the move snapshots of `dataset` other than `keep` (all but
    /// the latest when `keep` is `None`).
    async fn prune_moves(&self, dataset: &str, keep: Option<&str>) {
        let Ok(snapshots) = self.snapshots(dataset, false).await else {
            return;
        };
        let moves: Vec<&Snapshot> = snapshots
            .iter()
            .filter(|s| s.id.starts_with(MOVE_PREFIX))
            .collect();
        let keep = keep.or(moves.last().map(|s| s.id.as_str()));
        for s in moves {
            if Some(s.id.as_str()) == keep {
                continue;
            }
            if let Err(e) = self.zfs(&["destroy", &format!("{dataset}@{}", s.id)]).await {
                tracing::warn!(dataset, snapshot = %s.id, error = %e, "Cannot destroy an old move snapshot");
            }
        }
    }

    fn staging(&self, service: &str, volume: &str) -> Result<String, VolumeError> {
        Ok(format!(
            "{}{STAGING_SUFFIX}",
            self.dataset(service, volume)?
        ))
    }

    /// Start `zfs receive` for one volume: an incremental stream straight
    /// into the volume's dataset (rolled back to its latest snapshot
    /// first), a full one into a staging dataset that
    /// [`Self::finish_receive`] swaps in.
    pub async fn receive(
        &self,
        service: &str,
        volume: &str,
        incremental: bool,
    ) -> Result<PipedWrite, VolumeError> {
        // Where things mount is never up to the stream: a received
        // `mountpoint` (on the volume or on datasets a stream nests below
        // it) would otherwise be mounted on the next boot wherever the
        // sender chose. A full copy stays unmountable until it is swapped
        // in; anything nested inherits the volume's mountpoint.
        let (target, mountpoint) = if incremental {
            (
                self.dataset(service, volume)?,
                self.mountpoint(service, volume).display().to_string(),
            )
        } else {
            let staging = self.staging(service, volume)?;
            self.ensure_service_dataset(service).await?;
            self.destroy_if_exists(&staging).await?;
            (staging, "none".to_string())
        };
        let mut args = vec![
            "receive".to_string(),
            "-u".to_string(),
            "-o".to_string(),
            format!("mountpoint={mountpoint}"),
        ];
        if incremental {
            args.push("-F".to_string());
        }
        args.push(target);
        Ok(self.runner.spawn_writer("zfs", &args)?)
    }

    async fn destroy_if_exists(&self, dataset: &str) -> Result<(), VolumeError> {
        match self.zfs(&["destroy", "-r", dataset]).await {
            Ok(_) => Ok(()),
            Err(e) if missing(&e) => Ok(()),
            Err(e) => Err(e.into()),
        }
    }

    /// Install a received volume: swap a full copy in place of the old
    /// dataset (snapshots included), then set the declared properties and
    /// mount it.
    pub async fn finish_receive(
        &self,
        service: &str,
        volume: &VolumeMount,
        incremental: bool,
    ) -> Result<(), VolumeError> {
        let dataset = self.dataset(service, &volume.name)?;
        if !incremental {
            let staging = self.staging(service, &volume.name)?;
            self.destroy_if_exists(&dataset).await?;
            self.zfs(&["rename", &staging, &dataset]).await?;
        }
        create_private_dir(&self.mounts).await?;
        create_private_dir(&self.mounts.join(service)).await?;
        let mountpoint = self.mountpoint(service, &volume.name).display().to_string();
        self.zfs(&[
            "set",
            &format!("mountpoint={mountpoint}"),
            &format!("quota={}", quota_arg(volume.size_mb)),
            &format!(
                "{RECLAIM_PROPERTY}={}",
                if volume.reclaim_retain { "off" } else { "on" }
            ),
            &dataset,
        ])
        .await?;
        if !self.find(&dataset).await?.is_some_and(|d| d.mounted) {
            self.zfs(&["mount", &dataset]).await?;
        }
        self.prune_moves(&dataset, None).await;
        Ok(())
    }

    /// Drop what a failed receive staged.
    pub async fn abort_receive(&self, service: &str, volume: &str) {
        if let Ok(staging) = self.staging(service, volume)
            && let Err(e) = self.destroy_if_exists(&staging).await
        {
            tracing::warn!(dataset = %staging, error = %e, "Cannot destroy a staged ZFS stream");
        }
    }
}

/// A `zfs send` in flight.
pub struct ZfsSend {
    pub stream: PipedRead,
    pub incremental: bool,
    /// The move snapshot sent (without the dataset).
    pub snapshot: String,
}

/// The directory zfs volumes are mounted under.
pub fn mounts_dir(data_dir: &Path) -> PathBuf {
    data_dir.join("zfs-volumes")
}

fn quota_arg(size_mb: u64) -> String {
    format!("{size_mb}M")
}

/// Whether `zfs` failed because the dataset does not exist.
fn missing(e: &CommandError) -> bool {
    e.stderr().contains("does not exist")
}

#[cfg(test)]
mod tests {
    use super::super::runner::mock::MockRunner;
    use super::*;
    use std::sync::Mutex;

    fn volume(name: &str, size_mb: u64, retain: bool) -> VolumeMount {
        VolumeMount {
            name: name.into(),
            mount_path: format!("/var/lib/{name}"),
            size_mb,
            storage_class: "zfs".into(),
            access_mode: "ReadWriteOnce".into(),
            reclaim_retain: retain,
            nfs: None,
        }
    }

    #[test]
    fn parent_datasets_are_strict() {
        for ok in ["tank", "tank/ekafleet", "rpool/data/ek-fleet_1.0"] {
            assert!(validate_parent_dataset(ok).is_ok(), "{ok}");
        }
        for bad in [
            "",
            "-tank",
            "1tank",
            "tank/",
            "/tank",
            "tank//x",
            "tank/../x",
            "tank/.x",
            "tank@snap",
            "tank#b",
            "tank/a b",
            "tank/%x",
            "tank/x:y",
        ] {
            assert!(validate_parent_dataset(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn datasets_stay_under_the_parent() {
        let tmp = tempfile::tempdir().unwrap();
        let zfs = Zfs::new(
            "tank/ek",
            tmp.path(),
            Arc::new(MockRunner::new(|_| Ok(String::new()))),
        )
        .unwrap();
        assert_eq!(zfs.dataset("db", "data").unwrap(), "tank/ek/db/data");
        assert_eq!(
            zfs.mountpoint("db", "data"),
            tmp.path().join("zfs-volumes/db/data")
        );
        for (service, volume) in [
            ("../x", "data"),
            ("db", "a/b"),
            ("db", ".."),
            ("db", "x@y"),
            ("db", ""),
        ] {
            assert!(zfs.dataset(service, volume).is_err(), "{service}/{volume}");
        }
        // Room is left for the staging suffix and move snapshot names.
        assert!(zfs.dataset("db", &"v".repeat(128)).is_ok());
        assert!(zfs.dataset(&"s".repeat(100), &"v".repeat(128)).is_err());
        assert!(
            Zfs::new(
                "tank/../x",
                tmp.path(),
                Arc::new(MockRunner::new(|_| Ok(String::new())))
            )
            .is_err()
        );
    }

    #[test]
    fn snapshot_ids_exclude_move_snapshots() {
        assert!(is_user_snapshot("20241114T192356Z"));
        assert!(is_user_snapshot("20241114T192356Z-2"));
        assert!(!is_user_snapshot("move-20241114T192356Z"));
        assert!(!is_user_snapshot("20241114T192356Z-"));
        assert!(!is_user_snapshot("20241114T192356"));
        assert!(!is_user_snapshot("x0241114T192356Z"));
    }

    #[tokio::test]
    async fn new_volumes_get_a_dataset_with_quota_and_reclaim() {
        let tmp = tempfile::tempdir().unwrap();
        let runner = Arc::new(MockRunner::new(|cmd| {
            if cmd.starts_with("zfs list") {
                Err("cannot open 'tank/ek/db/data': dataset does not exist".into())
            } else {
                Ok(String::new())
            }
        }));
        let zfs = Zfs::new("tank/ek", tmp.path(), runner.clone()).unwrap();
        zfs.provision("db", &volume("data", 512, false))
            .await
            .unwrap();
        let mp = zfs.mountpoint("db", "data").display().to_string();
        let calls = runner.calls();
        assert!(
            calls.contains(&"zfs create -o canmount=off -o mountpoint=none tank/ek/db".to_string()),
            "{calls:?}"
        );
        assert!(
            calls.contains(&format!(
                "zfs create -o mountpoint={mp} -o quota=512M -o ekafleet:reclaim=on tank/ek/db/data"
            )),
            "{calls:?}"
        );
        // Like local volumes: the service's directory is private, the
        // volume itself keeps the mode zfs gave it.
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(mounts_dir(tmp.path()).join("db"))
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o700);
    }

    #[tokio::test]
    async fn existing_volumes_follow_their_declaration() {
        let tmp = tempfile::tempdir().unwrap();
        let mp = mounts_dir(tmp.path()).join("db/data").display().to_string();
        let mounted = Arc::new(Mutex::new(false));
        let m = mounted.clone();
        let listed = format!("tank/ek/db/data\t{}\t{mp}\t", 256 * MIB);
        let runner = Arc::new(MockRunner::new(move |cmd| {
            if cmd.starts_with("zfs list") {
                let state = if *m.lock().unwrap() { "yes" } else { "no" };
                Ok(format!("{listed}{state}\ton\n"))
            } else {
                if cmd.starts_with("zfs mount") {
                    *m.lock().unwrap() = true;
                }
                Ok(String::new())
            }
        }));
        let zfs = Zfs::new("tank/ek", tmp.path(), runner.clone()).unwrap();
        zfs.provision("db", &volume("data", 512, true))
            .await
            .unwrap();
        let calls = runner.calls();
        assert!(
            calls.contains(&"zfs set quota=512M tank/ek/db/data".to_string()),
            "{calls:?}"
        );
        assert!(
            calls.contains(&"zfs set ekafleet:reclaim=off tank/ek/db/data".to_string()),
            "{calls:?}"
        );
        assert!(
            calls.contains(&"zfs mount tank/ek/db/data".to_string()),
            "{calls:?}"
        );
        assert!(
            !calls.iter().any(|c| c.starts_with("zfs create")),
            "{calls:?}"
        );
        assert!(
            !calls.iter().any(|c| c.contains("mountpoint=")),
            "{calls:?}"
        );
    }

    #[tokio::test]
    async fn only_unassigned_reclaimable_datasets_are_destroyed() {
        let tmp = tempfile::tempdir().unwrap();
        let runner = Arc::new(MockRunner::new(|cmd| {
            if cmd.starts_with("zfs list") {
                Ok([
                    "tank/ek\t0\tnone\tno\t-",
                    "tank/ek/db\t0\tnone\tno\t-",
                    "tank/ek/db/data\t0\t/x\tyes\toff",
                    "tank/ek/db/scratch\t0\t/x\tyes\ton",
                    "tank/ek/web\t0\tnone\tno\t-",
                    "tank/ek/web/cache\t0\t/x\tyes\ton",
                    "tank/ek/held\t0\tnone\tno\t-",
                    "tank/ek/held/tmp\t0\t/x\tyes\ton",
                    "tank/ek/db/data:incoming\t0\tnone\tno\ton",
                ]
                .join("\n"))
            } else {
                Ok(String::new())
            }
        }));
        let zfs = Zfs::new("tank/ek", tmp.path(), runner.clone()).unwrap();
        let declared: HashSet<(&str, &str)> = [("web", "cache")].into();
        zfs.reclaim(&declared, |s| s == "held").await.unwrap();
        let destroyed: Vec<String> = runner
            .calls()
            .into_iter()
            .filter(|c| c.starts_with("zfs destroy"))
            .collect();
        assert_eq!(
            destroyed,
            vec!["zfs destroy -r tank/ek/db/scratch".to_string()]
        );
    }

    #[tokio::test]
    async fn restores_roll_back_only_to_the_latest_user_snapshot() {
        let tmp = tempfile::tempdir().unwrap();
        let runner = Arc::new(MockRunner::new(|cmd| {
            if cmd.contains("-t filesystem") {
                Ok("tank/ek/db/data\t0\t/x\tyes\toff\n".into())
            } else if cmd.contains("-t snapshot") {
                Ok([
                    "tank/ek/db/data@20240101T000000Z\t11\t100\t5",
                    "tank/ek/db/data@20240102T000000Z\t12\t200\t6",
                    "tank/ek/db/data@move-20240103T000000Z\t13\t300\t7",
                ]
                .join("\n"))
            } else {
                Ok(String::new())
            }
        }));
        let zfs = Zfs::new("tank/ek", tmp.path(), runner.clone()).unwrap();
        let listed = zfs.list_snapshots("db", "data").await.unwrap();
        let ids: Vec<&str> = listed.iter().map(|s| s.snapshot_id.as_str()).collect();
        assert_eq!(ids, ["20240101T000000Z", "20240102T000000Z"]);
        assert_eq!(listed[1].created_at, 200);
        assert_eq!(listed[1].size_bytes, 6);

        let refused = zfs.restore_snapshot("db", "data", "20240101T000000Z").await;
        assert!(
            matches!(&refused, Err(VolumeError::Refused(m)) if m.contains("20240102T000000Z")),
            "{refused:?}"
        );
        zfs.restore_snapshot("db", "data", "20240102T000000Z")
            .await
            .unwrap();
        assert!(
            runner
                .calls()
                .contains(&"zfs rollback -r tank/ek/db/data@20240102T000000Z".to_string())
        );
        assert!(matches!(
            zfs.restore_snapshot("db", "data", "move-20240103T000000Z")
                .await,
            Err(VolumeError::InvalidName(_))
        ));
        assert!(matches!(
            zfs.delete_snapshot("db", "data", "20240105T000000Z").await,
            Err(VolumeError::NotFound(_))
        ));
    }

    #[tokio::test]
    async fn sends_are_incremental_from_a_shared_snapshot() {
        let tmp = tempfile::tempdir().unwrap();
        let runner = Arc::new(MockRunner::new(|cmd| {
            if cmd.contains("-t filesystem") {
                Ok("tank/ek/db/data\t0\t/x\tyes\toff\n".into())
            } else if cmd.contains("-t snapshot") {
                Ok("tank/ek/db/data@move-20240101T000000Z\t4242\t1\t1\n".into())
            } else if cmd.starts_with("zfs send") {
                Ok("STREAM".into())
            } else {
                Ok(String::new())
            }
        }));
        let zfs = Zfs::new("tank/ek", tmp.path(), runner.clone()).unwrap();
        let send = zfs.send("db", "data", Some("4242")).await.unwrap().unwrap();
        assert!(send.incremental);
        let calls = runner.calls();
        let last = calls.last().unwrap();
        assert!(
            last.starts_with(
                "zfs send -i tank/ek/db/data@move-20240101T000000Z tank/ek/db/data@move-"
            ),
            "{last}"
        );
        let full = zfs.send("db", "data", Some("999")).await.unwrap().unwrap();
        assert!(!full.incremental);
        assert!(
            runner
                .calls()
                .last()
                .unwrap()
                .starts_with("zfs send tank/ek/db/data@move-")
        );
        // The older move snapshot goes once the send went through.
        zfs.finish_send("db", "data", &full.snapshot).await;
        assert!(
            runner
                .calls()
                .contains(&"zfs destroy tank/ek/db/data@move-20240101T000000Z".to_string())
        );
    }
}
