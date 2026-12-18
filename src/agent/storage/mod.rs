//! Persistent volumes of stateful services.
//!
//! Each (service, volume) on a node lives where its storage class puts it:
//!
//! - `local`: a directory `<data dir>/volumes/<service>/<volume>`; its size
//!   is advisory (the scheduler counts it against the node's disk).
//! - `zfs`: a dataset under the node's parent dataset with a quota of the
//!   volume's size, mounted under `<data dir>/zfs-volumes` (see [`zfs`]).
//! - an `nfs` class: a directory of the class's export, mounted under
//!   `<data dir>/nfs-volumes` (see [`nfs`]).
//!
//! The service's unit bind-mounts it at the volume's mount path.
//!
//! When a service is no longer assigned here its volumes are kept, unless
//! the volume was declared without `reclaimRetain`: such local volumes
//! carry a `.<volume>.reclaim` marker next to them (zfs datasets a user
//! property) and are deleted, snapshots included. Volume names cannot start
//! with a dot, so markers and staging directories never collide with a
//! volume. NFS volumes are only unmounted: their data is shared and never
//! deleted by ekafleet.
//!
//! A service can be *held*: stopped and kept from starting while its
//! volumes are exported to another node or a snapshot is restored.

pub mod nfs;
pub mod runner;
pub mod zfs;

use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use crate::proto::{ServiceSpec, StorageCapabilities, VolumeMount, VolumeSnapshotInfo};
use runner::{CommandError, CommandRunner, SystemRunner};

#[derive(Debug, thiserror::Error)]
pub enum VolumeError {
    #[error("{0}")]
    InvalidName(String),
    #[error("{0}")]
    NotFound(String),
    #[error("{0}")]
    Copy(String),
    #[error("{0}")]
    Refused(String),
    #[error(transparent)]
    Command(#[from] CommandError),
    #[error(transparent)]
    Io(#[from] std::io::Error),
}

/// How long a service whose volumes could not be set up waits before the
/// next attempt (an NFS server down, a pool not imported).
const PROVISION_RETRY: Duration = Duration::from_secs(10);
/// How long a ZFS capability report is reused.
const CAPABILITY_TTL: Duration = Duration::from_secs(30);

/// The directory holding a node's local volumes.
pub fn volumes_dir(data_dir: &Path) -> PathBuf {
    data_dir.join("volumes")
}

/// The host directory of one local volume.
pub fn volume_path(data_dir: &Path, service: &str, volume: &str) -> PathBuf {
    volumes_dir(data_dir).join(service).join(volume)
}

/// Where a volume's data lives.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VolumeKind {
    Local,
    Zfs,
    Nfs(nfs::NfsSource),
}

impl VolumeKind {
    /// The kind of a declared volume: `nfs` set means an NFS class,
    /// otherwise the built-in `local` (the default) or `zfs`.
    pub fn of(volume: &VolumeMount) -> Result<Self, VolumeError> {
        if let Some(source) = &volume.nfs {
            return Ok(Self::Nfs(nfs::NfsSource::from_proto(source)?));
        }
        match volume.storage_class.as_str() {
            "" | "local" => Ok(Self::Local),
            "zfs" => Ok(Self::Zfs),
            other => Err(VolumeError::InvalidName(format!(
                "volume '{}' has unknown storage class '{other}'",
                volume.name
            ))),
        }
    }
}

/// The host directories volumes of each kind are mounted under.
#[derive(Debug, Clone)]
pub struct VolumeRoots {
    local: PathBuf,
    zfs: PathBuf,
    nfs: PathBuf,
}

impl VolumeRoots {
    pub fn new(data_dir: &Path) -> Self {
        Self {
            local: volumes_dir(data_dir),
            zfs: zfs::mounts_dir(data_dir),
            nfs: nfs::mounts_dir(data_dir),
        }
    }

    /// The host directory of `service`'s `volume`; `None` for a volume of
    /// an unknown class or an invalid name.
    pub fn host_path(&self, service: &str, volume: &VolumeMount) -> Option<PathBuf> {
        validate(service, &volume.name).ok()?;
        let root = match VolumeKind::of(volume).ok()? {
            VolumeKind::Local => &self.local,
            VolumeKind::Zfs => &self.zfs,
            VolumeKind::Nfs(_) => &self.nfs,
        };
        Some(root.join(service).join(&volume.name))
    }
}

/// A one-time permission for `peer` to pull a service's volumes.
struct ExportGrant {
    peer: String,
    expires: Instant,
}

pub struct VolumeManager {
    base: PathBuf,
    snapshots: PathBuf,
    roots: VolumeRoots,
    /// CA bundle that peers' node SVIDs chain to (volume transfers).
    ca_pem: Option<String>,
    zfs: Option<zfs::Zfs>,
    nfs: nfs::Nfs,
    holds: Mutex<HashMap<String, Instant>>,
    /// Services whose volumes just arrived from another node and must not
    /// be reclaimed before their assignment here does.
    protected: Mutex<HashMap<String, Instant>>,
    grants: Mutex<HashMap<String, ExportGrant>>,
    holds_changed: tokio::sync::Notify,
    /// The kind of each volume of the services last provisioned.
    declared: Mutex<HashMap<(String, String), VolumeKind>>,
    /// When to provision again for services still waiting for volumes.
    retry_at: Mutex<Option<Instant>>,
    zfs_capability: tokio::sync::Mutex<Option<(Instant, crate::proto::ZfsCapability)>>,
}

impl VolumeManager {
    /// Local volumes only (no ZFS parent dataset).
    pub fn new(data_dir: &Path, ca_pem: Option<String>) -> Self {
        Self::with_storage(data_dir, ca_pem, None, Arc::new(SystemRunner))
            .expect("no ZFS parent dataset to validate")
    }

    /// With zfs volumes under `zfs_parent`, running storage commands
    /// through `runner`.
    pub fn with_storage(
        data_dir: &Path,
        ca_pem: Option<String>,
        zfs_parent: Option<&str>,
        runner: Arc<dyn CommandRunner>,
    ) -> Result<Self, VolumeError> {
        let zfs = zfs_parent
            .map(|parent| zfs::Zfs::new(parent, data_dir, runner.clone()))
            .transpose()?;
        Ok(Self {
            base: volumes_dir(data_dir),
            snapshots: data_dir.join("volume-snapshots"),
            roots: VolumeRoots::new(data_dir),
            ca_pem,
            zfs,
            nfs: nfs::Nfs::new(data_dir, runner),
            holds: Mutex::new(HashMap::new()),
            protected: Mutex::new(HashMap::new()),
            grants: Mutex::new(HashMap::new()),
            holds_changed: tokio::sync::Notify::new(),
            declared: Mutex::new(HashMap::new()),
            retry_at: Mutex::new(None),
            zfs_capability: tokio::sync::Mutex::new(None),
        })
    }

    pub fn roots(&self) -> &VolumeRoots {
        &self.roots
    }

    pub fn zfs(&self) -> Option<&zfs::Zfs> {
        self.zfs.as_ref()
    }

    fn zfs_or_err(&self) -> Result<&zfs::Zfs, VolumeError> {
        self.zfs.as_ref().ok_or_else(|| {
            VolumeError::Refused(
                "zfs volumes need a ZFS parent dataset on this node (agent --zfs-parent-dataset)"
                    .into(),
            )
        })
    }

    /// The storage classes this node can provide, for its heartbeat.
    pub async fn capabilities(&self) -> StorageCapabilities {
        let zfs = match &self.zfs {
            None => None,
            Some(zfs) => {
                let mut cached = self.zfs_capability.lock().await;
                match &*cached {
                    Some((at, capability)) if at.elapsed() < CAPABILITY_TTL => {
                        Some(capability.clone())
                    }
                    _ => {
                        let capability = zfs.capability().await;
                        if !capability.error.is_empty() {
                            tracing::warn!(parent = %zfs.parent(), error = %capability.error, "ZFS parent dataset unusable");
                        }
                        *cached = Some((Instant::now(), capability.clone()));
                        Some(capability)
                    }
                }
            }
        };
        StorageCapabilities {
            zfs,
            nfs: nfs::available(),
        }
    }

    pub fn ca_pem(&self) -> Option<&str> {
        self.ca_pem.as_deref()
    }

    /// The directory holding all of a service's volumes.
    pub fn service_dir(&self, service: &str) -> PathBuf {
        self.base.join(service)
    }

    fn volume_dir(&self, service: &str, volume: &str) -> Result<PathBuf, VolumeError> {
        validate(service, volume)?;
        Ok(self.base.join(service).join(volume))
    }

    fn reclaim_marker(&self, service: &str, volume: &str) -> PathBuf {
        self.base.join(service).join(format!(".{volume}.reclaim"))
    }

    /// Set up the volumes of `specs` (create local directories and zfs
    /// datasets, mount NFS directories) and record which ones are deleted
    /// once unassigned. Returns the services whose volumes are not ready,
    /// with the reason; they are tried again shortly (see
    /// [`Self::hold_ended`]).
    pub async fn provision<'a>(
        &self,
        specs: impl IntoIterator<Item = &'a ServiceSpec>,
    ) -> HashMap<String, String> {
        let mut waiting = HashMap::new();
        let mut declared = HashMap::new();
        for spec in specs {
            for volume in &spec.volumes {
                let result = match VolumeKind::of(volume) {
                    Ok(kind) => {
                        let result = self.provision_one(&spec.name, volume, &kind).await;
                        declared.insert((spec.name.clone(), volume.name.clone()), kind);
                        result
                    }
                    Err(e) => Err(e),
                };
                if let Err(e) = result {
                    tracing::warn!(service = %spec.name, volume = %volume.name, error = %e, "Volume not ready");
                    waiting
                        .entry(spec.name.clone())
                        .or_insert_with(|| format!("volume '{}': {e}", volume.name));
                }
            }
        }
        *self.declared.lock().expect("declared lock") = declared;
        let retry = (!waiting.is_empty()).then(|| Instant::now() + PROVISION_RETRY);
        *self.retry_at.lock().expect("retry lock") = retry;
        if retry.is_some() {
            self.holds_changed.notify_one();
        }
        waiting
    }

    async fn provision_one(
        &self,
        service: &str,
        volume: &VolumeMount,
        kind: &VolumeKind,
    ) -> Result<(), VolumeError> {
        match kind {
            VolumeKind::Local => self.provision_local(service, volume).await,
            VolumeKind::Zfs => self.zfs_or_err()?.provision(service, volume).await,
            VolumeKind::Nfs(source) => self.nfs.provision(service, &volume.name, source).await,
        }
    }

    async fn provision_local(
        &self,
        service: &str,
        volume: &VolumeMount,
    ) -> Result<(), VolumeError> {
        let dir = self.volume_dir(service, &volume.name)?;
        if !dir.is_dir() {
            create_private_dir(&self.base).await?;
            create_private_dir(&self.service_dir(service)).await?;
            tokio::fs::create_dir(&dir).await?;
            tracing::info!(
                service = %service,
                volume = %volume.name,
                path = %dir.display(),
                size_mb = volume.size_mb,
                "Volume provisioned"
            );
        }
        let marker = self.reclaim_marker(service, &volume.name);
        if volume.reclaim_retain {
            remove_if_exists(&marker).await?;
        } else if !marker.exists() {
            tokio::fs::write(&marker, b"").await?;
        }
        Ok(())
    }

    /// Delete the volumes marked for reclaim that no service in `specs`
    /// declares any more (other than held services'), with their snapshots,
    /// and unmount the NFS volumes no service here uses. Everything else is
    /// kept.
    pub async fn reclaim<'a>(
        &self,
        specs: impl IntoIterator<Item = &'a ServiceSpec>,
    ) -> Result<(), VolumeError> {
        let declared: HashSet<(&str, &str)> = specs
            .into_iter()
            .flat_map(|s| s.volumes.iter().map(|v| (s.name.as_str(), v.name.as_str())))
            .collect();
        let keep = |service: &str| self.is_held(service) || self.is_protected(service);
        let local = self.reclaim_local(&declared).await;
        let zfs = match &self.zfs {
            Some(zfs) => zfs.reclaim(&declared, keep).await,
            None => Ok(()),
        };
        let nfs = self.nfs.unmount_unused(&declared, keep).await;
        local.and(zfs).and(nfs)
    }

    async fn reclaim_local(&self, declared: &HashSet<(&str, &str)>) -> Result<(), VolumeError> {
        let mut services = match tokio::fs::read_dir(&self.base).await {
            Ok(entries) => entries,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(e) => return Err(e.into()),
        };
        while let Some(service_entry) = services.next_entry().await? {
            let service = service_entry.file_name().to_string_lossy().into_owned();
            if service.starts_with('.') || self.is_held(&service) || self.is_protected(&service) {
                continue;
            }
            let mut files = tokio::fs::read_dir(service_entry.path()).await?;
            while let Some(file) = files.next_entry().await? {
                let name = file.file_name().to_string_lossy().into_owned();
                let Some(volume) = name
                    .strip_prefix('.')
                    .and_then(|n| n.strip_suffix(".reclaim"))
                else {
                    continue;
                };
                if declared.contains(&(service.as_str(), volume)) {
                    continue;
                }
                remove_dir_if_exists(&service_entry.path().join(volume)).await?;
                remove_dir_if_exists(&self.snapshots.join(&service).join(volume)).await?;
                remove_if_exists(&file.path()).await?;
                tracing::info!(service = %service, volume = %volume, "Volume deleted (not retained)");
            }
            // Drop the service's directory once nothing is left in it.
            let _ = tokio::fs::remove_dir(service_entry.path()).await;
        }
        Ok(())
    }

    /// Keep `service` stopped for `ttl`.
    pub fn hold(&self, service: &str, ttl: Duration) {
        self.holds
            .lock()
            .expect("holds lock")
            .insert(service.to_string(), Instant::now() + ttl);
        self.holds_changed.notify_one();
    }

    /// Let `service` start again.
    pub fn release(&self, service: &str) {
        self.holds.lock().expect("holds lock").remove(service);
        self.holds_changed.notify_one();
    }

    /// Drop the holds of services no longer assigned here: they stay
    /// stopped regardless, and a hold would keep their volumes from being
    /// reclaimed (e.g. on the source of a finished migration).
    pub fn release_unassigned<'a>(&self, assigned: impl IntoIterator<Item = &'a str>) {
        let assigned: std::collections::HashSet<&str> = assigned.into_iter().collect();
        self.holds
            .lock()
            .expect("holds lock")
            .retain(|service, _| assigned.contains(service.as_str()));
    }

    pub fn is_held(&self, service: &str) -> bool {
        let mut holds = self.holds.lock().expect("holds lock");
        match holds.get(service) {
            Some(expires) if *expires > Instant::now() => true,
            Some(_) => {
                holds.remove(service);
                false
            }
            None => false,
        }
    }

    /// Wait until a hold expires, holds change or services waiting for
    /// their volumes are due another attempt, so they can be started
    /// (waking early is harmless).
    pub async fn hold_ended(&self) {
        let retry = *self.retry_at.lock().expect("retry lock");
        let next = self
            .holds
            .lock()
            .expect("holds lock")
            .values()
            .copied()
            .chain(retry)
            .min();
        match next {
            Some(at) => {
                tokio::select! {
                    _ = tokio::time::sleep_until(at.into()) => {}
                    _ = self.holds_changed.notified() => {}
                }
            }
            None => self.holds_changed.notified().await,
        }
    }

    /// Keep `service`'s volumes from being reclaimed for `ttl`.
    pub fn protect(&self, service: &str, ttl: Duration) {
        self.protected
            .lock()
            .expect("protected lock")
            .insert(service.to_string(), Instant::now() + ttl);
    }

    fn is_protected(&self, service: &str) -> bool {
        let mut protected = self.protected.lock().expect("protected lock");
        protected.retain(|_, until| *until > Instant::now());
        protected.contains_key(service)
    }

    /// Allow `peer` (a SPIFFE ID) one pull of `service`'s volumes within `ttl`.
    pub fn grant_export(&self, service: &str, peer: &str, ttl: Duration) {
        self.grants.lock().expect("grants lock").insert(
            service.to_string(),
            ExportGrant {
                peer: peer.to_string(),
                expires: Instant::now() + ttl,
            },
        );
    }

    /// Consume the export grant of `service` if `peer` holds it.
    pub fn take_export(&self, service: &str, peer: &str) -> bool {
        let mut grants = self.grants.lock().expect("grants lock");
        let granted = grants
            .get(service)
            .is_some_and(|g| g.peer == peer && g.expires > Instant::now());
        if granted {
            grants.remove(service);
        }
        granted
    }

    /// Delete this node's copy of `service`'s volumes, and any copy still
    /// arriving: what a move that did not complete left here. Snapshots of
    /// local volumes are kept (those of a zfs dataset go with it). The
    /// caller makes sure the service is not assigned here.
    pub async fn discard(&self, service: &str) -> Result<bool, VolumeError> {
        validate_service(service)?;
        self.protected
            .lock()
            .expect("protected lock")
            .remove(service);
        let mut present = self.service_dir(service).exists() || self.incoming_dir(service).exists();
        remove_dir_if_exists(&self.incoming_dir(service)).await?;
        remove_dir_if_exists(&self.service_dir(service)).await?;
        if let Some(zfs) = &self.zfs {
            present |= zfs.discard_service(service).await?;
        }
        Ok(present)
    }

    /// Whether this node has volumes of `service` to export: local ones or
    /// zfs datasets.
    pub async fn has_volumes(&self, service: &str) -> Result<bool, VolumeError> {
        validate_service(service)?;
        if self.service_dir(service).is_dir() {
            return Ok(true);
        }
        match &self.zfs {
            Some(zfs) => Ok(!zfs.service_volumes(service).await?.is_empty()),
            None => Ok(false),
        }
    }

    /// Where an incoming copy of a service's volumes is unpacked.
    pub fn incoming_dir(&self, service: &str) -> PathBuf {
        self.base.join(format!(".incoming-{service}"))
    }

    /// Replace a service's volumes with the copy in [`Self::incoming_dir`].
    pub async fn install_incoming(&self, service: &str) -> Result<(), VolumeError> {
        validate_service(service)?;
        let incoming = self.incoming_dir(service);
        let current = self.service_dir(service);
        let old = self.base.join(format!(".old-{service}"));
        remove_dir_if_exists(&old).await?;
        if current.exists() {
            tokio::fs::rename(&current, &old).await?;
        }
        tokio::fs::rename(&incoming, &current).await?;
        set_private(&current).await?;
        remove_dir_if_exists(&old).await?;
        Ok(())
    }

    fn snapshot_dir(&self, service: &str, volume: &str) -> Result<PathBuf, VolumeError> {
        validate(service, volume)?;
        Ok(self.snapshots.join(service).join(volume))
    }

    /// Where snapshots of `service`'s `volume` are taken: the declared
    /// kind, or for a volume no service here declares, a local directory if
    /// there is one, else a zfs dataset (when ZFS is configured).
    fn snapshot_kind(&self, service: &str, volume: &str) -> Result<VolumeKind, VolumeError> {
        validate(service, volume)?;
        let declared = self
            .declared
            .lock()
            .expect("declared lock")
            .get(&(service.to_string(), volume.to_string()))
            .cloned();
        let kind = match declared {
            Some(kind) => kind,
            None if self.zfs.is_some() && !self.base.join(service).join(volume).is_dir() => {
                VolumeKind::Zfs
            }
            None => VolumeKind::Local,
        };
        if let VolumeKind::Nfs(_) = kind {
            return Err(VolumeError::Refused(format!(
                "volume {service}/{volume} is on NFS: nfs volumes have no snapshots (snapshot the export on the NFS server)"
            )));
        }
        Ok(kind)
    }

    /// Snapshot a volume. A running service keeps writing meanwhile, so the
    /// snapshot is only as consistent as the service's on-disk state.
    pub async fn create_snapshot(
        &self,
        service: &str,
        volume: &str,
    ) -> Result<VolumeSnapshotInfo, VolumeError> {
        match self.snapshot_kind(service, volume)? {
            VolumeKind::Zfs => self.zfs_or_err()?.create_snapshot(service, volume).await,
            _ => self.create_local_snapshot(service, volume).await,
        }
    }

    /// The snapshots of one volume, or of all of a service's volumes when
    /// `volume` is empty, oldest first.
    pub async fn list_snapshots(
        &self,
        service: &str,
        volume: &str,
    ) -> Result<Vec<VolumeSnapshotInfo>, VolumeError> {
        let mut out = if volume.is_empty() {
            let mut all = self.list_local_snapshots(service, volume).await?;
            if let Some(zfs) = &self.zfs {
                all.extend(zfs.list_snapshots(service, volume).await?);
            }
            all
        } else {
            match self.snapshot_kind(service, volume)? {
                VolumeKind::Zfs => self.zfs_or_err()?.list_snapshots(service, volume).await?,
                _ => self.list_local_snapshots(service, volume).await?,
            }
        };
        out.sort_by(|a, b| {
            (a.volume_name.as_str(), a.created_at, a.snapshot_id.as_str()).cmp(&(
                b.volume_name.as_str(),
                b.created_at,
                b.snapshot_id.as_str(),
            ))
        });
        Ok(out)
    }

    /// Replace a volume's contents with a snapshot. The caller holds (stops)
    /// the service around this.
    pub async fn restore_snapshot(
        &self,
        service: &str,
        volume: &str,
        id: &str,
    ) -> Result<VolumeSnapshotInfo, VolumeError> {
        match self.snapshot_kind(service, volume)? {
            VolumeKind::Zfs => {
                self.zfs_or_err()?
                    .restore_snapshot(service, volume, id)
                    .await
            }
            _ => self.restore_local_snapshot(service, volume, id).await,
        }
    }

    pub async fn delete_snapshot(
        &self,
        service: &str,
        volume: &str,
        id: &str,
    ) -> Result<VolumeSnapshotInfo, VolumeError> {
        match self.snapshot_kind(service, volume)? {
            VolumeKind::Zfs => {
                self.zfs_or_err()?
                    .delete_snapshot(service, volume, id)
                    .await
            }
            _ => self.delete_local_snapshot(service, volume, id).await,
        }
    }

    /// Copy a local volume (reflinked where the filesystem allows) into a
    /// new snapshot.
    async fn create_local_snapshot(
        &self,
        service: &str,
        volume: &str,
    ) -> Result<VolumeSnapshotInfo, VolumeError> {
        let source = self.volume_dir(service, volume)?;
        if !source.is_dir() {
            return Err(VolumeError::NotFound(format!(
                "volume {service}/{volume} does not exist on this node"
            )));
        }
        let dir = self.snapshot_dir(service, volume)?;
        create_private_dir(&self.snapshots).await?;
        create_private_dir(&self.snapshots.join(service)).await?;
        create_private_dir(&dir).await?;
        let stamp = snapshot_stamp(SystemTime::now());
        let mut id = stamp.clone();
        let mut n = 1;
        while dir.join(&id).exists() || dir.join(format!(".{id}.partial")).exists() {
            n += 1;
            id = format!("{stamp}-{n}");
        }
        // Copied under a temporary name, so a failed copy is never listed.
        let partial = dir.join(format!(".{id}.partial"));
        copy_tree(&source, &partial).await?;
        tokio::fs::rename(&partial, dir.join(&id)).await?;
        tracing::info!(service, volume, snapshot = %id, "Volume snapshot created");
        self.snapshot_info(service, volume, &id).await
    }

    async fn snapshot_info(
        &self,
        service: &str,
        volume: &str,
        id: &str,
    ) -> Result<VolumeSnapshotInfo, VolumeError> {
        let path = self.snapshot_dir(service, volume)?.join(id);
        let meta = tokio::fs::metadata(&path).await?;
        let created_at = meta
            .modified()
            .ok()
            .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
            .map_or(0, |d| d.as_secs());
        let size_bytes = tokio::task::spawn_blocking(move || tree_size(&path))
            .await
            .map_err(std::io::Error::other)??;
        Ok(VolumeSnapshotInfo {
            node: String::new(),
            service_name: service.to_string(),
            volume_name: volume.to_string(),
            snapshot_id: id.to_string(),
            created_at,
            size_bytes,
        })
    }

    async fn list_local_snapshots(
        &self,
        service: &str,
        volume: &str,
    ) -> Result<Vec<VolumeSnapshotInfo>, VolumeError> {
        validate_service(service)?;
        let volumes = if volume.is_empty() {
            list_names(&self.snapshots.join(service)).await?
        } else {
            vec![volume.to_string()]
        };
        let mut out = Vec::new();
        for volume in volumes {
            for id in list_names(&self.snapshot_dir(service, &volume)?).await? {
                out.push(self.snapshot_info(service, &volume, &id).await?);
            }
        }
        Ok(out)
    }

    fn existing_snapshot(
        &self,
        service: &str,
        volume: &str,
        id: &str,
    ) -> Result<PathBuf, VolumeError> {
        crate::secrets::validate_name("snapshot", id).map_err(VolumeError::InvalidName)?;
        let path = self.snapshot_dir(service, volume)?.join(id);
        if !path.is_dir() {
            return Err(VolumeError::NotFound(format!(
                "no snapshot {id} of {service}/{volume} on this node"
            )));
        }
        Ok(path)
    }

    async fn restore_local_snapshot(
        &self,
        service: &str,
        volume: &str,
        id: &str,
    ) -> Result<VolumeSnapshotInfo, VolumeError> {
        let snapshot = self.existing_snapshot(service, volume, id)?;
        let target = self.volume_dir(service, volume)?;
        let service_dir = self.service_dir(service);
        create_private_dir(&self.base).await?;
        create_private_dir(&service_dir).await?;
        let staged = service_dir.join(format!(".{volume}.restoring"));
        let old = service_dir.join(format!(".{volume}.old"));
        remove_dir_if_exists(&staged).await?;
        remove_dir_if_exists(&old).await?;
        copy_tree(&snapshot, &staged).await?;
        if target.exists() {
            tokio::fs::rename(&target, &old).await?;
        }
        tokio::fs::rename(&staged, &target).await?;
        remove_dir_if_exists(&old).await?;
        tracing::info!(service, volume, snapshot = %id, "Volume restored from snapshot");
        self.snapshot_info(service, volume, id).await
    }

    async fn delete_local_snapshot(
        &self,
        service: &str,
        volume: &str,
        id: &str,
    ) -> Result<VolumeSnapshotInfo, VolumeError> {
        let path = self.existing_snapshot(service, volume, id)?;
        let info = self.snapshot_info(service, volume, id).await?;
        tokio::fs::remove_dir_all(&path).await?;
        tracing::info!(service, volume, snapshot = %id, "Volume snapshot deleted");
        Ok(info)
    }
}

pub(crate) fn validate_service(service: &str) -> Result<(), VolumeError> {
    crate::secrets::validate_name("service", service).map_err(VolumeError::InvalidName)
}

pub(crate) fn validate(service: &str, volume: &str) -> Result<(), VolumeError> {
    validate_service(service)?;
    crate::secrets::validate_name("volume", volume).map_err(VolumeError::InvalidName)
}

/// `YYYYMMDDTHHMMSSZ` (UTC).
fn snapshot_stamp(at: SystemTime) -> String {
    let secs = at.duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs());
    let t = time::OffsetDateTime::from_unix_timestamp(secs as i64)
        .unwrap_or(time::OffsetDateTime::UNIX_EPOCH);
    format!(
        "{:04}{:02}{:02}T{:02}{:02}{:02}Z",
        t.year(),
        u8::from(t.month()),
        t.day(),
        t.hour(),
        t.minute(),
        t.second()
    )
}

/// Names in `dir` not starting with a dot (missing directory: none), sorted.
async fn list_names(dir: &Path) -> Result<Vec<String>, VolumeError> {
    let mut entries = match tokio::fs::read_dir(dir).await {
        Ok(entries) => entries,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(vec![]),
        Err(e) => return Err(e.into()),
    };
    let mut names = Vec::new();
    while let Some(entry) = entries.next_entry().await? {
        let name = entry.file_name().to_string_lossy().into_owned();
        if !name.starts_with('.') && entry.file_type().await?.is_dir() {
            names.push(name);
        }
    }
    names.sort();
    Ok(names)
}

/// `cp -a` `source`'s contents into the new directory `dest`, sharing
/// extents where the filesystem supports reflinks.
async fn copy_tree(source: &Path, dest: &Path) -> Result<(), VolumeError> {
    tokio::fs::create_dir(dest).await?;
    let output = tokio::process::Command::new("cp")
        .args(["-a", "--reflink=auto", "--"])
        .arg(source.join("."))
        .arg(dest)
        .output()
        .await?;
    if !output.status.success() {
        let _ = tokio::fs::remove_dir_all(dest).await;
        return Err(VolumeError::Copy(format!(
            "cp failed: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        )));
    }
    Ok(())
}

/// Bytes in regular files under `path` (symlinks not followed).
fn tree_size(path: &Path) -> std::io::Result<u64> {
    let meta = std::fs::symlink_metadata(path)?;
    if !meta.is_dir() {
        return Ok(if meta.is_file() { meta.len() } else { 0 });
    }
    let mut total = 0;
    for entry in std::fs::read_dir(path)? {
        total += tree_size(&entry?.path())?;
    }
    Ok(total)
}

async fn create_private_dir(dir: &Path) -> std::io::Result<()> {
    match tokio::fs::create_dir(dir).await {
        Ok(()) => set_private(dir).await,
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            if let Some(parent) = dir.parent() {
                tokio::fs::create_dir_all(parent).await?;
            }
            tokio::fs::create_dir(dir).await?;
            set_private(dir).await
        }
        Err(e) => Err(e),
    }
}

async fn set_private(dir: &Path) -> std::io::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    tokio::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700)).await
}

async fn remove_if_exists(path: &Path) -> std::io::Result<()> {
    match tokio::fs::remove_file(path).await {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(e),
        _ => Ok(()),
    }
}

/// Remove `dir` if it is an empty directory.
async fn remove_empty_dir(dir: &Path) {
    let _ = tokio::fs::remove_dir(dir).await;
}

async fn remove_dir_if_exists(path: &Path) -> std::io::Result<()> {
    match tokio::fs::remove_dir_all(path).await {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(e),
        _ => Ok(()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::proto::VolumeMount;

    fn spec(name: &str, volumes: &[(&str, bool)]) -> ServiceSpec {
        ServiceSpec {
            name: name.to_string(),
            volumes: volumes
                .iter()
                .map(|(v, retain)| VolumeMount {
                    name: v.to_string(),
                    mount_path: format!("/var/lib/{v}"),
                    size_mb: 10,
                    storage_class: "local".into(),
                    access_mode: "ReadWriteOnce".into(),
                    reclaim_retain: *retain,
                    nfs: None,
                })
                .collect(),
            ..Default::default()
        }
    }

    #[tokio::test]
    async fn volumes_are_kept_unless_declared_without_retain() {
        let tmp = tempfile::tempdir().unwrap();
        let mgr = VolumeManager::new(tmp.path(), None);
        let db = spec("db", &[("data", true), ("scratch", false)]);
        assert!(mgr.provision([&db]).await.is_empty());
        let data = volume_path(tmp.path(), "db", "data");
        let scratch = volume_path(tmp.path(), "db", "scratch");
        std::fs::write(data.join("table"), "rows").unwrap();
        assert!(scratch.is_dir());
        mgr.create_snapshot("db", "scratch").await.unwrap();

        // Provisioning again keeps the data.
        assert!(mgr.provision([&db]).await.is_empty());
        assert_eq!(std::fs::read_to_string(data.join("table")).unwrap(), "rows");
        mgr.reclaim([&db]).await.unwrap();
        assert!(scratch.is_dir());

        // Held services are left alone, even when unassigned.
        mgr.hold("db", Duration::from_secs(60));
        mgr.reclaim([]).await.unwrap();
        assert!(scratch.is_dir());
        mgr.release("db");
        // So are services whose volumes just arrived.
        mgr.protect("db", Duration::from_secs(60));
        mgr.reclaim([]).await.unwrap();
        assert!(scratch.is_dir());
        mgr.protect("db", Duration::ZERO);

        mgr.reclaim([]).await.unwrap();
        assert!(!scratch.exists());
        assert!(
            mgr.list_snapshots("db", "scratch")
                .await
                .unwrap()
                .is_empty()
        );
        assert_eq!(std::fs::read_to_string(data.join("table")).unwrap(), "rows");

        // A retained volume comes back with its data.
        assert!(mgr.provision([&db]).await.is_empty());
        assert_eq!(std::fs::read_to_string(data.join("table")).unwrap(), "rows");

        let waiting = mgr.provision([&spec("db", &[("../x", true)])]).await;
        assert!(waiting["db"].contains("volume name"), "{waiting:?}");
    }

    #[tokio::test]
    async fn volumes_that_cannot_be_set_up_wait_and_nfs_has_no_snapshots() {
        use std::sync::atomic::{AtomicBool, Ordering};
        let tmp = tempfile::tempdir().unwrap();
        let server_down = Arc::new(AtomicBool::new(true));
        let down = server_down.clone();
        let runner = Arc::new(runner::mock::MockRunner::new(move |command| {
            if command.starts_with("mount.nfs") && down.load(Ordering::SeqCst) {
                Err("mount.nfs: Connection refused".into())
            } else {
                Ok(String::new())
            }
        }));
        let mgr = VolumeManager::with_storage(tmp.path(), None, None, runner.clone()).unwrap();
        let mut db = spec("db", &[("data", true)]);
        db.volumes[0].storage_class = "zfs".into();
        let mut web = spec("web", &[("media", true)]);
        web.volumes[0].storage_class = "shared".into();
        web.volumes[0].nfs = Some(crate::proto::NfsVolumeSource {
            server: "nfs.test".into(),
            path: "/export".into(),
            options: vec!["hard".into()],
        });

        let waiting = mgr.provision([&db, &web]).await;
        assert!(waiting["db"].contains("ZFS parent dataset"), "{waiting:?}");
        assert!(waiting["web"].contains("Connection refused"), "{waiting:?}");
        assert!(mgr.retry_at.lock().unwrap().is_some());

        server_down.store(false, Ordering::SeqCst);
        assert!(mgr.provision([&web]).await.is_empty());
        assert!(mgr.retry_at.lock().unwrap().is_none());
        let target = tmp.path().join("nfs-volumes/web/media");
        assert!(
            runner.calls().contains(&format!(
                "mount.nfs nfs.test:/export/web/media {} -o hard,nosuid,nodev",
                target.display()
            )),
            "{:?}",
            runner.calls()
        );
        assert_eq!(mgr.roots().host_path("web", &web.volumes[0]), Some(target));

        for refused in [
            mgr.create_snapshot("web", "media").await.map(|_| ()),
            mgr.list_snapshots("web", "media").await.map(|_| ()),
            mgr.restore_snapshot("web", "media", "20240101T000000Z")
                .await
                .map(|_| ()),
            mgr.delete_snapshot("web", "media", "20240101T000000Z")
                .await
                .map(|_| ()),
        ] {
            assert!(
                matches!(&refused, Err(VolumeError::Refused(e)) if e.contains("no snapshots")),
                "{refused:?}"
            );
        }
        // NFS data is never deleted: unassigned, the volume is unmounted.
        mgr.reclaim([]).await.unwrap();
        assert!(
            !runner
                .calls()
                .iter()
                .any(|c| c.starts_with("rm") || c.contains("destroy")),
            "{:?}",
            runner.calls()
        );
    }

    #[tokio::test]
    async fn discarding_removes_a_left_over_copy_but_not_snapshots() {
        let tmp = tempfile::tempdir().unwrap();
        let mgr = VolumeManager::new(tmp.path(), None);
        let db = spec("db", &[("data", true)]);
        assert!(mgr.provision([&db]).await.is_empty());
        mgr.create_snapshot("db", "data").await.unwrap();
        std::fs::create_dir_all(mgr.incoming_dir("db")).unwrap();
        mgr.protect("db", Duration::from_secs(600));

        assert!(mgr.discard("db").await.unwrap());
        assert!(!mgr.service_dir("db").exists());
        assert!(!mgr.incoming_dir("db").exists());
        assert!(!mgr.is_protected("db"));
        assert_eq!(mgr.list_snapshots("db", "data").await.unwrap().len(), 1);
        // Nothing left: still fine.
        assert!(!mgr.discard("db").await.unwrap());
        assert!(matches!(
            mgr.discard("../etc").await,
            Err(VolumeError::InvalidName(_))
        ));
    }

    #[tokio::test]
    async fn snapshots_restore_and_delete() {
        let tmp = tempfile::tempdir().unwrap();
        let mgr = VolumeManager::new(tmp.path(), None);
        assert!(
            mgr.provision([&spec("db", &[("data", true)])])
                .await
                .is_empty()
        );
        let data = volume_path(tmp.path(), "db", "data");
        std::fs::write(data.join("f"), "one").unwrap();

        let first = mgr.create_snapshot("db", "data").await.unwrap();
        assert_eq!(first.size_bytes, 3);
        let second = mgr.create_snapshot("db", "data").await.unwrap();
        assert_ne!(first.snapshot_id, second.snapshot_id);
        let listed = mgr.list_snapshots("db", "").await.unwrap();
        assert_eq!(listed.len(), 2);

        std::fs::write(data.join("f"), "two").unwrap();
        std::fs::write(data.join("new"), "x").unwrap();
        mgr.restore_snapshot("db", "data", &first.snapshot_id)
            .await
            .unwrap();
        assert_eq!(std::fs::read_to_string(data.join("f")).unwrap(), "one");
        assert!(!data.join("new").exists());

        mgr.delete_snapshot("db", "data", &first.snapshot_id)
            .await
            .unwrap();
        assert_eq!(mgr.list_snapshots("db", "data").await.unwrap().len(), 1);
        assert!(matches!(
            mgr.restore_snapshot("db", "data", &first.snapshot_id).await,
            Err(VolumeError::NotFound(_))
        ));
        assert!(matches!(
            mgr.restore_snapshot("db", "data", "../../etc").await,
            Err(VolumeError::InvalidName(_))
        ));
        assert!(matches!(
            mgr.create_snapshot("db", "missing").await,
            Err(VolumeError::NotFound(_))
        ));
    }

    #[test]
    fn holds_of_unassigned_services_are_dropped() {
        let mgr = VolumeManager::new(Path::new("/nonexistent"), None);
        mgr.hold("db", Duration::from_secs(60));
        mgr.hold("web", Duration::from_secs(60));
        mgr.release_unassigned(["web"]);
        assert!(!mgr.is_held("db"));
        assert!(mgr.is_held("web"));
    }

    #[tokio::test]
    async fn holds_expire_and_grants_are_single_use() {
        let mgr = VolumeManager::new(Path::new("/nonexistent"), None);
        mgr.hold("db", Duration::from_millis(50));
        assert!(mgr.is_held("db"));
        // The first wakeup may be the hold's own notification; the expiry
        // follows.
        for _ in 0..2 {
            tokio::time::timeout(Duration::from_secs(5), mgr.hold_ended())
                .await
                .unwrap();
        }
        assert!(!mgr.is_held("db"));

        mgr.hold("db", Duration::from_secs(60));
        // Consume the wakeup of the hold itself.
        tokio::time::timeout(Duration::from_secs(5), mgr.hold_ended())
            .await
            .unwrap();
        let ended = mgr.hold_ended();
        tokio::pin!(ended);
        assert!(
            tokio::time::timeout(Duration::from_millis(50), &mut ended)
                .await
                .is_err()
        );
        mgr.release("db");
        tokio::time::timeout(Duration::from_secs(5), ended)
            .await
            .unwrap();
        assert!(!mgr.is_held("db"));

        mgr.grant_export("db", "spiffe://t/agent/b", Duration::from_secs(60));
        assert!(!mgr.take_export("db", "spiffe://t/agent/c"));
        assert!(!mgr.take_export("web", "spiffe://t/agent/b"));
        assert!(mgr.take_export("db", "spiffe://t/agent/b"));
        assert!(!mgr.take_export("db", "spiffe://t/agent/b"));
        mgr.grant_export("db", "spiffe://t/agent/b", Duration::ZERO);
        assert!(!mgr.take_export("db", "spiffe://t/agent/b"));
    }

    #[test]
    fn snapshot_ids_are_utc_stamps() {
        let at = UNIX_EPOCH + Duration::from_secs(1_731_612_236);
        assert_eq!(snapshot_stamp(at), "20241114T192356Z");
    }
}
