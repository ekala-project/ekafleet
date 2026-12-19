//! Placement by storage: volumes of class `zfs` go only to nodes with a
//! usable zfs parent dataset and room for their quotas, NFS volumes only
//! to nodes that can mount NFS. Nodes report what they have on their
//! heartbeat; until a node has, it keeps what it already runs but takes
//! nothing new that needs either.

use std::collections::{HashMap, HashSet};

use crate::config::{ServiceConfig, StorageKind};

use super::{Candidate, ResourceRequirements};

/// What a node can hold, from its last report.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct StorageSupport {
    /// Size (MB) of the node's zfs parent dataset (used plus available),
    /// if it has a usable one.
    pub zfs_capacity_mb: Option<u64>,
    /// Why the configured parent dataset is not usable.
    pub zfs_error: Option<String>,
    /// Whether the node can mount NFS exports.
    pub nfs: bool,
}

impl From<&crate::proto::StorageCapabilities> for StorageSupport {
    fn from(report: &crate::proto::StorageCapabilities) -> Self {
        let (zfs_capacity_mb, zfs_error) = match &report.zfs {
            None => (None, None),
            Some(zfs) if !zfs.error.is_empty() => (None, Some(zfs.error.clone())),
            Some(zfs) => (Some(zfs.capacity_mb), None),
        };
        Self {
            zfs_capacity_mb,
            zfs_error,
            nfs: report.nfs,
        }
    }
}

/// What each node reported about its storage, by node name (nodes that
/// have not reported are unknown), and which nodes hold which services'
/// data.
#[derive(Debug, Clone, Default)]
pub struct NodeStorage {
    nodes: HashMap<String, StorageSupport>,
    /// (service, node): the service runs on the node now.
    holding: HashSet<(String, String)>,
}

impl NodeStorage {
    pub fn insert(&mut self, node: impl Into<String>, support: StorageSupport) {
        self.nodes.insert(node.into(), support);
    }

    pub fn get(&self, node: &str) -> Option<&StorageSupport> {
        self.nodes.get(node)
    }

    /// Record that `service` runs on `node` now, so its data is there.
    pub fn hold(&mut self, service: impl Into<String>, node: impl Into<String>) {
        self.holding.insert((service.into(), node.into()));
    }

    pub(super) fn holds(&self, service: &str, node: &str) -> bool {
        self.holding
            .contains(&(service.to_string(), node.to_string()))
    }
}

impl<'a> FromIterator<(&'a String, &'a crate::proto::StorageCapabilities)> for NodeStorage {
    fn from_iter<I: IntoIterator<Item = (&'a String, &'a crate::proto::StorageCapabilities)>>(
        reports: I,
    ) -> Self {
        Self {
            nodes: reports
                .into_iter()
                .map(|(node, report)| (node.clone(), report.into()))
                .collect(),
            holding: HashSet::new(),
        }
    }
}

/// Whether `service` mounts NFS volumes.
pub(super) fn needs_nfs(service: &ServiceConfig) -> bool {
    service.volumes.iter().any(|v| v.kind() == StorageKind::Nfs)
}

/// Whether `service` has zfs volumes.
pub(super) fn needs_zfs(service: &ServiceConfig) -> bool {
    service.volumes.iter().any(|v| v.kind() == StorageKind::Zfs)
}

/// Why `candidate` cannot hold the volumes of a service with `reqs`, or
/// `None` if it can. `holds_data`: the service runs there now, so a node
/// that has not reported its storage keeps it.
pub(super) fn refusal(
    candidate: &Candidate,
    reqs: &ResourceRequirements,
    holds_data: bool,
) -> Option<String> {
    if !reqs.zfs && !reqs.nfs {
        return None;
    }
    let Some(support) = &candidate.storage else {
        return (!holds_data).then(|| "has not reported its storage yet".to_string());
    };
    if reqs.zfs {
        match (support.zfs_capacity_mb, &support.zfs_error) {
            (_, Some(error)) => return Some(format!("cannot use its zfs parent dataset: {error}")),
            (None, None) => return Some("has no zfs parent dataset".to_string()),
            (Some(capacity), None) => {
                let left = capacity.saturating_sub(candidate.allocated_zfs);
                if left < reqs.zfs_volumes {
                    return Some(format!(
                        "has {left} MB of {capacity} MB zfs capacity left, the zfs volumes need {} MB",
                        reqs.zfs_volumes
                    ));
                }
            }
        }
    }
    if reqs.nfs && !support.nfs {
        return Some("cannot mount NFS (the agent needs root and mount.nfs)".to_string());
    }
    None
}
