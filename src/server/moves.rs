//! Guards on moving a stateful service's volumes to other nodes.
//!
//! - **Pre-flight**: a destination must be connected, schedulable, not
//!   draining, heartbeating and (when it reports free disk) have room for
//!   the service's volumes before the source stops anything.
//! - **Revert**: a moved service that does not come up healthy on its
//!   destinations moves back to its source nodes, which kept their copy
//!   (see `ExportVolumesCommand.keep_seconds`). A revert record in the Raft
//!   KV pins it there for [`REVERT_BACKOFF`] before the scheduler may try
//!   again.
//! - **Discard**: copies a move left on nodes the service does not run on
//!   (a partial pull, or the destinations of a reverted move) are queued in
//!   the Raft KV and deleted with `DiscardVolumesCommand` once the node is
//!   connected and no longer assigned the service.

use std::collections::{HashMap, HashSet};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

use super::events::{EventCategory, EventLevel, EventStore};
use super::scheduler::Placement;
use super::state::{FleetState, NodeReadiness};
use crate::config::StorageKind;
use crate::raft::state::{Command, FleetStateMachine};

/// How long a reverted service stays on its source nodes before the
/// scheduler may move it again.
pub(super) const REVERT_BACKOFF: Duration = Duration::from_secs(900);

/// A destination whose last heartbeat is older than this is not trusted
/// with a move (agents heartbeat every 5s).
const HEARTBEAT_FRESH: Duration = Duration::from_secs(30);

const REVERT_PREFIX: &str = "migration-revert/";
const DISCARD_PREFIX: &str = "volume-discard/";

/// Whether a node can receive a move of volumes totalling `needed_mb`
/// (0: unknown). `None` means the node is not connected.
pub(super) fn destination_ready(
    node: Option<&NodeReadiness>,
    needed_mb: u64,
) -> Result<(), String> {
    let Some(node) = node else {
        return Err("not connected".into());
    };
    if node.draining {
        return Err("draining".into());
    }
    if !node.schedulable {
        return Err("not schedulable".into());
    }
    if node.heartbeat_age > HEARTBEAT_FRESH {
        return Err(format!(
            "no heartbeat for {}s",
            node.heartbeat_age.as_secs()
        ));
    }
    if needed_mb > 0 && node.disk_available_mb > 0 && node.disk_available_mb < needed_mb {
        return Err(format!(
            "{} MB free, the volumes need {needed_mb} MB",
            node.disk_available_mb
        ));
    }
    Ok(())
}

/// Whether a node that reported `storage` can receive zfs volumes with
/// quotas totalling `needed_mb`.
pub(super) fn zfs_ready(
    storage: Option<&crate::proto::StorageCapabilities>,
    needed_mb: u64,
) -> Result<(), String> {
    let Some(storage) = storage else {
        return Err("has not reported its storage".into());
    };
    let Some(zfs) = &storage.zfs else {
        return Err("has no zfs parent dataset".into());
    };
    if !zfs.error.is_empty() {
        return Err(format!("cannot use its zfs parent dataset: {}", zfs.error));
    }
    if zfs.free_mb < needed_mb {
        return Err(format!(
            "{} MB free under {}, the zfs volumes need {needed_mb} MB",
            zfs.free_mb, zfs.parent_dataset
        ));
    }
    Ok(())
}

/// Check `dest` can take `service`'s volumes now: room on disk for the
/// `local` ones, a usable zfs parent dataset with room for the `zfs` ones.
/// NFS volumes do not move.
pub(super) async fn preflight(
    state: &FleetState,
    cfg: &crate::config::ServiceConfig,
    dest: &str,
) -> Result<(), String> {
    let size = |kind| {
        cfg.volumes
            .iter()
            .filter(|v| v.kind() == kind)
            .map(|v| v.size_mb)
            .sum::<u64>()
    };
    let (local_mb, zfs_mb) = (size(StorageKind::Local), size(StorageKind::Zfs));
    let cannot = |reason| format!("{dest} cannot take the volumes: {reason}");
    destination_ready(state.node_readiness(dest).await.as_ref(), local_mb).map_err(cannot)?;
    if cfg.volumes.iter().any(|v| v.kind() == StorageKind::Zfs) {
        zfs_ready(state.storage_reports().await.get(dest), zfs_mb).map_err(cannot)?;
    }
    Ok(())
}

/// A service moved back to the nodes it left.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub(super) struct Revert {
    /// Where it runs until `until`.
    pub placements: Vec<(String, String)>,
    /// The destinations it did not come up on.
    pub destinations: Vec<String>,
    pub reason: String,
    /// Unix seconds.
    pub until: u64,
}

impl Revert {
    fn placements(&self, service: &str) -> Vec<Placement> {
        self.placements
            .iter()
            .map(|(instance_id, machine_name)| Placement {
                service_name: service.to_string(),
                instance_id: instance_id.clone(),
                machine_name: machine_name.clone(),
            })
            .collect()
    }
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

/// Revert records in force, by service. Expired ones are dropped.
pub(super) async fn reverts(raft: &FleetStateMachine) -> HashMap<String, Revert> {
    let now = now();
    let mut live = HashMap::new();
    for (key, value) in raft.kv_list_prefix(REVERT_PREFIX).await {
        let service = key[REVERT_PREFIX.len()..].to_string();
        match serde_json::from_slice::<Revert>(&value) {
            Ok(record) if record.until > now => {
                live.insert(service, record);
            }
            _ => {
                if let Err(e) = raft.apply_next(Command::KvDelete { key }).await {
                    tracing::warn!(service = %service, error = %e, "Failed to drop a revert record");
                }
            }
        }
    }
    live
}

/// Place reverted services where their record says, instead of where the
/// scheduler would. Returns the pinned services.
pub(super) fn pin(
    placements: &mut HashMap<String, Vec<Placement>>,
    reverts: &HashMap<String, Revert>,
) -> HashSet<String> {
    let mut pinned = HashSet::new();
    for (service, record) in reverts {
        if let Some(current) = placements.get_mut(service) {
            *current = record.placements(service);
            pinned.insert(service.clone());
        }
    }
    pinned
}

/// The placements a move started from: `placements` with each destination
/// replaced by the node it moved from.
pub(super) fn sources(placements: &[Placement], moves: &[(String, String)]) -> Vec<Placement> {
    let back: HashMap<&str, &str> = moves
        .iter()
        .map(|(source, dest)| (dest.as_str(), source.as_str()))
        .collect();
    placements
        .iter()
        .map(|p| Placement {
            machine_name: back
                .get(p.machine_name.as_str())
                .map_or_else(|| p.machine_name.clone(), |s| s.to_string()),
            ..p.clone()
        })
        .collect()
}

/// Move `service` back to `source_placements` and queue the copies on its
/// destinations for discarding.
pub(super) async fn revert(
    raft: &FleetStateMachine,
    events: Option<&EventStore>,
    service: &str,
    source_placements: &[Placement],
    destinations: &[String],
    reason: &str,
) -> Result<(), crate::raft::RaftError> {
    let record = Revert {
        placements: source_placements
            .iter()
            .map(|p| (p.instance_id.clone(), p.machine_name.clone()))
            .collect(),
        destinations: destinations.to_vec(),
        reason: reason.to_string(),
        until: now() + REVERT_BACKOFF.as_secs(),
    };
    raft.apply_next(Command::KvPut {
        key: format!("{REVERT_PREFIX}{service}"),
        value: serde_json::to_vec(&record).expect("revert record serializes"),
    })
    .await?;
    for dest in destinations {
        queue_discard(raft, service, dest).await?;
    }
    tracing::error!(service, destinations = ?destinations, reason,
        "Service did not come up after moving its volumes; moving it back");
    if let Some(events) = events {
        events
            .emit_kind(
                "migration.reverted",
                EventLevel::Error,
                EventCategory::Scheduling,
                Some(service),
                None,
                &format!(
                    "Moved {service} back to {}: {reason}; not moving it again for {}s",
                    record
                        .placements
                        .iter()
                        .map(|(_, node)| node.as_str())
                        .collect::<Vec<_>>()
                        .join(", "),
                    REVERT_BACKOFF.as_secs()
                ),
            )
            .await;
    }
    Ok(())
}

fn discard_key(service: &str, node: &str) -> String {
    format!("{DISCARD_PREFIX}{service}/{node}")
}

/// Queue `node`'s copy of `service`'s volumes for deletion.
pub(super) async fn queue_discard(
    raft: &FleetStateMachine,
    service: &str,
    node: &str,
) -> Result<(), crate::raft::RaftError> {
    let key = discard_key(service, node);
    if raft.kv_get(&key).await.is_none() {
        raft.apply_next(Command::KvPut {
            key,
            value: Vec::new(),
        })
        .await?;
    }
    Ok(())
}

/// A move is about to put a fresh copy on `node`: keep it.
pub(super) async fn unqueue_discard(
    raft: &FleetStateMachine,
    service: &str,
    node: &str,
) -> Result<(), crate::raft::RaftError> {
    let key = discard_key(service, node);
    if raft.kv_get(&key).await.is_some() {
        raft.apply_next(Command::KvDelete { key }).await?;
    }
    Ok(())
}

/// A move of `service` completed: its sources may reclaim their copies.
/// Best effort; their hold on the copy expires anyway.
pub(super) async fn release_sources(state: &FleetState, service: &str, sources: &[String]) {
    use crate::proto::server_message::Payload;
    for node in sources {
        let correlation_id = uuid::Uuid::new_v4().to_string();
        let command = crate::proto::ServerMessage {
            payload: Some(Payload::DiscardVolumesCommand(
                crate::proto::DiscardVolumesCommand {
                    correlation_id: correlation_id.clone(),
                    service_name: service.to_string(),
                    release: true,
                },
            )),
        };
        match state
            .send_command(node, command, correlation_id, Duration::from_secs(60))
            .await
        {
            Ok(resp) if resp.success => {}
            Ok(resp) => tracing::warn!(service, node = %node, error = %resp.error_message,
                "Source did not release its copy after a move"),
            Err(e) => tracing::warn!(service, node = %node, error = %e,
                "Source did not release its copy after a move"),
        }
    }
}

/// Ask connected nodes to delete queued copies of services no longer
/// assigned to them. Call after their desired state went out.
pub(super) async fn discard_queued(state: &FleetState, raft: &FleetStateMachine) {
    use crate::proto::server_message::Payload;
    let connected: HashSet<String> = state.connected_nodes().await.into_iter().collect();
    for (key, _) in raft.kv_list_prefix(DISCARD_PREFIX).await {
        let Some((service, node)) = key[DISCARD_PREFIX.len()..].split_once('/') else {
            continue;
        };
        if !connected.contains(node) {
            continue;
        }
        if state.assigned_store_path(node, service).await.is_some() {
            // It runs there again: the copy is its data now.
            tracing::info!(
                service,
                node,
                "Keeping volumes a move left: the service runs there"
            );
        } else {
            let correlation_id = uuid::Uuid::new_v4().to_string();
            let command = crate::proto::ServerMessage {
                payload: Some(Payload::DiscardVolumesCommand(
                    crate::proto::DiscardVolumesCommand {
                        correlation_id: correlation_id.clone(),
                        service_name: service.to_string(),
                        release: false,
                    },
                )),
            };
            match state
                .send_command(node, command, correlation_id, Duration::from_secs(60))
                .await
            {
                Ok(resp) if resp.success => {
                    tracing::info!(service, node, "Discarded volumes a move left");
                }
                Ok(resp) => {
                    tracing::warn!(service, node, error = %resp.error_message,
                        "Node refused to discard volumes a move left");
                }
                Err(e) => {
                    tracing::warn!(service, node, error = %e,
                        "Failed to discard volumes a move left; will retry");
                    continue;
                }
            }
        }
        if let Err(e) = raft
            .apply_next(Command::KvDelete { key: key.clone() })
            .await
        {
            tracing::warn!(key = %key, error = %e, "Failed to clear a discard entry");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ready() -> NodeReadiness {
        NodeReadiness {
            schedulable: true,
            draining: false,
            heartbeat_age: Duration::from_secs(3),
            disk_available_mb: 10_000,
        }
    }

    #[test]
    fn destinations_must_be_live_and_have_room() {
        assert!(destination_ready(Some(&ready()), 5_000).is_ok());
        assert!(
            destination_ready(None, 0)
                .unwrap_err()
                .contains("connected")
        );
        let draining = NodeReadiness {
            draining: true,
            ..ready()
        };
        assert!(
            destination_ready(Some(&draining), 0)
                .unwrap_err()
                .contains("draining")
        );
        let cordoned = NodeReadiness {
            schedulable: false,
            ..ready()
        };
        assert!(destination_ready(Some(&cordoned), 0).is_err());
        let stale = NodeReadiness {
            heartbeat_age: Duration::from_secs(45),
            ..ready()
        };
        assert!(
            destination_ready(Some(&stale), 0)
                .unwrap_err()
                .contains("heartbeat")
        );
        assert!(
            destination_ready(Some(&ready()), 20_000)
                .unwrap_err()
                .contains("MB")
        );
        // Free disk not reported: no disk check.
        let unknown = NodeReadiness {
            disk_available_mb: 0,
            ..ready()
        };
        assert!(destination_ready(Some(&unknown), 20_000).is_ok());
    }

    #[test]
    fn zfs_destinations_need_a_usable_parent_dataset_with_room() {
        use crate::proto::{StorageCapabilities, ZfsCapability};
        let zfs = |free_mb, error: &str| StorageCapabilities {
            zfs: Some(ZfsCapability {
                parent_dataset: "tank/ek".into(),
                free_mb,
                capacity_mb: 50_000,
                error: error.into(),
            }),
            nfs: false,
        };
        assert!(zfs_ready(Some(&zfs(10_000, "")), 4_096).is_ok());
        let refusal =
            |storage: Option<&StorageCapabilities>| zfs_ready(storage, 4_096).unwrap_err();
        assert!(refusal(None).contains("not reported"));
        assert!(refusal(Some(&StorageCapabilities::default())).contains("no zfs parent dataset"));
        assert!(refusal(Some(&zfs(10_000, "dataset is gone"))).contains("dataset is gone"));
        assert_eq!(
            refusal(Some(&zfs(1_000, ""))),
            "1000 MB free under tank/ek, the zfs volumes need 4096 MB"
        );
    }

    fn placement(instance: &str, node: &str) -> Placement {
        Placement {
            service_name: "db".into(),
            instance_id: instance.into(),
            machine_name: node.into(),
        }
    }

    #[test]
    fn sources_undo_each_move() {
        let moved = [placement("db-0", "gamma"), placement("db-1", "beta")];
        let back = sources(&moved, &[("alpha".into(), "gamma".into())]);
        assert_eq!(
            back,
            vec![placement("db-0", "alpha"), placement("db-1", "beta")]
        );
    }

    #[test]
    fn reverted_services_are_pinned_to_their_record() {
        let mut placements = HashMap::from([
            ("db".to_string(), vec![placement("db-0", "gamma")]),
            ("web".to_string(), vec![placement("web-0", "gamma")]),
        ]);
        let record = Revert {
            placements: vec![("db-0".into(), "alpha".into())],
            destinations: vec!["gamma".into()],
            reason: "unhealthy".into(),
            until: now() + 60,
        };
        let reverts = HashMap::from([
            ("db".to_string(), record),
            // No longer desired: nothing to pin.
            (
                "gone".to_string(),
                Revert {
                    placements: vec![],
                    destinations: vec![],
                    reason: String::new(),
                    until: now() + 60,
                },
            ),
        ]);
        let pinned = pin(&mut placements, &reverts);
        assert_eq!(pinned, HashSet::from(["db".to_string()]));
        assert_eq!(placements["db"], vec![placement("db-0", "alpha")]);
        assert_eq!(placements["web"], vec![placement("web-0", "gamma")]);
    }

    #[tokio::test]
    async fn expired_reverts_are_dropped_and_discards_queue_once() {
        let raft = FleetStateMachine::new();
        let record = |until| Revert {
            placements: vec![("db-0".into(), "alpha".into())],
            destinations: vec!["gamma".into()],
            reason: "unhealthy".into(),
            until,
        };
        for (service, until) in [("db", now() + 60), ("old", now() - 1)] {
            raft.apply_next(Command::KvPut {
                key: format!("{REVERT_PREFIX}{service}"),
                value: serde_json::to_vec(&record(until)).unwrap(),
            })
            .await
            .unwrap();
        }
        let live = reverts(&raft).await;
        assert_eq!(live.keys().collect::<Vec<_>>(), vec!["db"]);
        assert!(raft.kv_get(&format!("{REVERT_PREFIX}old")).await.is_none());

        queue_discard(&raft, "db", "gamma").await.unwrap();
        queue_discard(&raft, "db", "gamma").await.unwrap();
        assert_eq!(raft.kv_list_prefix(DISCARD_PREFIX).await.len(), 1);
        unqueue_discard(&raft, "db", "gamma").await.unwrap();
        assert!(raft.kv_list_prefix(DISCARD_PREFIX).await.is_empty());
    }
}
