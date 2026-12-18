//! SVID revocation records: the X.509-SVIDs the CA issued (by serial),
//! the ones revoked, revoked nodes, and the CRLs each server's
//! intermediates signed over them.
//!
//! Every SVID the server issues is recorded before it is handed out, so
//! revoking a node can revoke each of its unexpired certificates. A revoked
//! node stays blocked until it re-joins with a join token created after the
//! revocation. Expired records are pruned: verifiers reject expired
//! certificates on their own.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use serde::{Deserialize, Serialize};

use crate::ca::crl::{RevokedSerial, SignedCrl, issuer_key, serial_hex};

use super::RaftError;
use super::state::{Command, FleetStateMachine, StateMachineInner};

/// How long a record is kept past the certificate's expiry. rustls allows
/// no clock skew, but a verifier whose clock runs behind still accepts an
/// expired certificate briefly; its serial stays revoked meanwhile.
pub const EXPIRED_GRACE_SECS: u64 = 600;

/// An SVID to record, as issued.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SvidRecord {
    /// Hex of the certificate's serial ([`serial_hex`]).
    pub serial: String,
    /// SPIFFE ID path without the leading slash (`agent/n1`, `service/web`).
    pub spiffe_path: String,
    /// The node it was issued to: the node itself for its node SVID, the
    /// requesting node for a workload's.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub node: Option<String>,
    pub expires_at: u64,
}

impl SvidRecord {
    /// The record of the PEM or DER certificate `cert` issued to `node`
    /// for `spiffe_path`; `None` when it can't be parsed.
    pub fn of_cert(cert: &[u8], spiffe_path: String, node: Option<String>) -> Option<Self> {
        let der = cert_der(cert)?;
        let (_, parsed) = x509_parser::parse_x509_certificate(&der).ok()?;
        Some(Self {
            serial: serial_hex(&der)?,
            spiffe_path,
            node,
            expires_at: u64::try_from(parsed.validity().not_after.timestamp()).ok()?,
        })
    }
}

/// The first certificate in `cert` (PEM or DER), as DER.
fn cert_der(cert: &[u8]) -> Option<Vec<u8>> {
    if cert.starts_with(b"-----") || cert.first().is_some_and(u8::is_ascii_whitespace) {
        return crate::ca::pki::pem_certs(&mut &cert[..])
            .next()?
            .ok()
            .map(|c| c.to_vec());
    }
    Some(cert.to_vec())
}

/// An issued, unexpired, unrevoked SVID.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IssuedSvid {
    pub spiffe_path: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub node: Option<String>,
    pub issued_at: u64,
    pub expires_at: u64,
}

/// A revoked SVID, kept until it expires.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RevokedSvid {
    pub spiffe_path: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub node: Option<String>,
    pub revoked_at: u64,
    pub expires_at: u64,
}

/// A revoked node: no SVID is issued to it, or to a workload through it,
/// until it re-joins with a join token created after `revoked_at`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RevokedNode {
    pub revoked_at: u64,
    /// Principal that revoked it, as recorded in the audit log.
    pub revoked_by: String,
    pub reason: String,
}

/// A CRL signed by one server's intermediate.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PublishedCrl {
    pub server_id: String,
    pub crl: SignedCrl,
}

/// The revocation state as of the latest write, readable without awaiting
/// (TLS verifiers and the gRPC interceptor run synchronously).
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Revocations {
    /// Revoked serial (hex) → when it was revoked.
    pub serials: BTreeMap<String, u64>,
    /// Revoked nodes.
    pub nodes: BTreeSet<String>,
    /// The latest CRL of each intermediate, by issuer key.
    pub crls: BTreeMap<String, SignedCrl>,
}

impl Revocations {
    fn of(state: &StateMachineInner) -> Self {
        Self {
            serials: state
                .revoked_svids
                .iter()
                .map(|(serial, r)| (serial.clone(), r.revoked_at))
                .collect(),
            nodes: state.revoked_nodes.keys().cloned().collect(),
            crls: state
                .crls
                .iter()
                .map(|(key, c)| (key.clone(), c.crl.clone()))
                .collect(),
        }
    }

    /// Whether this view is up to date with `state` (cheap: CRLs are
    /// compared by number).
    fn matches(&self, state: &StateMachineInner) -> bool {
        self.serials.len() == state.revoked_svids.len()
            && self
                .serials
                .iter()
                .zip(&state.revoked_svids)
                .all(|((a, at), (b, r))| a == b && *at == r.revoked_at)
            && self.nodes.iter().eq(state.revoked_nodes.keys())
            && self.crls.len() == state.crls.len()
            && self
                .crls
                .iter()
                .zip(&state.crls)
                .all(|((a, x), (b, y))| a == b && x.crl_number == y.crl.crl_number)
    }

    /// Whether the DER certificate's serial is revoked.
    pub fn revokes_cert(&self, cert_der: &[u8]) -> bool {
        serial_hex(cert_der).is_some_and(|s| self.serials.contains_key(&s))
    }

    pub fn node_revoked(&self, node: &str) -> bool {
        self.nodes.contains(node)
    }

    /// Every revoked serial, for signing CRLs.
    pub fn revoked_serials(&self) -> Vec<RevokedSerial> {
        self.serials
            .iter()
            .map(|(serial, revoked_at)| RevokedSerial {
                serial: serial.clone(),
                revoked_at: *revoked_at,
            })
            .collect()
    }

    /// (CRL, issuer certificate) DER pairs, for [`crate::ca::crl::CrlSet::replace`].
    pub fn crl_lists(&self) -> Vec<(Vec<u8>, Vec<u8>)> {
        self.crls
            .values()
            .map(|c| (c.crl_der.clone(), c.issuer_cert_der.clone()))
            .collect()
    }
}

/// Publishes [`Revocations`] whenever a write changes them.
pub(super) type RevocationView = Arc<tokio::sync::watch::Sender<Arc<Revocations>>>;

pub(super) fn new_view() -> RevocationView {
    Arc::new(tokio::sync::watch::Sender::new(Arc::default()))
}

/// Refresh `view` from `state` if it changed.
pub(super) fn refresh(view: &RevocationView, state: &StateMachineInner) {
    view.send_if_modified(|current| {
        if current.matches(state) {
            return false;
        }
        *current = Arc::new(Revocations::of(state));
        true
    });
}

/// The machine names in a recorded configuration, `None` if unreadable.
fn machine_names(config_json: &str) -> Option<BTreeSet<String>> {
    #[derive(Deserialize)]
    struct Machines {
        #[serde(default)]
        machines: BTreeMap<String, serde::de::IgnoredAny>,
    }
    serde_json::from_str::<Machines>(config_json)
        .ok()
        .map(|m| m.machines.into_keys().collect())
}

impl StateMachineInner {
    /// Apply [`Command::RecordSvid`].
    pub(super) fn apply_record_svid(
        &mut self,
        record: SvidRecord,
        rejoin: Option<String>,
        now: u64,
    ) {
        self.prune_revocations(now);
        let SvidRecord {
            serial,
            spiffe_path,
            node,
            expires_at,
        } = record;
        if expires_at.saturating_add(EXPIRED_GRACE_SECS) <= now
            || self.revoked_svids.contains_key(&serial)
        {
            return;
        }
        if let Some(name) = &node
            && self.revoked_nodes.contains_key(name)
        {
            // Only the node's own SVID, issued against a join token for it
            // that outlived the revocation (it dropped every older one).
            let rejoined = spiffe_path == format!("agent/{name}")
                && rejoin
                    .and_then(|hash| self.join_tokens.get(&hash))
                    .is_some_and(|t| &t.node_name == name && t.consumed_at.is_some());
            if !rejoined {
                self.revoked_svids.insert(
                    serial,
                    RevokedSvid {
                        spiffe_path,
                        node,
                        revoked_at: now,
                        expires_at,
                    },
                );
                return;
            }
            self.revoked_nodes.remove(name);
        }
        self.issued_svids.insert(
            serial,
            IssuedSvid {
                spiffe_path,
                node,
                issued_at: now,
                expires_at,
            },
        );
    }

    /// Apply [`Command::RevokeNode`]: revoke the node's SVIDs and those of
    /// workloads issued through it, block it, and drop its join tokens.
    pub(super) fn apply_revoke_node(
        &mut self,
        node: &str,
        reason: String,
        revoked_by: String,
        now: u64,
    ) {
        self.prune_revocations(now);
        let own = format!("agent/{node}");
        let serials: Vec<String> = self
            .issued_svids
            .iter()
            .filter(|(_, r)| r.spiffe_path == own || r.node.as_deref() == Some(node))
            .map(|(serial, _)| serial.clone())
            .collect();
        for serial in serials {
            if let Some(r) = self.issued_svids.remove(&serial) {
                self.revoked_svids.insert(
                    serial,
                    RevokedSvid {
                        spiffe_path: r.spiffe_path,
                        node: r.node,
                        revoked_at: now,
                        expires_at: r.expires_at,
                    },
                );
            }
        }
        self.revoked_nodes.insert(
            node.to_string(),
            RevokedNode {
                revoked_at: now,
                revoked_by,
                reason,
            },
        );
        self.join_tokens.retain(|_, t| t.node_name != node);
    }

    /// Apply [`Command::PublishCrls`]: keep each intermediate's CRL with
    /// the highest number.
    pub(super) fn apply_publish_crls(&mut self, server_id: String, crls: Vec<SignedCrl>, now: u64) {
        self.prune_revocations(now);
        for crl in crls {
            if crl.issuer_not_after <= now {
                continue;
            }
            let key = issuer_key(&crl.issuer_cert_der);
            if self
                .crls
                .get(&key)
                .is_some_and(|c| c.crl.crl_number >= crl.crl_number)
            {
                continue;
            }
            self.crls.insert(
                key,
                PublishedCrl {
                    server_id: server_id.clone(),
                    crl,
                },
            );
        }
    }

    /// Revoke each node that the configuration just recorded dropped from
    /// its predecessor's `machines`. Skipped when the new configuration
    /// declares no machines at all (or either can't be read), and for nodes
    /// a cloud pool manages.
    pub(super) fn revoke_removed_machines(
        &mut self,
        previous_json: &str,
        applied_by: &str,
        revision: u64,
        now: u64,
    ) {
        let Some(current) = self.config_revisions.last() else {
            return;
        };
        let (Some(before), Some(after)) = (
            machine_names(previous_json),
            machine_names(&current.config_json),
        ) else {
            return;
        };
        if after.is_empty() {
            return;
        }
        for node in before.difference(&after) {
            let cloud = self
                .cloud_instances
                .values()
                .any(|i| i.fleet_node_id.as_deref() == Some(node));
            if cloud || self.revoked_nodes.contains_key(node) {
                continue;
            }
            self.apply_revoke_node(
                node,
                format!("removed from the fleet configuration in revision {revision}"),
                applied_by.to_string(),
                now,
            );
        }
    }

    /// Drop records of certificates past their expiry (and grace), and CRLs
    /// of expired intermediates.
    pub(super) fn prune_revocations(&mut self, now: u64) {
        let live = |expires_at: u64| expires_at.saturating_add(EXPIRED_GRACE_SECS) > now;
        self.issued_svids.retain(|_, r| live(r.expires_at));
        self.revoked_svids.retain(|_, r| live(r.expires_at));
        self.crls.retain(|_, c| c.crl.issuer_not_after > now);
    }
}

impl FleetStateMachine {
    /// The revocation state, read without awaiting.
    pub fn revocations(&self) -> Arc<Revocations> {
        self.revocation_view().borrow().clone()
    }

    /// Notified on every change to the revocation state.
    pub fn watch_revocations(&self) -> tokio::sync::watch::Receiver<Arc<Revocations>> {
        self.revocation_view().subscribe()
    }

    /// Record an SVID the server issued (before handing it out). Returns
    /// whether it is valid: it is born revoked when its node was revoked
    /// meanwhile. Pass `rejoin` (the join token's digest) for a node SVID
    /// issued against a join token, which lifts the node's revocation.
    pub async fn record_svid(
        &self,
        record: SvidRecord,
        rejoin: Option<String>,
    ) -> Result<bool, RaftError> {
        let serial = record.serial.clone();
        self.apply_next(Command::RecordSvid { record, rejoin })
            .await?;
        let state = self.inner.read().await;
        Ok(!state.revoked_svids.contains_key(&serial) && state.issued_svids.contains_key(&serial))
    }

    /// Revoke `node`: every unexpired SVID issued to it or through it, and
    /// any further issuance until it re-joins. Returns how many
    /// certificates were revoked.
    pub async fn revoke_node(
        &self,
        node: &str,
        reason: &str,
        revoked_by: &str,
    ) -> Result<usize, RaftError> {
        let own = format!("agent/{node}");
        let mut turn = self.turn().await;
        let now = super::state::unix_now();
        let revoking = turn
            .read()
            .await
            .issued_svids
            .values()
            .filter(|r| r.spiffe_path == own || r.node.as_deref() == Some(node))
            .filter(|r| r.expires_at.saturating_add(EXPIRED_GRACE_SECS) > now)
            .count();
        turn.commit(Command::RevokeNode {
            node: node.to_string(),
            reason: reason.to_string(),
            revoked_by: revoked_by.to_string(),
        })
        .await?;
        Ok(revoking)
    }

    /// Record CRLs `server_id`'s intermediates signed. Callers check them
    /// against the root first ([`crate::ca::crl::check_crl`]).
    pub async fn publish_crls(
        &self,
        server_id: &str,
        crls: Vec<SignedCrl>,
    ) -> Result<(), RaftError> {
        self.apply_next(Command::PublishCrls {
            server_id: server_id.to_string(),
            crls,
        })
        .await
        .map(drop)
    }

    /// Why `node` is revoked, if it is.
    pub async fn revoked_node(&self, node: &str) -> Option<RevokedNode> {
        self.inner.read().await.revoked_nodes.get(node).cloned()
    }

    /// Every revoked node.
    pub async fn revoked_nodes(&self) -> BTreeMap<String, RevokedNode> {
        self.inner.read().await.revoked_nodes.clone()
    }

    /// Unexpired SVIDs issued to (or through) `node`, by serial.
    pub async fn issued_svids_of(&self, node: &str) -> BTreeMap<String, IssuedSvid> {
        let own = format!("agent/{node}");
        self.inner
            .read()
            .await
            .issued_svids
            .iter()
            .filter(|(_, r)| r.spiffe_path == own || r.node.as_deref() == Some(node))
            .map(|(s, r)| (s.clone(), r.clone()))
            .collect()
    }
}

#[tonic::async_trait]
impl crate::ca::issuer::SvidLedger for FleetStateMachine {
    fn node_revoked(&self, node: &str) -> bool {
        self.revocations().node_revoked(node)
    }

    async fn record(
        &self,
        cert: &[u8],
        spiffe_path: &str,
        node: &str,
        rejoin: Option<String>,
    ) -> Result<bool, String> {
        let record = SvidRecord::of_cert(cert, spiffe_path.to_string(), Some(node.to_string()))
            .ok_or("the issued certificate does not parse")?;
        self.record_svid(record, rejoin)
            .await
            .map_err(|e| e.to_string())
    }
}

#[cfg(test)]
#[path = "revocation_tests.rs"]
mod tests;
