//! SVID revocation on the server: keeps this server's [`CrlSet`] (which
//! its TLS verifiers enforce) in step with the CRLs in the replicated
//! state.

use rustls_pki_types::CertificateDer;
use tokio_util::sync::CancellationToken;

use crate::ca::crl::CrlSet;
use crate::raft::state::FleetStateMachine;

pub use crate::ca::crl::root_ders;

/// Load the replicated CRLs into `crls` now and on every change, until
/// `shutdown`. Lists that don't chain to `roots` are left out.
pub fn spawn_crl_sync(
    raft_state: FleetStateMachine,
    crls: CrlSet,
    roots: Vec<CertificateDer<'static>>,
    shutdown: CancellationToken,
) -> tokio::task::JoinHandle<()> {
    let mut changes = raft_state.watch_revocations();
    tokio::spawn(async move {
        loop {
            let lists = changes.borrow_and_update().crl_lists();
            if crls.replace(&lists, &roots) {
                tracing::info!(
                    crls = lists.len(),
                    generation = crls.generation(),
                    "Loaded the fleet's CRLs"
                );
            }
            tokio::select! {
                _ = shutdown.cancelled() => return,
                changed = changes.changed() => if changed.is_err() { return },
            }
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ca::crl::{CRL_VALIDITY, RevokedSerial};

    #[tokio::test]
    async fn the_crl_set_follows_the_replicated_crls() {
        let ca = crate::ca::root::RootCa::new("test.internal");
        ca.initialize(None, None).await.unwrap();
        let roots = root_ders(&ca.root_certificate_pem().await.unwrap());

        let state = FleetStateMachine::new();
        let crls = CrlSet::new();
        let shutdown = CancellationToken::new();
        let task = spawn_crl_sync(state.clone(), crls.clone(), roots, shutdown.clone());

        let revoked = [RevokedSerial {
            serial: "01".into(),
            revoked_at: 1,
        }];
        let signed = ca.sign_crls(&revoked, CRL_VALIDITY).await.unwrap();
        assert_eq!(signed.len(), 1);
        state.publish_crls("1", signed).await.unwrap();
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(5);
        while crls.snapshot().is_empty() {
            assert!(tokio::time::Instant::now() < deadline, "CRLs never loaded");
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }

        // A list from another CA is ignored.
        let other = crate::ca::root::RootCa::new("test.internal");
        other.initialize(None, None).await.unwrap();
        let foreign = other.sign_crls(&revoked, CRL_VALIDITY).await.unwrap();
        let generation = crls.generation();
        state.publish_crls("2", foreign).await.unwrap();
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        assert_eq!(crls.snapshot().lists().len(), 1);
        assert_eq!(crls.generation(), generation);

        shutdown.cancel();
        task.await.unwrap();
    }
}
