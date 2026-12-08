//! The one rustls crypto provider every TLS link uses.
//!
//! aws-lc-rs, with the hybrid X25519MLKEM768 key exchange preferred: a
//! recording of today's traffic stays unreadable to a future quantum
//! computer. Classical X25519 and P-256 remain for peers without ML-KEM.
//! Certificates and signatures are unchanged (ECDSA P-256).

use std::sync::Arc;

use rustls::crypto::{CryptoProvider, aws_lc_rs};

/// The provider for every rustls client and server config.
pub fn provider() -> Arc<CryptoProvider> {
    Arc::new(CryptoProvider {
        kx_groups: vec![
            aws_lc_rs::kx_group::X25519MLKEM768,
            aws_lc_rs::kx_group::X25519,
            aws_lc_rs::kx_group::SECP256R1,
            aws_lc_rs::kx_group::SECP384R1,
        ],
        ..aws_lc_rs::default_provider()
    })
}

/// Make [`provider`] the process default, for TLS built by libraries
/// (tonic's client channels). Idempotent.
pub fn install_default() {
    // Fails only if a default is already installed.
    let _ = CryptoProvider::install_default(Arc::unwrap_or_clone(provider()));
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustls::NamedGroup;
    use rustls_pki_types::{CertificateDer, PrivateKeyDer, ServerName};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    fn server_config(
        cert: CertificateDer<'static>,
        key: PrivateKeyDer<'static>,
    ) -> rustls::ServerConfig {
        rustls::ServerConfig::builder_with_provider(provider())
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![cert], key)
            .unwrap()
    }

    /// The group a client offering `client_groups` agrees with our server.
    async fn negotiate(client: Arc<CryptoProvider>) -> NamedGroup {
        let cert = rcgen::generate_simple_self_signed(vec!["ekafleet".into()]).unwrap();
        let der = CertificateDer::from(cert.cert.der().to_vec());
        let key = PrivateKeyDer::try_from(cert.key_pair.serialize_der()).unwrap();
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(server_config(der.clone(), key)));

        let mut roots = rustls::RootCertStore::empty();
        roots.add(der).unwrap();
        let connector = tokio_rustls::TlsConnector::from(Arc::new(
            rustls::ClientConfig::builder_with_provider(client)
                .with_safe_default_protocol_versions()
                .unwrap()
                .with_root_certificates(roots)
                .with_no_client_auth(),
        ));

        let (a, b) = tokio::io::duplex(64 * 1024);
        let server = tokio::spawn(async move {
            let mut tls = acceptor.accept(b).await.unwrap();
            let mut byte = [0];
            tls.read_exact(&mut byte).await.unwrap();
        });
        let mut tls = connector
            .connect(ServerName::try_from("ekafleet").unwrap(), a)
            .await
            .unwrap();
        tls.write_all(b"x").await.unwrap();
        server.await.unwrap();
        tls.get_ref()
            .1
            .negotiated_key_exchange_group()
            .unwrap()
            .name()
    }

    #[tokio::test]
    async fn links_agree_on_hybrid_post_quantum_key_exchange() {
        assert_eq!(negotiate(provider()).await, NamedGroup::X25519MLKEM768);
    }

    #[tokio::test]
    async fn classical_peers_still_connect() {
        let classical = Arc::new(CryptoProvider {
            kx_groups: vec![aws_lc_rs::kx_group::X25519],
            ..aws_lc_rs::default_provider()
        });
        assert_eq!(negotiate(classical).await, NamedGroup::X25519);
    }
}
