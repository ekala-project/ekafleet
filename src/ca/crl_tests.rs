use super::*;
use crate::ca::SvidSubject;
use crate::ca::root::RootCa;

async fn new_ca() -> RootCa {
    let ca = RootCa::new("test.internal");
    ca.initialize(None, None).await.unwrap();
    ca
}

/// A leaf for `subject` and its intermediate, as DER.
async fn issue(
    ca: &RootCa,
    subject: SvidSubject,
) -> (CertificateDer<'static>, CertificateDer<'static>) {
    let csr = match &subject {
        SvidSubject::Agent(name) => crate::ca::csr::generate_node_csr(None, name).unwrap(),
        SvidSubject::Service(name) => {
            crate::ca::csr::generate_service_csr("test.internal", name).unwrap()
        }
    };
    let (cert, chain, _) = ca.sign_csr(&csr.csr_der, &subject, None).await.unwrap();
    let leaf = crate::ca::pki::pem_certs(&mut cert.as_slice())
        .next()
        .unwrap()
        .unwrap();
    let intermediate = crate::ca::pki::pem_certs(&mut chain.as_slice())
        .next()
        .unwrap()
        .unwrap();
    (leaf, intermediate)
}

async fn roots(ca: &RootCa) -> Vec<CertificateDer<'static>> {
    vec![CertificateDer::from(
        ca.root_certificate_der().await.unwrap(),
    )]
}

async fn root_store(ca: &RootCa) -> Arc<RootCertStore> {
    let mut store = RootCertStore::empty();
    for root in roots(ca).await {
        store.add(root).unwrap();
    }
    Arc::new(store)
}

fn revoked(certs: &[&CertificateDer<'_>]) -> Vec<RevokedSerial> {
    certs
        .iter()
        .map(|c| RevokedSerial {
            serial: serial_hex(c).unwrap(),
            revoked_at: 1_700_000_000,
        })
        .collect()
}

fn lists(crls: &[SignedCrl]) -> Vec<(Vec<u8>, Vec<u8>)> {
    crls.iter()
        .map(|c| (c.crl_der.clone(), c.issuer_cert_der.clone()))
        .collect()
}

fn now() -> UnixTime {
    UnixTime::now()
}

#[tokio::test]
async fn crls_list_revoked_serials_and_verify() {
    let ca = new_ca().await;
    let (bad, _) = issue(&ca, SvidSubject::Agent("bad".into())).await;
    let (good, _) = issue(&ca, SvidSubject::Agent("good".into())).await;

    let crls = ca.sign_crls(&revoked(&[&bad]), CRL_VALIDITY).await.unwrap();
    assert_eq!(crls.len(), 1, "one intermediate, one CRL");
    let crl = &crls[0];
    assert!(crl.next_update > crl.this_update);
    assert!(crl.next_update - crl.this_update <= CRL_VALIDITY.as_secs() + 600);

    let checked = check_crl(&crl.crl_der, &crl.issuer_cert_der, &roots(&ca).await).unwrap();
    assert_eq!(checked.len(), 1);
    assert_eq!(checked.crl_number, crl.crl_number);

    let set = CrlSet::new();
    assert!(set.replace(&lists(&crls), &roots(&ca).await));
    assert!(!set.replace(&lists(&crls), &roots(&ca).await), "unchanged");
    assert!(set.revokes(&bad));
    assert!(!set.revokes(&good));
}

#[tokio::test]
async fn serials_round_trip_whatever_their_high_bit() {
    // Serials are random: with the high bit set their DER encoding gains a
    // leading zero, which must survive into the CRL unchanged.
    let ca = new_ca().await;
    let mut certs = Vec::new();
    for i in 0..16 {
        certs.push(issue(&ca, SvidSubject::Service(format!("svc-{i}"))).await.0);
    }
    let refs: Vec<&CertificateDer<'_>> = certs.iter().collect();
    let crls = ca.sign_crls(&revoked(&refs), CRL_VALIDITY).await.unwrap();
    let set = CrlSet::new();
    set.replace(&lists(&crls), &roots(&ca).await);
    let store = root_store(&ca).await;
    let intermediate = CertificateDer::from(crls[0].issuer_cert_der.clone());
    for cert in &certs {
        assert!(set.revokes(cert));
        let result = verify_chain(
            cert,
            std::slice::from_ref(&intermediate),
            &store,
            Some(&set.snapshot()),
            now(),
            Usage::Client,
            &crate::tls::provider(),
        );
        assert!(
            matches!(
                result,
                Err(rustls::Error::InvalidCertificate(
                    rustls::CertificateError::Revoked
                ))
            ),
            "{result:?}"
        );
    }
}

#[tokio::test]
async fn crls_from_another_ca_or_issuer_are_refused() {
    let ours = new_ca().await;
    let theirs = new_ca().await;
    let (cert, _) = issue(&theirs, SvidSubject::Agent("n".into())).await;
    let foreign = theirs
        .sign_crls(&revoked(&[&cert]), CRL_VALIDITY)
        .await
        .unwrap();
    let err = check_crl(
        &foreign[0].crl_der,
        &foreign[0].issuer_cert_der,
        &roots(&ours).await,
    )
    .unwrap_err();
    assert!(matches!(err, CrlError::Untrusted(_)), "{err}");

    // Our issuer certificate with their CRL.
    let own = ours.sign_crls(&[], CRL_VALIDITY).await.unwrap();
    let err = check_crl(
        &foreign[0].crl_der,
        &own[0].issuer_cert_der,
        &roots(&ours).await,
    )
    .unwrap_err();
    assert!(matches!(err, CrlError::Signature(_)), "{err}");

    // A set given only untrusted CRLs stays empty.
    let set = CrlSet::new();
    assert!(!set.replace(&lists(&foreign), &roots(&ours).await));
    assert!(set.snapshot().is_empty());
    assert!(check_crl(b"junk", &own[0].issuer_cert_der, &roots(&ours).await).is_err());
}

#[tokio::test]
async fn client_verifier_refuses_revoked_and_reloads() {
    let ca = new_ca().await;
    let (bad, intermediate) = issue(&ca, SvidSubject::Agent("bad".into())).await;
    let (good, _) = issue(&ca, SvidSubject::Agent("good".into())).await;
    let set = CrlSet::new();
    let verifier = CrlClientVerifier::new(root_store(&ca).await, set.clone(), false).unwrap();
    assert!(!verifier.client_auth_mandatory());
    let verify = |cert: &CertificateDer<'_>| {
        verifier.verify_client_cert(cert, std::slice::from_ref(&intermediate), now())
    };
    // No CRL yet: both pass.
    assert!(verify(&bad).is_ok());
    assert!(verify(&good).is_ok());

    let crls = ca.sign_crls(&revoked(&[&bad]), CRL_VALIDITY).await.unwrap();
    set.replace(&lists(&crls), &roots(&ca).await);
    let err = verify(&bad).unwrap_err();
    assert!(
        matches!(
            err,
            rustls::Error::InvalidCertificate(rustls::CertificateError::Revoked)
        ),
        "{err:?}"
    );
    assert!(verify(&good).is_ok());

    // A later CRL without it lets it in again (CRLs replace, not merge).
    let crls = ca.sign_crls(&[], CRL_VALIDITY).await.unwrap();
    set.replace(&lists(&crls), &roots(&ca).await);
    assert!(verify(&bad).is_ok());

    let mandatory = CrlClientVerifier::new(root_store(&ca).await, set, true).unwrap();
    assert!(mandatory.client_auth_mandatory());
}

#[tokio::test]
async fn server_verifier_enforces_crls_and_the_identity_check() {
    let ca = new_ca().await;
    let (bad, intermediate) = issue(&ca, SvidSubject::Agent("bad".into())).await;
    let (good, _) = issue(&ca, SvidSubject::Agent("good".into())).await;
    let set = CrlSet::new();
    let crls = ca.sign_crls(&revoked(&[&bad]), CRL_VALIDITY).await.unwrap();
    set.replace(&lists(&crls), &roots(&ca).await);
    let name = ServerName::try_from("10.0.0.1").unwrap();
    let store = root_store(&ca).await;
    let verifier = |id: &str| {
        CrlServerVerifier::new(
            store.clone(),
            Some(set.clone()),
            ServerCheck::SpiffeId(id.into()),
        )
    };
    let check = |verifier: &CrlServerVerifier, cert: &CertificateDer<'_>| {
        verifier.verify_server_cert(cert, std::slice::from_ref(&intermediate), &name, &[], now())
    };
    let err = check(&verifier("spiffe://test.internal/agent/bad"), &bad).unwrap_err();
    assert!(
        matches!(
            err,
            rustls::Error::InvalidCertificate(rustls::CertificateError::Revoked)
        ),
        "{err:?}"
    );
    assert!(check(&verifier("spiffe://test.internal/agent/good"), &good).is_ok());
    let err = check(&verifier("spiffe://test.internal/agent/other"), &good).unwrap_err();
    assert!(
        matches!(
            err,
            rustls::Error::InvalidCertificate(rustls::CertificateError::NotValidForName)
        ),
        "{err:?}"
    );

    // Without CRLs (e.g. a peer cluster's CA) the revoked one passes.
    let unchecked = CrlServerVerifier::new(
        store.clone(),
        None,
        ServerCheck::SpiffeId("spiffe://test.internal/agent/bad".into()),
    );
    assert!(check(&unchecked, &bad).is_ok());
}

#[tokio::test]
async fn server_names_are_checked_like_rustls() {
    let ca = new_ca().await;
    let (pem, _, _) = ca.issue_server_svid("s1").await.unwrap();
    let leaf = crate::ca::pki::pem_certs(&mut pem.as_slice())
        .next()
        .unwrap()
        .unwrap();
    let chain: Vec<CertificateDer<'static>> = crate::ca::pki::pem_certs(&mut pem.as_slice())
        .skip(1)
        .collect::<Result<_, _>>()
        .unwrap();
    let store = root_store(&ca).await;
    let by_name = CrlServerVerifier::new(store.clone(), Some(CrlSet::new()), ServerCheck::Name);
    let ekafleet = ServerName::try_from("ekafleet").unwrap();
    let ip = ServerName::try_from("10.0.0.1").unwrap();
    assert!(
        by_name
            .verify_server_cert(&leaf, &chain, &ekafleet, &[], now())
            .is_ok()
    );
    assert!(
        by_name
            .verify_server_cert(&leaf, &chain, &ip, &[], now())
            .is_err()
    );
    let fixed = CrlServerVerifier::new(
        store.clone(),
        Some(CrlSet::new()),
        ServerCheck::FixedName(ekafleet.to_owned()),
    );
    assert!(
        fixed
            .verify_server_cert(&leaf, &chain, &ip, &[], now())
            .is_ok()
    );

    // A certificate from another CA is refused whatever the check.
    let other = new_ca().await;
    let (pem, _, _) = other.issue_server_svid("s1").await.unwrap();
    let foreign = crate::ca::pki::pem_certs(&mut pem.as_slice())
        .next()
        .unwrap()
        .unwrap();
    let foreign_chain: Vec<CertificateDer<'static>> =
        crate::ca::pki::pem_certs(&mut pem.as_slice())
            .skip(1)
            .collect::<Result<_, _>>()
            .unwrap();
    assert!(
        fixed
            .verify_server_cert(&foreign, &foreign_chain, &ip, &[], now())
            .is_err()
    );
}

#[tokio::test]
async fn previous_intermediate_keeps_revoking_after_rotation() {
    let ca = new_ca().await;
    let (old_leaf, old_intermediate) = issue(&ca, SvidSubject::Agent("n1".into())).await;
    ca.rotate_intermediate().await.unwrap();
    let (new_leaf, new_intermediate) = issue(&ca, SvidSubject::Agent("n2".into())).await;
    assert_ne!(old_intermediate, new_intermediate);

    let crls = ca
        .sign_crls(&revoked(&[&old_leaf, &new_leaf]), CRL_VALIDITY)
        .await
        .unwrap();
    assert_eq!(crls.len(), 2, "current and previous intermediate");
    let set = CrlSet::new();
    set.replace(&lists(&crls), &roots(&ca).await);
    let store = root_store(&ca).await;
    for (leaf, intermediate) in [
        (&old_leaf, &old_intermediate),
        (&new_leaf, &new_intermediate),
    ] {
        let result = verify_chain(
            leaf,
            std::slice::from_ref(intermediate),
            &store,
            Some(&set.snapshot()),
            now(),
            Usage::Client,
            &crate::tls::provider(),
        );
        assert!(
            matches!(
                result,
                Err(rustls::Error::InvalidCertificate(
                    rustls::CertificateError::Revoked
                ))
            ),
            "{result:?}"
        );
    }

    // A second rotation drops the first intermediate: only two sign.
    ca.rotate_intermediate().await.unwrap();
    let crls = ca.sign_crls(&[], CRL_VALIDITY).await.unwrap();
    assert_eq!(crls.len(), 2);
    assert!(
        crls.iter()
            .all(|c| c.issuer_cert_der != old_intermediate.as_ref())
    );
}

#[tokio::test]
async fn certificates_of_issuers_without_a_crl_are_accepted() {
    // A server whose intermediate has not published a CRL yet (new server)
    // must not lock its nodes out.
    let ca = new_ca().await;
    let (leaf, intermediate) = issue(&ca, SvidSubject::Agent("n1".into())).await;
    let other = RootCa::new("test.internal");
    // Same root, another intermediate (like a second HA server).
    other
        .initialize(
            Some(&ca.root_key_pem().await.unwrap()),
            Some(&ca.root_certificate_pem().await.unwrap()),
        )
        .await
        .unwrap();
    let (other_leaf, _) = issue(&other, SvidSubject::Agent("n2".into())).await;
    let crls = other
        .sign_crls(&revoked(&[&leaf, &other_leaf]), CRL_VALIDITY)
        .await
        .unwrap();
    let set = CrlSet::new();
    set.replace(&lists(&crls), &roots(&ca).await);
    // The other server's CRL lists our serial, but webpki only consults the
    // CRL of the certificate's own issuer.
    assert!(!set.revokes(&leaf));
    assert!(set.revokes(&other_leaf));
    let result = verify_chain(
        &leaf,
        std::slice::from_ref(&intermediate),
        &*root_store(&ca).await,
        Some(&set.snapshot()),
        now(),
        Usage::Client,
        &crate::tls::provider(),
    );
    assert!(result.is_ok(), "{result:?}");
}

#[test]
fn hex_round_trips() {
    assert_eq!(
        unhex(&hex(&[0, 1, 0xab, 0xff])),
        Some(vec![0, 1, 0xab, 0xff])
    );
    assert_eq!(unhex("abc"), None);
    assert_eq!(unhex(""), None);
    assert_eq!(unhex("zz"), None);
}
