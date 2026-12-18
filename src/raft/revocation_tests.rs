use super::*;
use crate::raft::state::unix_now;

const DAY: u64 = 24 * 3600;

fn record(serial: &str, spiffe_path: &str, node: Option<&str>, expires_at: u64) -> SvidRecord {
    SvidRecord {
        serial: serial.into(),
        spiffe_path: spiffe_path.into(),
        node: node.map(Into::into),
        expires_at,
    }
}

fn node_svid(serial: &str, node: &str) -> SvidRecord {
    record(
        serial,
        &format!("agent/{node}"),
        Some(node),
        unix_now() + DAY,
    )
}

fn workload_svid(serial: &str, service: &str, node: &str) -> SvidRecord {
    record(
        serial,
        &format!("service/{service}"),
        Some(node),
        unix_now() + 3600,
    )
}

async fn put_join_token(sm: &FleetStateMachine, hash: &str, node: &str) {
    sm.apply_next(Command::JoinTokenPut {
        hash: hash.into(),
        node_name: node.into(),
        expires_at: unix_now() + 3600,
        host_key: None,
    })
    .await
    .unwrap();
}

fn apply_config(machines: &[&str], applied_by: &str) -> Command {
    let machines: serde_json::Map<String, serde_json::Value> = machines
        .iter()
        .map(|m| (m.to_string(), serde_json::json!({"pool": "default"})))
        .collect();
    Command::ApplyConfig {
        flake_ref: "path:/fleet".into(),
        config_json: serde_json::json!({"name": "f", "domain": "d", "machines": machines})
            .to_string(),
        applied_at: 1,
        applied_by: applied_by.into(),
        rollback_of: None,
        closures: BTreeMap::new(),
        images: BTreeMap::new(),
        watch: None,
    }
}

#[tokio::test]
async fn revoking_a_node_revokes_its_svids_and_its_workloads() {
    let sm = FleetStateMachine::new();
    for r in [
        node_svid("aa01", "n1"),
        node_svid("aa02", "n1"),
        workload_svid("bb01", "web", "n1"),
        node_svid("cc01", "n2"),
        workload_svid("dd01", "web", "n2"),
    ] {
        assert!(sm.record_svid(r, None).await.unwrap());
    }
    put_join_token(&sm, "t-n1", "n1").await;
    put_join_token(&sm, "t-n2", "n2").await;
    assert!(sm.revocations().serials.is_empty());

    assert_eq!(sm.revoke_node("n1", "stolen", "admin").await.unwrap(), 3);

    let view = sm.revocations();
    assert_eq!(
        view.serials.keys().map(String::as_str).collect::<Vec<_>>(),
        ["aa01", "aa02", "bb01"]
    );
    assert!(view.node_revoked("n1"));
    assert!(!view.node_revoked("n2"));
    let why = sm.revoked_node("n1").await.unwrap();
    assert_eq!(
        (why.reason.as_str(), why.revoked_by.as_str()),
        ("stolen", "admin")
    );
    // n2 and its workload are untouched; n1 has nothing left unrevoked.
    assert_eq!(sm.issued_svids_of("n2").await.len(), 2);
    assert!(sm.issued_svids_of("n1").await.is_empty());
    // Join tokens created before the revocation can't lift it.
    assert!(sm.join_token("t-n1").await.is_none());
    assert!(sm.join_token("t-n2").await.is_some());
    // CRL entries carry the revocation time.
    let serials = view.revoked_serials();
    assert_eq!(serials.len(), 3);
    assert!(serials.iter().all(|s| s.revoked_at >= unix_now() - 5));
}

#[tokio::test]
async fn a_revoked_node_gets_only_born_revoked_svids_until_it_rejoins() {
    let sm = FleetStateMachine::new();
    sm.revoke_node("n1", "decommissioned", "admin")
        .await
        .unwrap();

    // Renewals and workload SVIDs issued meanwhile are born revoked.
    assert!(!sm.record_svid(node_svid("01", "n1"), None).await.unwrap());
    assert!(
        !sm.record_svid(workload_svid("02", "web", "n1"), None)
            .await
            .unwrap()
    );
    // So is a node SVID claiming a join token that doesn't exist, or one
    // for another node.
    put_join_token(&sm, "t-n2", "n2").await;
    assert!(
        !sm.record_svid(node_svid("03", "n1"), Some("missing".into()))
            .await
            .unwrap()
    );
    assert!(
        !sm.record_svid(node_svid("04", "n1"), Some("t-n2".into()))
            .await
            .unwrap()
    );
    // A workload SVID can't lift the revocation, even with a token.
    put_join_token(&sm, "t-n1", "n1").await;
    assert!(
        !sm.record_svid(workload_svid("05", "web", "n1"), Some("t-n1".into()))
            .await
            .unwrap()
    );
    // Nor a node SVID naming a token that was never used to join.
    assert!(
        !sm.record_svid(node_svid("08", "n1"), Some("t-n1".into()))
            .await
            .unwrap()
    );
    assert!(sm.revocations().node_revoked("n1"));
    assert_eq!(sm.revocations().serials.len(), 6);

    // Re-joining with a token created after the revocation lifts it.
    sm.apply_next(Command::JoinTokenConsume {
        hash: "t-n1".into(),
    })
    .await
    .unwrap();
    assert!(
        sm.record_svid(node_svid("06", "n1"), Some("t-n1".into()))
            .await
            .unwrap()
    );
    assert!(!sm.revocations().node_revoked("n1"));
    assert!(sm.record_svid(node_svid("07", "n1"), None).await.unwrap());
    // Earlier serials stay revoked.
    assert_eq!(sm.revocations().serials.len(), 6);
    assert!(sm.revocations().serials.contains_key("01"));
}

#[tokio::test]
async fn expired_records_are_pruned() {
    let sm = FleetStateMachine::new();
    let now = unix_now();
    {
        let mut state = sm.write().await;
        let apply = |state: &mut StateMachineInner, index, command, at| {
            FleetStateMachine::apply_locked(state, index, command, at)
        };
        apply(
            &mut state,
            1,
            Command::RecordSvid {
                record: record("01", "agent/n1", Some("n1"), now + 100),
                rejoin: None,
            },
            now,
        );
        apply(
            &mut state,
            2,
            Command::RecordSvid {
                record: record("02", "agent/n1", Some("n1"), now + 10 * DAY),
                rejoin: None,
            },
            now,
        );
        apply(
            &mut state,
            3,
            Command::RecordSvid {
                record: record("03", "agent/n2", Some("n2"), now + 100),
                rejoin: None,
            },
            now,
        );
        apply(
            &mut state,
            4,
            Command::RevokeNode {
                node: "n2".into(),
                reason: "r".into(),
                revoked_by: "admin".into(),
            },
            now,
        );
        // An already expired certificate isn't recorded at all.
        apply(
            &mut state,
            5,
            Command::RecordSvid {
                record: record("04", "agent/n3", Some("n3"), now - EXPIRED_GRACE_SECS),
                rejoin: None,
            },
            now,
        );
        assert_eq!(state.issued_svids.len(), 2);
        assert_eq!(state.revoked_svids.len(), 1);

        // Within the grace period, records stay.
        apply(&mut state, 6, Command::ExpireTokens, now + 100 + 1);
        assert_eq!(state.issued_svids.len(), 2);
        assert_eq!(state.revoked_svids.len(), 1);

        apply(
            &mut state,
            7,
            Command::ExpireTokens,
            now + 100 + EXPIRED_GRACE_SECS,
        );
        assert_eq!(state.issued_svids.keys().collect::<Vec<_>>(), ["02"]);
        assert!(state.revoked_svids.is_empty());
        // The node stays revoked until it re-joins.
        assert!(state.revoked_nodes.contains_key("n2"));
    }
    assert!(sm.revocations().serials.is_empty());
    assert!(sm.revocations().node_revoked("n2"));
}

fn signed_crl(issuer: &[u8], number: u64, issuer_not_after: u64) -> SignedCrl {
    SignedCrl {
        issuer_cert_der: issuer.to_vec(),
        issuer_not_after,
        crl_der: format!("crl-{number}").into_bytes(),
        crl_number: number,
        this_update: number,
        next_update: number + 7200,
    }
}

#[tokio::test]
async fn each_intermediate_keeps_its_newest_crl() {
    let sm = FleetStateMachine::new();
    let later = unix_now() + 90 * DAY;
    let mut watch = sm.watch_revocations();
    watch.mark_unchanged();

    sm.publish_crls("1", vec![signed_crl(b"int-a", 5, later)])
        .await
        .unwrap();
    assert!(watch.has_changed().unwrap());
    watch.mark_unchanged();
    // Another server's intermediate, an older and an expired one.
    sm.publish_crls(
        "2",
        vec![
            signed_crl(b"int-b", 1, later),
            signed_crl(b"int-a", 4, later),
            signed_crl(b"int-c", 9, unix_now() - 1),
        ],
    )
    .await
    .unwrap();
    let view = sm.revocations();
    assert_eq!(view.crls.len(), 2);
    assert_eq!(view.crls[&issuer_key(b"int-a")].crl_number, 5);
    assert_eq!(view.crls[&issuer_key(b"int-b")].crl_number, 1);
    assert_eq!(view.crl_lists().len(), 2);
    watch.mark_unchanged();

    // An unrelated write doesn't notify; a republished list does.
    sm.apply_next(Command::KvPut {
        key: "k".into(),
        value: b"v".to_vec(),
    })
    .await
    .unwrap();
    assert!(!watch.has_changed().unwrap());
    sm.publish_crls("1", vec![signed_crl(b"int-a", 6, later)])
        .await
        .unwrap();
    assert!(watch.has_changed().unwrap());
    assert_eq!(
        sm.revocations().crls[&issuer_key(b"int-a")].crl_der,
        b"crl-6"
    );

    // Lists of an expired intermediate are dropped.
    let mut state = sm.write().await;
    FleetStateMachine::apply_locked(&mut state, 100, Command::ExpireTokens, later);
    assert!(state.crls.is_empty());
}

#[tokio::test]
async fn machines_removed_from_the_configuration_are_revoked() {
    let sm = FleetStateMachine::new();
    sm.apply_config(apply_config(&["n1", "n2", "n3", "pool-1"], "alice"))
        .await
        .unwrap();
    for node in ["n1", "n2", "n3", "pool-1"] {
        sm.record_svid(node_svid(&format!("{node}-svid"), node), None)
            .await
            .unwrap();
    }
    // pool-1 is a cloud node.
    sm.apply_next(Command::TrackCloudInstance {
        instance_id: "i-1".into(),
        provider: "aws".into(),
        pool: "workers".into(),
        private_ip: None,
        created_at: 1,
    })
    .await
    .unwrap();
    sm.apply_next(Command::UpdateCloudInstance {
        instance_id: "i-1".into(),
        fleet_node_id: "pool-1".into(),
    })
    .await
    .unwrap();

    sm.apply_config(apply_config(&["n1", "n3"], "bob"))
        .await
        .unwrap();
    let view = sm.revocations();
    assert_eq!(view.nodes.iter().collect::<Vec<_>>(), ["n2"]);
    assert!(view.serials.contains_key("n2-svid"));
    let why = sm.revoked_node("n2").await.unwrap();
    assert_eq!(why.revoked_by, "bob");
    assert!(why.reason.contains("revision 2"), "{}", why.reason);

    // A configuration without machines (or an unreadable one) revokes
    // nothing.
    sm.apply_config(apply_config(&[], "carol")).await.unwrap();
    let mut unreadable = apply_config(&["n1"], "carol");
    if let Command::ApplyConfig { config_json, .. } = &mut unreadable {
        *config_json = "not json".into();
    }
    sm.apply_config(unreadable).await.unwrap();
    sm.apply_config(apply_config(&["n9"], "carol"))
        .await
        .unwrap();
    assert_eq!(sm.revocations().nodes.len(), 1);
    // A rollback that drops a machine revokes it like any other apply.
    sm.apply_config(apply_config(&["n1", "n3"], "dave"))
        .await
        .unwrap();
    sm.apply_config(apply_config(&["n1"], "dave"))
        .await
        .unwrap();
    assert!(sm.revocations().node_revoked("n3"));
    assert!(!sm.revocations().node_revoked("n1"));
}

#[tokio::test]
async fn a_destroyed_cloud_instance_revokes_its_node() {
    let sm = FleetStateMachine::new();
    for (id, node) in [("i-1", Some("w1")), ("i-2", None)] {
        sm.apply_next(Command::TrackCloudInstance {
            instance_id: id.into(),
            provider: "gcp".into(),
            pool: "workers".into(),
            private_ip: None,
            created_at: 1,
        })
        .await
        .unwrap();
        if let Some(node) = node {
            sm.apply_next(Command::UpdateCloudInstance {
                instance_id: id.into(),
                fleet_node_id: node.into(),
            })
            .await
            .unwrap();
            sm.record_svid(node_svid("w1-svid", node), None)
                .await
                .unwrap();
        }
    }
    for id in ["i-1", "i-2"] {
        sm.apply_next(Command::UntrackCloudInstance {
            instance_id: id.into(),
        })
        .await
        .unwrap();
    }
    let view = sm.revocations();
    assert_eq!(view.nodes.iter().collect::<Vec<_>>(), ["w1"]);
    assert!(view.serials.contains_key("w1-svid"));
    let why = sm.revoked_node("w1").await.unwrap();
    assert_eq!(why.revoked_by, "system:cloud-actuator");
}

#[tokio::test]
async fn revocations_survive_snapshot_and_restore() {
    let sm = FleetStateMachine::new();
    sm.record_svid(node_svid("01", "n1"), None).await.unwrap();
    sm.revoke_node("n1", "r", "admin").await.unwrap();
    sm.publish_crls("1", vec![signed_crl(b"int", 1, unix_now() + DAY)])
        .await
        .unwrap();
    let data = sm.snapshot().await;

    let restored = FleetStateMachine::new();
    restored.restore(&data).await.unwrap();
    assert_eq!(*restored.revocations(), *sm.revocations());
    assert!(restored.revocations().node_revoked("n1"));

    // A snapshot from before revocation records existed still loads.
    let mut legacy: serde_json::Value = serde_json::from_slice(&data).unwrap();
    for field in ["issued_svids", "revoked_svids", "revoked_nodes", "crls"] {
        legacy.as_object_mut().unwrap().remove(field);
    }
    let old = FleetStateMachine::new();
    old.restore(&serde_json::to_vec(&legacy).unwrap())
        .await
        .unwrap();
    assert_eq!(*old.revocations(), Revocations::default());
}

#[tokio::test]
async fn records_are_read_from_issued_certificates() {
    let ca = crate::ca::root::RootCa::new("test.internal");
    ca.initialize(None, None).await.unwrap();
    let csr = crate::ca::csr::generate_node_csr(None, "n1").unwrap();
    let subject = crate::ca::SvidSubject::Agent("n1".into());
    let (cert_pem, _chain, expires_at) = ca.sign_csr(&csr.csr_der, &subject, None).await.unwrap();

    let r = SvidRecord::of_cert(&cert_pem, subject.spiffe_path(), Some("n1".into())).unwrap();
    assert_eq!(r.expires_at, expires_at);
    let der = crate::ca::pki::pem_certs(&mut cert_pem.as_slice())
        .next()
        .unwrap()
        .unwrap();
    assert_eq!(Some(r.serial.clone()), serial_hex(&der));
    assert_eq!(
        SvidRecord::of_cert(&der, "agent/n1".into(), None),
        Some(SvidRecord {
            node: None,
            ..r.clone()
        })
    );
    assert!(SvidRecord::of_cert(b"garbage", "agent/n1".into(), None).is_none());

    // The view recognizes it once revoked.
    let sm = FleetStateMachine::new();
    sm.record_svid(r, None).await.unwrap();
    assert!(!sm.revocations().revokes_cert(&der));
    sm.revoke_node("n1", "r", "admin").await.unwrap();
    assert!(sm.revocations().revokes_cert(&der));
}
