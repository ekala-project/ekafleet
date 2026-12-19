//! Fleet DNS records, published to agents.
//!
//! The server is the authority for `<domain>`: from the desired state it
//! assigned each node, the mesh addresses nodes advertised, and replica
//! health, it builds every node's complete record set and pushes it as a
//! `DnsUpdate` snapshot, which replaces the agent's cache. Agents answer
//! queries locally, so name resolution survives a server outage with the
//! last records it saw.
//!
//! Names are relative to the fleet domain:
//!
//! - `<node>.node`: the node's mesh address.
//! - `<svc>.service` (fleet-wide): the mesh addresses of the nodes running a
//!   serving replica of a default-namespace (host-networked) service, plus
//!   SRV records `<port> <node>.node` for its declared ports.
//! - `<svc>.service` in namespace `ns`: the overlay addresses of serving
//!   replicas, plus SRV records `<port> <svc>.service`, sent only to nodes
//!   that run something in `ns`.
//! - `<name>.external`: the addresses of an `externalServices` entry that
//!   pass its health check (see `server::external`), plus SRV records
//!   `<port> <name>.external`.
//! - `<svc>.<peer>.federation`: the underlay addresses a federation peer
//!   exports for its service (see `server::federation`), plus SRV records
//!   `<port> <svc>.<peer>.federation`.
//!
//! A replica is serving when its node reports it running and not unhealthy.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::time::{Duration, Instant};

use tokio::sync::Mutex;
use tokio_util::sync::CancellationToken;

use super::external::ExternalHealth;
use super::federation::{ExportedService, FederationView};
use super::state::FleetState;
use crate::proto::server_message::Payload as ServerPayload;
use crate::proto::{
    DnsRecord, DnsRecordType, DnsUpdate, HealthStatus, ServerMessage, ServiceSpec, ServiceState,
};
use crate::raft::state::FleetStateMachine;

/// TTL of every answer: short, so clients notice failover quickly.
pub const RECORD_TTL: u32 = 10;

/// How often records are recomputed.
const PUBLISH_INTERVAL: Duration = Duration::from_secs(5);

/// Unchanged snapshots are re-sent this often, for agents that restarted.
const RESEND_INTERVAL: Duration = Duration::from_secs(30);

/// Inputs to [`build_records`], gathered from the fleet state.
#[derive(Debug, Default)]
pub struct DnsInputs {
    /// The services assigned to each node.
    pub assignments: BTreeMap<String, Vec<ServiceSpec>>,
    /// Advertised mesh addresses, by node.
    pub mesh_ips: BTreeMap<String, Ipv4Addr>,
    /// (node, service) pairs whose replica is serving.
    pub serving: HashSet<(String, String)>,
    /// Serving addresses of each external service.
    pub external: BTreeMap<String, Vec<SocketAddr>>,
    /// Services federation peers export, by (peer, service).
    pub federated: BTreeMap<(String, String), ExportedService>,
}

impl DnsInputs {
    pub async fn gather(state: &FleetState) -> Self {
        let mut nodes: BTreeSet<String> = state.assigned_nodes().await.into_iter().collect();
        nodes.extend(state.connected_nodes().await);
        let mut inputs = Self::default();
        for node in nodes {
            if let Some(ip) = state.mesh_ip_for_node(&node).await {
                inputs.mesh_ips.insert(node.clone(), ip);
            }
            if let Some(desired) = state.assigned_desired_state(&node).await {
                inputs.assignments.insert(node, desired.services);
            }
        }
        let (_, services, _) = state.fleet_status().await;
        // The idle side of a blue-green cutover runs but takes no traffic.
        let hidden = state.hidden_replicas().await;
        for service in services {
            for instance in service.instances {
                let running = instance.state == ServiceState::ServiceRunning as i32;
                let unhealthy = instance.health == HealthStatus::Unhealthy as i32;
                let replica = (instance.node_id, service.name.clone());
                if running && !unhealthy && !hidden.contains(&replica) {
                    inputs.serving.insert(replica);
                }
            }
        }
        inputs
    }
}

/// Split addresses into sorted, deduplicated IPv4 (A) and IPv6 (AAAA)
/// record values.
fn by_family(ips: impl IntoIterator<Item = IpAddr>) -> (Vec<String>, Vec<String>) {
    let (v4, v6): (BTreeSet<IpAddr>, BTreeSet<IpAddr>) = ips
        .into_iter()
        .map(|ip| ip.to_canonical())
        .partition(IpAddr::is_ipv4);
    (
        v4.iter().map(IpAddr::to_string).collect(),
        v6.iter().map(IpAddr::to_string).collect(),
    )
}

/// Every node's record set, sorted so equal inputs give equal snapshots.
pub fn build_records(inputs: &DnsInputs) -> BTreeMap<String, Vec<DnsRecord>> {
    let record = |name: String, kind: DnsRecordType, values: Vec<String>, ns: &str| DnsRecord {
        name,
        record_type: kind as i32,
        values,
        ttl: RECORD_TTL,
        namespace: ns.to_string(),
    };

    let mut fleet = Vec::new();
    for (node, ip) in &inputs.mesh_ips {
        fleet.push(record(
            format!("{node}.node"),
            DnsRecordType::A,
            vec![ip.to_string()],
            "",
        ));
    }

    // (addresses, SRV values) of a service.
    type Addresses = (BTreeSet<String>, BTreeSet<String>);
    // Fleet-wide (host-networked) services by name.
    let mut hosted: BTreeMap<&str, Addresses> = BTreeMap::new();
    // Namespaced services by (namespace, name).
    let mut namespaced: BTreeMap<(&str, &str), Addresses> = BTreeMap::new();
    // Namespaces each node takes part in.
    let mut node_namespaces: HashMap<&str, BTreeSet<&str>> = HashMap::new();

    for (node, specs) in &inputs.assignments {
        for spec in specs {
            let serving = inputs.serving.contains(&(node.clone(), spec.name.clone()));
            if crate::agent::netns::is_default_namespace(&spec.namespace) {
                let entry = hosted.entry(spec.name.as_str()).or_default();
                if serving && let Some(ip) = inputs.mesh_ips.get(node) {
                    entry.0.insert(ip.to_string());
                    for port in spec.ports.iter().filter(|p| p.port != 0) {
                        entry.1.insert(format!("{} {node}.node", port.port));
                    }
                }
            } else {
                node_namespaces
                    .entry(node.as_str())
                    .or_default()
                    .insert(spec.namespace.as_str());
                let entry = namespaced
                    .entry((spec.namespace.as_str(), spec.name.as_str()))
                    .or_default();
                if serving && !spec.namespace_ip.is_empty() {
                    entry.0.insert(spec.namespace_ip.clone());
                    for port in spec.ports.iter().filter(|p| p.port != 0) {
                        entry
                            .1
                            .insert(format!("{} {}.service", port.port, spec.name));
                    }
                }
            }
        }
    }
    for (name, endpoints) in &inputs.external {
        if endpoints.is_empty() {
            continue;
        }
        let name = format!("{name}.external");
        let srv: BTreeSet<String> = endpoints
            .iter()
            .map(|a| format!("{} {name}", a.port()))
            .collect();
        let (v4, v6) = by_family(endpoints.iter().map(SocketAddr::ip));
        if !v4.is_empty() {
            fleet.push(record(name.clone(), DnsRecordType::A, v4, ""));
        }
        if !v6.is_empty() {
            fleet.push(record(name.clone(), DnsRecordType::Aaaa, v6, ""));
        }
        fleet.push(record(
            name,
            DnsRecordType::Srv,
            srv.into_iter().collect(),
            "",
        ));
    }
    for ((peer, service), exported) in &inputs.federated {
        if exported.addresses.is_empty() && exported.addresses6.is_empty() {
            continue;
        }
        let name = format!("{service}.{peer}.federation");
        let (v4, v6) = by_family(
            exported
                .addresses
                .iter()
                .map(|ip| IpAddr::V4(*ip))
                .chain(exported.addresses6.iter().map(|ip| IpAddr::V6(*ip))),
        );
        if !v4.is_empty() {
            fleet.push(record(name.clone(), DnsRecordType::A, v4, ""));
        }
        if !v6.is_empty() {
            fleet.push(record(name.clone(), DnsRecordType::Aaaa, v6, ""));
        }
        let srv: BTreeSet<String> = exported
            .ports
            .iter()
            .map(|p| format!("{} {name}", p.port))
            .collect();
        if !srv.is_empty() {
            fleet.push(record(
                name,
                DnsRecordType::Srv,
                srv.into_iter().collect(),
                "",
            ));
        }
    }
    for (name, (ips, srv)) in hosted {
        if !ips.is_empty() {
            let name = format!("{name}.service");
            fleet.push(record(
                name.clone(),
                DnsRecordType::A,
                ips.into_iter().collect(),
                "",
            ));
            if !srv.is_empty() {
                fleet.push(record(
                    name,
                    DnsRecordType::Srv,
                    srv.into_iter().collect(),
                    "",
                ));
            }
        }
    }

    let mut nodes: BTreeSet<&str> = inputs.mesh_ips.keys().map(String::as_str).collect();
    nodes.extend(inputs.assignments.keys().map(String::as_str));
    nodes
        .into_iter()
        .map(|node| {
            let mut records = fleet.clone();
            let member_of = node_namespaces.get(node);
            for ((ns, name), (ips, srv)) in &namespaced {
                if !ips.is_empty() && member_of.is_some_and(|m| m.contains(ns)) {
                    records.push(record(
                        format!("{name}.service"),
                        DnsRecordType::A,
                        ips.iter().cloned().collect(),
                        ns,
                    ));
                    if !srv.is_empty() {
                        records.push(record(
                            format!("{name}.service"),
                            DnsRecordType::Srv,
                            srv.iter().cloned().collect(),
                            ns,
                        ));
                    }
                }
            }
            (node.to_string(), records)
        })
        .collect()
}

/// Pushes record snapshots to connected agents when they change.
pub struct DnsPublisher {
    state: FleetState,
    external: Option<(FleetStateMachine, ExternalHealth)>,
    federation: Option<FederationView>,
    sent: Mutex<HashMap<String, (Vec<DnsRecord>, Instant)>>,
}

impl DnsPublisher {
    pub fn new(state: FleetState) -> Self {
        Self {
            state,
            external: None,
            federation: None,
            sent: Mutex::default(),
        }
    }

    /// Also publish the external services of the current configuration.
    pub fn with_external(mut self, raft_state: FleetStateMachine, health: ExternalHealth) -> Self {
        self.external = Some((raft_state, health));
        self
    }

    /// Also publish the services federation peers export.
    pub fn with_federation(mut self, view: FederationView) -> Self {
        self.federation = Some(view);
        self
    }

    async fn inputs(&self) -> DnsInputs {
        let mut inputs = DnsInputs::gather(&self.state).await;
        if let Some((raft_state, health)) = &self.external
            && let Some(revision) = raft_state.current_config().await
        {
            match revision.config() {
                Ok(config) => inputs.external = health.serving(&config).await,
                Err(e) => tracing::error!(error = %e, "Cannot read external services"),
            }
        }
        if let Some(view) = &self.federation {
            inputs.federated = view.services(crate::agent::now_epoch()).await;
        }
        inputs
    }

    /// Send each connected agent its records if they changed (or have not
    /// been sent for a while). Returns how many agents were sent records.
    pub async fn publish(&self) -> usize {
        let mut records = build_records(&self.inputs().await);
        let connected = self.state.connected_nodes().await;
        let mut sent = self.sent.lock().await;
        sent.retain(|node, _| connected.contains(node));
        let mut count = 0;
        for node in connected {
            let snapshot = records.remove(&node).unwrap_or_default();
            if let Some((previous, at)) = sent.get(&node)
                && *previous == snapshot
                && at.elapsed() < RESEND_INTERVAL
            {
                continue;
            }
            let msg = ServerMessage {
                payload: Some(ServerPayload::Dns(DnsUpdate {
                    records: snapshot.clone(),
                })),
            };
            if self.state.send_to_agent(&node, msg).await {
                sent.insert(node, (snapshot, Instant::now()));
                count += 1;
            }
        }
        count
    }

    /// Publish every [`PUBLISH_INTERVAL`] until `shutdown`.
    pub fn spawn(self, shutdown: CancellationToken) -> tokio::task::JoinHandle<()> {
        tokio::spawn(async move {
            let mut tick = tokio::time::interval(PUBLISH_INTERVAL);
            loop {
                tokio::select! {
                    _ = shutdown.cancelled() => return,
                    _ = tick.tick() => {
                        self.publish().await;
                    }
                }
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::proto::PortSpec;

    fn spec(name: &str, namespace: &str, namespace_ip: &str, port: u32) -> ServiceSpec {
        ServiceSpec {
            name: name.into(),
            namespace: namespace.into(),
            namespace_ip: namespace_ip.into(),
            ports: vec![PortSpec {
                name: "http".into(),
                port,
                protocol: "tcp".into(),
                hostname: String::new(),
            }],
            ..Default::default()
        }
    }

    fn find<'a>(
        records: &'a [DnsRecord],
        name: &str,
        kind: DnsRecordType,
    ) -> Option<&'a DnsRecord> {
        records
            .iter()
            .find(|r| r.name == name && r.record_type == kind as i32)
    }

    #[test]
    fn federated_services_resolve_under_their_peer() {
        use crate::server::federation::ExportedPort;
        let inputs = DnsInputs {
            mesh_ips: BTreeMap::from([("a".into(), Ipv4Addr::new(10, 100, 0, 1))]),
            federated: BTreeMap::from([
                (
                    ("west".into(), "api".into()),
                    ExportedService {
                        name: "api".into(),
                        addresses: vec![Ipv4Addr::new(203, 0, 113, 7)],
                        ports: vec![ExportedPort {
                            name: "http".into(),
                            port: 8080,
                        }],
                        addresses6: vec!["2001:db8::7".parse().unwrap()],
                    },
                ),
                (
                    ("west".into(), "v6".into()),
                    ExportedService {
                        name: "v6".into(),
                        addresses: vec![],
                        ports: vec![],
                        addresses6: vec!["2001:db8::8".parse().unwrap()],
                    },
                ),
                (
                    ("west".into(), "idle".into()),
                    ExportedService {
                        name: "idle".into(),
                        addresses: vec![],
                        ports: vec![],
                        addresses6: vec![],
                    },
                ),
            ]),
            ..Default::default()
        };
        let records = build_records(&inputs);
        let a = &records["a"];
        assert_eq!(
            find(a, "api.west.federation", DnsRecordType::A)
                .unwrap()
                .values,
            ["203.0.113.7"]
        );
        assert_eq!(
            find(a, "api.west.federation", DnsRecordType::Srv)
                .unwrap()
                .values,
            ["8080 api.west.federation"]
        );
        assert!(!a.iter().any(|r| r.name == "idle.west.federation"));
        assert_eq!(
            find(a, "api.west.federation", DnsRecordType::Aaaa)
                .unwrap()
                .values,
            ["2001:db8::7"]
        );
        assert!(find(a, "v6.west.federation", DnsRecordType::A).is_none());
        assert_eq!(
            find(a, "v6.west.federation", DnsRecordType::Aaaa)
                .unwrap()
                .values,
            ["2001:db8::8"]
        );
    }

    #[test]
    fn external_services_are_fleet_wide() {
        let inputs = DnsInputs {
            mesh_ips: BTreeMap::from([("a".into(), Ipv4Addr::new(10, 100, 0, 1))]),
            external: BTreeMap::from([
                (
                    "db".into(),
                    vec![
                        "10.0.0.2:5432".parse().unwrap(),
                        "10.0.0.1:5432".parse().unwrap(),
                    ],
                ),
                // Every address failing: no records at all.
                ("down".into(), Vec::new()),
                (
                    "api".into(),
                    vec![
                        "[2001:db8::2]:443".parse().unwrap(),
                        "198.51.100.1:443".parse().unwrap(),
                        "[2001:db8::1]:443".parse().unwrap(),
                    ],
                ),
                ("v6only".into(), vec!["[2001:db8::9]:53".parse().unwrap()]),
            ]),
            ..Default::default()
        };
        let records = build_records(&inputs);
        let a = &records["a"];
        let db = find(a, "db.external", DnsRecordType::A).unwrap();
        assert_eq!(db.values, ["10.0.0.1", "10.0.0.2"]);
        assert!(db.namespace.is_empty());
        assert_eq!(
            find(a, "db.external", DnsRecordType::Srv).unwrap().values,
            ["5432 db.external"]
        );
        assert!(find(a, "db.external", DnsRecordType::Aaaa).is_none());
        assert!(!a.iter().any(|r| r.name == "down.external"));

        // Dual-stack: A for the IPv4 addresses, AAAA for the IPv6 ones.
        assert_eq!(
            find(a, "api.external", DnsRecordType::A).unwrap().values,
            ["198.51.100.1"]
        );
        assert_eq!(
            find(a, "api.external", DnsRecordType::Aaaa).unwrap().values,
            ["2001:db8::1", "2001:db8::2"]
        );
        assert!(find(a, "v6only.external", DnsRecordType::A).is_none());
        assert_eq!(
            find(a, "v6only.external", DnsRecordType::Aaaa)
                .unwrap()
                .values,
            ["2001:db8::9"]
        );
        assert_eq!(
            find(a, "v6only.external", DnsRecordType::Srv)
                .unwrap()
                .values,
            ["53 v6only.external"]
        );
    }

    #[test]
    fn records_follow_serving_replicas_and_namespace_membership() {
        let mut inputs = DnsInputs {
            mesh_ips: BTreeMap::from([
                ("a".into(), Ipv4Addr::new(10, 100, 0, 1)),
                ("b".into(), Ipv4Addr::new(10, 100, 0, 2)),
                ("c".into(), Ipv4Addr::new(10, 100, 0, 3)),
            ]),
            ..Default::default()
        };
        inputs.assignments = BTreeMap::from([
            (
                "a".into(),
                vec![
                    spec("web", "", "", 8080),
                    spec("db", "acme", "10.200.1.2", 5432),
                ],
            ),
            (
                "b".into(),
                vec![
                    spec("web", "default", "", 8080),
                    spec("db", "acme", "10.200.1.3", 5432),
                ],
            ),
            ("c".into(), vec![spec("web", "", "", 8080)]),
        ]);
        // c's web replica is unhealthy; b's db is not running yet.
        inputs.serving = [("a", "web"), ("b", "web"), ("a", "db")]
            .into_iter()
            .map(|(n, s)| (n.to_string(), s.to_string()))
            .collect();

        let records = build_records(&inputs);
        assert_eq!(records.keys().collect::<Vec<_>>(), ["a", "b", "c"]);

        let a = &records["a"];
        let web = find(a, "web.service", DnsRecordType::A).unwrap();
        assert_eq!(web.values, ["10.100.0.1", "10.100.0.2"]);
        assert!(web.namespace.is_empty());
        assert_eq!(web.ttl, RECORD_TTL);
        let srv = find(a, "web.service", DnsRecordType::Srv).unwrap();
        assert_eq!(srv.values, ["8080 a.node", "8080 b.node"]);
        assert_eq!(
            find(a, "c.node", DnsRecordType::A).unwrap().values,
            ["10.100.0.3"]
        );

        let db = find(a, "db.service", DnsRecordType::A).unwrap();
        assert_eq!(db.namespace, "acme");
        assert_eq!(db.values, ["10.200.1.2"]);
        let db_srv = find(a, "db.service", DnsRecordType::Srv).unwrap();
        assert_eq!(
            (db_srv.namespace.as_str(), &db_srv.values[..]),
            ("acme", &["5432 db.service".to_string()][..])
        );
        // Only members of the namespace learn its records.
        assert!(find(&records["b"], "db.service", DnsRecordType::A).is_some());
        assert!(find(&records["c"], "db.service", DnsRecordType::A).is_none());
        // Fleet-wide records go everywhere.
        assert_eq!(
            find(&records["c"], "web.service", DnsRecordType::A),
            Some(web)
        );
    }

    #[test]
    fn services_without_serving_replicas_have_no_records() {
        let mut inputs = DnsInputs {
            mesh_ips: BTreeMap::from([("a".into(), Ipv4Addr::new(10, 100, 0, 1))]),
            assignments: BTreeMap::from([("a".into(), vec![spec("web", "", "", 0)])]),
            ..Default::default()
        };
        let records = build_records(&inputs);
        assert!(find(&records["a"], "web.service", DnsRecordType::A).is_none());
        inputs.serving.insert(("a".into(), "web".into()));
        let records = build_records(&inputs);
        assert!(find(&records["a"], "web.service", DnsRecordType::A).is_some());
        // No declared port: no SRV record.
        assert!(find(&records["a"], "web.service", DnsRecordType::Srv).is_none());
    }

    #[tokio::test]
    async fn publisher_sends_changed_snapshots_only() {
        let state = FleetState::new();
        let mut rx = state
            .register_agent("a", "127.0.0.1:1".into(), "default".into())
            .await;
        state
            .update_mesh_ip("a", Ipv4Addr::new(10, 100, 0, 1))
            .await;
        let publisher = DnsPublisher::new(state.clone());
        assert_eq!(publisher.publish().await, 1);
        let Some(ServerPayload::Dns(update)) = rx.try_recv().unwrap().payload else {
            panic!("expected a DnsUpdate");
        };
        assert_eq!(update.records[0].name, "a.node");
        assert_eq!(publisher.publish().await, 0, "unchanged snapshot re-sent");
        state
            .update_mesh_ip("a", Ipv4Addr::new(10, 100, 0, 9))
            .await;
        assert_eq!(publisher.publish().await, 1);
    }
}
