//! Per-node ingress routes.
//!
//! Every [`PUBLISH_INTERVAL`] the server works out, for each connected node,
//! the routes of the fleet configuration's `ingress` that the node serves
//! (by `pools` / `nodes`), each with the addresses of the replicas
//! currently serving its service: their node's mesh address, or for a
//! namespaced service the replica's namespace address (routed to its node
//! over the mesh, see [`super::mesh::MeshRegistry::sync_routes`]). The node's agent hands them to its
//! ingress proxy (see [`crate::proxy::routes`]). Like DNS records, a set
//! is sent when it changes and re-sent periodically for agents that
//! restarted.
//!
//! Every node also gets the HTTP-01 challenges of the pending ACME orders
//! (see [`super::acme`]), whichever routes it serves: the certificate
//! authority validates through whichever node the host's DNS names.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::time::{Duration, Instant};

use tokio::sync::Mutex;
use tokio_util::sync::CancellationToken;

use super::dns::DnsInputs;
use super::state::FleetState;
use crate::config::FleetConfig;
use crate::proto::server_message::Payload as ServerPayload;
use crate::proto::{
    AcmeChallenge, IngressRateLimit, IngressRoute, IngressSplitBackends, IngressUpdate,
    ServerMessage,
};
use crate::raft::state::FleetStateMachine;

/// How often routes are recomputed.
const PUBLISH_INTERVAL: Duration = Duration::from_secs(5);

/// What a node was last sent (routes and ACME challenges), and when.
type Sent = (Vec<IngressRoute>, Vec<AcmeChallenge>, Instant);

/// Unchanged route sets are re-sent this often.
const RESEND_INTERVAL: Duration = Duration::from_secs(30);

/// The routes each of `nodes` (node → pool) serves. Every listed node gets
/// an entry, empty when it serves none.
pub fn build_routes(
    config: &FleetConfig,
    nodes: &BTreeMap<String, String>,
    inputs: &DnsInputs,
) -> BTreeMap<String, Vec<IngressRoute>> {
    // service → port name → serving backends.
    let mut backends: HashMap<&str, HashMap<&str, BTreeSet<String>>> = HashMap::new();
    for (node, specs) in &inputs.assignments {
        let mesh_ip = inputs.mesh_ips.get(node).map(ToString::to_string);
        for spec in specs {
            if !inputs.serving.contains(&(node.clone(), spec.name.clone())) {
                continue;
            }
            let ip = if crate::agent::netns::is_default_namespace(&spec.namespace) {
                mesh_ip.clone()
            } else {
                Some(spec.namespace_ip.clone()).filter(|ip| !ip.is_empty())
            };
            let Some(ip) = ip else {
                continue;
            };
            let ports = backends.entry(spec.name.as_str()).or_default();
            for port in spec.ports.iter().filter(|p| p.port != 0) {
                ports
                    .entry(port.name.as_str())
                    .or_default()
                    .insert(format!("{ip}:{}", port.port));
            }
        }
    }

    let mut names: Vec<&String> = config.ingress.keys().collect();
    names.sort();
    nodes
        .iter()
        .map(|(node, pool)| {
            let routes = names
                .iter()
                .filter_map(|name| {
                    let route = &config.ingress[*name];
                    let serving = |service: &str| -> Vec<String> {
                        backends
                            .get(service)
                            .and_then(|ports| ports.get(route.port.as_str()))
                            .map(|b| b.iter().cloned().collect())
                            .unwrap_or_default()
                    };
                    let (tls_cert_secret, tls_key_secret) = route
                        .tls
                        .as_ref()
                        .and_then(|tls| tls.secrets(&route.host))
                        .unwrap_or_default();
                    route.served_by(node, pool).then(|| IngressRoute {
                        name: name.to_string(),
                        host: route.host.clone(),
                        path_prefix: route.path.clone(),
                        backends: serving(&route.service),
                        split: route
                            .split
                            .iter()
                            .map(|s| IngressSplitBackends {
                                service: s.service.clone(),
                                weight: s.weight,
                                backends: serving(&s.service),
                            })
                            .collect(),
                        tcp_port: route.tcp_port.map(u32::from).unwrap_or_default(),
                        rate_limit: route.rate_limit.as_ref().map(|l| IngressRateLimit {
                            requests_per_second: l.requests_per_second,
                            burst: l.burst,
                        }),
                        client_ip_affinity: route.affinity
                            == Some(crate::config::IngressAffinity::ClientIp),
                        tls_cert_secret,
                        tls_key_secret,
                        allowed_callers: route
                            .allowed_callers
                            .iter()
                            .map(|c| format!("spiffe://{}/service/{c}", config.domain))
                            .collect(),
                    })
                })
                .collect();
            (node.clone(), routes)
        })
        .collect()
}

/// Pushes route sets to connected agents when they change.
pub struct IngressPublisher {
    state: FleetState,
    raft_state: FleetStateMachine,
    /// PEM of the fleet root CA, for routes with allowed callers.
    client_ca: String,
    sent: Mutex<HashMap<String, Sent>>,
}

impl IngressPublisher {
    pub fn new(state: FleetState, raft_state: FleetStateMachine, client_ca: String) -> Self {
        Self {
            state,
            raft_state,
            client_ca,
            sent: Mutex::default(),
        }
    }

    /// Send each connected agent its routes if they changed (or have not
    /// been sent for a while). Returns how many agents were sent routes.
    pub async fn publish(&self) -> usize {
        let config = match self.raft_state.current_config().await {
            Some(revision) => match revision.config() {
                Ok(config) => config,
                Err(e) => {
                    tracing::error!(error = %e, "Cannot read ingress routes");
                    return 0;
                }
            },
            // Nothing applied yet, so nothing to serve or withdraw.
            None => return 0,
        };
        let connected = self.state.connected_nodes().await;
        let (statuses, _, _) = self.state.fleet_status().await;
        let nodes: BTreeMap<String, String> = statuses
            .into_iter()
            .filter(|n| connected.contains(&n.node_id))
            .map(|n| (n.node_id, n.pool))
            .collect();
        let mut routes = build_routes(&config, &nodes, &DnsInputs::gather(&self.state).await);
        let challenges = super::acme::pending_challenges(&self.raft_state).await;

        let mut sent = self.sent.lock().await;
        sent.retain(|node, _| connected.contains(node));
        let mut count = 0;
        for node in connected {
            let set = routes.remove(&node).unwrap_or_default();
            if let Some((previous, previous_challenges, at)) = sent.get(&node)
                && *previous == set
                && *previous_challenges == challenges
                && at.elapsed() < RESEND_INTERVAL
            {
                continue;
            }
            let msg = ServerMessage {
                payload: Some(ServerPayload::Ingress(IngressUpdate {
                    routes: set.clone(),
                    client_ca: self.client_ca.clone(),
                    acme_challenges: challenges.clone(),
                })),
            };
            if self.state.send_to_agent(&node, msg).await {
                sent.insert(node, (set, challenges.clone(), Instant::now()));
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
    use crate::proto::{PortSpec, ServiceSpec};
    use std::net::Ipv4Addr;

    fn spec(name: &str, namespace: &str) -> ServiceSpec {
        ServiceSpec {
            name: name.into(),
            namespace: namespace.into(),
            ports: vec![
                PortSpec {
                    name: "http".into(),
                    port: 8080,
                    protocol: "tcp".into(),
                    hostname: String::new(),
                },
                PortSpec {
                    name: "admin".into(),
                    port: 9000,
                    protocol: "tcp".into(),
                    hostname: String::new(),
                },
            ],
            ..Default::default()
        }
    }

    #[test]
    fn nodes_get_their_routes_with_serving_backends() {
        let config: FleetConfig = serde_json::from_value(serde_json::json!({
            "name": "t",
            "domain": "fleet.test",
            "services": {"web": {"command": "/bin/web", "ports": {"http": {"port": 8080}}}},
            "ingress": {
                "site": {"host": "www.example.com", "service": "web", "port": "http", "pools": ["edge"]},
                "admin": {"host": "admin.example.com", "service": "web", "port": "admin", "nodes": ["b"]},
            },
        }))
        .unwrap();
        // a and b run web; c's replica is not serving; d is unaddressed.
        let inputs = DnsInputs {
            assignments: BTreeMap::from([
                ("a".into(), vec![spec("web", "")]),
                ("b".into(), vec![spec("web", "default")]),
                ("c".into(), vec![spec("web", "")]),
                ("d".into(), vec![spec("web", "")]),
            ]),
            mesh_ips: BTreeMap::from([
                ("a".into(), Ipv4Addr::new(10, 100, 0, 1)),
                ("b".into(), Ipv4Addr::new(10, 100, 0, 2)),
                ("c".into(), Ipv4Addr::new(10, 100, 0, 3)),
            ]),
            serving: [("a", "web"), ("b", "web"), ("d", "web")]
                .into_iter()
                .map(|(n, s)| (n.to_string(), s.to_string()))
                .collect(),
            ..Default::default()
        };
        let nodes = BTreeMap::from([
            ("a".to_string(), "edge".to_string()),
            ("b".to_string(), "default".to_string()),
            ("e".to_string(), "default".to_string()),
        ]);
        let routes = build_routes(&config, &nodes, &inputs);

        assert_eq!(
            routes["a"],
            vec![IngressRoute {
                name: "site".into(),
                host: "www.example.com".into(),
                path_prefix: "/".into(),
                backends: vec!["10.100.0.1:8080".into(), "10.100.0.2:8080".into()],
                ..Default::default()
            }]
        );
        assert_eq!(routes["b"].len(), 1);
        assert_eq!(routes["b"][0].name, "admin");
        assert_eq!(
            routes["b"][0].backends,
            ["10.100.0.1:9000", "10.100.0.2:9000"]
        );
        assert!(routes["e"].is_empty());
    }

    #[test]
    fn namespaced_services_are_reached_by_replica_address() {
        let config: FleetConfig = serde_json::from_value(serde_json::json!({
            "name": "t",
            "domain": "fleet.test",
            "services": {"shop": {"command": "/bin/shop", "namespace": "acme",
                                  "ports": {"http": {"port": 8080}}}},
            "ingress": {"shop": {"host": "shop.example.com", "service": "shop", "port": "http"}},
        }))
        .unwrap();
        let replica = |ip: &str| ServiceSpec {
            namespace_ip: ip.into(),
            ..spec("shop", "acme")
        };
        // b's replica has no address yet.
        let inputs = DnsInputs {
            assignments: BTreeMap::from([
                ("a".into(), vec![replica("10.200.1.2")]),
                ("b".into(), vec![replica("")]),
            ]),
            mesh_ips: BTreeMap::from([("a".into(), Ipv4Addr::new(10, 100, 0, 1))]),
            serving: [("a", "shop"), ("b", "shop")]
                .into_iter()
                .map(|(n, s)| (n.to_string(), s.to_string()))
                .collect(),
            ..Default::default()
        };
        let nodes = BTreeMap::from([("edge".to_string(), "default".to_string())]);
        let routes = build_routes(&config, &nodes, &inputs);
        assert_eq!(routes["edge"][0].backends, ["10.200.1.2:8080"]);
    }

    #[test]
    fn route_options_reach_the_node() {
        let config: FleetConfig = serde_json::from_value(serde_json::json!({
            "name": "t",
            "domain": "fleet.test",
            "services": {
                "web": {"command": "/bin/web", "ports": {"http": {"port": 8080}}},
                "web-v2": {"command": "/bin/web", "ports": {"http": {"port": 8080}}},
            },
            "ingress": {
                "site": {"host": "www.example.com", "service": "web", "port": "http",
                         "split": [{"service": "web-v2", "weight": 10}],
                         "rateLimit": {"requestsPerSecond": 2.5, "burst": 5}, "affinity": "clientIp",
                         "tls": {"certSecret": "www-crt", "keySecret": "www-key"},
                         "allowedCallers": ["web"]},
                "db": {"service": "web", "port": "http", "tcpPort": 5432},
            },
        }))
        .unwrap();
        let inputs = DnsInputs {
            assignments: BTreeMap::from([("a".into(), vec![spec("web-v2", "")])]),
            mesh_ips: BTreeMap::from([("a".into(), Ipv4Addr::new(10, 100, 0, 1))]),
            serving: [("a".to_string(), "web-v2".to_string())].into(),
            ..Default::default()
        };
        let nodes = BTreeMap::from([("a".to_string(), "default".to_string())]);
        let routes = build_routes(&config, &nodes, &inputs);
        let [db, site] = &routes["a"][..] else {
            panic!("{:?}", routes["a"]);
        };
        assert_eq!(db.tcp_port, 5432);
        assert!(site.backends.is_empty());
        assert_eq!(
            site.split,
            [IngressSplitBackends {
                service: "web-v2".into(),
                weight: 10,
                backends: vec!["10.100.0.1:8080".into()],
            }]
        );
        assert_eq!(
            site.rate_limit,
            Some(IngressRateLimit {
                requests_per_second: 2.5,
                burst: 5
            })
        );
        assert!(site.client_ip_affinity);
        assert_eq!(
            (site.tls_cert_secret.as_str(), site.tls_key_secret.as_str()),
            ("www-crt", "www-key")
        );
        assert_eq!(site.allowed_callers, ["spiffe://fleet.test/service/web"]);
    }

    #[test]
    fn a_route_without_serving_replicas_has_no_backends() {
        let config: FleetConfig = serde_json::from_value(serde_json::json!({
            "name": "t",
            "domain": "fleet.test",
            "services": {"web": {"command": "/bin/web", "ports": {"http": {"port": 8080}}}},
            "ingress": {"site": {"host": "*", "service": "web", "port": "http"}},
        }))
        .unwrap();
        let nodes = BTreeMap::from([("a".to_string(), "default".to_string())]);
        let routes = build_routes(&config, &nodes, &DnsInputs::default());
        assert_eq!(routes["a"].len(), 1);
        assert!(routes["a"][0].backends.is_empty());
    }

    #[test]
    fn acme_routes_use_the_acme_managers_secrets() {
        let config: FleetConfig = serde_json::from_value(serde_json::json!({
            "name": "t",
            "domain": "fleet.test",
            "services": {"web": {"command": "/bin/web", "ports": {"http": {"port": 8080}}}},
            "ingress": {"site": {
                "host": "www.example.com", "service": "web", "port": "http",
                "tls": {"acme": true},
            }},
        }))
        .unwrap();
        let nodes = BTreeMap::from([("a".to_string(), "default".to_string())]);
        let routes = build_routes(&config, &nodes, &DnsInputs::default());
        assert_eq!(
            (
                routes["a"][0].tls_cert_secret.as_str(),
                routes["a"][0].tls_key_secret.as_str()
            ),
            ("acme.www.example.com.crt", "acme.www.example.com.key")
        );
    }

    #[tokio::test]
    async fn every_node_gets_the_pending_acme_challenges() {
        use crate::raft::state::{AcmeChallenge as Challenge, AcmeHost, AcmeOrder, Command};
        let state = FleetState::new();
        let raft = FleetStateMachine::new();
        raft.apply_config(Command::ApplyConfig {
            flake_ref: ".".into(),
            config_json: serde_json::json!({
                "name": "t",
                "domain": "fleet.test",
                "services": {"web": {"command": "/bin/web", "ports": {"http": {"port": 8080}}}},
                "ingress": {"site": {
                    "host": "www.example.com", "service": "web", "port": "http",
                    "tls": {"acme": true}, "nodes": ["a"],
                }},
            })
            .to_string(),
            applied_at: 1,
            applied_by: "test".into(),
            rollback_of: None,
            closures: Default::default(),
            images: Default::default(),
            watch: None,
        })
        .await
        .unwrap();
        let mut rx_a = state
            .register_agent("a", "127.0.0.1:1".into(), "default".into())
            .await;
        let mut rx_b = state
            .register_agent("b", "127.0.0.1:2".into(), "default".into())
            .await;
        let publisher = IngressPublisher::new(state.clone(), raft.clone(), String::new());
        assert_eq!(publisher.publish().await, 2);
        rx_a.try_recv().unwrap();
        rx_b.try_recv().unwrap();

        let ordering = |challenges: Vec<Challenge>| AcmeHost {
            order: Some(AcmeOrder {
                url: "https://ca.example.net/order/1".into(),
                directory: "https://ca.example.net/dir".into(),
                challenges,
                started_at: 10,
                ready_at: 0,
            }),
            ..Default::default()
        };
        let challenge = Challenge {
            token: "tok".into(),
            key_authorization: "tok.thumb".into(),
        };
        raft.put_acme_host(
            "www.example.com",
            Some(ordering(vec![challenge])),
            vec![],
            vec![],
        )
        .await
        .unwrap();
        // The challenge goes to node b too, which serves no route for the
        // host: the certificate authority may reach any node.
        assert_eq!(publisher.publish().await, 2);
        for rx in [&mut rx_a, &mut rx_b] {
            let Some(ServerPayload::Ingress(update)) = rx.try_recv().unwrap().payload else {
                panic!("expected an IngressUpdate");
            };
            assert_eq!(
                update.acme_challenges,
                [AcmeChallenge {
                    host: "www.example.com".into(),
                    token: "tok".into(),
                    key_authorization: "tok.thumb".into(),
                }]
            );
        }
        assert_eq!(publisher.publish().await, 0, "unchanged update re-sent");

        // Withdrawn once the order is no longer pending.
        raft.put_acme_host("www.example.com", Some(ordering(vec![])), vec![], vec![])
            .await
            .unwrap();
        assert_eq!(publisher.publish().await, 2);
        let Some(ServerPayload::Ingress(update)) = rx_b.try_recv().unwrap().payload else {
            panic!("expected an IngressUpdate");
        };
        assert!(update.acme_challenges.is_empty());
    }
}
