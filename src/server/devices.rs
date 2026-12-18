//! Device instances: the server assigns each machine's declared device
//! nodes (`machines.<m>.devices`) to the services placed there, records the
//! assignment in Raft so it is stable across reconciliations and agent
//! restarts, and tells each node's agent what every service may open.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

use crate::config::{DeviceConfig, MachineConfig};
use crate::proto::{DeviceAssignment, ServiceSpec};
use crate::raft::RaftError;
use crate::raft::state::{DeviceHoldings, DeviceRequest, FleetStateMachine};

/// Extended resources each replica asks for: (node, service) → resource →
/// count.
pub(crate) type Requests = HashMap<(String, String), HashMap<String, u64>>;

/// Give the services placed on each node the device instances they ask
/// for, and fill in their specs: `devices` (what the unit may open) and
/// `withheld_devices` (every other device node the machine declares).
///
/// Services in `held` keep their previous spec, instances included. A
/// service that cannot get every instance it asks for is taken off that
/// node rather than started without them. Instances of services no node
/// runs any more are released first.
pub(crate) async fn assign(
    machines: &HashMap<String, MachineConfig>,
    requests: &Requests,
    held: &HashSet<String>,
    per_node: &mut HashMap<String, BTreeMap<String, ServiceSpec>>,
    raft_state: &FleetStateMachine,
) -> Result<(), RaftError> {
    let live: HashSet<(String, String)> = per_node
        .iter()
        .flat_map(|(node, specs)| specs.keys().map(move |s| (node.clone(), s.clone())))
        .collect();
    let released = raft_state.release_devices_except(&live).await?;
    if released > 0 {
        tracing::info!(released, "Released device instances of removed services");
    }

    let mut nodes: Vec<String> = per_node.keys().cloned().collect();
    nodes.sort();
    for node in nodes {
        let Some(declared) = machines
            .get(&node)
            .map(|m| &m.devices)
            .filter(|d| !d.is_empty())
        else {
            continue;
        };
        let Some(specs) = per_node.get_mut(&node) else {
            continue;
        };
        let wants: BTreeMap<String, BTreeMap<String, DeviceRequest>> = specs
            .keys()
            .filter(|service| !held.contains(*service))
            .map(|service| {
                let asked = requests.get(&(node.clone(), service.clone()));
                let classes = declared
                    .iter()
                    .map(|(class, device)| {
                        let count = asked.and_then(|a| a.get(class)).copied().unwrap_or(0);
                        let request = DeviceRequest {
                            count: usize::try_from(count).unwrap_or(usize::MAX),
                            declared: device.instances.clone(),
                        };
                        (class.clone(), request)
                    })
                    .collect();
                (service.clone(), classes)
            })
            .collect();
        for (service, result) in raft_state.assign_node_devices(&node, &wants).await? {
            match result {
                Ok(holdings) => {
                    if let Some(spec) = specs.get_mut(&service) {
                        grant(spec, &holdings, declared);
                    }
                }
                Err(shortage) => {
                    tracing::error!(
                        service = %service,
                        node = %node,
                        %shortage,
                        "Not enough free device instances; service does not run on this node"
                    );
                    specs.remove(&service);
                }
            }
        }
    }
    Ok(())
}

/// Fill `spec` with the instances it holds (plus their classes' shared
/// nodes) and every other device node the machine declares.
fn grant(
    spec: &mut ServiceSpec,
    holdings: &DeviceHoldings,
    declared: &HashMap<String, DeviceConfig>,
) {
    spec.devices = holdings
        .iter()
        .filter(|(_, instances)| !instances.is_empty())
        .map(|(class, instances)| DeviceAssignment {
            resource: class.clone(),
            instances: instances.clone(),
            shared: declared
                .get(class)
                .map(|d| d.shared.clone())
                .unwrap_or_default(),
        })
        .collect();
    let granted: HashSet<&String> = spec
        .devices
        .iter()
        .flat_map(|d| d.instances.iter().chain(&d.shared))
        .collect();
    let withheld: BTreeSet<String> = declared
        .values()
        .flat_map(|d| d.instances.iter().chain(&d.shared))
        .filter(|path| !granted.contains(path))
        .cloned()
        .collect();
    spec.withheld_devices = withheld.into_iter().collect();
}

#[cfg(test)]
mod tests {
    use super::*;

    fn machine(devices: &[(&str, &[&str], &[&str])]) -> MachineConfig {
        serde_json::from_value(serde_json::json!({
            "targetHost": "10.0.0.1",
            "devices": devices
                .iter()
                .map(|(class, instances, shared)| {
                    (class.to_string(), serde_json::json!({"instances": instances, "shared": shared}))
                })
                .collect::<serde_json::Map<_, _>>(),
        }))
        .unwrap()
    }

    fn spec(name: &str) -> ServiceSpec {
        ServiceSpec {
            name: name.into(),
            ..Default::default()
        }
    }

    #[tokio::test]
    async fn services_get_their_own_instances_and_never_the_others() {
        let machines: HashMap<String, MachineConfig> = [
            (
                "gpu-1".to_string(),
                machine(&[
                    (
                        "gpu",
                        &["/dev/nvidia0", "/dev/nvidia1"],
                        &["/dev/nvidiactl"],
                    ),
                    ("fpga", &["/dev/fpga0"], &[]),
                ]),
            ),
            ("plain".to_string(), machine(&[])),
        ]
        .into();
        let requests: Requests = [
            (("gpu-1".into(), "train".into()), [("gpu".into(), 1)].into()),
            (("gpu-1".into(), "infer".into()), [("gpu".into(), 1)].into()),
            (
                ("gpu-1".into(), "greedy".into()),
                [("fpga".into(), 2)].into(),
            ),
        ]
        .into();
        let mut per_node: HashMap<String, BTreeMap<String, ServiceSpec>> = [
            (
                "gpu-1".to_string(),
                ["train", "infer", "web", "greedy"]
                    .map(|s| (s.to_string(), spec(s)))
                    .into(),
            ),
            (
                "plain".to_string(),
                [("web".to_string(), spec("web"))].into(),
            ),
        ]
        .into();
        let raft = FleetStateMachine::new();
        assign(&machines, &requests, &HashSet::new(), &mut per_node, &raft)
            .await
            .unwrap();

        let on_gpu = &per_node["gpu-1"];
        let infer = &on_gpu["infer"];
        assert_eq!(
            infer.devices,
            vec![DeviceAssignment {
                resource: "gpu".into(),
                instances: vec!["/dev/nvidia0".into()],
                shared: vec!["/dev/nvidiactl".into()],
            }]
        );
        assert_eq!(infer.withheld_devices, ["/dev/fpga0", "/dev/nvidia1"]);
        let train = on_gpu["train"].clone();
        assert_eq!(train.devices[0].instances, ["/dev/nvidia1"]);
        assert_eq!(train.withheld_devices, ["/dev/fpga0", "/dev/nvidia0"]);
        // A service asking for none gets none, and is kept from all.
        let web = &on_gpu["web"];
        assert!(web.devices.is_empty());
        assert_eq!(
            web.withheld_devices,
            [
                "/dev/fpga0",
                "/dev/nvidia0",
                "/dev/nvidia1",
                "/dev/nvidiactl"
            ]
        );
        // More than there is: not run there at all.
        assert!(!on_gpu.contains_key("greedy"));
        // Machines without devices are left alone.
        assert!(per_node["plain"]["web"].withheld_devices.is_empty());

        // Stable: the next pass gives the same instances.
        let holdings = raft.all_device_holdings().await;
        assign(&machines, &requests, &HashSet::new(), &mut per_node, &raft)
            .await
            .unwrap();
        assert_eq!(raft.all_device_holdings().await, holdings);

        // A service that leaves the node gives its instances up; a held-back
        // one keeps them, spec and all.
        per_node.get_mut("gpu-1").unwrap().remove("infer");
        let held: HashSet<String> = ["train".to_string()].into();
        per_node
            .get_mut("gpu-1")
            .unwrap()
            .insert("train".into(), train.clone());
        assign(&machines, &requests, &held, &mut per_node, &raft)
            .await
            .unwrap();
        assert!(raft.device_holdings("gpu-1", "infer").await.is_empty());
        assert_eq!(
            raft.device_holdings("gpu-1", "train").await["gpu"],
            ["/dev/nvidia1"]
        );
    }
}
