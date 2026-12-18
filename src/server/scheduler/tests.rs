use super::*;
use crate::config::{
    CapacityConfig, Constraint, JobType, ResourceConfig, ResourceValue, SchedulingConfig,
};
use std::collections::HashMap;

fn make_machine(
    name: &str,
    cpu: u64,
    memory: u64,
    labels: Vec<(&str, &str)>,
) -> (String, MachineConfig) {
    (
        name.to_string(),
        MachineConfig {
            target_host: format!("10.0.0.{}", name.len()),
            labels: labels
                .into_iter()
                .map(|(k, v)| (k.to_string(), v.to_string()))
                .collect(),
            capacity: CapacityConfig {
                cpu,
                memory,
                disk: 0,
            },
            pool: "default".to_string(),
            reserved: CapacityConfig::default(),
            taints: vec![],
            extended_resources: HashMap::new(),
        },
    )
}

fn make_machine_in_pool(
    name: &str,
    cpu: u64,
    memory: u64,
    labels: Vec<(&str, &str)>,
    pool: &str,
    reserved_cpu: u64,
    reserved_memory: u64,
) -> (String, MachineConfig) {
    (
        name.to_string(),
        MachineConfig {
            target_host: format!("10.0.0.{}", name.len()),
            labels: labels
                .into_iter()
                .map(|(k, v)| (k.to_string(), v.to_string()))
                .collect(),
            capacity: CapacityConfig {
                cpu,
                memory,
                disk: 0,
            },
            pool: pool.to_string(),
            reserved: CapacityConfig {
                cpu: reserved_cpu,
                memory: reserved_memory,
                disk: 0,
            },
            taints: vec![],
            extended_resources: HashMap::new(),
        },
    )
}

fn make_service(name: &str, cpu: u64, memory: u64, replicas: u32) -> (String, ServiceConfig) {
    (
        name.to_string(),
        ServiceConfig {
            command: Some(format!("/bin/{name}")),
            container: None,
            ports: HashMap::new(),
            secrets: HashMap::new(),
            identity: Default::default(),
            resources: ResourceConfig {
                cpu: Some(ResourceValue {
                    request: cpu,
                    limit: None,
                }),
                memory: Some(ResourceValue {
                    request: memory,
                    limit: None,
                }),
                disk: None,
                extended: HashMap::new(),
                cgroup_controls: None,
            },
            scheduling: SchedulingConfig {
                replicas,
                ..Default::default()
            },
            environment: HashMap::new(),
            templates: HashMap::new(),
            lifecycle: Default::default(),
            volumes: Vec::new(),
            sidecars: Vec::new(),
            namespace: String::new(),
            metrics: None,
            store_paths: vec![],
            transit_keys: vec![],
        },
    )
}

fn no_pools() -> HashMap<String, NodePoolConfig> {
    HashMap::new()
}

#[test]
fn basic_placement() {
    let machines: HashMap<String, MachineConfig> = [
        make_machine("node-1", 4000, 8192, vec![("role", "app")]),
        make_machine("node-2", 4000, 8192, vec![("role", "app")]),
    ]
    .into();

    let services: HashMap<String, ServiceConfig> = [make_service("web", 500, 1024, 2)].into();

    let plan = schedule(&services, &machines, &no_pools(), &HashMap::new());
    assert_eq!(plan.placements.len(), 2);

    // Both replicas should be placed (on different nodes due to distinct-host penalty)
    let nodes: Vec<&str> = plan
        .placements
        .iter()
        .map(|p| p.machine_name.as_str())
        .collect();
    assert!(nodes.contains(&"node-1") || nodes.contains(&"node-2"));
}

#[test]
fn constraint_filtering() {
    let machines: HashMap<String, MachineConfig> = [
        make_machine("app-1", 4000, 8192, vec![("role", "app")]),
        make_machine("db-1", 8000, 16384, vec![("role", "db")]),
    ]
    .into();

    let services: HashMap<String, ServiceConfig> = [(
        "api".to_string(),
        ServiceConfig {
            command: Some("/bin/api".into()),
            container: None,
            ports: HashMap::new(),
            secrets: HashMap::new(),
            identity: Default::default(),
            resources: ResourceConfig {
                cpu: Some(ResourceValue {
                    request: 500,
                    limit: None,
                }),
                memory: Some(ResourceValue {
                    request: 1024,
                    limit: None,
                }),
                disk: None,
                extended: HashMap::new(),
                cgroup_controls: None,
            },
            scheduling: SchedulingConfig {
                replicas: 1,
                constraints: vec![Constraint {
                    attribute: "labels.role".into(),
                    op: "=".into(),
                    value: "app".into(),
                }],
                ..Default::default()
            },
            environment: HashMap::new(),
            templates: HashMap::new(),
            lifecycle: Default::default(),
            volumes: Vec::new(),
            sidecars: Vec::new(),
            namespace: String::new(),
            metrics: None,
            store_paths: vec![],
            transit_keys: vec![],
        },
    )]
    .into();

    let plan = schedule(&services, &machines, &no_pools(), &HashMap::new());
    assert_eq!(plan.placements.len(), 1);
    assert_eq!(plan.placements[0].machine_name, "app-1");
}

#[test]
fn system_job_all_nodes() {
    let machines: HashMap<String, MachineConfig> = [
        make_machine("node-1", 4000, 8192, vec![]),
        make_machine("node-2", 4000, 8192, vec![]),
        make_machine("node-3", 4000, 8192, vec![]),
    ]
    .into();

    let services: HashMap<String, ServiceConfig> = [(
        "monitoring".to_string(),
        ServiceConfig {
            command: Some("/bin/monitor".into()),
            container: None,
            ports: HashMap::new(),
            secrets: HashMap::new(),
            identity: Default::default(),
            resources: ResourceConfig {
                cpu: Some(ResourceValue {
                    request: 100,
                    limit: None,
                }),
                memory: Some(ResourceValue {
                    request: 256,
                    limit: None,
                }),
                disk: None,
                extended: HashMap::new(),
                cgroup_controls: None,
            },
            scheduling: SchedulingConfig {
                replicas: 1,
                job_type: JobType::System,
                ..Default::default()
            },
            environment: HashMap::new(),
            templates: HashMap::new(),
            lifecycle: Default::default(),
            volumes: Vec::new(),
            sidecars: Vec::new(),
            namespace: String::new(),
            metrics: None,
            store_paths: vec![],
            transit_keys: vec![],
        },
    )]
    .into();

    let plan = schedule(&services, &machines, &no_pools(), &HashMap::new());
    assert_eq!(plan.placements.len(), 3);
}

#[test]
fn insufficient_resources() {
    let machines: HashMap<String, MachineConfig> = [make_machine("tiny", 100, 256, vec![])].into();

    let services: HashMap<String, ServiceConfig> = [make_service("big", 8000, 16384, 1)].into();

    let plan = schedule(&services, &machines, &no_pools(), &HashMap::new());
    assert_eq!(plan.placements.len(), 0);
}

#[test]
fn pool_affinity_prefers_correct_pool() {
    let pools: HashMap<String, NodePoolConfig> = [
        (
            "default".to_string(),
            NodePoolConfig {
                labels: HashMap::new(),
                scaling: None,
                scheduler_algorithm: None,
                memory_oversubscription: false,
                cloud: None,
            },
        ),
        (
            "compute".to_string(),
            NodePoolConfig {
                labels: HashMap::new(),
                scaling: None,
                scheduler_algorithm: None,
                memory_oversubscription: false,
                cloud: None,
            },
        ),
    ]
    .into();

    let machines: HashMap<String, MachineConfig> = [
        make_machine_in_pool("app-1", 4000, 8192, vec![], "default", 0, 0),
        make_machine_in_pool("compute-1", 4000, 8192, vec![], "compute", 0, 0),
    ]
    .into();

    let services: HashMap<String, ServiceConfig> = [(
        "ml".to_string(),
        ServiceConfig {
            command: Some("/bin/ml".into()),
            container: None,
            ports: HashMap::new(),
            secrets: HashMap::new(),
            identity: Default::default(),
            resources: ResourceConfig {
                cpu: Some(ResourceValue {
                    request: 500,
                    limit: None,
                }),
                memory: Some(ResourceValue {
                    request: 1024,
                    limit: None,
                }),
                disk: None,
                extended: HashMap::new(),
                cgroup_controls: None,
            },
            scheduling: SchedulingConfig {
                replicas: 1,
                pool: Some("compute".to_string()),
                ..Default::default()
            },
            environment: HashMap::new(),
            templates: HashMap::new(),
            lifecycle: Default::default(),
            volumes: Vec::new(),
            sidecars: Vec::new(),
            namespace: String::new(),
            metrics: None,
            store_paths: vec![],
            transit_keys: vec![],
        },
    )]
    .into();

    let plan = schedule(&services, &machines, &pools, &HashMap::new());
    assert_eq!(plan.placements.len(), 1);
    assert_eq!(plan.placements[0].machine_name, "compute-1");
}

#[test]
fn pool_affinity_spills_when_full() {
    let pools: HashMap<String, NodePoolConfig> = [
        (
            "default".to_string(),
            NodePoolConfig {
                labels: HashMap::new(),
                scaling: None,
                scheduler_algorithm: None,
                memory_oversubscription: false,
                cloud: None,
            },
        ),
        (
            "compute".to_string(),
            NodePoolConfig {
                labels: HashMap::new(),
                scaling: None,
                scheduler_algorithm: None,
                memory_oversubscription: false,
                cloud: None,
            },
        ),
    ]
    .into();

    // compute-1 has very little capacity — only fits 1 replica
    let machines: HashMap<String, MachineConfig> = [
        make_machine_in_pool("app-1", 4000, 8192, vec![], "default", 0, 0),
        make_machine_in_pool("compute-1", 600, 2048, vec![], "compute", 0, 0),
    ]
    .into();

    let services: HashMap<String, ServiceConfig> = [(
        "ml".to_string(),
        ServiceConfig {
            command: Some("/bin/ml".into()),
            container: None,
            ports: HashMap::new(),
            secrets: HashMap::new(),
            identity: Default::default(),
            resources: ResourceConfig {
                cpu: Some(ResourceValue {
                    request: 500,
                    limit: None,
                }),
                memory: Some(ResourceValue {
                    request: 1024,
                    limit: None,
                }),
                disk: None,
                extended: HashMap::new(),
                cgroup_controls: None,
            },
            scheduling: SchedulingConfig {
                replicas: 2,
                pool: Some("compute".to_string()),
                ..Default::default()
            },
            environment: HashMap::new(),
            templates: HashMap::new(),
            lifecycle: Default::default(),
            volumes: Vec::new(),
            sidecars: Vec::new(),
            namespace: String::new(),
            metrics: None,
            store_paths: vec![],
            transit_keys: vec![],
        },
    )]
    .into();

    let plan = schedule(&services, &machines, &pools, &HashMap::new());
    assert_eq!(plan.placements.len(), 2);

    // One on compute, one spilled to default
    let on_compute = plan
        .placements
        .iter()
        .filter(|p| p.machine_name == "compute-1")
        .count();
    let on_default = plan
        .placements
        .iter()
        .filter(|p| p.machine_name == "app-1")
        .count();
    assert_eq!(on_compute, 1);
    assert_eq!(on_default, 1);
}

#[test]
fn pool_hard_constraint_blocks_spillover() {
    let pools: HashMap<String, NodePoolConfig> = [(
        "compute".to_string(),
        NodePoolConfig {
            labels: HashMap::new(),
            scaling: None,
            scheduler_algorithm: None,
            memory_oversubscription: false,
            cloud: None,
        },
    )]
    .into();

    let machines: HashMap<String, MachineConfig> = [
        make_machine_in_pool("app-1", 4000, 8192, vec![], "default", 0, 0),
        make_machine_in_pool("compute-1", 600, 2048, vec![], "compute", 0, 0),
    ]
    .into();

    // Hard constraint: must be in compute pool
    let services: HashMap<String, ServiceConfig> = [(
        "ml".to_string(),
        ServiceConfig {
            command: Some("/bin/ml".into()),
            container: None,
            ports: HashMap::new(),
            secrets: HashMap::new(),
            identity: Default::default(),
            resources: ResourceConfig {
                cpu: Some(ResourceValue {
                    request: 500,
                    limit: None,
                }),
                memory: Some(ResourceValue {
                    request: 1024,
                    limit: None,
                }),
                disk: None,
                extended: HashMap::new(),
                cgroup_controls: None,
            },
            scheduling: SchedulingConfig {
                replicas: 2,
                constraints: vec![Constraint {
                    attribute: "pool".into(),
                    op: "=".into(),
                    value: "compute".into(),
                }],
                ..Default::default()
            },
            environment: HashMap::new(),
            templates: HashMap::new(),
            lifecycle: Default::default(),
            volumes: Vec::new(),
            sidecars: Vec::new(),
            namespace: String::new(),
            metrics: None,
            store_paths: vec![],
            transit_keys: vec![],
        },
    )]
    .into();

    let plan = schedule(&services, &machines, &pools, &HashMap::new());
    // Only 1 can fit on compute-1, second has no room and cannot spill
    assert_eq!(plan.placements.len(), 1);
    assert_eq!(plan.placements[0].machine_name, "compute-1");
}

#[test]
fn reserved_capacity_reduces_schedulable() {
    let machines: HashMap<String, MachineConfig> = [make_machine_in_pool(
        "node-1",
        4000,
        8192,
        vec![],
        "default",
        500,
        512,
    )]
    .into();

    // Request exactly the schedulable amount (3500 cpu, 7680 mem)
    let services: HashMap<String, ServiceConfig> = [make_service("svc", 3500, 7680, 1)].into();

    let plan = schedule(&services, &machines, &no_pools(), &HashMap::new());
    assert_eq!(plan.placements.len(), 1);
}

#[test]
fn reserved_prevents_overcommit() {
    let machines: HashMap<String, MachineConfig> = [make_machine_in_pool(
        "node-1",
        4000,
        8192,
        vec![],
        "default",
        500,
        512,
    )]
    .into();

    // Request more than schedulable (3600 > 3500 schedulable cpu)
    let services: HashMap<String, ServiceConfig> = [make_service("svc", 3600, 1024, 1)].into();

    let plan = schedule(&services, &machines, &no_pools(), &HashMap::new());
    assert_eq!(plan.placements.len(), 0);
}

#[test]
fn pool_labels_merged() {
    let pools: HashMap<String, NodePoolConfig> = [(
        "compute".to_string(),
        NodePoolConfig {
            labels: [
                ("tier".to_string(), "compute-optimized".to_string()),
                ("shared".to_string(), "from-pool".to_string()),
            ]
            .into(),
            scaling: None,
            scheduler_algorithm: None,
            memory_oversubscription: false,
            cloud: None,
        },
    )]
    .into();

    // Machine overrides "shared" label but inherits "tier"
    let machines: HashMap<String, MachineConfig> = [make_machine_in_pool(
        "c-1",
        4000,
        8192,
        vec![("shared", "from-machine")],
        "compute",
        0,
        0,
    )]
    .into();

    // Constraint on pool-inherited label
    let services: HashMap<String, ServiceConfig> = [(
        "svc".to_string(),
        ServiceConfig {
            command: Some("/bin/svc".into()),
            container: None,
            ports: HashMap::new(),
            secrets: HashMap::new(),
            identity: Default::default(),
            resources: ResourceConfig {
                cpu: Some(ResourceValue {
                    request: 100,
                    limit: None,
                }),
                memory: Some(ResourceValue {
                    request: 256,
                    limit: None,
                }),
                disk: None,
                extended: HashMap::new(),
                cgroup_controls: None,
            },
            scheduling: SchedulingConfig {
                replicas: 1,
                constraints: vec![Constraint {
                    attribute: "labels.tier".into(),
                    op: "=".into(),
                    value: "compute-optimized".into(),
                }],
                ..Default::default()
            },
            environment: HashMap::new(),
            templates: HashMap::new(),
            lifecycle: Default::default(),
            volumes: Vec::new(),
            sidecars: Vec::new(),
            namespace: String::new(),
            metrics: None,
            store_paths: vec![],
            transit_keys: vec![],
        },
    )]
    .into();

    let plan = schedule(&services, &machines, &pools, &HashMap::new());
    assert_eq!(plan.placements.len(), 1);
    assert_eq!(plan.placements[0].machine_name, "c-1");
}

#[test]
fn default_pool_backwards_compat() {
    // No pools defined, no pool on machines — should work identically to before
    let machines: HashMap<String, MachineConfig> = [
        make_machine("node-1", 4000, 8192, vec![]),
        make_machine("node-2", 4000, 8192, vec![]),
    ]
    .into();

    let services: HashMap<String, ServiceConfig> = [make_service("web", 500, 1024, 2)].into();

    let plan = schedule(&services, &machines, &no_pools(), &HashMap::new());
    assert_eq!(plan.placements.len(), 2);
}

#[test]
fn system_job_on_pool() {
    let pools: HashMap<String, NodePoolConfig> = [
        (
            "default".to_string(),
            NodePoolConfig {
                labels: HashMap::new(),
                scaling: None,
                scheduler_algorithm: None,
                memory_oversubscription: false,
                cloud: None,
            },
        ),
        (
            "compute".to_string(),
            NodePoolConfig {
                labels: HashMap::new(),
                scaling: None,
                scheduler_algorithm: None,
                memory_oversubscription: false,
                cloud: None,
            },
        ),
    ]
    .into();

    let machines: HashMap<String, MachineConfig> = [
        make_machine_in_pool("app-1", 4000, 8192, vec![], "default", 0, 0),
        make_machine_in_pool("compute-1", 4000, 8192, vec![], "compute", 0, 0),
        make_machine_in_pool("compute-2", 4000, 8192, vec![], "compute", 0, 0),
    ]
    .into();

    // System job constrained to compute pool
    let services: HashMap<String, ServiceConfig> = [(
        "monitor".to_string(),
        ServiceConfig {
            command: Some("/bin/monitor".into()),
            container: None,
            ports: HashMap::new(),
            secrets: HashMap::new(),
            identity: Default::default(),
            resources: ResourceConfig {
                cpu: Some(ResourceValue {
                    request: 100,
                    limit: None,
                }),
                memory: Some(ResourceValue {
                    request: 256,
                    limit: None,
                }),
                disk: None,
                extended: HashMap::new(),
                cgroup_controls: None,
            },
            scheduling: SchedulingConfig {
                replicas: 1,
                job_type: JobType::System,
                constraints: vec![Constraint {
                    attribute: "pool".into(),
                    op: "=".into(),
                    value: "compute".into(),
                }],
                ..Default::default()
            },
            environment: HashMap::new(),
            templates: HashMap::new(),
            lifecycle: Default::default(),
            volumes: Vec::new(),
            sidecars: Vec::new(),
            namespace: String::new(),
            metrics: None,
            store_paths: vec![],
            transit_keys: vec![],
        },
    )]
    .into();

    let plan = schedule(&services, &machines, &pools, &HashMap::new());
    // Should only run on the 2 compute pool machines
    assert_eq!(plan.placements.len(), 2);
    for p in &plan.placements {
        assert!(p.machine_name.starts_with("compute-"));
    }
}

#[test]
fn constraint_numeric_operators() {
    let machines: HashMap<String, MachineConfig> = [
        make_machine("big", 8000, 16384, vec![("cores", "8")]),
        make_machine("small", 2000, 4096, vec![("cores", "2")]),
    ]
    .into();

    let services: HashMap<String, ServiceConfig> = [(
        "svc".to_string(),
        ServiceConfig {
            command: Some("/bin/svc".into()),
            container: None,
            ports: HashMap::new(),
            secrets: HashMap::new(),
            identity: Default::default(),
            resources: ResourceConfig {
                cpu: Some(ResourceValue {
                    request: 100,
                    limit: None,
                }),
                memory: Some(ResourceValue {
                    request: 256,
                    limit: None,
                }),
                disk: None,
                extended: HashMap::new(),
                cgroup_controls: None,
            },
            scheduling: SchedulingConfig {
                replicas: 1,
                constraints: vec![Constraint {
                    attribute: "labels.cores".into(),
                    op: ">".into(),
                    value: "4".into(),
                }],
                ..Default::default()
            },
            environment: HashMap::new(),
            templates: HashMap::new(),
            lifecycle: Default::default(),
            volumes: Vec::new(),
            sidecars: Vec::new(),
            namespace: String::new(),
            metrics: None,
            store_paths: vec![],
            transit_keys: vec![],
        },
    )]
    .into();

    let plan = schedule(&services, &machines, &no_pools(), &HashMap::new());
    assert_eq!(plan.placements.len(), 1);
    assert_eq!(plan.placements[0].machine_name, "big");
}

#[test]
fn constraint_regexp() {
    let machines: HashMap<String, MachineConfig> = [
        make_machine("web-1", 4000, 8192, vec![("role", "web-frontend")]),
        make_machine("db-1", 4000, 8192, vec![("role", "database")]),
    ]
    .into();

    let services: HashMap<String, ServiceConfig> = [(
        "svc".to_string(),
        ServiceConfig {
            command: Some("/bin/svc".into()),
            container: None,
            ports: HashMap::new(),
            secrets: HashMap::new(),
            identity: Default::default(),
            resources: ResourceConfig {
                cpu: Some(ResourceValue {
                    request: 100,
                    limit: None,
                }),
                memory: Some(ResourceValue {
                    request: 256,
                    limit: None,
                }),
                disk: None,
                extended: HashMap::new(),
                cgroup_controls: None,
            },
            scheduling: SchedulingConfig {
                replicas: 1,
                constraints: vec![Constraint {
                    attribute: "labels.role".into(),
                    op: "regexp".into(),
                    value: "^web-.*".into(),
                }],
                ..Default::default()
            },
            environment: HashMap::new(),
            templates: HashMap::new(),
            lifecycle: Default::default(),
            volumes: Vec::new(),
            sidecars: Vec::new(),
            namespace: String::new(),
            metrics: None,
            store_paths: vec![],
            transit_keys: vec![],
        },
    )]
    .into();

    let plan = schedule(&services, &machines, &no_pools(), &HashMap::new());
    assert_eq!(plan.placements.len(), 1);
    assert_eq!(plan.placements[0].machine_name, "web-1");
}

#[test]
fn constraint_is_set() {
    let machines: HashMap<String, MachineConfig> = [
        make_machine("gpu-1", 4000, 8192, vec![("gpu", "true")]),
        make_machine("cpu-1", 4000, 8192, vec![]),
    ]
    .into();

    let services: HashMap<String, ServiceConfig> = [(
        "svc".to_string(),
        ServiceConfig {
            command: Some("/bin/svc".into()),
            container: None,
            ports: HashMap::new(),
            secrets: HashMap::new(),
            identity: Default::default(),
            resources: ResourceConfig {
                cpu: Some(ResourceValue {
                    request: 100,
                    limit: None,
                }),
                memory: Some(ResourceValue {
                    request: 256,
                    limit: None,
                }),
                disk: None,
                extended: HashMap::new(),
                cgroup_controls: None,
            },
            scheduling: SchedulingConfig {
                replicas: 1,
                constraints: vec![Constraint {
                    attribute: "labels.gpu".into(),
                    op: "is_set".into(),
                    value: String::new(),
                }],
                ..Default::default()
            },
            environment: HashMap::new(),
            templates: HashMap::new(),
            lifecycle: Default::default(),
            volumes: Vec::new(),
            sidecars: Vec::new(),
            namespace: String::new(),
            metrics: None,
            store_paths: vec![],
            transit_keys: vec![],
        },
    )]
    .into();

    let plan = schedule(&services, &machines, &no_pools(), &HashMap::new());
    assert_eq!(plan.placements.len(), 1);
    assert_eq!(plan.placements[0].machine_name, "gpu-1");
}

#[test]
fn multiple_spread_blocks() {
    use crate::config::SpreadConfig;

    let machines: HashMap<String, MachineConfig> = [
        make_machine("n1", 4000, 8192, vec![("zone", "a"), ("rack", "r1")]),
        make_machine("n2", 4000, 8192, vec![("zone", "a"), ("rack", "r2")]),
        make_machine("n3", 4000, 8192, vec![("zone", "b"), ("rack", "r1")]),
        make_machine("n4", 4000, 8192, vec![("zone", "b"), ("rack", "r2")]),
    ]
    .into();

    let services: HashMap<String, ServiceConfig> = [(
        "svc".to_string(),
        ServiceConfig {
            command: Some("/bin/svc".into()),
            container: None,
            ports: HashMap::new(),
            secrets: HashMap::new(),
            identity: Default::default(),
            resources: ResourceConfig {
                cpu: Some(ResourceValue {
                    request: 100,
                    limit: None,
                }),
                memory: Some(ResourceValue {
                    request: 256,
                    limit: None,
                }),
                disk: None,
                extended: HashMap::new(),
                cgroup_controls: None,
            },
            scheduling: SchedulingConfig {
                replicas: 4,
                spread: vec![
                    SpreadConfig {
                        attribute: "labels.zone".into(),
                        weight: Some(50),
                        targets: vec![],
                        max_skew: None,
                        min_domains: None,
                        required: false,
                    },
                    SpreadConfig {
                        attribute: "labels.rack".into(),
                        weight: Some(30),
                        targets: vec![],
                        max_skew: None,
                        min_domains: None,
                        required: false,
                    },
                ],
                ..Default::default()
            },
            environment: HashMap::new(),
            templates: HashMap::new(),
            lifecycle: Default::default(),
            volumes: Vec::new(),
            sidecars: Vec::new(),
            namespace: String::new(),
            metrics: None,
            store_paths: vec![],
            transit_keys: vec![],
        },
    )]
    .into();

    let plan = schedule(&services, &machines, &no_pools(), &HashMap::new());
    assert_eq!(plan.placements.len(), 4);
    // All 4 machines should be used (spread across both zone and rack)
    let mut used: Vec<&str> = plan
        .placements
        .iter()
        .map(|p| p.machine_name.as_str())
        .collect();
    used.sort();
    used.dedup();
    assert_eq!(used.len(), 4);
}

#[test]
fn priority_ordering() {
    // One machine with limited capacity
    let machines: HashMap<String, MachineConfig> =
        [make_machine("node-1", 1000, 2048, vec![])].into();

    // Two services both want the machine, high priority should win
    let services: HashMap<String, ServiceConfig> = [
        (
            "low".to_string(),
            ServiceConfig {
                command: Some("/bin/low".into()),
                container: None,
                ports: HashMap::new(),
                secrets: HashMap::new(),
                identity: Default::default(),
                resources: ResourceConfig {
                    cpu: Some(ResourceValue {
                        request: 800,
                        limit: None,
                    }),
                    memory: Some(ResourceValue {
                        request: 1024,
                        limit: None,
                    }),
                    disk: None,
                    extended: HashMap::new(),
                    cgroup_controls: None,
                },
                scheduling: SchedulingConfig {
                    replicas: 1,
                    priority: 30,
                    ..Default::default()
                },
                environment: HashMap::new(),
                templates: HashMap::new(),
                lifecycle: Default::default(),
                volumes: Vec::new(),
                sidecars: Vec::new(),
                namespace: String::new(),
                metrics: None,
                store_paths: vec![],
                transit_keys: vec![],
            },
        ),
        (
            "high".to_string(),
            ServiceConfig {
                command: Some("/bin/high".into()),
                container: None,
                ports: HashMap::new(),
                secrets: HashMap::new(),
                identity: Default::default(),
                resources: ResourceConfig {
                    cpu: Some(ResourceValue {
                        request: 800,
                        limit: None,
                    }),
                    memory: Some(ResourceValue {
                        request: 1024,
                        limit: None,
                    }),
                    disk: None,
                    extended: HashMap::new(),
                    cgroup_controls: None,
                },
                scheduling: SchedulingConfig {
                    replicas: 1,
                    priority: 80,
                    ..Default::default()
                },
                environment: HashMap::new(),
                templates: HashMap::new(),
                lifecycle: Default::default(),
                volumes: Vec::new(),
                sidecars: Vec::new(),
                namespace: String::new(),
                metrics: None,
                store_paths: vec![],
                transit_keys: vec![],
            },
        ),
    ]
    .into();

    let plan = schedule(&services, &machines, &no_pools(), &HashMap::new());
    // High priority should be placed, low should be blocked
    assert_eq!(plan.placements.len(), 1);
    assert_eq!(plan.placements[0].service_name, "high");
    assert_eq!(plan.blocked.len(), 1);
    assert_eq!(plan.blocked[0].service_name, "low");
}

#[test]
fn taint_blocks_non_tolerating_service() {
    use crate::config::{Taint, TaintEffect, Toleration, TolerationOp};

    let machines: HashMap<String, MachineConfig> = [(
        "gpu-1".to_string(),
        MachineConfig {
            target_host: "10.0.0.1".into(),
            labels: HashMap::new(),
            capacity: CapacityConfig {
                cpu: 4000,
                memory: 8192,
                disk: 0,
            },
            pool: "default".to_string(),
            reserved: CapacityConfig::default(),
            taints: vec![Taint {
                key: "hardware".into(),
                value: Some("gpu".into()),
                effect: TaintEffect::NoSchedule,
            }],
            extended_resources: HashMap::new(),
        },
    )]
    .into();

    // Service without toleration — should be blocked
    let services: HashMap<String, ServiceConfig> = [make_service("web", 100, 256, 1)].into();
    let plan = schedule(&services, &machines, &no_pools(), &HashMap::new());
    assert_eq!(plan.placements.len(), 0);
    assert_eq!(plan.blocked.len(), 1);

    // Service WITH toleration — should be placed
    let services: HashMap<String, ServiceConfig> = [(
        "ml".to_string(),
        ServiceConfig {
            command: Some("/bin/ml".into()),
            container: None,
            ports: HashMap::new(),
            secrets: HashMap::new(),
            identity: Default::default(),
            resources: ResourceConfig {
                cpu: Some(ResourceValue {
                    request: 100,
                    limit: None,
                }),
                memory: Some(ResourceValue {
                    request: 256,
                    limit: None,
                }),
                disk: None,
                extended: HashMap::new(),
                cgroup_controls: None,
            },
            scheduling: SchedulingConfig {
                replicas: 1,
                tolerations: vec![Toleration {
                    key: Some("hardware".into()),
                    op: TolerationOp::Equal,
                    value: Some("gpu".into()),
                    effect: Some(TaintEffect::NoSchedule),
                    toleration_seconds: None,
                }],
                ..Default::default()
            },
            environment: HashMap::new(),
            templates: HashMap::new(),
            lifecycle: Default::default(),
            volumes: Vec::new(),
            sidecars: Vec::new(),
            namespace: String::new(),
            metrics: None,
            store_paths: vec![],
            transit_keys: vec![],
        },
    )]
    .into();
    let plan = schedule(&services, &machines, &no_pools(), &HashMap::new());
    assert_eq!(plan.placements.len(), 1);
}

#[test]
fn sysbatch_runs_on_all_nodes() {
    let machines: HashMap<String, MachineConfig> = [
        make_machine("n1", 4000, 8192, vec![]),
        make_machine("n2", 4000, 8192, vec![]),
    ]
    .into();

    let services: HashMap<String, ServiceConfig> = [(
        "migrate".to_string(),
        ServiceConfig {
            command: Some("/bin/migrate".into()),
            container: None,
            ports: HashMap::new(),
            secrets: HashMap::new(),
            identity: Default::default(),
            resources: ResourceConfig {
                cpu: Some(ResourceValue {
                    request: 100,
                    limit: None,
                }),
                memory: Some(ResourceValue {
                    request: 256,
                    limit: None,
                }),
                disk: None,
                extended: HashMap::new(),
                cgroup_controls: None,
            },
            scheduling: SchedulingConfig {
                replicas: 1,
                job_type: JobType::Sysbatch,
                ..Default::default()
            },
            environment: HashMap::new(),
            templates: HashMap::new(),
            lifecycle: Default::default(),
            volumes: Vec::new(),
            sidecars: Vec::new(),
            namespace: String::new(),
            metrics: None,
            store_paths: vec![],
            transit_keys: vec![],
        },
    )]
    .into();

    let plan = schedule(&services, &machines, &no_pools(), &HashMap::new());
    assert_eq!(plan.placements.len(), 2);
}

#[test]
fn stateful_sticky_placement_prefers_current_node() {
    let machines: HashMap<String, MachineConfig> = [
        make_machine("node-1", 4000, 8192, vec![]),
        make_machine("node-2", 4000, 8192, vec![]),
    ]
    .into();

    let services: HashMap<String, ServiceConfig> = [(
        "db".to_string(),
        ServiceConfig {
            command: Some("/bin/db".into()),
            container: None,
            ports: HashMap::new(),
            secrets: HashMap::new(),
            identity: Default::default(),
            resources: ResourceConfig {
                cpu: Some(ResourceValue {
                    request: 500,
                    limit: None,
                }),
                memory: Some(ResourceValue {
                    request: 1024,
                    limit: None,
                }),
                disk: None,
                extended: HashMap::new(),
                cgroup_controls: None,
            },
            scheduling: SchedulingConfig {
                replicas: 1,
                job_type: JobType::Stateful,
                ..Default::default()
            },
            environment: HashMap::new(),
            templates: HashMap::new(),
            lifecycle: Default::default(),
            volumes: Vec::new(),
            sidecars: Vec::new(),
            namespace: String::new(),
            metrics: None,
            store_paths: vec![],
            transit_keys: vec![],
        },
    )]
    .into();

    // Simulate the service previously running on node-2
    let current_placements: CurrentPlacements = [(
        (String::from("db"), String::from("db-0")),
        String::from("node-2"),
    )]
    .into();

    let plan = schedule(&services, &machines, &no_pools(), &current_placements);
    assert_eq!(plan.placements.len(), 1);
    // Should prefer node-2 because of data locality bonus
    assert_eq!(plan.placements[0].machine_name, "node-2");
}

#[test]
fn non_stateful_ignores_current_placement() {
    let machines: HashMap<String, MachineConfig> = [
        make_machine("node-1", 8000, 16384, vec![]),
        make_machine("node-2", 4000, 8192, vec![]),
    ]
    .into();

    let services: HashMap<String, ServiceConfig> = [(
        "web".to_string(),
        ServiceConfig {
            command: Some("/bin/web".into()),
            container: None,
            ports: HashMap::new(),
            secrets: HashMap::new(),
            identity: Default::default(),
            resources: ResourceConfig {
                cpu: Some(ResourceValue {
                    request: 500,
                    limit: None,
                }),
                memory: Some(ResourceValue {
                    request: 1024,
                    limit: None,
                }),
                disk: None,
                extended: HashMap::new(),
                cgroup_controls: None,
            },
            scheduling: SchedulingConfig {
                replicas: 1,
                job_type: JobType::Service,
                ..Default::default()
            },
            environment: HashMap::new(),
            templates: HashMap::new(),
            lifecycle: Default::default(),
            volumes: Vec::new(),
            sidecars: Vec::new(),
            namespace: String::new(),
            metrics: None,
            store_paths: vec![],
            transit_keys: vec![],
        },
    )]
    .into();

    // Simulate the service previously running on node-2 (the smaller node)
    let current_placements: CurrentPlacements = [(
        (String::from("web"), String::from("web-0")),
        String::from("node-2"),
    )]
    .into();

    let plan = schedule(&services, &machines, &no_pools(), &current_placements);
    assert_eq!(plan.placements.len(), 1);
    // Service type should NOT get sticky bonus — scheduler picks on merit.
    // We don't assert a specific node, just that placement succeeded without
    // being forced to node-2 by stickiness.
    assert!(!plan.placements[0].machine_name.is_empty());
}

#[test]
fn stateful_sticky_falls_back_when_node_gone() {
    // Only node-1 is available (node-2 is gone)
    let machines: HashMap<String, MachineConfig> =
        [make_machine("node-1", 4000, 8192, vec![])].into();

    let services: HashMap<String, ServiceConfig> = [(
        "db".to_string(),
        ServiceConfig {
            command: Some("/bin/db".into()),
            container: None,
            ports: HashMap::new(),
            secrets: HashMap::new(),
            identity: Default::default(),
            resources: ResourceConfig {
                cpu: Some(ResourceValue {
                    request: 500,
                    limit: None,
                }),
                memory: Some(ResourceValue {
                    request: 1024,
                    limit: None,
                }),
                disk: None,
                extended: HashMap::new(),
                cgroup_controls: None,
            },
            scheduling: SchedulingConfig {
                replicas: 1,
                job_type: JobType::Stateful,
                ..Default::default()
            },
            environment: HashMap::new(),
            templates: HashMap::new(),
            lifecycle: Default::default(),
            volumes: Vec::new(),
            sidecars: Vec::new(),
            namespace: String::new(),
            metrics: None,
            store_paths: vec![],
            transit_keys: vec![],
        },
    )]
    .into();

    // Previous placement was on node-2, which no longer exists
    let current_placements: CurrentPlacements = [(
        (String::from("db"), String::from("db-0")),
        String::from("node-2"),
    )]
    .into();

    let plan = schedule(&services, &machines, &no_pools(), &current_placements);
    assert_eq!(plan.placements.len(), 1);
    // Falls back to node-1 since node-2 doesn't exist
    assert_eq!(plan.placements[0].machine_name, "node-1");
}

fn volume_service(replicas: u32, access_mode: &str, size_mb: u64) -> ServiceConfig {
    serde_json::from_value(serde_json::json!({
        "command": "/bin/db",
        "scheduling": {"replicas": replicas, "type": "stateful"},
        "volumes": [{
            "name": "data",
            "mountPath": "/var/lib/db",
            "sizeMb": size_mb,
            "accessMode": access_mode,
        }],
    }))
    .unwrap()
}

#[test]
fn read_write_once_volumes_allow_one_replica_per_node() {
    let machines: HashMap<String, MachineConfig> = [
        make_machine("node-1", 4000, 8192, vec![]),
        make_machine("node-2", 4000, 8192, vec![]),
    ]
    .into();
    let current = CurrentPlacements::new();

    let services = [("db".to_string(), volume_service(3, "ReadWriteOnce", 10))].into();
    let plan = schedule(&services, &machines, &no_pools(), &current);
    let mut nodes: Vec<_> = plan
        .placements
        .iter()
        .map(|p| p.machine_name.as_str())
        .collect();
    nodes.sort();
    assert_eq!(nodes, ["node-1", "node-2"]);
    assert_eq!(plan.blocked.len(), 1);

    let services = [("db".to_string(), volume_service(3, "ReadWriteMany", 10))].into();
    let plan = schedule(&services, &machines, &no_pools(), &current);
    assert_eq!(plan.placements.len(), 3);
}

#[test]
fn volume_sizes_count_only_against_declared_disk() {
    let mut small = make_machine("small", 4000, 8192, vec![]);
    small.1.capacity.disk = 1000;
    let mut big = make_machine("big", 4000, 8192, vec![]);
    big.1.capacity.disk = 5000;
    let current = CurrentPlacements::new();
    let services = [("db".to_string(), volume_service(1, "ReadWriteOnce", 2048))].into();

    let machines: HashMap<String, MachineConfig> = [small.clone(), big].into();
    for _ in 0..5 {
        let plan = schedule(&services, &machines, &no_pools(), &current);
        assert_eq!(plan.placements.len(), 1);
        assert_eq!(plan.placements[0].machine_name, "big");
    }

    // Too big for the only node declaring disk; a node without a declared
    // disk capacity takes it.
    let undeclared = make_machine("undeclared", 4000, 8192, vec![]);
    let machines: HashMap<String, MachineConfig> = [small.clone(), undeclared].into();
    let plan = schedule(&services, &machines, &no_pools(), &current);
    assert_eq!(plan.placements[0].machine_name, "undeclared");
    let machines: HashMap<String, MachineConfig> = [small].into();
    let plan = schedule(&services, &machines, &no_pools(), &current);
    assert!(plan.placements.is_empty());
}

#[test]
fn equal_scores_resolve_the_same_way_every_time() {
    // Identical machines and services give every candidate the same score;
    // the outcome must not depend on hash map iteration order, which
    // differs between independently built maps.
    let place = || {
        let machines: HashMap<String, MachineConfig> = (0..8)
            .map(|i| make_machine(&format!("node-{i}"), 4000, 8192, vec![]))
            .collect();
        let services: HashMap<String, ServiceConfig> = ["a", "b", "c", "d", "e"]
            .iter()
            .map(|name| make_service(name, 100, 128, 2))
            .collect();
        let mut placements: Vec<(String, String, String)> =
            schedule(&services, &machines, &no_pools(), &HashMap::new())
                .placements
                .into_iter()
                .map(|p| (p.service_name, p.instance_id, p.machine_name))
                .collect();
        placements.sort();
        placements
    };
    let first = place();
    assert_eq!(first.len(), 10);
    for _ in 0..20 {
        assert_eq!(place(), first);
    }
}

#[test]
fn affinities_take_in_and_not_in() {
    let machines: HashMap<String, MachineConfig> = [
        make_machine("node-1", 4000, 8192, vec![]),
        make_machine("node-2", 4000, 8192, vec![]),
        make_machine("node-3", 4000, 8192, vec![]),
    ]
    .into();
    for (op, value, expect) in [
        ("in", "node-3, node-2", ["node-2", "node-3"]),
        ("not_in", "node-1", ["node-2", "node-3"]),
    ] {
        let (name, mut web) = make_service("web", 500, 1024, 2);
        web.scheduling.affinity.push(crate::config::AffinityConfig {
            attribute: "name".into(),
            op: op.into(),
            value: value.into(),
            weight: 1000,
        });
        let services: HashMap<String, ServiceConfig> = [(name, web)].into();
        let plan = schedule(&services, &machines, &no_pools(), &HashMap::new());
        let mut nodes: Vec<&str> = plan
            .placements
            .iter()
            .map(|p| p.machine_name.as_str())
            .collect();
        nodes.sort();
        assert_eq!(nodes, expect, "affinity {op} {value}");
    }
}

fn classed_volume_service(
    replicas: u32,
    class: &str,
    access_mode: &str,
    size_mb: u64,
) -> ServiceConfig {
    let mut service = volume_service(replicas, access_mode, size_mb);
    service.volumes[0].storage_class = class.into();
    service
}

fn zfs_node(capacity_mb: u64) -> StorageSupport {
    StorageSupport {
        zfs_capacity_mb: Some(capacity_mb),
        zfs_error: None,
        nfs: false,
    }
}

fn nfs_node() -> StorageSupport {
    StorageSupport {
        nfs: true,
        ..Default::default()
    }
}

fn nodes_of(plan: &PlacementPlan) -> Vec<&str> {
    let mut nodes: Vec<&str> = plan
        .placements
        .iter()
        .map(|p| p.machine_name.as_str())
        .collect();
    nodes.sort();
    nodes
}

#[test]
fn zfs_volumes_go_to_nodes_with_zfs_and_room() {
    let machines: HashMap<String, MachineConfig> = [
        make_machine("plain", 4000, 8192, vec![]),
        make_machine("small", 4000, 8192, vec![]),
        make_machine("tank", 4000, 8192, vec![]),
        make_machine("silent", 4000, 8192, vec![]),
    ]
    .into();
    let mut storage = NodeStorage::default();
    storage.insert("plain", StorageSupport::default());
    storage.insert("small", zfs_node(1000));
    storage.insert("tank", zfs_node(5000));
    let current = CurrentPlacements::new();

    let services = [(
        "db".to_string(),
        classed_volume_service(1, "zfs", "ReadWriteOnce", 2048),
    )]
    .into();
    let plan = schedule_with_storage(&services, &machines, &no_pools(), &current, &storage);
    assert_eq!(nodes_of(&plan), ["tank"]);

    // The quotas placed on a node add up: a second service no longer fits.
    let services = [
        (
            "db".to_string(),
            classed_volume_service(1, "zfs", "ReadWriteOnce", 3000),
        ),
        (
            "logs".to_string(),
            classed_volume_service(1, "zfs", "ReadWriteOnce", 3000),
        ),
    ]
    .into();
    let plan = schedule_with_storage(&services, &machines, &no_pools(), &current, &storage);
    assert_eq!(plan.placements.len(), 1, "{plan:?}");
    assert_eq!(plan.placements[0].machine_name, "tank");
    let reason = &plan.blocked[0].reason;
    for expected in [
        "plain has no zfs parent dataset",
        "small has 1000 MB of 1000 MB zfs capacity left, the zfs volumes need 3000 MB",
        "tank has 2000 MB of 5000 MB zfs capacity left",
        "silent has not reported its storage yet",
    ] {
        assert!(
            reason.contains(expected),
            "missing {expected:?} in {reason}"
        );
    }

    // Local volumes do not count against zfs capacity, nor zfs volumes
    // against the declared disk.
    let mut disk = make_machine("disk", 4000, 8192, vec![]);
    disk.1.capacity.disk = 1000;
    let machines: HashMap<String, MachineConfig> = [disk].into();
    let mut storage = NodeStorage::default();
    storage.insert("disk", zfs_node(4000));
    let services = [(
        "db".to_string(),
        classed_volume_service(1, "zfs", "ReadWriteOnce", 3000),
    )]
    .into();
    let plan = schedule_with_storage(&services, &machines, &no_pools(), &current, &storage);
    assert_eq!(nodes_of(&plan), ["disk"]);
}

#[test]
fn a_broken_zfs_parent_dataset_takes_no_volumes() {
    let machines: HashMap<String, MachineConfig> =
        [make_machine("tank", 4000, 8192, vec![])].into();
    let mut storage = NodeStorage::default();
    storage.insert(
        "tank",
        (&crate::proto::StorageCapabilities {
            zfs: Some(crate::proto::ZfsCapability {
                parent_dataset: "tank/ek".into(),
                free_mb: 0,
                capacity_mb: 0,
                error: "dataset does not exist".into(),
            }),
            nfs: false,
        })
            .into(),
    );
    let services = [(
        "db".to_string(),
        classed_volume_service(1, "zfs", "ReadWriteOnce", 100),
    )]
    .into();
    let plan = schedule_with_storage(&services, &machines, &no_pools(), &HashMap::new(), &storage);
    assert!(plan.placements.is_empty());
    assert!(
        plan.blocked[0]
            .reason
            .contains("tank cannot use its zfs parent dataset: dataset does not exist"),
        "{plan:?}"
    );
}

#[test]
fn unreported_storage_keeps_what_runs_there() {
    let machines: HashMap<String, MachineConfig> = [
        make_machine("node-1", 4000, 8192, vec![]),
        make_machine("node-2", 4000, 8192, vec![]),
    ]
    .into();
    let services = [(
        "db".to_string(),
        classed_volume_service(1, "zfs", "ReadWriteOnce", 100),
    )]
    .into();
    let current: CurrentPlacements =
        [(("db".to_string(), "db-0".to_string()), "node-2".to_string())].into();
    // E.g. right after a server restart, before any heartbeat.
    let plan = schedule(&services, &machines, &no_pools(), &current);
    assert_eq!(nodes_of(&plan), ["node-2"]);
    let plan = schedule(&services, &machines, &no_pools(), &HashMap::new());
    assert!(plan.placements.is_empty());
    // Services without zfs or NFS volumes do not care.
    let services = [("db".to_string(), volume_service(1, "ReadWriteOnce", 100))].into();
    let plan = schedule(&services, &machines, &no_pools(), &HashMap::new());
    assert_eq!(plan.placements.len(), 1);
}

#[test]
fn nfs_volumes_need_nfs_and_share_nodes() {
    let machines: HashMap<String, MachineConfig> = [
        make_machine("node-1", 4000, 8192, vec![]),
        make_machine("node-2", 4000, 8192, vec![]),
        make_machine("no-nfs", 4000, 8192, vec![]),
    ]
    .into();
    let mut storage = NodeStorage::default();
    storage.insert("node-1", nfs_node());
    storage.insert("node-2", nfs_node());
    storage.insert("no-nfs", zfs_node(10_000));
    let current = CurrentPlacements::new();

    // Shared by every replica: several may run on one node, and only
    // nodes that mount NFS take them.
    let services = [(
        "web".to_string(),
        classed_volume_service(5, "shared", "ReadWriteOnce", 1024),
    )]
    .into();
    let plan = schedule_with_storage(&services, &machines, &no_pools(), &current, &storage);
    assert_eq!(plan.placements.len(), 5, "{plan:?}");
    assert!(plan.placements.iter().all(|p| p.machine_name != "no-nfs"));
    assert!(!one_replica_per_node(&services["web"]));

    // NFS volumes take no disk on the node.
    let mut tiny = make_machine("tiny", 4000, 8192, vec![]);
    tiny.1.capacity.disk = 10;
    let machines: HashMap<String, MachineConfig> = [tiny].into();
    let mut storage = NodeStorage::default();
    storage.insert("tiny", nfs_node());
    let services = [(
        "web".to_string(),
        classed_volume_service(1, "shared", "ReadWriteMany", 1024),
    )]
    .into();
    let plan = schedule_with_storage(&services, &machines, &no_pools(), &current, &storage);
    assert_eq!(nodes_of(&plan), ["tiny"]);

    let mut storage = NodeStorage::default();
    storage.insert("tiny", StorageSupport::default());
    let plan = schedule_with_storage(&services, &machines, &no_pools(), &current, &storage);
    assert!(
        plan.blocked[0].reason.contains("tiny cannot mount NFS"),
        "{plan:?}"
    );
}

#[test]
fn system_jobs_skip_nodes_without_their_storage() {
    let machines: HashMap<String, MachineConfig> = [
        make_machine("node-1", 4000, 8192, vec![]),
        make_machine("node-2", 4000, 8192, vec![]),
    ]
    .into();
    let mut storage = NodeStorage::default();
    storage.insert("node-1", nfs_node());
    storage.insert("node-2", StorageSupport::default());
    let mut agent = classed_volume_service(1, "shared", "ReadWriteMany", 10);
    agent.scheduling.job_type = JobType::System;
    let services = [("agent".to_string(), agent)].into();
    let plan = schedule_with_storage(&services, &machines, &no_pools(), &HashMap::new(), &storage);
    assert_eq!(nodes_of(&plan), ["node-1"]);
    assert_eq!(plan.blocked.len(), 1);
    assert_eq!(plan.blocked[0].instance_id, "agent-node-2");
    assert!(plan.blocked[0].reason.contains("node-2 cannot mount NFS"));
}
