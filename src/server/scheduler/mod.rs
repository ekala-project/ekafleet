#![allow(dead_code)]

mod constraints;
mod scoring;
#[cfg(test)]
mod tests;

use std::collections::HashMap;

use crate::config::{
    AffinityConfig, JobType, MachineConfig, NodePoolConfig, ResourceConfig, SchedulerAlgorithm,
    ServiceConfig,
};

use constraints::{passes_constraints, passes_required_spreads, passes_taints};
use scoring::{compute_score, find_preemption_candidate};

/// Maps (service_name, instance_id) → machine_name for currently-running instances.
/// Used to provide data-locality scoring for Stateful jobs.
pub type CurrentPlacements = HashMap<(String, String), String>;

/// Resources held on nodes by replicas the scheduler does not place, keyed
/// by node: blue's replicas while a blue-green cutover runs. They count
/// against the node's capacity but cannot be preempted or spread against.
pub type Reserved = HashMap<String, Vec<ResourceRequirements>>;

/// Result of scheduling: which services go to which machines.
#[derive(Debug, Clone)]
pub struct PlacementPlan {
    pub placements: Vec<Placement>,
    pub blocked: Vec<BlockedPlacement>,
    pub preemptions: Vec<Preemption>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Placement {
    pub service_name: String,
    pub instance_id: String,
    pub machine_name: String,
}

#[derive(Debug, Clone)]
pub struct BlockedPlacement {
    pub service_name: String,
    pub instance_id: String,
    pub reason: String,
}

#[derive(Debug, Clone)]
pub struct Preemption {
    pub evicted_service: String,
    pub evicted_instance_id: String,
    pub machine_name: String,
    pub reason: String,
}

/// Flattened resource requirements extracted from a service's ResourceConfig.
#[derive(Debug, Clone)]
pub struct ResourceRequirements {
    pub cpu: u64,
    pub memory: u64,
    pub disk: u64,
    /// Total size of the service's volumes (MB). Counted against a node's
    /// disk only when the node declares a disk capacity.
    pub volume_disk: u64,
    pub extended: HashMap<String, u64>,
}

impl ResourceRequirements {
    pub fn from_config(resources: &ResourceConfig) -> Self {
        Self {
            cpu: resources.cpu.as_ref().map(|r| r.request).unwrap_or(0),
            memory: resources.memory.as_ref().map(|r| r.request).unwrap_or(0),
            disk: resources.disk.as_ref().map(|r| r.request).unwrap_or(0),
            volume_disk: 0,
            extended: resources.extended.clone(),
        }
    }

    /// The requirements of a service: its resources plus its volumes.
    pub fn for_service(service: &ServiceConfig) -> Self {
        Self {
            volume_disk: service.volumes.iter().map(|v| v.size_mb).sum(),
            ..Self::from_config(&service.resources)
        }
    }
}

/// Whether a service keeps per-node state that two replicas on one node
/// would share: a `ReadWriteOnce` volume.
pub fn one_replica_per_node(service: &ServiceConfig) -> bool {
    service
        .volumes
        .iter()
        .any(|v| v.access_mode == crate::config::VolumeAccessMode::ReadWriteOnce)
}

/// A machine candidate during scheduling with tracked allocated resources.
#[derive(Debug, Clone)]
struct Candidate {
    pub(crate) name: String,
    pub(crate) config: MachineConfig,
    pub(crate) pool: String,
    pub(crate) merged_labels: HashMap<String, String>,
    pub(crate) schedulable_cpu: u64,
    pub(crate) schedulable_memory: u64,
    pub(crate) schedulable_disk: u64,
    pub(crate) allocated_cpu: u64,
    pub(crate) allocated_memory: u64,
    pub(crate) allocated_disk: u64,
    pub(crate) assigned_services: Vec<String>,
    pub(crate) extended_resources: HashMap<String, u64>,
    pub(crate) allocated_extended: HashMap<String, u64>,
}

impl Candidate {
    fn available_cpu(&self) -> u64 {
        self.schedulable_cpu.saturating_sub(self.allocated_cpu)
    }

    fn available_memory(&self) -> u64 {
        self.schedulable_memory
            .saturating_sub(self.allocated_memory)
    }

    fn available_disk(&self) -> u64 {
        self.schedulable_disk.saturating_sub(self.allocated_disk)
    }

    /// The disk `reqs` take here: volumes count only on nodes that declare
    /// a disk capacity.
    fn disk_for(&self, reqs: &ResourceRequirements) -> u64 {
        if self.schedulable_disk > 0 {
            reqs.disk + reqs.volume_disk
        } else {
            reqs.disk
        }
    }

    fn utilization(&self) -> f64 {
        if self.schedulable_cpu == 0 && self.schedulable_memory == 0 {
            return 0.0;
        }
        let cpu_util = if self.schedulable_cpu > 0 {
            self.allocated_cpu as f64 / self.schedulable_cpu as f64
        } else {
            0.0
        };
        let mem_util = if self.schedulable_memory > 0 {
            self.allocated_memory as f64 / self.schedulable_memory as f64
        } else {
            0.0
        };
        (cpu_util + mem_util) / 2.0
    }

    /// Allocate resources for a service on this candidate.
    fn allocate(&mut self, reqs: &ResourceRequirements, service_name: &str) {
        self.allocated_cpu += reqs.cpu;
        self.allocated_memory += reqs.memory;
        self.allocated_disk += self.disk_for(reqs);
        for (key, val) in &reqs.extended {
            *self.allocated_extended.entry(key.clone()).or_insert(0) += val;
        }
        self.assigned_services.push(service_name.to_string());
    }

    /// Deallocate resources for a service from this candidate.
    fn deallocate(&mut self, reqs: &ResourceRequirements, service_name: &str) {
        self.allocated_cpu = self.allocated_cpu.saturating_sub(reqs.cpu);
        self.allocated_memory = self.allocated_memory.saturating_sub(reqs.memory);
        self.allocated_disk = self.allocated_disk.saturating_sub(self.disk_for(reqs));
        for (key, val) in &reqs.extended {
            if let Some(alloc) = self.allocated_extended.get_mut(key) {
                *alloc = alloc.saturating_sub(*val);
            }
        }
        self.assigned_services.retain(|s| s != service_name);
    }

    /// Count resources held by a replica this scheduling run does not
    /// place. Unlike [`Self::allocate`] it assigns no service, so the
    /// replica is neither preempted nor seen by spread or anti-affinity.
    fn reserve(&mut self, reqs: &ResourceRequirements) {
        self.allocated_cpu += reqs.cpu;
        self.allocated_memory += reqs.memory;
        self.allocated_disk += self.disk_for(reqs);
        for (key, val) in &reqs.extended {
            *self.allocated_extended.entry(key.clone()).or_insert(0) += val;
        }
    }

    /// Check if this candidate has enough resources for the given requirements.
    fn has_resources_for(&self, reqs: &ResourceRequirements) -> bool {
        self.available_cpu() >= reqs.cpu
            && self.available_memory() >= reqs.memory
            && self.available_disk() >= self.disk_for(reqs)
            && reqs.extended.iter().all(|(key, needed)| {
                let total = self.extended_resources.get(key).copied().unwrap_or(0);
                let used = self.allocated_extended.get(key).copied().unwrap_or(0);
                total.saturating_sub(used) >= *needed
            })
    }
}

/// Schedule all services across available machines.
pub fn schedule(
    services: &HashMap<String, ServiceConfig>,
    machines: &HashMap<String, MachineConfig>,
    node_pools: &HashMap<String, NodePoolConfig>,
    current_placements: &CurrentPlacements,
) -> PlacementPlan {
    schedule_around(
        services,
        machines,
        node_pools,
        current_placements,
        &Reserved::new(),
    )
}

/// Schedule all services across available machines, around the resources
/// `reserved` already holds on them.
pub fn schedule_around(
    services: &HashMap<String, ServiceConfig>,
    machines: &HashMap<String, MachineConfig>,
    node_pools: &HashMap<String, NodePoolConfig>,
    current_placements: &CurrentPlacements,
    reserved: &Reserved,
) -> PlacementPlan {
    let mut candidates: Vec<Candidate> = machines
        .iter()
        .map(|(name, config)| {
            // Merge pool labels with machine labels (machine wins on conflict)
            let mut merged_labels = node_pools
                .get(&config.pool)
                .map(|p| p.labels.clone())
                .unwrap_or_default();
            merged_labels.extend(config.labels.iter().map(|(k, v)| (k.clone(), v.clone())));

            Candidate {
                name: name.clone(),
                pool: config.pool.clone(),
                merged_labels,
                schedulable_cpu: config.capacity.cpu.saturating_sub(config.reserved.cpu),
                schedulable_memory: config
                    .capacity
                    .memory
                    .saturating_sub(config.reserved.memory),
                schedulable_disk: config.capacity.disk.saturating_sub(config.reserved.disk),
                extended_resources: config.extended_resources.clone(),
                config: config.clone(),
                allocated_cpu: 0,
                allocated_memory: 0,
                allocated_disk: 0,
                assigned_services: Vec::new(),
                allocated_extended: HashMap::new(),
            }
        })
        .collect();
    // Machines and services come from hash maps, whose order changes from
    // one process (or parsed config) to the next. Order both by name so
    // equal scores always resolve the same way and instances don't move
    // around between reconciliations.
    candidates.sort_by(|a, b| a.name.cmp(&b.name));
    for candidate in &mut candidates {
        for reqs in reserved.get(&candidate.name).into_iter().flatten() {
            candidate.reserve(reqs);
        }
    }

    // Pre-compute pool algorithms for quick lookup
    let pool_algorithms: HashMap<String, &SchedulerAlgorithm> = node_pools
        .iter()
        .filter_map(|(name, cfg)| cfg.scheduler_algorithm.as_ref().map(|a| (name.clone(), a)))
        .collect();

    let mut placements = Vec::new();
    let mut blocked = Vec::new();
    let mut preemptions = Vec::new();

    // Schedule system jobs first (run on all matching nodes),
    // then services, stateful, batch
    let mut service_list: Vec<(&str, &ServiceConfig)> = services
        .iter()
        .map(|(name, cfg)| (name.as_str(), cfg))
        .collect();

    service_list.sort_by(|(a_name, a), (b_name, b)| {
        // Higher priority first
        b.scheduling
            .priority
            .cmp(&a.scheduling.priority)
            .then_with(|| {
                // Then by job type: System/Sysbatch first
                let type_order = |jt: &JobType| match jt {
                    JobType::System => 0,
                    JobType::Sysbatch => 1,
                    JobType::Service => 2,
                    JobType::Stateful => 3,
                    JobType::Batch => 4,
                };
                type_order(&a.scheduling.job_type).cmp(&type_order(&b.scheduling.job_type))
            })
            .then_with(|| a_name.cmp(b_name))
    });

    for (service_name, service_cfg) in service_list {
        let scheduling = &service_cfg.scheduling;
        let reqs = ResourceRequirements::for_service(service_cfg);
        let exclusive = one_replica_per_node(service_cfg);

        // Expand pool preference into a synthetic affinity
        let mut affinities = scheduling.affinity.clone();
        if let Some(ref pool_name) = scheduling.pool {
            affinities.push(AffinityConfig {
                attribute: "pool".to_string(),
                op: "=".to_string(),
                value: pool_name.clone(),
                weight: 50,
            });
        }

        // Determine pool algorithm if service prefers a specific pool
        let pool_algorithm = scheduling
            .pool
            .as_ref()
            .and_then(|p| pool_algorithms.get(p).copied());

        match scheduling.job_type {
            JobType::System | JobType::Sysbatch => {
                // System jobs run on every matching machine
                let matching: Vec<usize> = candidates
                    .iter()
                    .enumerate()
                    .filter(|(_, c)| passes_constraints(c, &scheduling.constraints, service_name))
                    .filter(|(_, c)| passes_taints(c, &scheduling.tolerations))
                    .filter(|(_, c)| {
                        passes_required_spreads(c, &scheduling.spread, service_name, &candidates)
                    })
                    .filter(|(_, c)| c.has_resources_for(&reqs))
                    .map(|(i, _)| i)
                    .collect();

                for idx in matching {
                    let instance_id = format!("{}-{}", service_name, candidates[idx].name);
                    placements.push(Placement {
                        service_name: service_name.to_string(),
                        instance_id: instance_id.clone(),
                        machine_name: candidates[idx].name.clone(),
                    });
                    candidates[idx].allocate(&reqs, service_name);
                }
            }
            _ => {
                // Filter + Score placement for replicated services
                for replica in 0..scheduling.replicas {
                    let instance_id = format!("{}-{}", service_name, replica);

                    // Phase 1: Filter
                    let filtered: Vec<usize> = candidates
                        .iter()
                        .enumerate()
                        .filter(|(_, c)| {
                            passes_constraints(c, &scheduling.constraints, service_name)
                        })
                        .filter(|(_, c)| passes_taints(c, &scheduling.tolerations))
                        .filter(|(_, c)| {
                            passes_required_spreads(
                                c,
                                &scheduling.spread,
                                service_name,
                                &candidates,
                            )
                        })
                        .filter(|(_, c)| {
                            !exclusive || !c.assigned_services.iter().any(|s| s == service_name)
                        })
                        .filter(|(_, c)| c.has_resources_for(&reqs))
                        .map(|(i, _)| i)
                        .collect();

                    if filtered.is_empty() {
                        // Attempt preemption
                        if let Some((preempt_idx, evicted)) = find_preemption_candidate(
                            &candidates,
                            &scheduling.constraints,
                            &scheduling.tolerations,
                            service_name,
                            scheduling.priority,
                            &reqs,
                            services,
                        ) && !(exclusive
                            && candidates[preempt_idx]
                                .assigned_services
                                .iter()
                                .any(|s| s == service_name))
                        {
                            for ev in &evicted {
                                preemptions.push(ev.clone());
                                let ev_reqs = ResourceRequirements::for_service(
                                    &services[&ev.evicted_service],
                                );
                                candidates[preempt_idx].deallocate(&ev_reqs, &ev.evicted_service);
                            }

                            placements.push(Placement {
                                service_name: service_name.to_string(),
                                instance_id,
                                machine_name: candidates[preempt_idx].name.clone(),
                            });
                            candidates[preempt_idx].allocate(&reqs, service_name);
                            continue;
                        }

                        tracing::warn!(
                            service = service_name,
                            replica,
                            "No machines satisfy constraints"
                        );
                        blocked.push(BlockedPlacement {
                            service_name: service_name.to_string(),
                            instance_id,
                            reason: "no feasible machines".to_string(),
                        });
                        continue;
                    }

                    // Data locality: for Stateful jobs, look up the current
                    // machine so the scorer can prefer it.
                    let current_machine = if scheduling.job_type == JobType::Stateful {
                        current_placements
                            .get(&(service_name.to_string(), instance_id.clone()))
                            .map(|m| m.as_str())
                    } else {
                        None
                    };

                    // Phase 2: Score
                    let mut scored: Vec<(usize, f64)> = filtered
                        .into_iter()
                        .map(|i| {
                            let score = compute_score(
                                &candidates[i],
                                service_name,
                                &candidates,
                                &affinities,
                                &scheduling.spread,
                                &scheduling.service_affinity,
                                pool_algorithm,
                                current_machine,
                            );
                            (i, score)
                        })
                        .collect();

                    // Phase 3: Select best
                    scored
                        .sort_by(|a, b| b.1.partial_cmp(&a.1).unwrap_or(std::cmp::Ordering::Equal));

                    if let Some(&(best_idx, _score)) = scored.first() {
                        placements.push(Placement {
                            service_name: service_name.to_string(),
                            instance_id,
                            machine_name: candidates[best_idx].name.clone(),
                        });
                        candidates[best_idx].allocate(&reqs, service_name);
                    }
                }
            }
        }
    }

    PlacementPlan {
        placements,
        blocked,
        preemptions,
    }
}
