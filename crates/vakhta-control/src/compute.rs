use vakhta_core::compute::{
    ComputeError, ComputeHost, ComputeRegistry, PlacementDecision, WorkloadSpec,
};

/// Control-plane helper operations for the capability- and trust-tiered compute fabric.
pub struct ComputeFabric;

impl ComputeFabric {
    /// Register or update a compute host in the authoritative registry.
    pub fn register_host(
        registry: &mut ComputeRegistry,
        host: ComputeHost,
    ) -> Result<ComputeHost, ComputeError> {
        registry.register_host(host)
    }

    /// Return all registered compute hosts in deterministic host ID order.
    #[must_use]
    pub fn list_hosts(registry: &ComputeRegistry) -> Vec<ComputeHost> {
        registry.list_hosts()
    }

    /// Select an eligible compute host and build a concrete isolation launch specification.
    pub fn schedule_workload(
        registry: &ComputeRegistry,
        spec: &WorkloadSpec,
    ) -> Result<PlacementDecision, ComputeError> {
        registry.schedule(spec)
    }
}
