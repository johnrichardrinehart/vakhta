data "vakhta_provider_quota_report" "all" {
  depends_on = [
    vakhta_provider_quota.mycelium,
    vakhta_provider_quota.tailscale,
    vakhta_provider_quota.nixbuild,
    vakhta_provider_quota.gce,
    vakhta_provider_quota.exe_dev,
    vakhta_provider_quota.prod_audit,
  ]
}

data "vakhta_compute_catalog" "current" {
  depends_on = [
    vakhta_compute_provider.tailscale,
    vakhta_compute_provider.gce,
    vakhta_compute_provider.exe_dev,
    vakhta_compute_provider.nixbuild,
    vakhta_compute_target.framie,
    vakhta_compute_target.neocache_k3s,
  ]
}

output "quota_report" {
  description = "Live per-provider quota policies and rolling usage reported by vakhtad."
  value       = data.vakhta_provider_quota_report.all.quotas
}

output "compute_catalog" {
  description = "Live compute catalog status after Terraform reconciliation."
  value       = data.vakhta_compute_catalog.current
}
