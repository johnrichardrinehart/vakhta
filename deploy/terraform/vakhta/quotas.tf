# Enforce sane per-provider quotas inside vakhtad across all compute tiers.
# Administrators can also adjust or inspect these live via `vakhta compute quotas`
# and `vakhta compute quota-set`.

resource "vakhta_provider_quota" "mycelium" {
  provider_name            = "mycelium"
  enabled                  = true
  max_concurrent_leases    = 8
  max_daily_provisions     = 100
  max_ttl_secs             = 14400 # 4 hours
  daily_budget_usd_cents   = 0
  monthly_budget_usd_cents = 0
}

resource "vakhta_provider_quota" "tailscale" {
  provider_name            = "tailscale"
  enabled                  = var.enable_tailscale
  max_concurrent_leases    = 4
  max_daily_provisions     = 40
  max_ttl_secs             = 3600 # 1 hour
  daily_budget_usd_cents   = 0
  monthly_budget_usd_cents = 0
}

resource "vakhta_provider_quota" "nixbuild" {
  provider_name            = "nixbuild"
  enabled                  = var.enable_nixbuild
  max_concurrent_leases    = 2
  max_daily_provisions     = 25
  max_ttl_secs             = 1800  # 30 minutes
  daily_budget_usd_cents   = 1500  # $15/day
  monthly_budget_usd_cents = 10000 # $100/month
}

resource "vakhta_provider_quota" "gce" {
  provider_name            = "gce"
  enabled                  = var.enable_gce
  max_concurrent_leases    = 2
  max_daily_provisions     = 10
  max_ttl_secs             = 7200  # 2 hours
  daily_budget_usd_cents   = 2500  # $25/day
  monthly_budget_usd_cents = 15000 # $150/month
  max_vcpus_per_instance   = 16
  allowed_regions = [
    "us-east4",
    "us-east1",
    "us-central1",
    "europe-west4",
  ]
  allowed_instance_types = [
    "c3d-standard-4",
    "c3d-standard-8",
    "c3d-standard-16",
    "n2d-standard-4",
    "n2d-standard-8",
    "c3-standard-4",
    "c3-standard-8",
  ]
}

resource "vakhta_provider_quota" "exe_dev" {
  provider_name            = "exe_dev"
  enabled                  = var.enable_exe_dev
  max_concurrent_leases    = 4
  max_daily_provisions     = 30
  max_ttl_secs             = 3600 # 1 hour
  daily_budget_usd_cents   = 1000 # $10/day
  monthly_budget_usd_cents = 5000 # $50/month
  max_vcpus_per_instance   = 8
  allowed_regions = [
    "us-east",
    "us-west",
    "eu-central",
  ]
  allowed_instance_types = [
    "exe-vm-sm",
    "exe-vm-md",
    "exe-vm-sev",
    "exe-vm-tdx",
  ]
}

resource "vakhta_provider_quota" "prod_audit" {
  provider_name            = "prod_audit"
  enabled                  = true
  max_concurrent_leases    = 2
  max_daily_provisions     = 20
  max_ttl_secs             = 1800 # 30 minutes
  daily_budget_usd_cents   = 0
  monthly_budget_usd_cents = 0
}
