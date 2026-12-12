# Cloud-provider-side guardrails complementing vakhtad's in-daemon quotas.
#
# - GCP: Hard monthly billing budget, per-region GCE vCPU quota caps via Cloud Quotas API,
#   and a least-privilege custom IAM role for vakhtad's Confidential VM service account.
# - Tailscale: Create the OAuth client in Tailscale Admin Console scoped strictly to
#   `devices:core`, `auth_keys` (restricted to `tag:vakhta-session`), and `policy_file`.
# - exe.dev & nixbuild.net: Configure matching account-level monthly spend limits in each
#   provider's billing settings; vakhtad enforces strict concurrency, TTL, daily provision,
#   and rolling USD budget ceilings in front of every request.

resource "google_project_iam_custom_role" "vakhta_compute_driver" {
  count       = var.enable_gcp_cloud_guardrails && var.gcp_project_id != "" ? 1 : 0
  project     = var.gcp_project_id
  role_id     = "vakhtaComputeDriver"
  title       = "Vakhta Ephemeral Confidential Compute Driver"
  description = "Least-privilege permissions for vakhtad to launch and destroy TTL-bounded GCE Confidential VMs."
  permissions = [
    "compute.disks.create",
    "compute.images.useReadOnly",
    "compute.instances.create",
    "compute.instances.delete",
    "compute.instances.get",
    "compute.instances.list",
    "compute.instances.setLabels",
    "compute.instances.setMetadata",
    "compute.subnetworks.use",
    "compute.subnetworks.useExternalIp",
    "compute.zoneOperations.get",
  ]
}

resource "google_billing_budget" "vakhta_monthly_cap" {
  count           = var.enable_gcp_cloud_guardrails && var.gcp_billing_account_id != "" && var.gcp_project_id != "" ? 1 : 0
  billing_account = var.gcp_billing_account_id
  display_name    = "Vakhta Compute Monthly Cap (${var.gcp_project_id})"

  budget_filter {
    projects = ["projects/${var.gcp_project_id}"]
  }

  amount {
    specified_amount {
      currency_code = "USD"
      units         = tostring(var.gcp_monthly_budget_usd)
    }
  }

  threshold_rules {
    threshold_percent = 0.5
  }
  threshold_rules {
    threshold_percent = 0.8
  }
  threshold_rules {
    threshold_percent = 0.95
  }
  threshold_rules {
    threshold_percent = 1.0
  }
}

resource "google_cloud_quotas_quota_preference" "gce_spot_c3d_vcpus" {
  for_each = var.enable_gcp_cloud_guardrails && var.gcp_project_id != "" ? toset(var.gcp_quota_regions) : toset([])

  parent        = "projects/${var.gcp_project_id}/locations/global"
  name          = "vakhta-spot-c3d-vcpus-${each.key}"
  service       = "compute.googleapis.com"
  quota_id      = "PREEMPTIBLE-C3D-CPUS-per-project-region"
  justification = "Cap vakhta ephemeral Spot Confidential VM burst capacity in ${each.key}."

  dimensions = {
    region = each.key
  }

  quota_config {
    preferred_value = var.gcp_max_spot_vcpus
  }
}

resource "google_cloud_quotas_quota_preference" "gce_ondemand_c3d_vcpus" {
  for_each = var.enable_gcp_cloud_guardrails && var.gcp_project_id != "" ? toset(var.gcp_quota_regions) : toset([])

  parent        = "projects/${var.gcp_project_id}/locations/global"
  name          = "vakhta-ondemand-c3d-vcpus-${each.key}"
  service       = "compute.googleapis.com"
  quota_id      = "C3D-CPUS-per-project-region"
  justification = "Cap vakhta on-demand Confidential VM capacity in ${each.key}."

  dimensions = {
    region = each.key
  }

  quota_config {
    preferred_value = var.gcp_max_ondemand_vcpus
  }
}
