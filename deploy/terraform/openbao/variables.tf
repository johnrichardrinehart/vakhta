variable "openbao_address" {
  type        = string
  default     = "http://127.0.0.1:8200"
  description = "OpenBao API address (use an SSH tunnel to DO 127.0.0.1:8200 or an internal HTTPS address)."
}

variable "openbao_kv_mount" {
  type        = string
  default     = "secret"
  description = "OpenBao KV v2 secrets engine mount path."
}

variable "enable_tailscale_secret" {
  type        = bool
  default     = true
  description = "Seed secret/vakhta/tailscale from tailscale_secret_file."
}

variable "tailscale_secret_file" {
  type        = string
  default     = "/tmp/vakhta-tailscale.json"
  description = "Path to operator-staged JSON file with tailnet, oauth_client_id, and oauth_client_secret."
}

variable "enable_gcp_secret" {
  type        = bool
  default     = true
  description = "Seed secret/vakhta/gcp from gcp_sa_secret_file."
}

variable "gcp_sa_secret_file" {
  type        = string
  default     = "/tmp/vakhta-gcp-sa.json"
  description = "Path to operator-staged GCP Service Account JSON key file."
}

variable "enable_exedev_secret" {
  type        = bool
  default     = true
  description = "Seed secret/vakhta/exedev from exedev_secret_file."
}

variable "exedev_secret_file" {
  type        = string
  default     = "/tmp/vakhta-exedev.json"
  description = "Path to operator-staged JSON file with api_token (and optional api_base, default_image_uri)."
}

variable "enable_nixbuild_secret" {
  type        = bool
  default     = true
  description = "Seed secret/vakhta/nixbuild from nixbuild_secret_file."
}

variable "nixbuild_secret_file" {
  type        = string
  default     = "/tmp/vakhta-nixbuild.json"
  description = "Path to operator-staged JSON file with ssh_private_key (or token) for nixbuild.net."
}

variable "enable_gcp_cloud_guardrails" {
  type        = bool
  default     = false
  description = "Create GCP billing budget, per-region vCPU quota preferences, and least-privilege IAM role."
}

variable "gcp_project_id" {
  type        = string
  default     = ""
  description = "GCP project ID for cloud-side quotas and IAM guardrails."
}

variable "gcp_billing_account_id" {
  type        = string
  default     = ""
  description = "GCP billing account ID (format XXXXXX-XXXXXX-XXXXXX) for monthly spend budget alerts."
}

variable "gcp_monthly_budget_usd" {
  type        = number
  default     = 150
  description = "Monthly GCP billing alert cap in USD matching vakhtad's GCE monthly budget."
}

variable "gcp_max_spot_vcpus" {
  type        = number
  default     = 32
  description = "Cloud-side GCE Spot/Preemptible C3D vCPU cap per region."
}

variable "gcp_max_ondemand_vcpus" {
  type        = number
  default     = 16
  description = "Cloud-side GCE on-demand C3D vCPU cap per region."
}

variable "gcp_quota_regions" {
  type        = list(string)
  default     = ["us-east4", "us-east1", "us-central1", "europe-west4"]
  description = "GCP regions where cloud-side vCPU quota caps are applied."
}
