output "openbao_kv_mount" {
  description = "OpenBao KV v2 mount containing vakhta compute provider secrets."
  value       = var.openbao_kv_mount
}

output "provider_secret_refs" {
  description = "Non-secret OpenBao KV references and versions consumed by deploy/terraform/vakhta."
  value = {
    tailscale = var.enable_tailscale_secret ? {
      mount   = var.openbao_kv_mount
      path    = data.vault_kv_secret_v2.tailscale[0].name
      version = data.vault_kv_secret_v2.tailscale[0].version
    } : null
    gce = var.enable_gcp_secret ? {
      mount   = var.openbao_kv_mount
      path    = data.vault_kv_secret_v2.gcp[0].name
      version = data.vault_kv_secret_v2.gcp[0].version
    } : null
    exe_dev = var.enable_exedev_secret ? {
      mount   = var.openbao_kv_mount
      path    = data.vault_kv_secret_v2.exedev[0].name
      version = data.vault_kv_secret_v2.exedev[0].version
    } : null
    nixbuild = var.enable_nixbuild_secret ? {
      mount   = var.openbao_kv_mount
      path    = data.vault_kv_secret_v2.nixbuild[0].name
      version = data.vault_kv_secret_v2.nixbuild[0].version
    } : null
  }
}

output "gcp_project_id" {
  description = "Non-secret GCP project_id resolved from OpenBao (if seeded)."
  value       = var.enable_gcp_secret ? nonsensitive(try(data.vault_kv_secret_v2.gcp[0].data["project_id"], var.gcp_project_id)) : var.gcp_project_id
}

output "tailscale_tailnet" {
  description = "Non-secret Tailscale tailnet name resolved from OpenBao (if seeded)."
  value       = var.enable_tailscale_secret ? nonsensitive(try(data.vault_kv_secret_v2.tailscale[0].data["tailnet"], "")) : ""
}
