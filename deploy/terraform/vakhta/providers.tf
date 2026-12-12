# Bind all external compute providers in vakhtad to their OpenBao KV paths.
# Non-secret attributes (tailnet, project_id) are read from the OpenBao data
# sources in data.tf; vakhtad hydrates the actual credentials directly from OpenBao.

resource "vakhta_compute_provider" "tailscale" {
  count            = var.enable_tailscale ? 1 : 0
  provider_name    = "tailscale"
  enabled          = true
  openbao_kv_mount = var.openbao_kv_mount
  openbao_kv_path  = data.vault_kv_secret_v2.tailscale[0].name
  settings = merge(
    {},
    try(nonsensitive(data.vault_kv_secret_v2.tailscale[0].data["tailnet"]), "") != "" ? {
      tailnet = nonsensitive(data.vault_kv_secret_v2.tailscale[0].data["tailnet"])
    } : {},
  )
}

resource "vakhta_compute_provider" "gce" {
  count            = var.enable_gce ? 1 : 0
  provider_name    = "gce"
  enabled          = true
  openbao_kv_mount = var.openbao_kv_mount
  openbao_kv_path  = data.vault_kv_secret_v2.gcp[0].name
  settings = merge(
    {
      default_zone_suffix = var.gce_default_zone_suffix
      use_spot_vm         = tostring(var.gce_use_spot_vm)
    },
    try(nonsensitive(data.vault_kv_secret_v2.gcp[0].data["project_id"]), "") != "" ? {
      project_id = nonsensitive(data.vault_kv_secret_v2.gcp[0].data["project_id"])
    } : {},
  )
}

resource "vakhta_compute_provider" "exe_dev" {
  count            = var.enable_exe_dev ? 1 : 0
  provider_name    = "exe_dev"
  enabled          = true
  openbao_kv_mount = var.openbao_kv_mount
  openbao_kv_path  = data.vault_kv_secret_v2.exedev[0].name
  settings = {
    api_base          = var.exedev_api_base
    default_image_uri = var.exedev_default_image_uri
  }
}

resource "vakhta_compute_provider" "nixbuild" {
  count            = var.enable_nixbuild ? 1 : 0
  provider_name    = "nixbuild"
  enabled          = true
  openbao_kv_mount = var.openbao_kv_mount
  openbao_kv_path  = data.vault_kv_secret_v2.nixbuild[0].name
  settings         = {}
}
