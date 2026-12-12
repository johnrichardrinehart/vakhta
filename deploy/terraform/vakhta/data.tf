# Consume OpenBao secrets via Terraform data resources.
#
# These data blocks verify each provider secret exists in OpenBao before vakhtad
# is configured, and extract only non-secret metadata (such as project_id or tailnet).
# Raw secrets stay inside OpenBao and are fetched directly by vakhtad over loopback.

data "vault_kv_secret_v2" "tailscale" {
  count = var.enable_tailscale ? 1 : 0
  mount = var.openbao_kv_mount
  name  = "vakhta/tailscale"
}

data "vault_kv_secret_v2" "gcp" {
  count = var.enable_gce ? 1 : 0
  mount = var.openbao_kv_mount
  name  = "vakhta/gcp"
}

data "vault_kv_secret_v2" "exedev" {
  count = var.enable_exe_dev ? 1 : 0
  mount = var.openbao_kv_mount
  name  = "vakhta/exedev"
}

data "vault_kv_secret_v2" "nixbuild" {
  count = var.enable_nixbuild ? 1 : 0
  mount = var.openbao_kv_mount
  name  = "vakhta/nixbuild"
}
