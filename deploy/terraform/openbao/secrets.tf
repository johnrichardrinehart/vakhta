# Stage 1: Read operator-staged /tmp secret files, write them to OpenBao KV v2,
# and expose verified OpenBao data resources for the downstream vakhta Terraform stack.

data "local_file" "tailscale_secret" {
  count    = var.enable_tailscale_secret ? 1 : 0
  filename = var.tailscale_secret_file
}

data "local_file" "gcp_sa_secret" {
  count    = var.enable_gcp_secret ? 1 : 0
  filename = var.gcp_sa_secret_file
}

data "local_file" "exedev_secret" {
  count    = var.enable_exedev_secret ? 1 : 0
  filename = var.exedev_secret_file
}

data "local_file" "nixbuild_secret" {
  count    = var.enable_nixbuild_secret ? 1 : 0
  filename = var.nixbuild_secret_file
}

resource "vault_kv_secret_v2" "tailscale" {
  count     = var.enable_tailscale_secret ? 1 : 0
  mount     = var.openbao_kv_mount
  name      = "vakhta/tailscale"
  data_json = data.local_file.tailscale_secret[0].content
}

resource "vault_kv_secret_v2" "gcp" {
  count = var.enable_gcp_secret ? 1 : 0
  mount = var.openbao_kv_mount
  name  = "vakhta/gcp"
  data_json = jsonencode({
    project_id           = try(jsondecode(data.local_file.gcp_sa_secret[0].content).project_id, var.gcp_project_id)
    service_account_json = data.local_file.gcp_sa_secret[0].content
  })
}

resource "vault_kv_secret_v2" "exedev" {
  count     = var.enable_exedev_secret ? 1 : 0
  mount     = var.openbao_kv_mount
  name      = "vakhta/exedev"
  data_json = data.local_file.exedev_secret[0].content
}

resource "vault_kv_secret_v2" "nixbuild" {
  count     = var.enable_nixbuild_secret ? 1 : 0
  mount     = var.openbao_kv_mount
  name      = "vakhta/nixbuild"
  data_json = data.local_file.nixbuild_secret[0].content
}

# Verified OpenBao data resources matching the KV paths consumed by deploy/terraform/vakhta.
data "vault_kv_secret_v2" "tailscale" {
  count      = var.enable_tailscale_secret ? 1 : 0
  mount      = var.openbao_kv_mount
  name       = vault_kv_secret_v2.tailscale[0].name
  depends_on = [vault_kv_secret_v2.tailscale]
}

data "vault_kv_secret_v2" "gcp" {
  count      = var.enable_gcp_secret ? 1 : 0
  mount      = var.openbao_kv_mount
  name       = vault_kv_secret_v2.gcp[0].name
  depends_on = [vault_kv_secret_v2.gcp]
}

data "vault_kv_secret_v2" "exedev" {
  count      = var.enable_exedev_secret ? 1 : 0
  mount      = var.openbao_kv_mount
  name       = vault_kv_secret_v2.exedev[0].name
  depends_on = [vault_kv_secret_v2.exedev]
}

data "vault_kv_secret_v2" "nixbuild" {
  count      = var.enable_nixbuild_secret ? 1 : 0
  mount      = var.openbao_kv_mount
  name       = vault_kv_secret_v2.nixbuild[0].name
  depends_on = [vault_kv_secret_v2.nixbuild]
}
