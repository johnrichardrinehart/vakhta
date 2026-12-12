# Preexisting builder and read-only audit targets registered in vakhtad.

resource "vakhta_compute_target" "framie" {
  target_id          = "framie"
  tier               = "mycelium"
  endpoint           = "10.77.0.2"
  port               = 22
  default_principal  = "vakhta-builder"
  allowed_principals = ["vakhta-builder"]
  arch               = "x86_64-linux"
  ram_mib            = 32768
  enabled            = true
  description        = "Tier 0 owned Mycelium Nebula workstation remote Nix builder"
}

resource "vakhta_compute_target" "neocache_k3s" {
  target_id          = "neocache-k3s"
  tier               = "prod_audit"
  endpoint           = "10.100.0.1"
  port               = 22
  default_principal  = "neocache-audit"
  allowed_principals = ["neocache-audit"]
  arch               = "aarch64-linux"
  ram_mib            = 24576
  enabled            = true
  description        = "Read-only WireGuard production audit target for neocache k3s"
}

resource "vakhta_compute_target" "nixbuild_eu" {
  count              = var.enable_nixbuild ? 1 : 0
  target_id          = "nixbuild-eu"
  tier               = "nixbuild"
  endpoint           = "eu.nixbuild.net"
  port               = 22
  default_principal  = "root"
  allowed_principals = ["root"]
  arch               = "x86_64-linux"
  ram_mib            = 0
  enabled            = true
  description        = "Tier 2 managed nixbuild.net remote Nix builder"
}

resource "vakhta_compute_target" "tailscale_builders" {
  for_each           = var.tailscale_builders
  target_id          = each.key
  tier               = "tailscale"
  endpoint           = each.value.endpoint
  port               = each.value.port
  default_principal  = each.value.default_principal
  allowed_principals = each.value.allowed_principals
  arch               = each.value.arch
  ram_mib            = each.value.ram_mib
  enabled            = var.enable_tailscale
  description        = each.value.description
}
