# Optional Tier 3 golden reproducible Nix images registered in vakhtad.

resource "vakhta_golden_image" "gce_cvm" {
  count              = var.gce_golden_image != null ? 1 : 0
  image_id           = var.gce_golden_image.image_id
  provider_name      = "gce"
  provider_image_uri = var.gce_golden_image.provider_image_uri
  arch               = "x86_64-linux"
  description        = var.gce_golden_image.description
  flake_ref          = var.gce_golden_image.flake_ref
  drv_path           = var.gce_golden_image.drv_path
  toplevel_path      = var.gce_golden_image.toplevel_path
  image_digest       = var.gce_golden_image.image_digest
  cvm_measurement    = var.gce_golden_image.cvm_measurement
  built_on_tier      = "mycelium"
}

resource "vakhta_golden_image" "exedev_nixos" {
  count              = var.exedev_golden_image != null ? 1 : 0
  image_id           = var.exedev_golden_image.image_id
  provider_name      = "exe_dev"
  provider_image_uri = var.exedev_golden_image.provider_image_uri
  arch               = "x86_64-linux"
  description        = var.exedev_golden_image.description
  flake_ref          = var.exedev_golden_image.flake_ref
  drv_path           = var.exedev_golden_image.drv_path
  toplevel_path      = var.exedev_golden_image.toplevel_path
  image_digest       = var.exedev_golden_image.image_digest
  built_on_tier      = "mycelium"
}
