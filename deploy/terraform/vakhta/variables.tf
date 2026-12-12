variable "vakhta_endpoint" {
  type        = string
  default     = "https://10.77.0.1:8443"
  description = "vakhtad mTLS API endpoint (DigitalOcean lighthouse on Mycelium)."
}

variable "vakhta_ca_cert_file" {
  type        = string
  default     = "/etc/xdg/vakhta/ca.pem"
  description = "Path to the vakhta root CA certificate PEM."
}

variable "vakhta_client_cert_file" {
  type        = string
  default     = ""
  description = "Path to the administrator mTLS client certificate PEM (or set VAKHTA_TLS_CERT)."
}

variable "vakhta_client_key_file" {
  type        = string
  default     = ""
  description = "Path to the administrator mTLS client private key PEM (or set VAKHTA_TLS_KEY)."
}

variable "openbao_address" {
  type        = string
  default     = "http://127.0.0.1:8200"
  description = "OpenBao API address holding seeded provider secrets."
}

variable "openbao_kv_mount" {
  type        = string
  default     = "secret"
  description = "OpenBao KV v2 mount name."
}

variable "enable_tailscale" {
  type        = bool
  default     = true
  description = "Enable Tier 1 Tailscale OAuth/ACL compute brokering."
}

variable "enable_gce" {
  type        = bool
  default     = true
  description = "Enable Tier 3 Google Compute Engine Confidential VM brokering."
}

variable "enable_exe_dev" {
  type        = bool
  default     = true
  description = "Enable Tier 3 exe.dev NixOS microVM brokering."
}

variable "enable_nixbuild" {
  type        = bool
  default     = true
  description = "Enable Tier 2 nixbuild.net remote build brokering."
}

variable "gce_default_zone_suffix" {
  type        = string
  default     = "a"
  description = "Default zone suffix appended to GCE region names (for example us-east4 -> us-east4-a)."
}

variable "gce_use_spot_vm" {
  type        = bool
  default     = true
  description = "Prefer GCP Spot VMs for ephemeral Confidential VM builds."
}

variable "exedev_api_base" {
  type        = string
  default     = "https://api.exe.dev"
  description = "exe.dev control API base URL."
}

variable "exedev_default_image_uri" {
  type        = string
  default     = "ghcr.io/johnrichardrinehart/exe.dev-nixos:latest"
  description = "Default reproducible OCI image URI for exe.dev microVMs."
}

variable "tailscale_builders" {
  type = map(object({
    endpoint           = string
    port               = optional(number, 22)
    default_principal  = optional(string, "vakhta-builder")
    allowed_principals = optional(list(string), ["vakhta-builder"])
    arch               = optional(string, "x86_64-linux")
    ram_mib            = optional(number, 16384)
    description        = optional(string, "Tier 1 shared Tailscale Nix remote builder")
  }))
  default     = {}
  description = "Optional preexisting Tier 1 shared Tailscale builder targets."
}

variable "gce_golden_image" {
  type = object({
    image_id           = string
    provider_image_uri = string
    flake_ref          = string
    drv_path           = string
    toplevel_path      = optional(string)
    image_digest       = optional(string)
    cvm_measurement    = optional(string)
    description        = optional(string, "Reproducible NixOS GCE Confidential VM golden image")
  })
  default     = null
  description = "Optional GCE Confidential VM golden image entry with Nix provenance."
}

variable "exedev_golden_image" {
  type = object({
    image_id           = string
    provider_image_uri = string
    flake_ref          = string
    drv_path           = string
    toplevel_path      = optional(string)
    image_digest       = optional(string)
    description        = optional(string, "Reproducible NixOS exe.dev microVM golden image")
  })
  default     = null
  description = "Optional exe.dev NixOS OCI golden image entry with Nix provenance."
}
