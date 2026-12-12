terraform {
  required_version = ">= 1.6.0"

  required_providers {
    vault = {
      source  = "hashicorp/vault"
      version = "~> 4.0"
    }
    local = {
      source  = "hashicorp/local"
      version = "~> 2.5"
    }
    google = {
      source  = "hashicorp/google"
      version = "~> 6.0"
    }
  }
}

provider "vault" {
  address = var.openbao_address
  # Set VAULT_TOKEN in the environment (for example from OpenBao admin login)
  # rather than passing raw tokens via variables or tfvars files.
}

provider "google" {
  project = var.gcp_project_id != "" ? var.gcp_project_id : null
}
