terraform {
  required_version = ">= 1.6.0"

  required_providers {
    vakhta = {
      source  = "registry.terraform.io/johnrichardrinehart/vakhta"
      version = "~> 0.1"
    }
    vault = {
      source  = "hashicorp/vault"
      version = "~> 4.0"
    }
  }
}

provider "vault" {
  address = var.openbao_address
  # Set VAULT_TOKEN in the environment so raw tokens never enter Terraform files.
}

provider "vakhta" {
  endpoint         = var.vakhta_endpoint
  ca_cert_file     = var.vakhta_ca_cert_file
  client_cert_file = var.vakhta_client_cert_file
  client_key_file  = var.vakhta_client_key_file
}
