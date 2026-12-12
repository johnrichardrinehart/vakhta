# Vakhta Compute & OpenBao Terraform Configuration

This directory manages Vakhta compute secrets, cloud-side quotas, and `vakhtad` runtime configuration in two ordered Terraform (or OpenTofu) stacks:

1. `deploy/terraform/openbao/` — Reads operator-staged `/tmp` secret files, writes them to OpenBao KV v2 (`secret/vakhta/*`), exposes verified `data.vault_kv_secret_v2` resources, and optionally applies GCP cloud-side billing budgets, vCPU quota caps, and least-privilege IAM.
2. `deploy/terraform/vakhta/` — Consumes OpenBao `data.vault_kv_secret_v2` resources and reconciles `vakhtad` via the custom `terraform-provider-vakhta` provider (`vakhta_compute_provider`, `vakhta_provider_quota`, `vakhta_compute_target`, and `vakhta_golden_image`).

## 1. Stage Provider Secrets in `/tmp`

Create the files below with `chmod 600` before running Stage 1. Remove the `/tmp` files after `tofu apply` completes.

- `/tmp/vakhta-tailscale.json`:
  ```json
  {
    "tailnet": "example.ts.net",
    "oauth_client_id": "<tailscale-oauth-client-id>",
    "oauth_client_secret": "<tailscale-oauth-client-secret>"
  }
  ```
- `/tmp/vakhta-gcp-sa.json`: Raw GCP Service Account JSON key downloaded from IAM.
- `/tmp/vakhta-exedev.json`:
  ```json
  {
    "api_token": "<exedev-api-token>"
  }
  ```
- `/tmp/vakhta-nixbuild.json`:
  ```json
  {
    "ssh_private_key": "-----BEGIN OPENSSH PRIVATE KEY-----\n...\n-----END OPENSSH PRIVATE KEY-----\n"
  }
  ```

## 2. Expose OpenBao and Install `terraform-provider-vakhta`

Open an SSH tunnel to DigitalOcean OpenBao (`127.0.0.1:8200`) and build the provider binary from this flake:

```bash
ssh -fNL 8200:127.0.0.1:8200 root@159.89.35.215
PROVIDER_BIN="$(nix build --no-link --print-out-paths .#terraform-provider-vakhta)/bin/terraform-provider-vakhta"
MIRROR="$HOME/.local/share/terraform-mirror/registry.terraform.io/johnrichardrinehart/vakhta/0.1.0/linux_amd64"
mkdir -p "$MIRROR"
cp "$PROVIDER_BIN" "$MIRROR/terraform-provider-vakhta_v0.1.0"
```

Configure `TF_CLI_CONFIG_FILE` so Terraform or OpenTofu resolves `johnrichardrinehart/vakhta` from the local mirror while pulling `hashicorp/vault` directly:

```hcl
provider_installation {
  filesystem_mirror {
    path    = "/home/john/.local/share/terraform-mirror"
    include = ["registry.terraform.io/johnrichardrinehart/*"]
  }
  direct {
    exclude = ["registry.terraform.io/johnrichardrinehart/*"]
  }
}
```

## 3. Apply Stage 1 (OpenBao + Cloud Guardrails)

```bash
cd deploy/terraform/openbao
export VAULT_TOKEN="<openbao-admin-token>"
tofu init
tofu apply
```

Set `-var enable_gcp_cloud_guardrails=true -var gcp_project_id=<id> -var gcp_billing_account_id=<id>` to apply the GCP billing cap, per-region vCPU quota caps, and custom IAM role.

## 4. Apply Stage 2 (`vakhtad` Providers, Quotas, and Targets)

```bash
cd deploy/terraform/vakhta
export VAULT_TOKEN="<openbao-admin-token>"
export VAKHTA_TLS_CERT="<admin-client-cert.pem>"
export VAKHTA_TLS_KEY="<admin-client-key.pem>"
tofu apply
```

Raw cloud secrets remain in OpenBao; `vakhtad` hydrates drivers directly from OpenBao over loopback and never writes raw secrets to `state.json`.
