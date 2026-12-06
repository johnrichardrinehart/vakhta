# Access Layer Templates

This directory stores declarative access templates for owned devices and untrusted guest devices.
The access architecture enforces zero long-lived keys, short-lived certificates, and least-privilege network isolation.

## Topology

1. **Owned devices (`SpiffePrincipal::Human`)** connect over IKEv2 (`strongswan-swanctl.conf.tmpl`) or Nebula (`nebula-owned.yml.tmpl`).
   Hardware modules (TPM 2.0 or FIDO2/PIV) hold private keys, and OpenBao signs short-lived certificates before expiry.
2. **Untrusted guest devices (`SpiffePrincipal::Guest`)** connect through the blind edge relay (`vakhta-relay`).
   Guests run either the browser `tabnet` portal (`/portal`, Nebula-WASM over `gvisor/netstack`) or the zero-root `vakhta-relay guest-tunnel` CLI.
3. **Blind UDP forwarding** protects inner traffic end to end.
   `vakhta-relay` reads only the 6-byte outer destination header (`[4B ipv4][2B port]`) and forwards opaque Nebula UDP ciphertext to allowlisted peers.
4. **Strict firewall isolation** places guests in the `guest-ephemeral` Nebula group (`nebula-guest-ephemeral.yml.tmpl`).
   Guest endpoints can connect only to TCP port 443 on the `c2-gateway` group, with zero lateral movement to Mycelium hosts.
5. **Step-up authentication** gates all privileged mutations for guests.
   Read-only observation works by default, while `steer`, `approve`, `trust`, and `scrub` require a human-verified `X-Step-Up-Token`.

## Files

- `strongswan-swanctl.conf.tmpl`: IKEv2 configuration using OpenBao PKI short-lived X.509 certificates and PKCS#11 hardware keys.
- `nebula-owned.yml.tmpl`: Nebula configuration for owned `peer` hosts with short-lived certificates.
- `nebula-guest-ephemeral.yml.tmpl`: Restricted Nebula configuration for `guest-ephemeral` endpoints with outbound access limited to C2 HTTPS.

## Render and Apply

1. Export the required environment variables for the selected template.
2. Render the template with `envsubst` to a runtime path under `/run/vakhta/` or `/tmp/vakhta-guest/`.
3. Renew short-lived X.509 or Nebula certificates from OpenBao before expiry.
4. Start the blind edge relay on a public HTTPS endpoint:

```bash
vakhta-relay serve \
  --listen 0.0.0.0:8443 \
  --allow-peer 10.77.0.1:4242 \
  --invite-secret "$VAKHTA_GUEST_INVITE_SECRET"
```

5. Start a zero-root guest tunnel from an untrusted terminal:

```bash
vakhta-relay guest-tunnel \
  --relay http://relay.example:8443 \
  --ticket "$VAKHTA_RELAY_TICKET" \
  --local-udp 127.0.0.1:42420 \
  --remote-peer 10.77.0.1:4242
```

6. When a guest needs a privileged action, request and verify a step-up grant:

```bash
vakhta stepup challenge \
  --spiffe-id spiffe://vakhta.internal/guest/reviewer-1 \
  --action steer \
  --resource sess-42

vakhta stepup verify sup-000001 \
  --approver-spiffe-id spiffe://vakhta.internal/human/john \
  --method fido2
```
