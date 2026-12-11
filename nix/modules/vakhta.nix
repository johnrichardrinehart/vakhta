{
  config,
  lib,
  pkgs,
  ...
}:
let
  cfg = config.services.vakhta;
  pgWithVector = pkgs.postgresql_19.withPackages (ps: [ ps.pgvector ]);

  bootstrapPkiScript = pkgs.writeShellApplication {
    name = "vakhta-bootstrap-pki";
    runtimeInputs = [
      pkgs.coreutils
      pkgs.curl
      pkgs.jq
      pkgs.openbao
      pkgs.openssl
    ];
    text = ''
            set -euo pipefail
            export BAO_ADDR="${cfg.openbao.address}"

            pki_dir="/run/vakhta/pki"
            mkdir -p "$pki_dir"
            chmod 0750 "$pki_dir"

            # Wait for OpenBao HTTP listener (any health status code including 501/503)
            for _ in $(seq 1 60); do
              code="$(curl -sS -o /dev/null -w '%{http_code}' "$BAO_ADDR/v1/sys/health" 2>/dev/null || true)"
              case "$code" in
                200|429|472|473|501|503) break ;;
              esac
              sleep 0.25
            done

            init_file="${cfg.openbao.storageDir}/init.json"
            health_json="$(curl -sS "$BAO_ADDR/v1/sys/health" || true)"
            if [ "$(printf '%s' "$health_json" | jq -r '.initialized // false')" != "true" ]; then
              mkdir -p "${cfg.openbao.storageDir}"
              umask 0177
              bao operator init -key-shares=1 -key-threshold=1 -format=json > "$init_file"
              chown vakhta:vakhta "$init_file"
              chmod 0600 "$init_file"
            fi

            if [ ! -r "$init_file" ]; then
              echo "vakhta-bootstrap-pki: missing OpenBao init state at $init_file" >&2
              exit 1
            fi

            unseal_key="$(jq -r '.unseal_keys_b64[0]' "$init_file")"
            root_token="$(jq -r '.root_token' "$init_file")"
            umask 0177
            printf '%s\n' "$root_token" > "${cfg.openbao.tokenFile}"
            chown vakhta:vakhta "${cfg.openbao.tokenFile}"
            chmod 0600 "${cfg.openbao.tokenFile}"

            health_json="$(curl -sS "$BAO_ADDR/v1/sys/health" || true)"
            if [ "$(printf '%s' "$health_json" | jq -r '.sealed // true')" = "true" ]; then
              bao operator unseal "$unseal_key" >/dev/null
            fi

            BAO_TOKEN="$root_token"
            export BAO_TOKEN

            if ! bao secrets list -format=json | jq -e 'has("secret/")' >/dev/null; then
              bao secrets enable -path=secret kv-v2
            fi

              # Idempotently enable and configure PKI (RSA-4096 Root CA + ECDSA P-384 leaf certs),
              # PQ ML-DSA-87 CA (pki-pq/), and RSA-4096 SSH CA mounts in OpenBao.
              if ! bao secrets list -format=json | jq -e 'has("pki/")' >/dev/null; then
                bao secrets enable pki
                bao secrets tune -max-lease-ttl=8760h pki
                bao write -field=certificate pki/root/generate/internal \
                  common_name="Vakhta Internal Root CA" \
                  key_type=rsa \
                  key_bits=4096 \
                  ttl=8760h > "$pki_dir/ca.pem"
              else
                curl -fsS "$BAO_ADDR/v1/pki/ca/pem" > "$pki_dir/ca.pem"
              fi
              bao write pki/roles/vakhta-workload \
                allow_any_name=true \
                enforce_hostnames=false \
                allow_ip_sans=true \
                allowed_uri_sans="spiffe://${cfg.trustDomain}/*" \
                max_ttl=24h \
                key_type=ec \
                key_bits=384 \
                signature_bits=384 \
                use_csr_sans=false \
                use_csr_common_name=false

              if ! bao secrets list -format=json | jq -e 'has("pki-pq/")' >/dev/null; then
                bao secrets enable -path=pki-pq pki
                bao secrets tune -max-lease-ttl=8760h pki-pq
                bao write -field=certificate pki-pq/root/generate/internal \
                  common_name="Vakhta Post-Quantum Root CA (ML-DSA-87)" \
                  key_type=mldsa \
                  key_bits=87 \
                  ttl=8760h > "$pki_dir/ca-pq.pem"
                bao write pki-pq/roles/vakhta-pq \
                  allow_any_name=true \
                  enforce_hostnames=false \
                  allow_ip_sans=true \
                  allowed_uri_sans="spiffe://${cfg.trustDomain}/*" \
                  max_ttl=24h \
                  key_type=mldsa \
                  key_bits=87
              else
                curl -fsS "$BAO_ADDR/v1/pki-pq/ca/pem" > "$pki_dir/ca-pq.pem"
              fi

              if ! bao secrets list -format=json | jq -e 'has("ssh/")' >/dev/null; then
                bao secrets enable ssh
                bao write ssh/config/ca \
                  generate_signing_key=true \
                  key_type=ed25519
                bao write ssh/roles/vakhta-ssh - <<'EOF'
      {
        "key_type": "ca",
        "algorithm_signer": "default",
        "allow_user_certificates": true,
        "allowed_users": "*",
        "default_user": "vakhta-builder",
        "allowed_extensions": "permit-pty",
        "default_extensions": { "permit-pty": "" },
        "ttl": "30m",
        "max_ttl": "4h"
      }
      EOF
              fi

            mint_cert() {
              local name="$1"
              local cn="$2"
              local uri_san="$3"
              local ip_sans="$4"
              local ttl="$5"
              local resp
              resp="$(bao write -format=json pki/issue/vakhta-workload \
                common_name="$cn" \
                alt_names="localhost,vakhta.internal,framework.mycelium.internal,vakhta-vm.mycelium.internal" \
                ip_sans="$ip_sans" \
                uri_sans="$uri_san" \
                ttl="$ttl")"
              printf '%s\n%s\n' \
                "$(printf '%s' "$resp" | jq -r '.data.certificate')" \
                "$(printf '%s' "$resp" | jq -r '.data.issuing_ca')" \
                > "$pki_dir/$name.pem"
              printf '%s\n' "$(printf '%s' "$resp" | jq -r '.data.private_key')" \
                > "$pki_dir/$name.key"
              chmod 0640 "$pki_dir/$name.pem" "$pki_dir/$name.key"
            }

            # Server cert + short-lived SPIFFE client certs (zero long-lived disk keys)
            mint_cert "vakhtad" "vakhtad.${cfg.trustDomain}" \
              "spiffe://${cfg.trustDomain}/host/vakhta-vm/session/control-plane" \
              "127.0.0.1,10.77.0.2" "24h"
            mint_cert "human-john" "john@${cfg.trustDomain}" \
              "spiffe://${cfg.trustDomain}/human/john" \
              "127.0.0.1" "12h"
            mint_cert "guest-cli" "guest-cli@${cfg.trustDomain}" \
              "spiffe://${cfg.trustDomain}/guest/cli-ephemeral" \
              "127.0.0.1" "1h"
            mint_cert "tabnet-relay" "tabnet-relay@${cfg.trustDomain}" \
              "spiffe://${cfg.trustDomain}/guest/tabnet-relay" \
              "127.0.0.1" "24h"
            mint_cert "uz801-0" "uz801-0.${cfg.trustDomain}" \
              "spiffe://${cfg.trustDomain}/host/uz801-0/session/uz801-0" \
              "10.77.0.11" "12h"
            mint_cert "uz801-1" "uz801-1.${cfg.trustDomain}" \
              "spiffe://${cfg.trustDomain}/host/uz801-1/session/uz801-1" \
              "10.77.0.13" "12h"

            if [ ! -r /run/vakhta/relay-invite.secret ]; then
              umask 0177
              openssl rand -hex 24 > /run/vakhta/relay-invite.secret
            fi
            chown vakhta:vakhta /run/vakhta/relay-invite.secret
            chmod 0640 /run/vakhta/relay-invite.secret

            chmod 0644 "$pki_dir/ca.pem" "$pki_dir/ca-pq.pem"
            chown -R vakhta:vakhta "$pki_dir"

            ${lib.optionalString (cfg.clientPkiExportDir != null) ''
              if [ -d "${cfg.clientPkiExportDir}" ]; then
                cp -f "$pki_dir/ca.pem" "$pki_dir/ca-pq.pem" \
                      "$pki_dir/human-john.pem" "$pki_dir/human-john.key" \
                      "$pki_dir/guest-cli.pem" "$pki_dir/guest-cli.key" \
                      "$pki_dir/uz801-0.pem" "$pki_dir/uz801-0.key" \
                      "$pki_dir/uz801-1.pem" "$pki_dir/uz801-1.key" \
                      /run/vakhta/relay-invite.secret \
                      "${cfg.clientPkiExportDir}/"
                chmod 0644 "${cfg.clientPkiExportDir}/ca.pem" \
                           "${cfg.clientPkiExportDir}/ca-pq.pem" \
                           "${cfg.clientPkiExportDir}/human-john.pem" \
                           "${cfg.clientPkiExportDir}/guest-cli.pem" \
                           "${cfg.clientPkiExportDir}/uz801-0.pem" \
                           "${cfg.clientPkiExportDir}/uz801-1.pem"
                chmod 0600 "${cfg.clientPkiExportDir}/human-john.key" \
                           "${cfg.clientPkiExportDir}/guest-cli.key" \
                           "${cfg.clientPkiExportDir}/uz801-0.key" \
                           "${cfg.clientPkiExportDir}/uz801-1.key" \
                           "${cfg.clientPkiExportDir}/relay-invite.secret"
                if [ -r "${cfg.clientPkiExportDir}/vakhtad.env" ]; then
                  install -o vakhta -g vakhta -m 0600 \
                    "${cfg.clientPkiExportDir}/vakhtad.env" /run/vakhta/vakhtad.env
                else
                  rm -f /run/vakhta/vakhtad.env
                fi
              fi
            ''}
    '';
  };
in
{
  options.services.vakhta = {
    enable = lib.mkEnableOption "vakhta control plane and relay stack";

    package = lib.mkOption {
      type = lib.types.package;
      description = "Package providing the vakhtad control-plane daemon binary.";
    };

    relayPackage = lib.mkOption {
      type = lib.types.package;
      default = cfg.package;
      description = "Package providing the vakhta-relay edge relay binary.";
    };

    bindAddress = lib.mkOption {
      type = lib.types.str;
      default = "0.0.0.0:8443";
      description = "TCP listen address for vakhtad.";
    };

    dataDir = lib.mkOption {
      type = lib.types.path;
      default = "/var/lib/vakhta/data";
      description = "Persistent directory for vakhtad snapshot state and local CAS fallback.";
    };

    trustDomain = lib.mkOption {
      type = lib.types.str;
      default = "vakhta.internal";
      description = "SPIFFE trust domain enforced by vakhtad and OpenBao PKI.";
    };

    extraEnvironment = lib.mkOption {
      type = lib.types.attrsOf lib.types.str;
      default = { };
      description = "Additional environment variables passed to vakhtad (for example S3 or webhook URLs).";
    };

    environmentFile = lib.mkOption {
      type = lib.types.nullOr lib.types.str;
      default = null;
      description = "Optional runtime environment file loaded by vakhtad (for out-of-store S3 or webhook secrets).";
    };

    mtls = {
      enable = lib.mkOption {
        type = lib.types.bool;
        default = true;
        description = "Require native TLS 1.3 mTLS with SPIFFE URI SAN verification on vakhtad.";
      };

      certFile = lib.mkOption {
        type = lib.types.str;
        default = "/run/vakhta/pki/vakhtad.pem";
        description = "Server TLS certificate PEM file.";
      };

      keyFile = lib.mkOption {
        type = lib.types.str;
        default = "/run/vakhta/pki/vakhtad.key";
        description = "Server TLS private key PEM file.";
      };

      clientCaFile = lib.mkOption {
        type = lib.types.str;
        default = "/run/vakhta/pki/ca.pem";
        description = "Client CA certificate PEM file for mTLS verification.";
      };
    };

    postgres = {
      enable = lib.mkOption {
        type = lib.types.bool;
        default = true;
        description = "Provision local PostgreSQL 19 with pgvector 0.8.7 for Hybrid RRF projection.";
      };
    };

    openbao = {
      enable = lib.mkOption {
        type = lib.types.bool;
        default = true;
        description = "Run persistent file-backed OpenBao (KV v2, PKI, and SSH CA).";
      };

      address = lib.mkOption {
        type = lib.types.str;
        default = "http://127.0.0.1:8200";
        description = "OpenBao HTTP API address.";
      };

      storageDir = lib.mkOption {
        type = lib.types.str;
        default = "/var/lib/vakhta/openbao";
        description = "Persistent OpenBao storage directory.";
      };

      tokenFile = lib.mkOption {
        type = lib.types.str;
        default = "/run/vakhta/openbao.token";
        description = "Path to runtime OpenBao root token file (RAM tmpfs).";
      };
    };

    ntfy = {
      enable = lib.mkOption {
        type = lib.types.bool;
        default = true;
        description = "Run self-hosted ntfy-sh for Tier 1 approval, escalation, and agent-question alerts.";
      };

      listenAddress = lib.mkOption {
        type = lib.types.str;
        default = "0.0.0.0:8445";
        description = "Listen address for ntfy-sh.";
      };

      baseUrl = lib.mkOption {
        type = lib.types.str;
        default = "https://ntfy.johnrinehart.dev";
        description = "Public base URL for ntfy-sh.";
      };

      topic = lib.mkOption {
        type = lib.types.str;
        default = "vakhta-alerts";
        description = "ntfy topic used for vakhtad alerts.";
      };
    };

    relay = {
      enable = lib.mkOption {
        type = lib.types.bool;
        default = true;
        description = "Run vakhta-relay blind WebSocket-to-UDP edge relay and tabnet portal.";
      };

      listenAddress = lib.mkOption {
        type = lib.types.str;
        default = "0.0.0.0:8444";
        description = "Listen address for vakhta-relay.";
      };

      allowPeers = lib.mkOption {
        type = lib.types.listOf lib.types.str;
        default = [
          "10.77.0.10:4242"
          "10.77.0.12:4242"
          "127.0.0.1:4242"
        ];
        description = "Allowlisted Nebula UDP peer destinations for blind relay forwarding.";
      };

      tabnetPackage = lib.mkOption {
        type = lib.types.nullOr lib.types.package;
        default = null;
        description = "Optional package providing compiled tabnet.wasm, wasm_exec.js, and static browser UI assets.";
      };

      cliPackage = lib.mkOption {
        type = lib.types.nullOr lib.types.package;
        default = null;
        description = "Optional vakhta-cli package placed on the restricted PATH of approved in-tab sandbox shells.";
      };

      ompPackage = lib.mkOption {
        type = lib.types.nullOr lib.types.package;
        default = null;
        description = "Optional omp wrapper package (preloaded with vakhta-omp-extension) placed on the sandbox shell PATH.";
      };

      doorbellCodeFile = lib.mkOption {
        type = lib.types.nullOr lib.types.str;
        default = null;
        description = "Optional runtime file containing a doorbell code required for public tabnet knock requests.";
      };
    };

    clientPkiExportDir = lib.mkOption {
      type = lib.types.nullOr lib.types.str;
      default = null;
      description = "Optional directory where freshly minted ephemeral client certs are exported for host CLI use.";
    };
  };

  config = lib.mkIf cfg.enable {
    users.groups.vakhta = { };
    users.users.vakhta = {
      isSystemUser = true;
      group = "vakhta";
      home = "/var/lib/vakhta";
      createHome = true;
    };

    environment.systemPackages = [
      cfg.package
      cfg.relayPackage
      pkgs.openbao
      pgWithVector
    ]
    ++ lib.optionals (cfg.relay.cliPackage != null) [ cfg.relay.cliPackage ];

    services.postgresql = lib.mkIf cfg.postgres.enable {
      enable = true;
      package = pgWithVector;
      ensureDatabases = [ "vakhta" ];
      ensureUsers = [
        {
          name = "vakhta";
          ensureDBOwnership = true;
        }
      ];
      authentication = ''
        local all all trust
        host vakhta vakhta 127.0.0.1/32 trust
        host vakhta vakhta ::1/128 trust
      '';
    };

    systemd.services.vakhta-pg-init = lib.mkIf cfg.postgres.enable {
      description = "Install pgvector extension into vakhta PostgreSQL 19 database";
      wantedBy = [ "multi-user.target" ];
      after = [
        "postgresql-setup.service"
        "postgresql.service"
      ];
      requires = [ "postgresql.service" ];
      serviceConfig = {
        Type = "oneshot";
        RemainAfterExit = true;
        User = "postgres";
        ExecStart = "${pgWithVector}/bin/psql -d vakhta -v ON_ERROR_STOP=1 -c 'CREATE EXTENSION IF NOT EXISTS vector;'";
      };
    };

    services.ntfy-sh = lib.mkIf cfg.ntfy.enable {
      enable = true;
      settings = {
        base-url = cfg.ntfy.baseUrl;
        listen-http = cfg.ntfy.listenAddress;
        behind-proxy = true;
        auth-default-access = "deny-all";
      };
    };

    # Persistent file-backed OpenBao instance for KV v2 secrets, PKI, and SSH CA.
    systemd.services.vakhta-openbao = lib.mkIf cfg.openbao.enable {
      description = "Vakhta persistent OpenBao (KV v2, PKI, and SSH CA)";
      wantedBy = [ "multi-user.target" ];
      after = [ "network.target" ];
      serviceConfig = {
        Type = "simple";
        User = "vakhta";
        Group = "vakhta";
        StateDirectory = "vakhta";
        StateDirectoryMode = "0750";
        RuntimeDirectory = "vakhta";
        RuntimeDirectoryMode = "0750";
        RuntimeDirectoryPreserve = "yes";
        ExecStart = pkgs.writeShellScript "vakhta-openbao-run" ''
          set -euo pipefail
          mkdir -p "${cfg.openbao.storageDir}/data"
          chmod 0700 "${cfg.openbao.storageDir}" "${cfg.openbao.storageDir}/data"
          cat > /run/vakhta/openbao.hcl <<'EOF'
          storage "raft" {
            path    = "${cfg.openbao.storageDir}/data"
            node_id = "vakhta-vm"
          }
          listener "tcp" {
            address     = "127.0.0.1:8200"
            tls_disable = true
          }
          api_addr     = "http://127.0.0.1:8200"
          cluster_addr = "http://127.0.0.1:8201"
          ui = false
          EOF
          exec ${pkgs.openbao}/bin/bao server -config=/run/vakhta/openbao.hcl
        '';
        Restart = "on-failure";
        RestartSec = "2s";
      };
    };

    systemd.services.vakhta-bootstrap-pki = lib.mkIf cfg.openbao.enable {
      description = "Vakhta OpenBao PKI/SSH CA and short-lived SPIFFE cert bootstrap";
      wantedBy = [ "multi-user.target" ];
      after = [
        "vakhta-openbao.service"
        "local-fs.target"
        "remote-fs.target"
      ];
      requires = [ "vakhta-openbao.service" ];
      serviceConfig = {
        Type = "oneshot";
        RemainAfterExit = true;
        ExecStart = lib.getExe bootstrapPkiScript;
      };
    };

    systemd.services.vakhta-relay = lib.mkIf cfg.relay.enable {
      description = "Vakhta blind WebSocket-to-UDP edge relay and tabnet portal";
      wantedBy = [ "multi-user.target" ];
      after = [
        "network.target"
        "vakhtad.service"
      ]
      ++ lib.optionals cfg.openbao.enable [ "vakhta-bootstrap-pki.service" ];
      requires = lib.optionals cfg.openbao.enable [ "vakhta-bootstrap-pki.service" ];
      serviceConfig = {
        Type = "simple";
        User = "vakhta";
        Group = "vakhta";
        RuntimeDirectory = "vakhta";
        RuntimeDirectoryMode = "0750";
        RuntimeDirectoryPreserve = "yes";
        ExecStart = pkgs.writeShellScript "vakhta-relay-run" ''
          set -euo pipefail
          if [ ! -r /run/vakhta/relay-invite.secret ]; then
            umask 0177
            ${pkgs.openssl}/bin/openssl rand -hex 24 > /run/vakhta/relay-invite.secret
          fi
          invite="$(tr -d '\r\n' < /run/vakhta/relay-invite.secret)"
          mkdir -p /run/vakhta/tab-shells
          chmod 0700 /run/vakhta/tab-shells
          sandbox_path="${
            lib.makeBinPath (
              lib.optionals (cfg.relay.cliPackage != null) [ cfg.relay.cliPackage ]
              ++ lib.optionals (cfg.relay.ompPackage != null) [
                cfg.relay.ompPackage
                pkgs.nodejs
              ]
              ++ [
                pkgs.bashInteractive
                pkgs.coreutils
                pkgs.ncurses
                pkgs.jq
                pkgs.gnugrep
                pkgs.less
                pkgs.gnused
                pkgs.gawk
              ]
            )
          }"
          args=(
            serve
            --listen "${cfg.relay.listenAddress}"
            --invite-secret "$invite"
            --control-plane-url "${if cfg.mtls.enable then "https" else "http"}://127.0.0.1:8443"
            --shell-bin "${pkgs.bashInteractive}/bin/bash"
            --shell-path "$sandbox_path"
            --shell-work-root /run/vakhta/tab-shells
          )
          ${lib.optionalString (cfg.relay.doorbellCodeFile != null) ''
            if [ -r ${lib.escapeShellArg cfg.relay.doorbellCodeFile} ]; then
              doorbell="$(tr -d '\r\n' < ${lib.escapeShellArg cfg.relay.doorbellCodeFile})"
              if [ -n "$doorbell" ]; then
                args+=(--doorbell-code "$doorbell")
              fi
            fi
          ''}
          ${lib.optionalString (cfg.relay.tabnetPackage != null) ''
            args+=(--tabnet-dir ${lib.escapeShellArg (toString cfg.relay.tabnetPackage)})
          ''}
          ${lib.optionalString cfg.mtls.enable ''
            args+=(
              --tls-ca ${lib.escapeShellArg cfg.mtls.clientCaFile}
              --tls-cert /run/vakhta/pki/tabnet-relay.pem
              --tls-key /run/vakhta/pki/tabnet-relay.key
            )
          ''}
          ${lib.concatMapStringsSep "\n" (
            p: "args+=(--allow-peer ${lib.escapeShellArg p})"
          ) cfg.relay.allowPeers}
          exec ${cfg.relayPackage}/bin/vakhta-relay "''${args[@]}"
        '';
        Restart = "on-failure";
        RestartSec = "2s";
      };
    };

    systemd.services.vakhtad = {
      description = "Vakhta durable agentic workload control plane";
      wantedBy = [ "multi-user.target" ];
      after = [
        "network.target"
      ]
      ++ lib.optionals cfg.postgres.enable [
        "postgresql.service"
        "vakhta-pg-init.service"
      ]
      ++ lib.optionals cfg.openbao.enable [ "vakhta-bootstrap-pki.service" ]
      ++ lib.optionals cfg.ntfy.enable [ "ntfy-sh.service" ];
      requires =
        lib.optionals cfg.postgres.enable [
          "postgresql.service"
          "vakhta-pg-init.service"
        ]
        ++ lib.optionals cfg.openbao.enable [ "vakhta-bootstrap-pki.service" ];
      environment = {
        VAKHTA_BIND_ADDR = cfg.bindAddress;
        VAKHTA_DATA_DIR = toString cfg.dataDir;
        VAKHTA_REQUIRE_SPIFFE_AUTH = if cfg.mtls.enable then "true" else "false";
      }
      // lib.optionalAttrs cfg.postgres.enable {
        VAKHTA_DATABASE_URL = "postgres://vakhta@127.0.0.1:5432/vakhta";
      }
      // lib.optionalAttrs cfg.openbao.enable {
        VAKHTA_OPENBAO_ADDR = cfg.openbao.address;
        VAKHTA_OPENBAO_TOKEN_FILE = cfg.openbao.tokenFile;
      }
      // lib.optionalAttrs cfg.ntfy.enable {
        VAKHTA_NTFY_URL = "${cfg.ntfy.baseUrl}/${cfg.ntfy.topic}";
        VAKHTA_NTFY_OPENBAO_PATH = "ntfy/vakhtad";
      }
      // lib.optionalAttrs cfg.mtls.enable {
        VAKHTA_TLS_CERT_FILE = cfg.mtls.certFile;
        VAKHTA_TLS_KEY_FILE = cfg.mtls.keyFile;
        VAKHTA_MTLS_CLIENT_CA_FILE = cfg.mtls.clientCaFile;
      }
      // cfg.extraEnvironment;
      path = [
        pkgs.git
        pkgs.openssh
        pkgs.gnutar
        pkgs.gzip
      ];
      serviceConfig = {
        Type = "simple";
        User = "vakhta";
        Group = "vakhta";
        StateDirectory = "vakhta";
        StateDirectoryMode = "0750";
        RuntimeDirectory = "vakhta";
        RuntimeDirectoryMode = "0750";
        RuntimeDirectoryPreserve = "yes";
        ExecStart = "${cfg.package}/bin/vakhtad";
        Restart = "on-failure";
        RestartSec = "2s";
        NoNewPrivileges = true;
        PrivateTmp = true;
      }
      // lib.optionalAttrs (cfg.environmentFile != null) {
        EnvironmentFile = [ "-${cfg.environmentFile}" ];
      };
    };
  };
}
