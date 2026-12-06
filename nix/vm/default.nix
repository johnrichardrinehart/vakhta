{
  nixpkgs,
  pkgs,
  system,
  vakhtaPkg,
  vakhtaDriverPkg,
  vakhtaModule,
}:
let
  vmSystem = nixpkgs.lib.nixosSystem {
    inherit system;
    modules = [
      "${nixpkgs}/nixos/modules/virtualisation/qemu-vm.nix"
      vakhtaModule
      (
        { lib, ... }:
        {
          system.stateVersion = "25.05";
          networking.hostName = "vakhta-vm";
          networking.firewall.allowedTCPPorts = [
            22
            8443
            8444
            8445
          ];

          services.openssh = {
            enable = true;
            settings = {
              PermitRootLogin = "prohibit-password";
              PasswordAuthentication = false;
            };
          };

          services.vakhta = {
            enable = true;
            package = vakhtaPkg;
            driverPackage = vakhtaDriverPkg;
            bindAddress = "0.0.0.0:8443";
            # Strict control-plane/data-plane separation: never run a local
            # vakhta-driver or accept workload sessions inside vakhta-vm.
            driver.enable = false;
            # NixOS qemu-vm.nix mounts host $SHARED_DIR via virtiofs at /tmp/shared.
            clientPkiExportDir = "/tmp/shared";
            environmentFile = "/run/vakhta/vakhtad.env";
          };

          # Allow operator SSH key injection via /tmp/shared/authorized_keys at boot.
          systemd.services.vakhta-vm-ssh-keys = {
            description = "Install host-provided SSH authorized_keys into vakhta-vm";
            wantedBy = [ "multi-user.target" ];
            after = [ "local-fs.target" ];
            before = [ "sshd.service" ];
            serviceConfig = {
              Type = "oneshot";
              RemainAfterExit = true;
              ExecStart = pkgs.writeShellScript "vakhta-vm-ssh-keys" ''
                set -euo pipefail
                if [ -r /tmp/shared/authorized_keys ]; then
                  mkdir -p /root/.ssh
                  chmod 0700 /root/.ssh
                  cp -f /tmp/shared/authorized_keys /root/.ssh/authorized_keys
                  chown root:root /root/.ssh /root/.ssh/authorized_keys
                  chmod 0600 /root/.ssh/authorized_keys
                fi
              '';
            };
          };

          virtualisation = {
            memorySize = 2048;
            cores = 2;
            diskSize = 4096;
            graphics = false;
            # Keep user-mode networking clean; hostfwd is passed in wrapper QEMU_OPTS
            # so bind address (127.0.0.1 vs 0.0.0.0) can be chosen at launch time.
            forwardPorts = lib.mkForce [ ];
          };

          environment.systemPackages = [
            pkgs.curl
            pkgs.jq
          ];
        }
      )
    ];
  };

  rawVm = vmSystem.config.system.build.vm;
in
pkgs.writeShellApplication {
  name = "vakhta-vm";
  runtimeInputs = [
    pkgs.coreutils
    pkgs.curl
    pkgs.util-linux
  ];
  text = ''
    set -euo pipefail

    state_dir="''${VAKHTA_VM_STATE_DIR:-$HOME/.local/share/vakhta-vm}"
    extra_env_file="''${VAKHTA_VM_EXTRA_ENV:-$HOME/.config/vakhta/extra.env}"
    bind_host="''${VAKHTA_VM_BIND_HOST:-127.0.0.1}"
    https_port="''${VAKHTA_VM_HTTPS_PORT:-8443}"
    relay_port="''${VAKHTA_VM_RELAY_PORT:-8444}"
    ntfy_port="''${VAKHTA_VM_NTFY_PORT:-8445}"
    ssh_port="''${VAKHTA_VM_SSH_PORT:-2222}"
    action="foreground"

    while [ "$#" -gt 0 ]; do
      case "$1" in
        --daemon)
          action="daemon"
          shift
          ;;
        --status)
          action="status"
          shift
          ;;
        --stop)
          action="stop"
          shift
          ;;
        --bind-host)
          bind_host="$2"
          shift 2
          ;;
        --state-dir)
          state_dir="$2"
          shift 2
          ;;
        --extra-env)
          extra_env_file="$2"
          shift 2
          ;;
        -h|--help)
          cat <<'EOF'
    Usage: vakhta-vm [--daemon|--status|--stop] [--bind-host 127.0.0.1|0.0.0.0] [--state-dir PATH] [--extra-env PATH]

    Launches or manages the declarative NixOS QEMU/KVM vakhta control-plane VM with:
      - PostgreSQL 19 + pgvector 0.8.7 (persistent qcow2 disk)
      - RAM-only OpenBao PKI + SSH CA (short-lived SPIFFE mTLS certs)
      - vakhtad (mTLS HTTPS on :8443, incl. LLM credential gateway), vakhta-relay (:8444), ntfy-sh (:8445)
      - Optional runtime secrets from ~/.config/vakhta/extra.env (or --extra-env) for S3 CAS, webhooks, and LLM routes
    EOF
          exit 0
          ;;
        *)
          echo "vakhta-vm: unknown option '$1'" >&2
          exit 2
          ;;
      esac
    done

    pid_file="$state_dir/vakhta-vm.pid"
    log_file="$state_dir/console.log"
    pki_dir="$state_dir/client-pki"

    if [ "$action" = "status" ]; then
      if [ -f "$pid_file" ] && kill -0 "$(cat "$pid_file")" 2>/dev/null; then
        echo "vakhta-vm running (pid $(cat "$pid_file"), state $state_dir)"
        if [ -r "$pki_dir/ca.pem" ] && curl -fsS --cacert "$pki_dir/ca.pem" "https://127.0.0.1:$https_port/healthz" >/dev/null 2>&1; then
          echo "vakhtad mTLS healthz: ok (https://$bind_host:$https_port)"
        else
          echo "vakhtad mTLS healthz: not ready"
        fi
        exit 0
      fi
      echo "vakhta-vm stopped"
      exit 1
    fi

    if [ "$action" = "stop" ]; then
      if [ -f "$pid_file" ] && kill -0 "$(cat "$pid_file")" 2>/dev/null; then
        vm_pid="$(cat "$pid_file")"
        kill -TERM -- "-$vm_pid" 2>/dev/null || kill -TERM "$vm_pid" 2>/dev/null || true
        for _ in $(seq 1 40); do
          if ! kill -0 "$vm_pid" 2>/dev/null; then
            break
          fi
          sleep 0.25
        done
        rm -f "$pid_file"
        echo "Stopped vakhta-vm (pid $vm_pid)"
      else
        rm -f "$pid_file"
        echo "vakhta-vm is not running"
      fi
      exit 0
    fi

    mkdir -p "$state_dir" "$pki_dir"
    chmod 0700 "$state_dir" "$pki_dir"

    if [ "$action" = "daemon" ] && [ -f "$pid_file" ] && kill -0 "$(cat "$pid_file")" 2>/dev/null; then
      echo "vakhta-vm already running (pid $(cat "$pid_file"))"
      exit 0
    fi

    # Clear stale ephemeral certs and optional secret env before boot.
    rm -f "$pki_dir"/*.pem "$pki_dir"/*.key "$pki_dir/vakhtad.env"

    if [ ! -e "$state_dir/extra.env.example" ]; then
      cat > "$state_dir/extra.env.example" <<'EOF'
    # Copy to ~/.config/vakhta/extra.env (chmod 0600) and restart vakhta-vm to enable
    # off-box S3 CAS replication or external Tier-2/Tier-3 escalation webhooks.
    #
    # Single S3-compatible CAS backend (Cloudflare R2, Backblaze B2, MinIO, AWS S3):
    # VAKHTA_S3_ENDPOINT=https://<account>.r2.cloudflarestorage.com
    # VAKHTA_S3_REGION=auto
    # VAKHTA_S3_BUCKET=vakhta-cas
    # VAKHTA_S3_PREFIX=mycelium-v1
    # VAKHTA_S3_ACCESS_KEY_ID=...
    # VAKHTA_S3_SECRET_ACCESS_KEY=...
    # VAKHTA_CAS_MIN_WRITES=1
    #
    # Multi-backend S3 replication (JSON array of S3BackendConfig):
    # VAKHTA_S3_BACKENDS_JSON=[...]
    #
    # Tier-2 (SMS/email) and Tier-3 (voice) escalation webhooks:
    # VAKHTA_SMS_EMAIL_WEBHOOK_URL=https://...
    # VAKHTA_VOICE_WEBHOOK_URL=https://...
    #
    # Optional durable workflow Restate ingress:
    # VAKHTA_RESTATE_INGRESS_URL=http://127.0.0.1:8080
    #
    # Stateless LLM credential gateway shorthands (credentials remain on control plane):
    # VAKHTA_LLM_ANTHROPIC_API_KEY=sk-ant-...
    # VAKHTA_LLM_ANTHROPIC_API_KEY_FILE=/run/secrets/anthropic-api-key
    # VAKHTA_LLM_ANTHROPIC_AUTH_TOKEN=...
    # VAKHTA_LLM_ANTHROPIC_BUDGET_USD=25.00
    # VAKHTA_LLM_ANTHROPIC_MAX_REQUESTS=500
    # VAKHTA_LLM_ANTHROPIC_WINDOW_SECS=86400
    # VAKHTA_LLM_OPENROUTER_API_KEY=sk-or-...
    # VAKHTA_LLM_OPENROUTER_API_KEY_FILE=/run/secrets/openrouter-api-key
    # VAKHTA_LLM_OPENAI_CODEX_TOKEN=...
    # VAKHTA_LLM_OPENAI_CODEX_TOKEN_FILE=/run/secrets/openai-codex-token
    # VAKHTA_LLM_OLLAMA_BASE_URL=http://10.77.0.20:11434
    #
    # Full declarative custom LLM routes (supports literal, env, file, openbao_kv, or none):
    # VAKHTA_LLM_ROUTES_JSON=[{"name":"anthropic","upstream_base_url":"https://api.anthropic.com","protocol":"anthropic","base_url_env":"PSI_ANTHROPIC_BASE_URL","api_key_env":"ANTHROPIC_API_KEY","model_env":"PSI_ANTHROPIC_MODEL","auth_header_name":"x-api-key","auth_header_prefix":"","allowed_path_prefixes":["/v1/"],"secret":{"openbao_kv":{"mount":"secret","path":"llm/anthropic","field":"api_key"}}}]
    EOF
      chmod 0600 "$state_dir/extra.env.example"
    fi

    if [ -r "$extra_env_file" ]; then
      cp -f "$extra_env_file" "$pki_dir/vakhtad.env"
      chmod 0600 "$pki_dir/vakhtad.env"
    fi

    if [ -r "$HOME/.ssh/id_ed25519.pub" ]; then
      cp -f "$HOME/.ssh/id_ed25519.pub" "$pki_dir/authorized_keys"
      chmod 0644 "$pki_dir/authorized_keys"
    fi

    cat > "$pki_dir/env.sh" <<EOF
    export VAKHTA_SERVER_URL="https://$bind_host:$https_port"
    export VAKHTA_TLS_CA="$pki_dir/ca.pem"
    export VAKHTA_TLS_CERT="$pki_dir/human-john.pem"
    export VAKHTA_TLS_KEY="$pki_dir/human-john.key"
    EOF
    chmod 0600 "$pki_dir/env.sh"

    export NIX_DISK_IMAGE="$state_dir/vakhta.qcow2"
    export SHARED_DIR="$pki_dir"
    net_opts="hostfwd=tcp:$bind_host:$https_port-:8443,hostfwd=tcp:$bind_host:$relay_port-:8444,hostfwd=tcp:$bind_host:$ntfy_port-:8445,hostfwd=tcp:127.0.0.1:$ssh_port-:22"
    export QEMU_NET_OPTS="$net_opts"

    if [ "$action" = "daemon" ]; then
      setsid "${rawVm}/bin/run-vakhta-vm-vm" </dev/null >"$log_file" 2>&1 &
      vm_pid=$!
      echo "$vm_pid" > "$pid_file"
      echo "Started vakhta-vm (pid $vm_pid); log: $log_file"
      echo "Waiting for vakhtad mTLS healthz on https://$bind_host:$https_port/healthz ..."
      for _ in $(seq 1 120); do
        if [ -r "$pki_dir/ca.pem" ] && curl -fsS --cacert "$pki_dir/ca.pem" "https://127.0.0.1:$https_port/healthz" >/dev/null 2>&1; then
          echo "vakhta-vm ready! Source: $pki_dir/env.sh"
          exit 0
        fi
        if ! kill -0 "$vm_pid" 2>/dev/null; then
          echo "vakhta-vm exited unexpectedly; check $log_file" >&2
          tail -n 40 "$log_file" >&2 || true
          exit 1
        fi
        sleep 0.5
      done
      echo "Timed out waiting for vakhtad healthz; check $log_file" >&2
      exit 1
    fi

    exec "${rawVm}/bin/run-vakhta-vm-vm"
  '';
}
