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

          # Mount host-provided ephemeral client PKI export directory via 9p
          fileSystems."/mnt/client-pki" = {
            device = "vakhta-pki";
            fsType = "9p";
            options = [
              "trans=virtio"
              "version=9p2000.L"
              "msize=1048576"
              "nofail"
            ];
          };

          services.vakhta = {
            enable = true;
            package = vakhtaPkg;
            driverPackage = vakhtaDriverPkg;
            bindAddress = "0.0.0.0:8443";
            clientPkiExportDir = "/mnt/client-pki";
          };

          # Allow operator SSH key injection via /mnt/client-pki/authorized_keys at boot
          systemd.services.vakhta-vm-ssh-keys = {
            description = "Install host-provided SSH authorized_keys into vakhta-vm";
            wantedBy = [ "multi-user.target" ];
            after = [ "mnt-client\\x2dpki.mount" ];
            serviceConfig = {
              Type = "oneshot";
              RemainAfterExit = true;
              ExecStart = pkgs.writeShellScript "vakhta-vm-ssh-keys" ''
                set -euo pipefail
                if [ -r /mnt/client-pki/authorized_keys ]; then
                  mkdir -p /root/.ssh
                  chmod 0700 /root/.ssh
                  cp -f /mnt/client-pki/authorized_keys /root/.ssh/authorized_keys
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
  ];
  text = ''
    set -euo pipefail

    state_dir="''${VAKHTA_VM_STATE_DIR:-$HOME/.local/share/vakhta-vm}"
    bind_host="''${VAKHTA_VM_BIND_HOST:-127.0.0.1}"
    https_port="''${VAKHTA_VM_HTTPS_PORT:-8443}"
    relay_port="''${VAKHTA_VM_RELAY_PORT:-8444}"
    ntfy_port="''${VAKHTA_VM_NTFY_PORT:-8445}"
    ssh_port="''${VAKHTA_VM_SSH_PORT:-2222}"
    daemon_mode=0

    while [ "$#" -gt 0 ]; do
      case "$1" in
        --daemon)
          daemon_mode=1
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
        -h|--help)
          cat <<'EOF'
    Usage: vakhta-vm [--daemon] [--bind-host 127.0.0.1|0.0.0.0] [--state-dir PATH]

    Launches the declarative NixOS QEMU/KVM vakhta control-plane VM with:
      - PostgreSQL 19 + pgvector 0.8.7 (persistent qcow2 disk)
      - RAM-only OpenBao PKI + SSH CA (short-lived SPIFFE mTLS certs)
      - vakhtad (mTLS HTTPS on :8443), vakhta-relay (:8444), ntfy-sh (:8445), vakhta-driver
    EOF
          exit 0
          ;;
        *)
          echo "vakhta-vm: unknown option '$1'" >&2
          exit 2
          ;;
      esac
    done

    pki_dir="$state_dir/client-pki"
    mkdir -p "$state_dir" "$pki_dir"
    chmod 0700 "$state_dir" "$pki_dir"
    # Clear stale ephemeral certs from any prior boot before OpenBao mints fresh ones.
    rm -f "$pki_dir"/*.pem "$pki_dir"/*.key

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
    net_opts="hostfwd=tcp:$bind_host:$https_port-:8443,hostfwd=tcp:$bind_host:$relay_port-:8444,hostfwd=tcp:$bind_host:$ntfy_port-:8445,hostfwd=tcp:127.0.0.1:$ssh_port-:22"
    virtfs_opts="local,path=$pki_dir,security_model=none,mount_tag=vakhta-pki"
    export QEMU_NET_OPTS="$net_opts"
    export QEMU_OPTS="''${QEMU_OPTS:-} -virtfs $virtfs_opts"

    if [ "$daemon_mode" -eq 1 ]; then
      pid_file="$state_dir/vakhta-vm.pid"
      log_file="$state_dir/console.log"
      if [ -f "$pid_file" ] && kill -0 "$(cat "$pid_file")" 2>/dev/null; then
        echo "vakhta-vm already running (pid $(cat "$pid_file"))"
        exit 0
      fi
      nohup "${rawVm}/bin/run-vakhta-vm-vm" </dev/null >"$log_file" 2>&1 &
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
