{ inputs, ... }:
{
  perSystem =
    {
      config,
      pkgs,
      system,
      ...
    }:
    let
      pgWithVector = pkgs.postgresql_19.withPackages (ps: [ ps.pgvector ]);
      workspaceSrc = pkgs.lib.fileset.toSource {
        root = ../..;
        fileset = pkgs.lib.fileset.unions [
          ../../Cargo.toml
          ../../Cargo.lock
          ../../crates
        ];
      };

      mkSingleBinary =
        {
          pname,
          cargoPackage,
          binName,
          description,
        }:
        pkgs.rustPlatform.buildRustPackage {
          inherit pname;
          version = "0.1.0";
          src = workspaceSrc;
          cargoLock.lockFile = ../../Cargo.lock;
          cargoBuildFlags = [
            "-p"
            cargoPackage
            "--bin"
            binName
          ];
          nativeBuildInputs = [
            pkgs.pkg-config
          ];
          buildInputs = [
            pkgs.aws-lc
          ];
          doCheck = false;
          meta = {
            inherit description;
            mainProgram = binName;
          };
        };
    in
    {
      packages = {
        vakhta-cli = mkSingleBinary {
          pname = "vakhta-cli";
          cargoPackage = "vakhta-cli";
          binName = "vakhta";
          description = "Local operator controller CLI for the vakhta control plane";
        };

        vakhta-runner = mkSingleBinary {
          pname = "vakhta-runner";
          cargoPackage = "vakhta-runner";
          binName = "vakhta-runner";
          description = "Host execution runner daemon with loopback LLM shim and multi-session PTY manager";
        };

        vakhtad = mkSingleBinary {
          pname = "vakhtad";
          cargoPackage = "vakhta-control";
          binName = "vakhtad";
          description = "Vakhta durable agentic workload control-plane daemon";
        };

        vakhta-relay = mkSingleBinary {
          pname = "vakhta-relay";
          cargoPackage = "vakhta-relay";
          binName = "vakhta-relay";
          description = "Blind WebSocket-to-UDP edge relay for vakhta";
        };

        vakhta = pkgs.rustPlatform.buildRustPackage {
          pname = "vakhta";
          version = "0.1.0";
          src = workspaceSrc;
          cargoLock.lockFile = ../../Cargo.lock;
          nativeBuildInputs = [
            pkgs.pkg-config
          ];
          buildInputs = [
            pkgs.aws-lc
          ];
          nativeCheckInputs = [
            pgWithVector
            pkgs.openbao
          ];
          doCheck = true;
          meta = {
            description = "Full vakhta Rust workspace (vakhta, vakhtad, vakhta-runner, vakhta-relay)";
            mainProgram = "vakhta";
          };
        };

        default = config.packages.vakhta-cli;
      }
      // pkgs.lib.optionalAttrs (system == "x86_64-linux") {
        vakhta-vm = import ../vm {
          inherit (inputs) nixpkgs;
          inherit pkgs system;
          vakhtadPkg = config.packages.vakhtad;
          vakhtaRelayPkg = config.packages.vakhta-relay;
          vakhtaModule = import ../modules/vakhta.nix;
        };
      };

      apps = pkgs.lib.optionalAttrs (system == "x86_64-linux") {
        vakhta-vm = {
          type = "app";
          program = pkgs.lib.getExe config.packages.vakhta-vm;
          meta.description = "Launch the declarative NixOS QEMU/KVM vakhta control-plane VM";
        };
      };
    };
}
