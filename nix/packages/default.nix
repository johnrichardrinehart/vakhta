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
      nativeZigTarget = if system == "aarch64-linux" then "aarch64-linux-musl" else "x86_64-linux-musl";
      nativeZigCpu = if system == "aarch64-linux" then "cortex_a53+crc-crypto" else null;
    in
    {
      packages = {
        vakhta-driver = import ./driver.nix {
          inherit pkgs;
          zigTarget = nativeZigTarget;
          zigCpu = nativeZigCpu;
          runUnitTests = true;
          checkAarch64Isa = system == "aarch64-linux";
        };

        vakhta-driver-uz801 = import ./driver.nix {
          inherit pkgs;
          pname = "vakhta-driver-uz801";
          zigTarget = "aarch64-linux-musl";
          zigCpu = "cortex_a53+crc-crypto";
          runUnitTests = false;
          checkAarch64Isa = true;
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
            config.packages.vakhta-driver
          ];
          VAKHTA_DRIVER_BIN = "${config.packages.vakhta-driver}/bin/vakhta-driver";
          doCheck = true;
          meta = {
            description = "Control plane, CRDT memory, capability broker, and CLI for vakhta";
            mainProgram = "vakhta";
          };
        };

        default = config.packages.vakhta;
      }
      // pkgs.lib.optionalAttrs (system == "x86_64-linux") {
        vakhta-vm = import ../vm {
          inherit (inputs) nixpkgs;
          inherit pkgs system;
          vakhtaPkg = config.packages.vakhta;
          vakhtaDriverPkg = config.packages.vakhta-driver;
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
