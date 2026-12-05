{
  perSystem =
    { config, pkgs, ... }:
    let
      workspaceSrc = pkgs.lib.fileset.toSource {
        root = ../..;
        fileset = pkgs.lib.fileset.unions [
          ../../Cargo.toml
          ../../Cargo.lock
          ../../crates
        ];
      };
    in
    {
      packages = {
        c2-fabric = pkgs.rustPlatform.buildRustPackage {
          pname = "c2-fabric";
          version = "0.1.0";
          src = workspaceSrc;
          cargoLock.lockFile = ../../Cargo.lock;
          doCheck = true;
          meta = {
            description = "Control plane, CRDT memory, capability broker, and CLI for c2-fabric";
            mainProgram = "c2ctl";
          };
        };

        default = config.packages.c2-fabric;
      };
    };
}
