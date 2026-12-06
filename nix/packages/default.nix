{
  perSystem =
    { config, pkgs, ... }:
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
    in
    {
      packages = {
        vakhta = pkgs.rustPlatform.buildRustPackage {
          pname = "vakhta";
          version = "0.1.0";
          src = workspaceSrc;
          cargoLock.lockFile = ../../Cargo.lock;
          nativeCheckInputs = [
            pgWithVector
            pkgs.openbao
          ];
          doCheck = true;
          meta = {
            description = "Control plane, CRDT memory, capability broker, and CLI for vakhta";
            mainProgram = "vakhta";
          };
        };

        default = config.packages.vakhta;
      };
    };
}
