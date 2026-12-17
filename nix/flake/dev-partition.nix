{ inputs, ... }:
{
  imports = [
    inputs.git-hooks.flakeModule
    inputs.treefmt-nix.flakeModule
  ];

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
          ../../tabnet
        ];
      };
      androidBundle =
        if system == "x86_64-linux" then
          let
            android = import ../android.nix { inherit inputs system; };
          in
          import ../packages/android.nix {
            pkgs = android.androidPkgs;
            inherit android;
            inherit (inputs) self;
          }
        else
          { };
      commitMsgHook = pkgs.writeShellScript "vakhta-commit-msg" ''
        export PATH="${
          pkgs.lib.makeBinPath [
            pkgs.coreutils
            pkgs.git
            pkgs.python3
          ]
        }:$PATH"
        repo_root="$(git rev-parse --show-toplevel)"
        exec python3 "$repo_root/scripts/semver.py" lint-msg --allow-autosquash "$@"
      '';
      semverHistoryHook = pkgs.writeShellScript "vakhta-semver-history" ''
        export PATH="${
          pkgs.lib.makeBinPath [
            pkgs.coreutils
            pkgs.git
            pkgs.python3
          ]
        }:$PATH"
        repo_root="$(git rev-parse --show-toplevel)"
        exec python3 "$repo_root/scripts/semver.py" check-range
      '';
    in
    {
      treefmt = {
        projectRootFile = "flake.nix";
        flakeCheck = false;
        programs = {
          deadnix.enable = true;
          ktfmt.enable = true;
          nixfmt.enable = true;
          prettier.enable = true;
          rustfmt.enable = true;
          shellcheck.enable = true;
          shfmt.enable = true;
          statix.enable = true;
          taplo.enable = true;
          xmllint.enable = true;
        };
        settings = {
          global.excludes = [ "Cargo.lock" ];
          formatter = {
            ktfmt.options = [ "--kotlinlang-style" ];
            shellcheck.includes = [
              "*.sh"
              ".envrc"
            ];
            shfmt.includes = [
              "*.sh"
              ".envrc"
            ];
          };
        };
      };

      pre-commit.settings.hooks = {
        treefmt.enable = true;
        check-added-large-files.enable = true;
        check-merge-conflicts.enable = true;

        vakhta-commit-msg = {
          enable = true;
          name = "conventional commits";
          entry = "${commitMsgHook}";
          always_run = true;
          pass_filenames = true;
          stages = [ "commit-msg" ];
        };

        vakhta-semver-history = {
          enable = true;
          name = "semver commit history";
          entry = "${semverHistoryHook}";
          always_run = true;
          pass_filenames = false;
          verbose = true;
          stages = [ "pre-push" ];
        };

        flake-check-before-push = {
          enable = true;
          name = "authoritative Nix checks";
          entry = "${pkgs.nix}/bin/nix flake check --print-build-logs";
          always_run = true;
          pass_filenames = false;
          require_serial = true;
          stages = [ "pre-push" ];
        };
      };

      checks = {
        vakhta = config.packages.vakhta;
        vakhta-cli = config.packages.vakhta-cli;
        vakhta-runner = config.packages.vakhta-runner;
        vakhtad = config.packages.vakhtad;
        vakhta-relay = config.packages.vakhta-relay;
        vakhta-tabnet-wasm = config.packages.vakhta-tabnet-wasm;
        vakhta-omp-extension = config.packages.vakhta-omp-extension;
        terraform-provider-vakhta = config.packages.terraform-provider-vakhta;
        semver =
          pkgs.runCommand "vakhta-semver-check"
            {
              nativeBuildInputs = [
                pkgs.bash
                pkgs.coreutils
                pkgs.git
                pkgs.python3
              ];
            }
            ''
              export HOME="$TMPDIR"
              bash ${../../scripts/tests/semver-test.sh} ${../../scripts/semver.py}
              touch "$out"
            '';
        clippy = pkgs.rustPlatform.buildRustPackage {
          pname = "vakhta-clippy";
          version = "0.1.0";
          src = workspaceSrc;
          cargoLock.lockFile = ../../Cargo.lock;
          nativeBuildInputs = [
            pkgs.clippy
            pkgs.pkg-config
          ];
          buildInputs = [
            pkgs.aws-lc
          ];
          buildPhase = ''
            runHook preBuild
            cargo clippy --offline --workspace --all-targets -- -D warnings
            runHook postBuild
          '';
          doCheck = false;
          installPhase = ''
            touch "$out"
          '';
        };
      }
      // pkgs.lib.optionalAttrs (system == "x86_64-linux") {
        inherit (config.packages) vakhta-android;
        inherit (androidBundle) vakhta-android-tests;
      };

      devShells.default = pkgs.mkShell {
        packages = [
          pgWithVector
          pkgs.cargo
          pkgs.clippy
          pkgs.nixd
          pkgs.openbao
          pkgs.python3
          pkgs.rust-analyzer
          pkgs.rustc
          pkgs.rustfmt
        ];
        shellHook = config.pre-commit.installationScript;
      };
    };
}
