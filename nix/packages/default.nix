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
          ../../tabnet
        ];
      };

      tabnetSrc = pkgs.lib.fileset.toSource {
        root = ../../tabnet;
        fileset = ../../tabnet;
      };

      ompExtensionSrc = pkgs.lib.fileset.toSource {
        root = ../../integrations/omp;
        fileset = ../../integrations/omp;
      };

      terraformProviderSrc = pkgs.lib.fileset.toSource {
        root = ../../terraform-provider-vakhta;
        fileset = ../../terraform-provider-vakhta;
      };

      semverAnchor = builtins.fromTOML (builtins.readFile ../../.semver.toml);
      buildVersionEnv = builtins.getEnv "VAKHTA_BUILD_VERSION";
      buildVersion = if buildVersionEnv != "" then buildVersionEnv else semverAnchor.base_version;

      rawLastMod = inputs.self.lastModifiedDate or "19700101000000";
      commitTimestampUtc =
        if builtins.stringLength rawLastMod == 14 then
          "${builtins.substring 0 4 rawLastMod}-${builtins.substring 4 2 rawLastMod}-${
            builtins.substring 6 2 rawLastMod
          }T${builtins.substring 8 2 rawLastMod}:${builtins.substring 10 2 rawLastMod}:${
            builtins.substring 12 2 rawLastMod
          }Z"
        else
          rawLastMod;
      gitShortRev = inputs.self.shortRev or inputs.self.dirtyShortRev or "unknown";
      gitFullRev = inputs.self.rev or inputs.self.dirtyRev or "unknown";
      gitDirty = !(inputs.self ? rev);

      guestUserland =
        if system == "x86_64-linux" then
          import ./guest-userland.nix {
            inherit
              inputs
              pkgs
              workspaceSrc
              buildVersion
              gitShortRev
              ;
            vakhtaOmpExtension = config.packages.vakhta-omp-extension;
            cargoLockFile = ../../Cargo.lock;
          }
        else
          { };

      webVersionJson = pkgs.writeText "vakhta-web-version.json" (
        builtins.toJSON {
          version = buildVersion;
          inherit
            gitShortRev
            gitFullRev
            gitDirty
            commitTimestampUtc
            ;
          ompVersion = guestUserland.ompVersion or null;
        }
      );

      androidBundle =
        if system == "x86_64-linux" then
          let
            android = import ../android.nix { inherit inputs system; };
          in
          import ./android.nix {
            pkgs = android.androidPkgs;
            inherit
              android
              guestUserland
              buildVersion
              ;
            inherit (inputs) self;
          }
        else
          { };

      mkSingleBinary =
        {
          pname,
          cargoPackage,
          binName,
          description,
          runtimeDeps ? [ ],
        }:
        pkgs.rustPlatform.buildRustPackage {
          inherit pname;
          version = buildVersion;
          src = workspaceSrc;
          cargoLock.lockFile = ../../Cargo.lock;
          VAKHTA_BUILD_VERSION = buildVersion;
          VAKHTA_BUILD_REVISION = gitShortRev;
          cargoBuildFlags = [
            "-p"
            cargoPackage
            "--bin"
            binName
          ];
          nativeBuildInputs = [
            pkgs.pkg-config
          ]
          ++ pkgs.lib.optionals (runtimeDeps != [ ]) [
            pkgs.makeWrapper
          ];
          buildInputs = [
            pkgs.aws-lc
          ];
          postFixup = pkgs.lib.optionalString (runtimeDeps != [ ]) ''
            wrapProgram "$out/bin/${binName}" \
              --prefix PATH : "${pkgs.lib.makeBinPath runtimeDeps}"
          '';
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
          runtimeDeps = [ pkgs.tpm2-tools ];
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

        terraform-provider-vakhta = pkgs.buildGoModule {
          pname = "terraform-provider-vakhta";
          version = buildVersion;
          src = terraformProviderSrc;
          vendorHash = "sha256-agAcmG+t8d4raXi1B37uVjiI9Z2N3H3hXdnnsKuCKJ4=";
          env.CGO_ENABLED = 0;
          ldflags = [
            "-s"
            "-w"
            "-X main.version=${buildVersion}"
          ];
          meta = {
            description = "Terraform / OpenTofu provider for managing vakhtad compute providers, quotas, targets, and golden images";
            mainProgram = "terraform-provider-vakhta";
          };
        };

        vakhta-tabnet-wasm = pkgs.stdenv.mkDerivation {
          pname = "vakhta-tabnet-wasm";
          version = buildVersion;
          src = tabnetSrc;
          nativeBuildInputs = [
            pkgs.go
          ];
          nativeCheckInputs = [
            pkgs.nodejs
          ];
          doCheck = true;
          buildPhase = ''
            runHook preBuild
            export HOME="$TMPDIR"
            export GOCACHE="$TMPDIR/go-cache"
            (
              cd wasm
              go test -v ./...
              GOOS=js GOARCH=wasm go build -buildvcs=false -trimpath -ldflags="-s -w" -o "$TMPDIR/tabnet.wasm" .
            )
            runHook postBuild
          '';
          checkPhase = ''
            runHook preCheck
            node --test web/test/tabnet.test.mjs
            runHook postCheck
          '';
          installPhase = ''
            runHook preInstall
            mkdir -p "$out"
            cp "$TMPDIR/tabnet.wasm" "$out/tabnet.wasm"
            goroot="$(go env GOROOT)"
            if [ -f "$goroot/lib/wasm/wasm_exec.js" ]; then
              cp "$goroot/lib/wasm/wasm_exec.js" "$out/wasm_exec.js"
            else
              cp "$goroot/misc/wasm/wasm_exec.js" "$out/wasm_exec.js"
            fi
            cp web/index.html web/app.js web/relay-net.js web/vm-worker.js web/vt100.js web/styles.css "$out/"
            cp "${webVersionJson}" "$out/version.json"
            ${pkgs.lib.optionalString (system == "x86_64-linux") ''
              mkdir -p "$out/unkernel"
              cp -rL "${guestUserland.unkernel-web}/." "$out/unkernel/"
              ln -s "${guestUserland.vakhta-guest-erofs}/vakhta-guest.erofs" "$out/vakhta-guest.erofs"
              ln -s "${guestUserland.vakhta-vm-snapshot}/vakhta-vm.snap.gz" "$out/vakhta-vm.snap.gz"
              ln -s "${guestUserland.vakhta-vm-snapshot}/vakhta-vm.snap.meta.json" "$out/vakhta-vm.snap.meta.json"
            ''}
            runHook postInstall
          '';
          meta = {
            description = "Compiled Go WebAssembly blind-relay codec and browser bundle for vakhta tabnet";
          };
        };

        vakhta-omp-extension = pkgs.stdenv.mkDerivation {
          pname = "vakhta-omp-extension";
          version = buildVersion;
          src = ompExtensionSrc;
          nativeCheckInputs = [
            pkgs.nodejs
          ];
          doCheck = true;
          checkPhase = ''
            runHook preCheck
            node --test test/vakhta-omp.test.mjs
            runHook postCheck
          '';
          installPhase = ''
            runHook preInstall
            pkgRoot="$out/lib/node_modules/vakhta-omp-extension"
            mkdir -p "$pkgRoot"
            cp package.json index.mjs client.mjs driver.mjs env.mjs session-mirror.mjs stream-state.mjs README.md "$pkgRoot/"
            runHook postInstall
          '';
          meta = {
            description = "Oh My Pi (omp) extension for attaching to, steering, and switching between vakhta sessions";
          };
        };

        vakhta-omp = pkgs.writeShellApplication {
          name = "omp";
          runtimeInputs = [
            config.packages.vakhta-cli
            pkgs.bashInteractive
            pkgs.coreutils
            pkgs.nodejs
            pkgs.python3
          ];
          text = ''
            exec ${inputs.llm-agents.packages.${system}.omp}/bin/omp \
              --allow-home \
              --extension ${config.packages.vakhta-omp-extension}/lib/node_modules/vakhta-omp-extension \
              "$@"
          '';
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
        inherit (androidBundle)
          vakhta-android
          vakhta-android-sign
          vakhta-android-install
          ;
        inherit (guestUserland)
          vakhta-cli-aarch64-static
          ompGlibcShim
          vakhta-guest-userland
          vakhta-guest-erofs
          unkernel-web
          vakhta-vm-snapshot
          ;

        vakhta-vm = import ../vm {
          inherit (inputs) nixpkgs;
          inherit pkgs system;
          vakhtadPkg = config.packages.vakhtad;
          vakhtaCliPkg = config.packages.vakhta-cli;
          vakhtaRelayPkg = config.packages.vakhta-relay;
          vakhtaTabnetPkg = config.packages.vakhta-tabnet-wasm;
          vakhtaModule = import ../modules/vakhta.nix;
        };
      };

      apps = pkgs.lib.optionalAttrs (system == "x86_64-linux") {
        vakhta-vm = {
          type = "app";
          program = pkgs.lib.getExe config.packages.vakhta-vm;
          meta.description = "Launch the declarative NixOS QEMU/KVM vakhta control-plane VM";
        };
        vakhta-android-sign = {
          type = "app";
          program = pkgs.lib.getExe config.packages.vakhta-android-sign;
          meta.description = "Sign the vakhta Android APK with a release or local debug keystore";
        };
        vakhta-android-install = {
          type = "app";
          program = pkgs.lib.getExe config.packages.vakhta-android-install;
          meta.description = "Sign the vakhta Android APK and install it over adb";
        };
      };
    };
}
