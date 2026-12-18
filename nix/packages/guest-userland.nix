# Shared aarch64-linux guest userland (static musl tools + glibc-shimmed omp),
# unkernel WebAssembly bundle, and LZ4HC EROFS rootfs image used by both
# vakhta.johnrinehart.dev (unkernel in-tab Linux) and the native Android app.
{
  inputs,
  pkgs,
  workspaceSrc,
  vakhtaOmpExtension,
  cargoLockFile,
  buildVersion ? "0.2.0",
  gitShortRev ? "unknown",
}:
let
  inherit (pkgs) lib;
  pkgsMusl = pkgs.pkgsCross.aarch64-multiplatform-musl.pkgsStatic;
  pkgsCrossGlibc = pkgs.pkgsCross.aarch64-multiplatform;

  llmAgentsBuild = (inputs.llm-agents.overlays.shared-nixpkgs pkgs pkgs).llm-agents;
  ompNative = llmAgentsBuild.omp;
  bun2nixLib = (inputs.llm-agents.inputs.bun2nix.overlays.default pkgs pkgs).bun2nix;

  # Unmodified upstream aarch64-linux Bun runtime matching llm-agents's pinned
  # bun-bin version, seeded into $BUN_INSTALL_CACHE_DIR so host x86_64-linux
  # bun cross-compiles omp's standalone aarch64-linux binary offline.
  bunBinHashes = builtins.fromJSON (
    builtins.readFile "${inputs.llm-agents}/packages/bun-bin/hashes.json"
  );
  bunBinAarch64Target = "bun-linux-aarch64-v${bunBinHashes.version}";
  bunBinAarch64 = pkgs.stdenvNoCC.mkDerivation {
    pname = "bun-bin-aarch64-linux";
    inherit (bunBinHashes) version;
    src = pkgs.fetchurl {
      url = "https://github.com/oven-sh/bun/releases/download/bun-v${bunBinHashes.version}/bun-linux-aarch64.zip";
      hash = bunBinHashes.hashes."aarch64-linux";
    };
    nativeBuildInputs = [ pkgs.unzip ];
    dontFixup = true;
    installPhase = ''
      runHook preInstall
      install -Dm755 bun "$out/share/bun-bin/${bunBinAarch64Target}"
      runHook postInstall
    '';
  };

  # Cross-compile omp's Rust native addon (pi_natives.linux-arm64.node)
  # independently of the JS bundle so JS/CLI iterations rebuild in seconds and
  # Rust compilation stays completely decoupled from bun2nix.
  ompNativesAarch64 = pkgsCrossGlibc.stdenv.mkDerivation {
    pname = "omp-natives-aarch64-cross";
    inherit (ompNative)
      version
      src
      cargoDeps
      postPatch
      ;
    patches = (ompNative.patches or [ ]) ++ [
      ../patches/omp/0003-natives-off-thread-prepaint.patch
    ];

    nativeBuildInputs = [
      pkgs.bun
      llmAgentsBuild.unpinCargoMsrvHook
      pkgsCrossGlibc.buildPackages.rustc
      pkgsCrossGlibc.buildPackages.cargo
      pkgsCrossGlibc.rustPlatform.cargoSetupHook
      pkgsCrossGlibc.rustPlatform.bindgenHook
      pkgsCrossGlibc.buildPackages.pkg-config
      pkgs.cmake
      pkgs.ninja
      pkgs.zig
    ];

    depsBuildBuild = [
      pkgs.oniguruma
      pkgs.zstd
      pkgs.zlib
    ];

    buildInputs = [
      pkgsCrossGlibc.oniguruma
      pkgsCrossGlibc.zstd
      pkgsCrossGlibc.stdenv.cc.cc.lib
      pkgsCrossGlibc.zlib
    ];

    env = {
      RUSTC_BOOTSTRAP = 1;
      CARGO_UNSTABLE_TRIM_PATHS = "true";
      CARGO_INCREMENTAL = 0;
      RUSTONIG_SYSTEM_LIBONIG = "1";
      ZSTD_SYS_USE_PKG_CONFIG = "1";
      PKG_CONFIG_ALLOW_CROSS = "1";
      # Separate host (build.rs) and target (aarch64-unknown-linux-gnu) pkg-config
      # paths so syntect/onig_sys in omp-natives's build script links host libonig
      # while the cdylib target links aarch64 libonig/libzstd/libz.
      HOST_PKG_CONFIG = "${pkgs.pkg-config}/bin/pkg-config";
      HOST_PKG_CONFIG_PATH = lib.makeSearchPathOutput "dev" "lib/pkgconfig" [
        pkgs.oniguruma
        pkgs.zstd
        pkgs.zlib
      ];
      PKG_CONFIG_x86_64_unknown_linux_gnu = "${pkgs.pkg-config}/bin/pkg-config";
      PKG_CONFIG_PATH_x86_64_unknown_linux_gnu = lib.makeSearchPathOutput "dev" "lib/pkgconfig" [
        pkgs.oniguruma
        pkgs.zstd
        pkgs.zlib
      ];
      PKG_CONFIG_aarch64_unknown_linux_gnu = "${pkgsCrossGlibc.buildPackages.pkg-config}/bin/${pkgsCrossGlibc.stdenv.cc.targetPrefix}pkg-config";
      PKG_CONFIG_PATH_aarch64_unknown_linux_gnu = lib.makeSearchPathOutput "dev" "lib/pkgconfig" [
        pkgsCrossGlibc.oniguruma
        pkgsCrossGlibc.zstd
        pkgsCrossGlibc.zlib
      ];
      CARGO_TARGET_AARCH64_UNKNOWN_LINUX_GNU_LINKER = "${pkgsCrossGlibc.stdenv.cc}/bin/${pkgsCrossGlibc.stdenv.cc.targetPrefix}cc";
      CC_aarch64_unknown_linux_gnu = "${pkgsCrossGlibc.stdenv.cc}/bin/${pkgsCrossGlibc.stdenv.cc.targetPrefix}cc";
      CXX_aarch64_unknown_linux_gnu = "${pkgsCrossGlibc.stdenv.cc}/bin/${pkgsCrossGlibc.stdenv.cc.targetPrefix}c++";
      AR_aarch64_unknown_linux_gnu = "${pkgsCrossGlibc.stdenv.cc.bintools.bintools_bin}/bin/${pkgsCrossGlibc.stdenv.cc.targetPrefix}ar";
    };

    dontUseCmakeConfigure = true;
    dontStrip = true;
    dontFixup = true;
    doInstallCheck = false;

    buildPhase = ''
      runHook preBuild

      export LD_LIBRARY_PATH="${lib.makeLibraryPath [ pkgs.stdenv.cc.cc.lib ]}"

      echo "Cross-compiling Rust native addon (aarch64-unknown-linux-gnu)..."
      cargo build --profile local -p omp-natives \
        --target aarch64-unknown-linux-gnu \
        --target-dir target

      mkdir -p packages/natives/native
      cp target/aarch64-unknown-linux-gnu/local/libpi_natives.so \
        packages/natives/native/pi_natives.linux-arm64.node

      # The loader rejects an addon without the post-link release stamp.
      bun scripts/stamp-native-version.ts \
        packages/natives/native/pi_natives.linux-arm64.node --no-sign

      runHook postBuild
    '';

    installPhase = ''
      runHook preInstall
      mkdir -p "$out/lib/omp"
      cp packages/natives/native/pi_natives.linux-arm64.node "$out/lib/omp/"
      runHook postInstall
    '';
  };

  # Cross-compile omp's standalone Bun binary on x86_64-linux for
  # aarch64-unknown-linux-gnu and pair it with ompNativesAarch64.
  ompAarch64 = pkgs.stdenv.mkDerivation {
    pname = "omp-aarch64-cross";
    inherit (ompNative)
      version
      src
      postUnpack
      postPatch
      ;
    patches = (ompNative.patches or [ ]) ++ [
      ../patches/omp/0001-startup-lazy-legacy-pi-overrides.patch
      ../patches/omp/0002-startup-fast-path-scoped-models.patch
      ../patches/omp/0004-cli-wire-native-prepaint.patch
    ];
    bunDeps = bun2nixLib.fetchBunDeps {
      bunNix = "${inputs.llm-agents}/packages/omp/bun.nix";
    };

    nativeBuildInputs = [
      bun2nixLib.hook
      pkgs.bun
    ];

    dontUseBunBuild = true;
    dontUseBunInstall = true;
    dontRunLifecycleScripts = true;
    # Bun embeds JS in a trailing ELF section and omp is launched via our
    # explicit ld-linux-aarch64.so.1 shim; skip stripping and patchelf.
    dontStrip = true;
    dontFixup = true;
    doInstallCheck = false;

    buildPhase = ''
      runHook preBuild

      echo "Generating docs index..."
      bun packages/coding-agent/scripts/generate-docs-index.ts --generate

      echo "Generating embedded stats dashboard..."
      bun --cwd packages/stats scripts/generate-client-bundle.ts --generate
      bun ${inputs.llm-agents}/packages/omp/normalize-embedded-client.ts \
        packages/stats/src/embedded-client.generated.txt

      echo "Generating export viewer..."
      bun packages/collab-web/scripts/build-export-viewer.ts

      export BUN_INSTALL_CACHE_DIR="$TMPDIR/bun-cache"
      mkdir -p "$BUN_INSTALL_CACHE_DIR"
      cp ${bunBinAarch64}/share/bun-bin/* "$BUN_INSTALL_CACHE_DIR"/

      echo "Cross-compiling standalone omp binary (${bunBinAarch64Target})..."
      (cd packages/coding-agent && bun ${inputs.llm-agents}/packages/omp/compile-standalone.ts ${bunBinAarch64Target})

      runHook postBuild
    '';

    installPhase = ''
      runHook preInstall
      mkdir -p "$out/lib/omp"
      cp dist/omp "$out/lib/omp/omp"
      cp "${ompNativesAarch64}/lib/omp/pi_natives.linux-arm64.node" "$out/lib/omp/"
      runHook postInstall
    '';
  };

  # Wrap host go with CGO_ENABLED=0 so aws-lc's CMake codegen succeeds when
  # cross-compiling to aarch64-unknown-linux-musl.
  goNoCgo = pkgs.writeShellScriptBin "go" ''
    unset GOFLAGS CGO_CFLAGS CGO_LDFLAGS CGO_CPPFLAGS NIX_LDFLAGS NIX_CFLAGS_COMPILE
    export CGO_ENABLED=0
    export GOOS="${pkgs.stdenv.buildPlatform.go.GOOS}"
    export GOARCH="${pkgs.stdenv.buildPlatform.go.GOARCH}"
    export CC="${pkgs.stdenv.cc}/bin/cc"
    export PATH="${pkgs.stdenv.cc}/bin:$PATH"
    exec ${pkgs.go}/bin/go "$@"
  '';

  awsLcUnprefixed = pkgsMusl.aws-lc.override {
    go = goNoCgo;
    useSharedLibraries = false;
    symbolPrefix = null;
  };

  awsLcStatic = pkgsMusl.aws-lc.override {
    go = goNoCgo;
    useSharedLibraries = false;
    aws-lc = awsLcUnprefixed;
  };

  # With FEATURE_SUID, busybox calls setgid() and setuid() before it runs an applet. The
  # Android app seccomp filter traps both syscalls, so the applet dies with SIGSYS.
  busyboxNoSuid = pkgsMusl.busybox.override {
    extraConfig = ''
      CONFIG_FEATURE_SUID n
    '';
  };

  vakhta-cli-aarch64-static = pkgsMusl.rustPlatform.buildRustPackage {
    pname = "vakhta-cli-aarch64-static";
    version = buildVersion;
    src = workspaceSrc;
    cargoLock.lockFile = cargoLockFile;
    VAKHTA_BUILD_VERSION = buildVersion;
    VAKHTA_BUILD_REVISION = gitShortRev;
    cargoBuildFlags = [
      "-p"
      "vakhta-cli"
      "--bin"
      "vakhta"
    ];
    nativeBuildInputs = [ pkgs.pkg-config ];
    buildInputs = [ awsLcStatic ];
    AWS_LC_SYS_STATIC = "1";
    CC_aarch64_unknown_linux_musl = "${pkgsMusl.stdenv.cc.targetPrefix}cc";
    doCheck = false;
    meta = {
      description = "Static musl aarch64 vakhta CLI binary for in-tab unkernel and Android";
      mainProgram = "vakhta";
    };
  };

  # Minimal 8.8 MiB glibc + native-addon runtime shim required by omp and
  # pi_natives.linux-arm64.node without dragging desktop/audio closures.
  ompGlibcShim = pkgs.runCommand "vakhta-omp-glibc-shim-aarch64" { } ''
    mkdir -p "$out/bin" "$out/lib" "$out/extension"

    cp -L "${ompAarch64}/lib/omp/omp" "$out/bin/omp"
    chmod 0755 "$out/bin/omp"
    if [ -f "${ompAarch64}/lib/omp/pi_natives.linux-arm64.node" ]; then
      # Place pi_natives next to ld-linux-aarch64.so.1 (/proc/self/exe when
      # launched via the glibc loader) so omp finds it without duplicating the addon.
      cp -L "${ompAarch64}/lib/omp/pi_natives.linux-arm64.node" "$out/lib/pi_natives.linux-arm64.node"
      chmod 0755 "$out/lib/pi_natives.linux-arm64.node"
    fi

    for f in \
      "${pkgsCrossGlibc.glibc}/lib/ld-linux-aarch64.so.1" \
      "${pkgsCrossGlibc.glibc}/lib/libc.so.6" \
      "${pkgsCrossGlibc.glibc}/lib/libm.so.6" \
      "${pkgsCrossGlibc.glibc}/lib/libpthread.so.0" \
      "${pkgsCrossGlibc.glibc}/lib/libdl.so.2" \
      "${pkgsCrossGlibc.glibc}/lib/librt.so.1" \
      "${pkgsCrossGlibc.glibc}/lib/libresolv.so.2" \
      "${pkgsCrossGlibc.zstd.out}/lib/libzstd.so.1" \
      "${pkgsCrossGlibc.oniguruma.lib}/lib/libonig.so.5" \
      "${pkgsCrossGlibc.stdenv.cc.cc.lib}/lib/libgcc_s.so.1" \
      "${pkgsCrossGlibc.stdenv.cc.cc.lib}/lib/libstdc++.so.6" \
      "${pkgsCrossGlibc.zlib}/lib/libz.so.1"
    do
      if [ -e "$f" ]; then
        cp -L "$f" "$out/lib/$(basename "$f")"
        chmod 0755 "$out/lib/$(basename "$f")"
      fi
    done

    cp -rL "${vakhtaOmpExtension}/lib/node_modules/vakhta-omp-extension/." "$out/extension/"
    printf '%s\n' "${ompAarch64.version}" > "$out/VERSION"
  '';

  # Compact static musl aarch64 Python 3 runtime (stripped binary + precompiled .pyc stdlib zip)
  # with all C extension modules built statically into the binary so both unkernel and
  # Android support python3 and omp's Python eval kernel out of the box with fast imports.
  python3GuestBundle =
    pkgs.runCommand "vakhta-python3-guest-aarch64"
      {
        nativeBuildInputs = [
          pkgs.zip
        ];
      }
      ''
        mkdir -p "$out/bin" "$out/lib"
        pyBin="${pkgsMusl.python3}/bin/python3"
        "${pkgsMusl.stdenv.cc.bintools.bintools_bin}/bin/${pkgsMusl.stdenv.cc.targetPrefix}strip" \
          -o "$out/bin/python3" "$(readlink -f "$pyBin")"
        chmod 0755 "$out/bin/python3"
        pyLibDir="$(echo "${pkgsMusl.python3}"/lib/python3.*)"
        pyLibName="$(basename "$pyLibDir")"
        pyVerTag="$(printf '%s' "$pyLibName" | tr -d 'python.')"
        mkdir -p "$out/lib/$pyLibName/lib-dynload"
        stage="$TMPDIR/pystdlib"
        mkdir -p "$stage"
        cp -rL "$pyLibDir/." "$stage/"
        chmod -R u+w "$stage"
        rm -rf "$stage"/config-* "$stage"/test "$stage"/idlelib "$stage"/tkinter \
          "$stage"/turtledemo "$stage"/ensurepip "$stage"/pydoc_data
        find "$stage" -type d -name test -prune -exec rm -rf {} +
        # Promote precompiled __pycache__/*.cpython-*.pyc to <name>.pyc so zipimport
        # loads bytecode directly without parsing .py source in emulated WASM.
        find "$stage" -type d -name '__pycache__' | while read -r pcdir; do
          parent="$(dirname "$pcdir")"
          for pyc in "$pcdir"/*.cpython-*.pyc; do
            [ -f "$pyc" ] || continue
            base="$(basename "$pyc" | sed 's/\.cpython-[0-9]*\.pyc$/.pyc/')"
            mv -f "$pyc" "$parent/$base"
          done
          rm -rf "$pcdir"
        done
        # Store uncompressed (-0) so EROFS LZ4HC compresses blocks natively without
        # double decompression inside unkernel (APK zip still compresses assets).
        (cd "$stage" && zip -q -0 -r "$out/lib/python''${pyVerTag}.zip" .)
        ln -s "python''${pyVerTag}.zip" "$out/lib/python3.zip"
      '';

  guestBootScript = pkgs.writeScript "vakhta-guest-boot" ''
    #!/bin/sh
    set -eu

    export PATH="/opt/vakhta/bin:/bin:/sbin:/usr/bin:/usr/sbin"
    export HOME="/root"
    export TERM="xterm-256color"
    export TERMINFO="/opt/vakhta/share/terminfo"
    export EDITOR="vim"
    export VISUAL="vim"
    export PYTHONHOME="/opt/vakhta"
    export PYTHONPATH="/opt/vakhta/lib/python3.zip"
    export PYTHONDONTWRITEBYTECODE="1"
    export SSL_CERT_FILE="/opt/vakhta/etc/ssl/certs/ca-certificates.crt"
    export CURL_CA_BUNDLE="/opt/vakhta/etc/ssl/certs/ca-certificates.crt"
    export VAKHTA_AUTO_SESSION="1"
    export NOSYSBASHRC="1"

    mkdir -p /root/.omp/agent /run/vakhta /var/run/nebula /tmp
    chmod 0700 /run/vakhta

    if [ -d /run/vakhta-creds ]; then
      for f in ca.pem client.pem client.key nebula.yml env.sh motd.txt; do
        if [ -r "/run/vakhta-creds/$f" ]; then
          cp "/run/vakhta-creds/$f" "/run/vakhta/$f"
          chmod 0600 "/run/vakhta/$f"
        fi
      done
    fi

    if [ ! -f /root/.vimrc ]; then
      cat > /root/.vimrc <<'EOF'
    set nocompatible
    set backspace=indent,eol,start
    set encoding=utf-8
    set noswapfile
    set nobackup
    set nowritebackup
    EOF
    fi
    if [ ! -f /root/.omp/agent/config.yml ]; then
      cat > /root/.omp/agent/config.yml <<'EOF'
    setupVersion: 99
    models:
      offline: true
    startup:
      setupWizard: false
      checkUpdate: false
    git:
      childRepoDiscovery: false
    spelling:
      autocomplete: off
    tui:
      maxFps: 120
    EOF
    fi
    if [ ! -f /root/.omp/agent/models.yml ]; then
      cat > /root/.omp/agent/models.yml <<'EOF'
    providers:
      vakhta:
        baseUrl: https://10.78.0.1:8443/v1
        api: openai-completions
        apiKey: vakhta-mtls
        models:
          - id: default
    EOF
    fi
    if [ -r /run/vakhta/env.sh ]; then
      # shellcheck disable=SC1091
      . /run/vakhta/env.sh
    fi
    export VAKHTA_SERVER_URL="''${VAKHTA_SERVER_URL:-https://10.78.0.1:8443}"

    if [ -r /run/vakhta/nebula.yml ]; then
      if ! pidof nebula >/dev/null 2>&1; then
        (
          while :; do
            /opt/vakhta/bin/nebula -config /run/vakhta/nebula.yml
            sleep 1
          done
        ) </dev/null >/run/vakhta/nebula.log 2>&1 &
      fi
      waited=0
      while ! /opt/vakhta/bin/ip -4 addr show dev nebula.vakhta 2>/dev/null | grep -q "inet "; do
        waited=$((waited + 1))
        if [ "$waited" -ge 50 ]; then
          printf '\033[33m[vakhta] warning: nebula.vakhta did not come up in 5s (see /run/vakhta/nebula.log)\033[0m\n'
          break
        fi
        sleep 0.1
      done
    fi

    if [ -r /run/vakhta/env.sh ] && [ -r /run/vakhta-warm/omp.pid ] && [ ! -f /run/vakhta-warm/routes-loaded ]; then
      omp_pid="$(cat /run/vakhta-warm/omp.pid 2>/dev/null || true)"
      if [ -n "$omp_pid" ] && kill -0 "$omp_pid" 2>/dev/null; then
        kill -CONT "$omp_pid" 2>/dev/null || true
      fi
    fi

    neb_ip="$(/opt/vakhta/bin/ip -4 -o addr show dev nebula.vakhta 2>/dev/null | awk '{print $4}' | head -n 1 || true)"
    printf '\033[1;32mvakhta\033[0m in-tab Linux (\033[36m%s\033[0m)\n' "$(uname -r) $(uname -m)"
    if [ -n "$neb_ip" ]; then
      printf '  VPN:           \033[32m%s (nebula.vakhta)\033[0m\n' "$neb_ip"
    else
      printf '  VPN:           \033[33mdisconnected (offline — click Connect to join nebula.vakhta)\033[0m\n'
    fi
    if [ -n "''${VAKHTA_TLS_CERT:-}" ] || [ -n "''${VAKHTA_SPIFFE_ID:-}" ]; then
      printf '  Control plane: \033[32m%s (SPIFFE mTLS ready)\033[0m\n' "$VAKHTA_SERVER_URL"
    else
      printf '  Control plane: \033[33mnot connected (vakhta and omp remote commands will fail until connected)\033[0m\n'
    fi
    if [ -r /run/vakhta/motd.txt ]; then
      printf '  Notice:        \033[33m%s\033[0m\n' "$(cat /run/vakhta/motd.txt)"
    fi
    printf '\033[2mTry: ip -br addr | ip route | python3 --version | omp --version | vakhta sessions | vakhta runners\033[0m\n\n'

    export PS1='vakhta[unkernel]$ '
    exec /opt/vakhta/bin/bash --norc
  '';

  ompGuestShimScript = pkgs.writeScript "omp-guest-shim" ''
    #!/bin/sh
    set -eu
    ROOT="''${VAKHTA_OMP_ROOT:-/opt/vakhta/opt/vakhta-omp}"
    if [ "$#" -eq 1 ] && { [ "$1" = "--version" ] || [ "$1" = "-v" ] || [ "$1" = "-V" ]; } && [ -r "$ROOT/VERSION" ]; then
      cat "$ROOT/VERSION"
      exit 0
    fi
    if [ "$#" -eq 0 ] && [ -t 0 ] && [ -t 1 ] && [ -S /run/vakhta-warm/omp.sock ]; then
      if [ -r /run/vakhta/env.sh ] && [ -r /run/vakhta-warm/omp.pid ] && [ ! -f /run/vakhta-warm/routes-loaded ]; then
        omp_pid="$(cat /run/vakhta-warm/omp.pid 2>/dev/null || true)"
        if [ -n "$omp_pid" ] && kill -0 "$omp_pid" 2>/dev/null; then
          kill -CONT "$omp_pid" 2>/dev/null || true
        fi
      fi
      exec /opt/vakhta/bin/vakhta _omp-attach --socket /run/vakhta-warm/omp.sock
    fi
    export PI_OFFLINE=1
    export PI_SKIP_VERSION_CHECK=1
    export PI_NO_TITLE=1
    export PI_LOOP_SAMPLER=0
    export PI_MAX_FPS=120
    export EDITOR="''${EDITOR:-vim}"
    export VISUAL="''${VISUAL:-vim}"
    # Disable JSC's optimizing DFG/FTL tiers and background JIT workers on cold
    # non-snapshot invocations to keep cold startup fast inside aarch64-to-WASM
    # emulation (the build-time snapshot pre-warms 1-thread concurrent FTL JIT).
    export BUN_JSC_useDFGJIT=0
    export BUN_JSC_useFTLJIT=0
    export BUN_JSC_useConcurrentJIT=0
    export LD_LIBRARY_PATH="$ROOT/lib''${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"
    exec "$ROOT/lib/ld-linux-aarch64.so.1" \
      --library-path "$ROOT/lib" \
      "$ROOT/bin/omp" \
      --allow-home \
      --extension "$ROOT/extension" \
      "$@"
  '';

  # Unified aarch64 userland directory tree: static musl tools + python3 + glibc-shimmed upstream omp.
  vakhta-guest-userland =
    pkgs.runCommand "vakhta-guest-userland-aarch64"
      {
        nativeBuildInputs = [ pkgs.binutils ];
      }
      ''
        mkdir -p \
          "$out/bin" \
          "$out/lib" \
          "$out/opt/vakhta-omp" \
          "$out/share/terminfo/x" \
          "$out/etc/ssl/certs"

        # Static musl aarch64 binaries
        cp -L "${pkgsMusl.bashInteractive}/bin/bash" "$out/bin/bash"
        cp -L "${busyboxNoSuid}/bin/busybox" "$out/bin/busybox"
        cp -L "${pkgsMusl.iproute2}/bin/ip" "$out/bin/ip"
        cp -L "${pkgsMusl.jq}/bin/jq" "$out/bin/jq"
        cp -L "${pkgsMusl.nebula}/bin/nebula" "$out/bin/nebula"
        cp -L "${vakhta-cli-aarch64-static}/bin/vakhta" "$out/bin/vakhta"
        cp -L "${pkgsMusl.ncurses}/bin/clear" "$out/bin/clear"
        cp -L "${pkgsMusl.ncurses}/bin/tput" "$out/bin/tput"
        cp -L "${pkgsMusl.vim}/bin/vim" "$out/bin/vim"
        cp -L "${python3GuestBundle}/bin/python3" "$out/bin/python3"
        chmod 0755 \
          "$out/bin/bash" \
          "$out/bin/busybox" \
          "$out/bin/ip" \
          "$out/bin/jq" \
          "$out/bin/nebula" \
          "$out/bin/vakhta" \
          "$out/bin/clear" \
          "$out/bin/tput" \
          "$out/bin/vim" \
          "$out/bin/python3"
        ln -s vim "$out/bin/vi"
        ln -s python3 "$out/bin/python"
        cp -a "${python3GuestBundle}/lib/." "$out/lib/"

        # Regression check: guest musl binaries must be pure static ELFs (no PT_INTERP), and
        # busybox must be built without CONFIG_FEATURE_SUID so Android seccomp does not kill applets.
        for bin in bash busybox ip jq nebula vakhta clear tput vim python3; do
          if readelf -l "$out/bin/$bin" | grep -q "INTERP"; then
            echo "ERROR: $bin is dynamically linked (PT_INTERP found)" >&2
            exit 1
          fi
        done
        if strings "$out/bin/busybox" | grep -q "must be suid"; then
          echo "ERROR: busybox was built with CONFIG_FEATURE_SUID enabled" >&2
          exit 1
        fi

        for applet in sh ls cat cp mv rm mkdir rmdir ln chmod chown head tail grep egrep fgrep sed awk cut tr sort uniq wc tee xargs find which env id uname ps kill pidof ping sleep less vi touch mktemp readlink realpath dirname basename printf echo date sha256sum base64 tar gzip gunzip setsid; do
          if [ ! -e "$out/bin/$applet" ]; then
            ln -s busybox "$out/bin/$applet"
          fi
        done

        # Unmodified upstream omp + vakhta-omp-extension
        cp -rL "${ompGlibcShim}/." "$out/opt/vakhta-omp/"
        cp "${ompGuestShimScript}" "$out/bin/omp"
        cp "${guestBootScript}" "$out/bin/vakhta-guest-boot"
        chmod 0755 "$out/bin/omp" "$out/bin/vakhta-guest-boot"
        if [ ! -x "$out/opt/vakhta-omp/bin/omp" ] || [ ! -x "$out/opt/vakhta-omp/lib/ld-linux-aarch64.so.1" ]; then
          echo "ERROR: upstream glibc-shimmed omp runtime is missing from guest userland" >&2
          exit 1
        fi

        # Terminfo + TLS trust store
        if [ -f "${pkgsMusl.ncurses}/share/terminfo/x/xterm-256color" ]; then
          cp -L "${pkgsMusl.ncurses}/share/terminfo/x/xterm-256color" "$out/share/terminfo/x/xterm-256color"
        fi
        cp -L "${pkgs.cacert}/etc/ssl/certs/ca-bundle.crt" "$out/etc/ssl/certs/ca-certificates.crt"
      '';

  # LZ4HC-compressed read-only EROFS image served via HTTP Range requests to unkernel.
  vakhta-guest-erofs =
    pkgs.runCommand "vakhta-guest-erofs"
      {
        nativeBuildInputs = [ pkgs.erofs-utils ];
      }
      ''
        mkdir -p "$out"
        mkfs.erofs -zlz4hc -L vakhta "$out/vakhta-guest.erofs" "${vakhta-guest-userland}"
      '';

  unkernelTarball = pkgs.fetchurl {
    url = "https://github.com/pithings/unkernel/releases/download/v0.3.0-261211-8c60aa6/unkernel.tgz";
    hash = "sha256-gXGIllenSpUdgk8byauLA0ez8SSqMTo89Pas1k7HWnQ=";
  };

  unkernel-web = pkgs.runCommand "unkernel-web-0.3.0" { } ''
    mkdir -p "$out"
    tar -xzf "${unkernelTarball}" --strip-components=2 -C "$out" package/dist/web.mjs package/dist/_chunks package/dist/unkernel.wasm
  '';

  # Pre-warmed 1-CPU unkernel VM snapshot with unmodified upstream omp
  # already initialized and idle in RAM (zero secrets). Using 1 vCPU avoids
  # SMP spinlock lock-holder preemption under host load while restoring in
  # browser tabs in < 1s so `omp` reaches its interactive ready state in < 0.3s.
  vakhta-vm-snapshot =
    pkgs.runCommand "vakhta-vm-snapshot-${ompAarch64.version}"
      {
        nativeBuildInputs = [ pkgs.nodejs ];
      }
      ''
        export UNKERNEL_DIR="${unkernel-web}"
        export EROFS_PATH="${vakhta-guest-erofs}/vakhta-guest.erofs"
        export OUT_DIR="$out"
        export OMP_VERSION="${ompAarch64.version}"
        export SNAP_CPUS="1"
        export SNAP_MEMORY_MIB="1024"
        node "${../scripts/build-unkernel-snapshot.mjs}"
      '';
in
{
  ompVersion = ompAarch64.version;
  inherit
    vakhta-cli-aarch64-static
    ompGlibcShim
    vakhta-guest-userland
    vakhta-guest-erofs
    unkernel-web
    vakhta-vm-snapshot
    ;
}
