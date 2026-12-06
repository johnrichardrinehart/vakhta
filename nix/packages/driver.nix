{
  pkgs,
  zigTarget,
  zigCpu ? null,
  pname ? "vakhta-driver",
  enableTui ? false,
  runUnitTests ? false,
  checkAarch64Isa ? false,
}:
let
  driverSrc = pkgs.lib.fileset.toSource {
    root = ../../driver/zig;
    fileset = pkgs.lib.fileset.unions [
      ../../driver/zig/build.zig
      ../../driver/zig/src
    ];
  };
in
pkgs.stdenvNoCC.mkDerivation {
  inherit pname;
  version = "0.1.0";
  src = driverSrc;

  nativeBuildInputs = [
    pkgs.zig_0_16
    pkgs.llvmPackages_21.llvm
  ];

  dontConfigure = true;
  dontStrip = true;
  dontPatchELF = true;
  doCheck = true;

  buildPhase = ''
    runHook preBuild
    export HOME="$TMPDIR"
    export ZIG_GLOBAL_CACHE_DIR="$TMPDIR/zig-global-cache"
    export ZIG_LOCAL_CACHE_DIR="$TMPDIR/zig-local-cache"
    mkdir -p "$ZIG_GLOBAL_CACHE_DIR" "$ZIG_LOCAL_CACHE_DIR"

    zig build \
      --prefix "$TMPDIR/zig-out" \
      -Dtarget=${zigTarget} \
      ${pkgs.lib.optionalString (zigCpu != null) "-Dcpu=${zigCpu}"} \
      -Doptimize=ReleaseFast \
      -Dtui=${if enableTui then "true" else "false"}
    runHook postBuild
  '';

  checkPhase = ''
    runHook preCheck
    bin="$TMPDIR/zig-out/bin/vakhta-driver"
    ${pkgs.lib.optionalString runUnitTests ''
      zig build test \
        -Dtarget=${zigTarget} \
        ${pkgs.lib.optionalString (zigCpu != null) "-Dcpu=${zigCpu}"} \
        -Doptimize=ReleaseFast
      version_out="$("$bin" --version)"
      echo "version: $version_out"
      case "$version_out" in
        *"tui=${if enableTui then "true" else "false"}"*) ;;
        *)
          echo "ERROR: unexpected --version output: $version_out" >&2
          exit 1
          ;;
      esac
    ''}

    if llvm-readelf -l "$bin" | grep -q 'INTERP'; then
      echo "ERROR: $bin has PT_INTERP (not static)" >&2
      exit 1
    fi

    tls_memsiz="$(llvm-readelf -l "$bin" | awk '$1 == "TLS" { print $6 }')"
    if [ -n "$tls_memsiz" ]; then
      tls_bytes=$((tls_memsiz))
      echo "PT_TLS MemSiz = $tls_bytes B"
      if [ "$tls_bytes" -gt 64 ]; then
        echo "ERROR: PT_TLS MemSiz ($tls_bytes B) exceeds 64 B budget" >&2
        exit 1
      fi
    fi

    ${pkgs.lib.optionalString checkAarch64Isa ''
      disasm="$(llvm-objdump -d "$bin")"
      crypto_cnt="$(printf '%s\n' "$disasm" | grep -cE '\b(aese|aesd|aesmc|aesimc|sha1|sha256|pmull)\b' || true)"
      crc_cnt="$(printf '%s\n' "$disasm" | grep -cE '\bcrc32[bhwx]\b' || true)"
      neon_cnt="$(printf '%s\n' "$disasm" | grep -cE '\bcmeq\b' || true)"
      echo "aarch64 ISA audit: neon_cmeq=$neon_cnt crc32=$crc_cnt crypto=$crypto_cnt"
      if [ "$crypto_cnt" -ne 0 ]; then
        echo "ERROR: $bin contains forbidden ARMv8 crypto instructions ($crypto_cnt)" >&2
        exit 1
      fi
      if [ "$crc_cnt" -eq 0 ]; then
        echo "ERROR: $bin missing expected hardware crc32 instructions" >&2
        exit 1
      fi
      if [ "$neon_cnt" -eq 0 ]; then
        echo "ERROR: $bin missing expected NEON cmeq instructions" >&2
        exit 1
      fi
    ''}
    runHook postCheck
  '';

  installPhase = ''
    runHook preInstall
    mkdir -p "$out/bin"
    install -m 0755 "$TMPDIR/zig-out/bin/vakhta-driver" "$out/bin/vakhta-driver"
    runHook postInstall
  '';

  meta = {
    description = "Headless static Zig 0.16 edge driver for vakhta";
    mainProgram = "vakhta-driver";
  };
}
