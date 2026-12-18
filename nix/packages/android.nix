# Pure Nix Android APK build, signing, adb installer, and JVM core tests for vakhta.
# Bundles the shared aarch64 Linux userspace (static musl tools + glibc-shimmed omp),
# JNI local PTY library (libvakhta_pty.so), and static ARM64 VpnService Nebula binary
# (libvakhta_nebula.so) so Android runs bash, ip, vakhta, omp, and Nebula VPN on-device.
{
  pkgs,
  android,
  guestUserland ? null,
  self ? { },
  buildVersion ? (builtins.fromTOML (builtins.readFile ../../.semver.toml)).base_version,
}:
let
  inherit (pkgs)
    lib
    stdenv
    stdenvNoCC
    jdk17_headless
    kotlin
    zip
    writeShellApplication
    coreutils
    gnugrep
    ;

  androidCross = pkgs.pkgsCross.aarch64-android-prebuilt;
  glibcCross = pkgs.pkgsCross.aarch64-multiplatform;

  # Android 15/16's Zygote seccomp-bpf filter traps set_robust_list (#99),
  # rseq (#293), and clone3 (#435) with SECCOMP_RET_TRAP (SIGSYS).
  # - Patch ld-linux-aarch64's __tls_init_tp and pthread_create's start_thread
  #   to skip set_robust_list (#99) and rseq (#293) directly.
  # - Patch __clone3_internal to return ENOSYS immediately so pthread_create
  #   uses clone (#220) without trapping while signals are masked.
  # - Keep SIGSYS unblocked inside internal_signal_block_all so SECCOMP_RET_TRAP
  #   always reaches libvakhta_glibc_seccomp.so instead of force-killing the
  #   process with SIGSYS.
  androidGlibc = glibcCross.glibc.overrideAttrs (old: {
    postPatch = (old.postPatch or "") + ''
      substituteInPlace sysdeps/nptl/dl-tls_init_tp.c \
        --replace-fail \
          'int res = INTERNAL_SYSCALL_CALL (set_robust_list, &pd->robust_head,' \
          'int res = -38 /* -ENOSYS */; (void)&pd->robust_head; /*' \
        --replace-fail \
          '                                     sizeof (struct robust_list_head));' \
          '                                     sizeof (struct robust_list_head)); */'

      substituteInPlace nptl/pthread_create.c \
        --replace-fail \
          '      INTERNAL_SYSCALL_CALL (set_robust_list, &pd->robust_head,' \
          '      (void)&pd->robust_head; /* INTERNAL_SYSCALL_CALL (set_robust_list, &pd->robust_head,' \
        --replace-fail \
          $'\t\t\t     sizeof (struct robust_list_head));' \
          $'\t\t\t     sizeof (struct robust_list_head)); */'

      substituteInPlace sysdeps/unix/sysv/linux/clone-internal.c \
        --replace-fail \
          '#ifdef HAVE_CLONE3_WRAPPER' \
          '#if 0 /* Android seccomp blocks clone3 (#435); use clone (#220) directly */'

      substituteInPlace sysdeps/unix/sysv/linux/rseq-internal.h \
        --replace-fail \
          '  if (do_rseq)' \
          '  if (0 && do_rseq)'

      substituteInPlace sysdeps/unix/sysv/linux/internal-signals.h \
        --replace-fail \
          '  INTERNAL_SYSCALL_CALL (rt_sigprocmask, SIG_BLOCK, &sigall_set, oset,' \
          '  internal_sigset_t set = sigall_set; internal_sigdelset (&set, SIGSYS); INTERNAL_SYSCALL_CALL (rt_sigprocmask, SIG_BLOCK, &set, oset,'
    '';
  });

  # Preload shim for glibc binaries under Android's Zygote seccomp-bpf filter.
  # Converts SECCOMP_RET_TRAP (SIGSYS) into -ENOSYS so glibc and Bun fall back
  # cleanly to Android-allowed syscalls.
  libvakhta-glibc-seccomp = glibcCross.stdenv.mkDerivation {
    pname = "libvakhta-glibc-seccomp";
    version = "0.1.0";
    src = lib.fileset.toSource {
      root = ../../android/native/seccomp;
      fileset = ../../android/native/seccomp;
    };
    buildPhase = ''
      runHook preBuild
      $CC -shared -fPIC -O2 -Wall -Wextra \
        -o libvakhta_glibc_seccomp.so vakhta_seccomp_enosys.c
      runHook postBuild
    '';
    installPhase = ''
      runHook preInstall
      install -Dm755 libvakhta_glibc_seccomp.so "$out/lib/libvakhta_glibc_seccomp.so"
      runHook postInstall
    '';
  };

  # PulseAudio simple API shim (libpulse-simple.so.0 / libpulse.so.0) bridging glibc
  # audio playback and capture (e.g. omp speaker and microphone) to Android's local
  # AudioTrack/AudioRecord Unix socket bridge.
  libvakhta-glibc-pulse = glibcCross.stdenv.mkDerivation {
    pname = "libvakhta-glibc-pulse";
    version = "0.1.0";
    src = lib.fileset.toSource {
      root = ../../android/native/pulse;
      fileset = ../../android/native/pulse;
    };
    buildPhase = ''
      runHook preBuild
      # Verify the PulseAudio simple ABI and wire protocol on the build host before cross-compiling.
      mkdir -p host-test
      ${pkgs.stdenv.cc}/bin/cc -shared -fPIC -O2 -Wall -Wextra -Werror \
        -Wl,-soname,libpulse-simple.so.0 \
        -o host-test/libvakhta_glibc_pulse.so libvakhta_pulse.c
      ln -s libvakhta_glibc_pulse.so host-test/libpulse-simple.so.0
      ln -s libvakhta_glibc_pulse.so host-test/libpulse.so.0
      ${pkgs.stdenv.cc}/bin/cc -O2 -Wall -Wextra -Werror \
        -o host-test/test_pulse_shim test_pulse_shim.c -ldl -pthread
      ./host-test/test_pulse_shim \
        "$PWD/host-test/libpulse-simple.so.0" \
        "$PWD/host-test/libpulse.so.0"

      $CC -shared -fPIC -O2 -Wall -Wextra -Werror \
        -Wl,-soname,libpulse-simple.so.0 \
        -o libvakhta_glibc_pulse.so libvakhta_pulse.c
      runHook postBuild
    '';
    installPhase = ''
      runHook preInstall
      install -Dm755 libvakhta_glibc_pulse.so "$out/lib/libvakhta_glibc_pulse.so"
      runHook postInstall
    '';
  };

  # Android-native ip utility compiled against Bionic (API 28+ arm64-v8a).
  # Uses Bionic's getifaddrs() and non-binding RTM_GETROUTE so `ip -br -c a`,
  # `ip link`, and `ip route` work under Android 11+ SELinux (which denies
  # netlink_route_socket bind and RTM_GETLINK for untrusted_app).
  vakhta-android-ip = androidCross.stdenv.mkDerivation {
    pname = "vakhta-android-ip";
    version = "0.1.0";
    src = lib.fileset.toSource {
      root = ../../android/native/ip;
      fileset = ../../android/native/ip;
    };
    buildPhase = ''
      runHook preBuild
      $CC -fPIE -pie -O2 -Wall -Wextra \
        -o vakhta_android_ip vakhta_android_ip.c
      runHook postBuild
    '';
    installPhase = ''
      runHook preInstall
      install -Dm755 vakhta_android_ip "$out/bin/vakhta_android_ip"
      runHook postInstall
    '';
  };

  # JNI PTY helper compiled against Android bionic (API 28+ arm64-v8a).
  libvakhta-pty = androidCross.stdenv.mkDerivation {
    pname = "libvakhta-pty";
    version = "0.1.0";
    src = lib.fileset.toSource {
      root = ../../android/native/pty;
      fileset = ../../android/native/pty;
    };
    buildPhase = ''
      runHook preBuild
      $CC -shared -fPIC -O2 -Wall -Wextra \
        -I${jdk17_headless}/include \
        -I${jdk17_headless}/include/linux \
        -o libvakhta_pty.so vakhta_pty.c
      runHook postBuild
    '';
    installPhase = ''
      runHook preInstall
      install -Dm755 libvakhta_pty.so "$out/lib/libvakhta_pty.so"
      runHook postInstall
    '';
  };

  # Static ARM64 Nebula binary accepting Android VpnService inherited TUN fd (-tun-fd).
  # Built directly against nixpkgs's slackhq/nebula source and vendored goModules offline.
  vakhta-nebula-android = stdenv.mkDerivation {
    pname = "vakhta-nebula-android";
    version = pkgs.nebula.version;
    src = pkgs.nebula.src;
    nativeBuildInputs = [ pkgs.go ];
    buildPhase = ''
      runHook preBuild
      export HOME="$TMPDIR"
      export GOCACHE="$TMPDIR/go-cache"
      export GOPATH="$TMPDIR/go-path"
      export GOPROXY=off
      export CGO_ENABLED=0
      export GOOS=linux
      export GOARCH=arm64

      cp -r --no-preserve=mode "${pkgs.nebula.goModules}" vendor
      mkdir -p cmd/vakhta-nebula-android
      cp "${../../android/native/nebula/main.go}" cmd/vakhta-nebula-android/main.go
      cp "${../../android/native/nebula/main_test.go}" cmd/vakhta-nebula-android/main_test.go

      # Run certificate clock-lag regression tests on the build host before cross-compiling.
      GOOS="" GOARCH="" go test -mod=vendor -v ./cmd/vakhta-nebula-android

      go build -mod=vendor -buildvcs=false -trimpath -ldflags="-s -w" \
        -o vakhta-nebula-android ./cmd/vakhta-nebula-android
      runHook postBuild
    '';
    installPhase = ''
      runHook preInstall
      install -Dm755 vakhta-nebula-android "$out/bin/vakhta-nebula-android"
      runHook postInstall
    '';
  };

  rawLastMod = self.lastModifiedDate or "19700101000000";
  commitTimestampUtc =
    if builtins.stringLength rawLastMod == 14 then
      "${builtins.substring 0 4 rawLastMod}-${builtins.substring 4 2 rawLastMod}-${
        builtins.substring 6 2 rawLastMod
      }T${builtins.substring 8 2 rawLastMod}:${builtins.substring 10 2 rawLastMod}:${
        builtins.substring 12 2 rawLastMod
      }Z"
    else
      rawLastMod;
  gitShortRev = self.shortRev or self.dirtyShortRev or "unknown";
  gitFullRev = self.rev or self.dirtyRev or "unknown";
  gitDirty = !(self ? rev);

  semverParts = builtins.map lib.toInt (lib.splitString "." buildVersion);
  derivedVersionCode =
    (builtins.elemAt semverParts 0) * 1000000
    + (builtins.elemAt semverParts 1) * 1000
    + (builtins.elemAt semverParts 2);
  versionCodeEnv = builtins.getEnv "VAKHTA_ANDROID_VERSION_CODE";
  apkVersionCode = if versionCodeEnv != "" then lib.toInt versionCodeEnv else derivedVersionCode;

  vakhta-android = stdenvNoCC.mkDerivation {
    pname = "vakhta-android";
    version = buildVersion;
    versionCode = apkVersionCode;

    src = lib.fileset.toSource {
      root = ../..;
      fileset = lib.fileset.unions [
        ../../android/app
        ../../android/core/src
      ];
    };

    nativeBuildInputs = [
      jdk17_headless
      kotlin
      zip
    ];

    buildPhase = ''
            runHook preBuild

            mkdir -p build/gen/dev/johnrinehart/vakhta build/classes build/dex \
              build/assets/vakhta-omp-extension build/assets/terminfo/x \
              build/apk-extra/lib/arm64-v8a

            cat > build/gen/dev/johnrinehart/vakhta/BuildMetadata.java <<'EOF'
      package dev.johnrinehart.vakhta;

      public final class BuildMetadata {
          public static final String VERSION_NAME = "${buildVersion}";
          public static final int VERSION_CODE = ${toString apkVersionCode};
          public static final String GIT_SHORT_REV = "${gitShortRev}";
          public static final String GIT_FULL_REV = "${gitFullRev}";
          public static final boolean GIT_DIRTY = ${if gitDirty then "true" else "false"};
          public static final String COMMIT_TIMESTAMP_UTC = "${commitTimestampUtc}";
          public static final int MIN_SDK = ${toString android.minSdk};
          public static final int TARGET_SDK = ${toString android.targetSdk};
          public static final String COMPILE_SDK = "${android.compileSdk}";
      }
      EOF

            # Stage architecture-independent runtime assets (omp extension, terminfo, CA bundle).
            cp -rL "${guestUserland.ompGlibcShim}/extension/." build/assets/vakhta-omp-extension/
            if [ -f "${guestUserland.vakhta-guest-userland}/share/terminfo/x/xterm-256color" ]; then
              cp -L "${guestUserland.vakhta-guest-userland}/share/terminfo/x/xterm-256color" build/assets/terminfo/x/xterm-256color
            fi
            cp -L "${guestUserland.vakhta-guest-userland}/etc/ssl/certs/ca-certificates.crt" build/assets/ca-certificates.crt
            cp -L "${guestUserland.vakhta-guest-userland}/lib/python3.zip" build/assets/python3.zip

            # Stage arm64-v8a native JNI, static musl binaries, and glibc-shimmed omp libs under lib/arm64-v8a
            # so Android 10+ SELinux (targetSdk 36) permits execve() and PROT_EXEC mmap() from nativeLibraryDir.
            LIBDIR="build/apk-extra/lib/arm64-v8a"
            cp -L "${libvakhta-pty}/lib/libvakhta_pty.so" "$LIBDIR/libvakhta_pty.so"
            cp -L "${vakhta-nebula-android}/bin/vakhta-nebula-android" "$LIBDIR/libvakhta_nebula.so"
            cp -L "${guestUserland.vakhta-guest-userland}/bin/bash" "$LIBDIR/libvakhta_bash.so"
            cp -L "${guestUserland.vakhta-guest-userland}/bin/busybox" "$LIBDIR/libvakhta_busybox.so"
            cp -L "${vakhta-android-ip}/bin/vakhta_android_ip" "$LIBDIR/libvakhta_ip.so"
            cp -L "${guestUserland.vakhta-guest-userland}/bin/jq" "$LIBDIR/libvakhta_jq.so"
            cp -L "${guestUserland.vakhta-guest-userland}/bin/vakhta" "$LIBDIR/libvakhta_cli.so"
            cp -L "${guestUserland.vakhta-guest-userland}/bin/python3" "$LIBDIR/libvakhta_python3.so"
            cp -L "${guestUserland.vakhta-guest-userland}/bin/clear" "$LIBDIR/libvakhta_clear.so"
            cp -L "${guestUserland.vakhta-guest-userland}/bin/tput" "$LIBDIR/libvakhta_tput.so"
            cp -L "${guestUserland.vakhta-guest-userland}/bin/vim" "$LIBDIR/libvakhta_vim.so"
            cp -L "${guestUserland.ompGlibcShim}/bin/omp" "$LIBDIR/libvakhta_omp.so"
            if [ -f "${guestUserland.ompGlibcShim}/lib/pi_natives.linux-arm64.node" ]; then
              cp -L "${guestUserland.ompGlibcShim}/lib/pi_natives.linux-arm64.node" "$LIBDIR/libvakhta_pi_natives.so"
            fi

            OMPLIB="${guestUserland.ompGlibcShim}/lib"
            cp -L "${libvakhta-glibc-seccomp}/lib/libvakhta_glibc_seccomp.so" "$LIBDIR/libvakhta_glibc_seccomp.so"
            cp -L "${libvakhta-glibc-pulse}/lib/libvakhta_glibc_pulse.so" "$LIBDIR/libvakhta_glibc_pulse.so"
            cp -L "${androidGlibc}/lib/ld-linux-aarch64.so.1" "$LIBDIR/libvakhta_glibc_ld.so"
            cp -L "${androidGlibc}/lib/libc.so.6" "$LIBDIR/libvakhta_glibc_libc.so"
            cp -L "${androidGlibc}/lib/libm.so.6" "$LIBDIR/libvakhta_glibc_libm.so"
            cp -L "${androidGlibc}/lib/libpthread.so.0" "$LIBDIR/libvakhta_glibc_libpthread.so"
            cp -L "${androidGlibc}/lib/libdl.so.2" "$LIBDIR/libvakhta_glibc_libdl.so"
            cp -L "${androidGlibc}/lib/librt.so.1" "$LIBDIR/libvakhta_glibc_librt.so"
            cp -L "${androidGlibc}/lib/libresolv.so.2" "$LIBDIR/libvakhta_glibc_libresolv.so"
            cp -L "$OMPLIB/libzstd.so.1" "$LIBDIR/libvakhta_glibc_libzstd.so"
            cp -L "$OMPLIB/libonig.so.5" "$LIBDIR/libvakhta_glibc_libonig.so"
            cp -L "$OMPLIB/libgcc_s.so.1" "$LIBDIR/libvakhta_glibc_libgcc_s.so"
            cp -L "$OMPLIB/libstdc++.so.6" "$LIBDIR/libvakhta_glibc_libstdcxx.so"
            cp -L "$OMPLIB/libz.so.1" "$LIBDIR/libvakhta_glibc_libz.so"
            chmod 0755 "$LIBDIR"/*.so

            ${android.buildTools}/aapt2 compile --dir android/app/res -o build/resources.zip
            ${android.buildTools}/aapt2 link \
              -I ${android.androidJar} \
              --manifest android/app/AndroidManifest.xml \
              -A build/assets \
              --min-sdk-version ${toString android.minSdk} \
              --target-sdk-version ${toString android.targetSdk} \
              --version-code "$versionCode" \
              --version-name "$version" \
              --java build/gen \
              -o build/linked.apk \
              build/resources.zip

            find build/gen -name '*.java' -print0 \
              | xargs -0 javac --release 17 -nowarn -d build/classes

            kotlinc \
              -Werror \
              -no-jdk \
              -no-reflect \
              -jvm-target 17 \
              -classpath ${android.androidJar}:build/classes \
              -d build/classes \
              android/core/src android/app/src

            jar --create --file build/classes.jar -C build/classes .
            ${android.buildTools}/d8 \
              --release \
              --min-api ${toString android.minSdk} \
              --lib ${android.androidJar} \
              --output build/dex \
              build/classes.jar ${kotlin}/lib/kotlin-stdlib.jar

            cp build/linked.apk build/unaligned.apk
            touch --date=@$SOURCE_DATE_EPOCH build/dex/classes.dex
            (cd build/dex && zip -X -q ../unaligned.apk classes.dex)
            find build/apk-extra -exec touch --date=@$SOURCE_DATE_EPOCH {} +
            (cd build/apk-extra && zip -X -q -r ../unaligned.apk lib)
            ${android.buildTools}/zipalign -P 16 -f 4 build/unaligned.apk build/vakhta-unsigned.apk

            runHook postBuild
    '';

    installPhase = ''
      runHook preInstall
      install -Dm444 build/vakhta-unsigned.apk "$out/vakhta-unsigned.apk"
      runHook postInstall
    '';

    meta = {
      description = "Unsigned vakhta Android APK with local arm64-v8a Linux userspace and Nebula VPN";
      platforms = [ "x86_64-linux" ];
    };
  };

  vakhta-android-sign = writeShellApplication {
    name = "vakhta-android-sign";
    runtimeInputs = [
      coreutils
      gnugrep
      jdk17_headless
    ];
    runtimeEnv.APKSIGNER = "${android.buildTools}/apksigner";
    text = builtins.readFile ../../android/scripts/sign.sh;
  };

  vakhta-android-install = writeShellApplication {
    name = "vakhta-android-install";
    runtimeInputs = [
      coreutils
      android.platformTools
      vakhta-android-sign
    ];
    runtimeEnv.VAKHTA_UNSIGNED_APK = "${vakhta-android}/vakhta-unsigned.apk";
    text = builtins.readFile ../../android/scripts/install.sh;
  };

  vakhta-android-tests = stdenvNoCC.mkDerivation {
    name = "vakhta-android-core-tests";

    src = lib.fileset.toSource {
      root = ../..;
      fileset = lib.fileset.unions [
        ../../android/core
        ../../android/app/AndroidManifest.xml
      ];
    };

    nativeBuildInputs = [
      jdk17_headless
      kotlin
    ];

    buildPhase = ''
      runHook preBuild
      kotlinc -Werror -jvm-target 17 \
        -classpath ${kotlin}/lib/kotlin-test.jar \
        -d build android/core/src android/core/test
      VAKHTA_ANDROID_MANIFEST="$PWD/android/app/AndroidManifest.xml" \
        java -classpath build:${kotlin}/lib/kotlin-stdlib.jar:${kotlin}/lib/kotlin-test.jar \
        dev.johnrinehart.vakhta.core.TestMainKt
      runHook postBuild
    '';

    installPhase = ''
      touch "$out"
    '';
  };
in
{
  inherit
    libvakhta-pty
    vakhta-nebula-android
    vakhta-android
    vakhta-android-sign
    vakhta-android-install
    vakhta-android-tests
    ;
}
