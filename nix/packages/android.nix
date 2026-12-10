# Pure Nix Android APK build, signing, adb installer, and JVM core tests for vakhta.
{
  pkgs,
  android,
  self ? { },
}:
let
  inherit (pkgs)
    lib
    stdenvNoCC
    jdk17_headless
    kotlin
    zip
    writeShellApplication
    coreutils
    gnugrep
    ;

  rawLastMod = self.lastModifiedDate or "19700101000000";
  commitTimestampUtc =
    if builtins.stringLength rawLastMod == 14 then
      "${builtins.substring 0 4 rawLastMod}-${builtins.substring 4 2 rawLastMod}-${builtins.substring 6 2 rawLastMod}T${builtins.substring 8 2 rawLastMod}:${builtins.substring 10 2 rawLastMod}:${builtins.substring 12 2 rawLastMod}Z"
    else
      rawLastMod;
  gitShortRev = self.shortRev or self.dirtyShortRev or "unknown";
  gitFullRev = self.rev or self.dirtyRev or "unknown";
  gitDirty = !(self ? rev);

  vakhta-android = stdenvNoCC.mkDerivation {
    pname = "vakhta-android";
    version = "0.1.0";
    versionCode = 7;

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

      mkdir -p build/gen/dev/johnrinehart/vakhta build/classes build/dex

      cat > build/gen/dev/johnrinehart/vakhta/BuildMetadata.java <<'EOF'
package dev.johnrinehart.vakhta;

public final class BuildMetadata {
    public static final String VERSION_NAME = "0.1.0";
    public static final int VERSION_CODE = 7;
    public static final String GIT_SHORT_REV = "${gitShortRev}";
    public static final String GIT_FULL_REV = "${gitFullRev}";
    public static final boolean GIT_DIRTY = ${if gitDirty then "true" else "false"};
    public static final String COMMIT_TIMESTAMP_UTC = "${commitTimestampUtc}";
    public static final int MIN_SDK = ${toString android.minSdk};
    public static final int TARGET_SDK = ${toString android.targetSdk};
    public static final String COMPILE_SDK = "${android.compileSdk}";
}
EOF

      ${android.buildTools}/aapt2 compile --dir android/app/res -o build/resources.zip
      ${android.buildTools}/aapt2 link \
        -I ${android.androidJar} \
        --manifest android/app/AndroidManifest.xml \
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
      ${android.buildTools}/zipalign -P 16 -f 4 build/unaligned.apk build/vakhta-unsigned.apk

      runHook postBuild
    '';

    installPhase = ''
      runHook preInstall
      install -Dm444 build/vakhta-unsigned.apk "$out/vakhta-unsigned.apk"
      runHook postInstall
    '';

    meta = {
      description = "Unsigned vakhta Android APK";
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
      fileset = ../../android/core;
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
    vakhta-android
    vakhta-android-sign
    vakhta-android-install
    vakhta-android-tests
    ;
}
