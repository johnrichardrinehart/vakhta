# Android SDK definition for the vakhta Android APK build, sign, and install tools.
# Scopes allowUnfreePredicate strictly to Android SDK packages so the rest of
# the vakhta flake remains free-only.
{ inputs, system }:
let
  androidPkgs = import inputs.nixpkgs {
    inherit system;
    config = {
      android_sdk.accept_license = true;
      allowUnfreePredicate =
        pkg:
        let
          homepage = pkg.meta.homepage or "";
          pname = pkg.pname or pkg.name or "";
        in
        homepage == "https://developer.android.com/tools"
        || homepage == "https://developer.android.com/ndk"
        || builtins.match ".*android-ndk.*" pname != null;
    };
  };

  compileSdk = "36";
  buildToolsVersion = "37.0.0";

  composition = androidPkgs.androidenv.composeAndroidPackages {
    platformVersions = [ compileSdk ];
    buildToolsVersions = [ buildToolsVersion ];
    includeCmake = false;
    toolsVersion = null;
  };

  buildToolsPackage = builtins.head composition.build-tools;
  platformPackage = builtins.head composition.platforms;
  sdk = composition.androidsdk;
in
{
  inherit androidPkgs compileSdk sdk;
  sdkRoot = "${sdk}/libexec/android-sdk";
  minSdk = 28;
  targetSdk = 36;
  androidJar = "${platformPackage}/libexec/android-sdk/platforms/android-${compileSdk}/android.jar";
  buildTools = "${buildToolsPackage}/libexec/android-sdk/build-tools/${buildToolsVersion}";
  platformTools = composition.platform-tools;
}
