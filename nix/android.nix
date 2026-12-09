# Android SDK definition for the vakhta Android APK build, sign, and install tools.
# Scopes allowUnfreePredicate strictly to Android SDK packages so the rest of
# the vakhta flake remains free-only.
{ inputs, system }:
let
  androidPkgs = import inputs.nixpkgs {
    inherit system;
    config = {
      android_sdk.accept_license = true;
      allowUnfreePredicate = pkg: (pkg.meta.homepage or null) == "https://developer.android.com/tools";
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
