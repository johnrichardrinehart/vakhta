# shellcheck shell=bash
# Sign the vakhta Android APK and install it over adb.
# Set ANDROID_SERIAL to select one of several connected devices.

workdir="$(mktemp -d)"
trap 'rm -rf "$workdir"' EXIT

vakhta-android-sign "$VAKHTA_UNSIGNED_APK" "$workdir/vakhta.apk"
adb install -r "$workdir/vakhta.apk"
