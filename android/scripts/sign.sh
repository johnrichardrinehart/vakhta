# shellcheck shell=bash
# Usage: vakhta-android-sign UNSIGNED_APK SIGNED_APK
#
# Signs the vakhta APK. If a release keystore exists at
# ${VAKHTA_KEYSTORE:-${XDG_DATA_HOME:-~/.local/share}/vakhta/release.p12} with
# VAKHTA_KEYSTORE_PASSWORD (or release.pass), signs with that PKCS12 key (alias
# vakhta). Otherwise signs with the local Android debug keystore, creating it
# on first use so repeated installs share the same signature.

if [[ $# -ne 2 ]]; then
  echo "usage: vakhta-android-sign UNSIGNED_APK SIGNED_APK" >&2
  exit 2
fi

key_dir="${XDG_DATA_HOME:-$HOME/.local/share}/vakhta"
release_ks="${VAKHTA_KEYSTORE:-$key_dir/release.p12}"
release_pw="${VAKHTA_KEYSTORE_PASSWORD:-}"
if [[ -z $release_pw && -f "$key_dir/release.pass" ]]; then
  release_pw="$(<"$key_dir/release.pass")"
fi

if [[ -f $release_ks && -n $release_pw ]]; then
  VAKHTA_KEYSTORE_PASSWORD="$release_pw" "$APKSIGNER" sign \
    --ks "$release_ks" --ks-type PKCS12 --ks-key-alias vakhta \
    --ks-pass env:VAKHTA_KEYSTORE_PASSWORD \
    --out "$2" "$1"
else
  debug_ks="${VAKHTA_DEBUG_KEYSTORE:-$HOME/.android/debug.keystore}"
  if [[ ! -f $debug_ks ]]; then
    mkdir -p "$(dirname "$debug_ks")"
    keytool -genkeypair -noprompt \
      -keystore "$debug_ks" -storepass android \
      -alias androiddebugkey -keypass android \
      -keyalg RSA -keysize 2048 -validity 10000 \
      -dname "CN=Android Debug,O=Android,C=US"
  fi
  "$APKSIGNER" sign \
    --ks "$debug_ks" --ks-pass pass:android \
    --ks-key-alias androiddebugkey --key-pass pass:android \
    --out "$2" "$1"
fi

"$APKSIGNER" verify --print-certs "$2" | grep -E 'SHA-256 digest' | head -1
