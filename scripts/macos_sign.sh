#!/bin/bash
# Signs and notarizes what a release ships for macOS. Without any of the secrets below it signs ad
# hoc and leaves notarizing out; with only some of them it stops.
#
#   APPLE_CERTIFICATE_BASE64    the "Developer ID Application" certificate and its key, a .p12
#   APPLE_CERTIFICATE_PASSWORD  the password of that .p12
#   APPLE_NOTARY_KEY_BASE64     an App Store Connect team API key, a .p8
#   APPLE_NOTARY_KEY_ID         the ID of that key
#   APPLE_NOTARY_ISSUER_ID      the issuer ID shown above the list of keys
#
# usage: macos_sign.sh check                   print notarized=true or notarized=false
#        macos_sign.sh sign IDENTIFIER PATH    sign a program, an app (inner programs first) or a .dmg
#        macos_sign.sh notarize ZIP_OR_DMG     send it to Apple and wait for the answer
#        macos_sign.sh staple APP_OR_DMG       attach Apple's ticket to it
#        macos_sign.sh clean                   delete the keychain that `sign` made
set -euo pipefail

TEMP="${RUNNER_TEMP:-${TMPDIR:-/tmp}}"
KEYCHAIN="${TEMP}/penta-signing.keychain-db"

missing=()
for name in APPLE_CERTIFICATE_BASE64 APPLE_CERTIFICATE_PASSWORD APPLE_NOTARY_KEY_BASE64 \
  APPLE_NOTARY_KEY_ID APPLE_NOTARY_ISSUER_ID; do
  if [ -z "${!name:-}" ]; then missing+=("${name}"); fi
done
case "${#missing[@]}" in
  0) has_apple=true ;;
  5) has_apple=false ;;
  *)
    echo "macOS signing needs all of its secrets; missing: ${missing[*]}" >&2
    exit 1
    ;;
esac

open_keychain() {
  if [ -f "${KEYCHAIN}" ]; then return; fi
  local pass p12="${TEMP}/penta-cert.p12"
  pass="$(openssl rand -hex 24)"
  (umask 077 && printf '%s' "${APPLE_CERTIFICATE_BASE64}" | base64 --decode > "${p12}")
  security create-keychain -p "${pass}" "${KEYCHAIN}"
  security set-keychain-settings -lut 21600 "${KEYCHAIN}"
  security unlock-keychain -p "${pass}" "${KEYCHAIN}"
  security import "${p12}" -P "${APPLE_CERTIFICATE_PASSWORD}" -T /usr/bin/codesign -f pkcs12 \
    -k "${KEYCHAIN}"
  rm -f "${p12}"
  security set-key-partition-list -S apple-tool:,apple:,codesign: -s -k "${pass}" "${KEYCHAIN}" \
    > /dev/null
}

case "${1:-}" in
  check)
    echo "notarized=${has_apple}"
    ;;
  sign)
    # The hardened runtime is on ad hoc too, so that what it forbids shows before a real signature.
    args=(--force --options runtime --identifier "$2")
    if [ "${has_apple}" = true ]; then
      open_keychain
      identity="$(security find-identity -p codesigning "${KEYCHAIN}" |
        awk '/"Developer ID Application: / { print $2; exit }')"
      if [ -z "${identity}" ]; then
        echo "the certificate is not a \"Developer ID Application\" one" >&2
        exit 1
      fi
      args+=(--timestamp --keychain "${KEYCHAIN}" --sign "${identity}")
    else
      args+=(--sign -)
    fi
    codesign "${args[@]}" "$3"
    codesign --verify --deep --strict --verbose=2 "$3"
    ;;
  notarize)
    if [ "${has_apple}" = false ]; then exit 0; fi
    key="${TEMP}/penta-notary.p8"
    trap 'rm -f "${key}"' EXIT
    (umask 077 && printf '%s' "${APPLE_NOTARY_KEY_BASE64}" | base64 --decode > "${key}")
    auth=(--key "${key}" --key-id "${APPLE_NOTARY_KEY_ID}" --issuer "${APPLE_NOTARY_ISSUER_ID}")
    answer="$(xcrun notarytool submit "$2" "${auth[@]}" --wait --timeout 1h --output-format json)"
    echo "${answer}"
    # The log says what Apple objects to, and may warn about what it accepted.
    xcrun notarytool log "$(plutil -extract id raw - <<< "${answer}")" "${auth[@]}"
    # A refusal is not an error to notarytool.
    [ "$(plutil -extract status raw - <<< "${answer}")" = Accepted ]
    ;;
  staple)
    if [ "${has_apple}" = false ]; then exit 0; fi
    xcrun stapler staple "$2"
    codesign --verify --strict --check-notarization -R=notarized --verbose=2 "$2"
    ;;
  clean)
    if [ -f "${KEYCHAIN}" ]; then security delete-keychain "${KEYCHAIN}"; fi
    rm -f "${TEMP}/penta-cert.p12"
    ;;
  *)
    sed -n '/^# usage/,/^set/p' "$0" | sed '$d; s/^# *//' >&2
    exit 2
    ;;
esac
