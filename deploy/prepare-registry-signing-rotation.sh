#!/bin/sh
set -eu

if [ "$#" -ne 2 ] || [ -z "$1" ] || [ -z "$2" ]; then
  echo "usage: $0 CURRENT_SIGNING_DIRECTORY NEW_ROTATION_DIRECTORY" >&2
  exit 2
fi

current_directory=$1
rotation_directory=$2
current_certificate=$current_directory/token-signing.crt
current_private_key=$current_directory/token-signing.key
next_certificate=$rotation_directory/token-signing-next.crt
next_private_key=$rotation_directory/token-signing-next.key
trust_bundle=$rotation_directory/token-root-bundle.crt

if ! command -v openssl >/dev/null 2>&1; then
  echo "openssl is required" >&2
  exit 2
fi
for path in "$current_certificate" "$current_private_key"; do
  if [ ! -f "$path" ] || [ -L "$path" ]; then
    echo "current signing material must be regular files: $path" >&2
    exit 2
  fi
done
if [ -L "$rotation_directory" ]; then
  echo "rotation directory must not be a symlink" >&2
  exit 2
fi

umask 077
mkdir -p "$rotation_directory"
for path in "$next_certificate" "$next_private_key" "$trust_bundle"; do
  if [ -e "$path" ] || [ -L "$path" ]; then
    echo "refusing to replace existing rotation material: $path" >&2
    exit 2
  fi
done

temporary_directory=$rotation_directory/.rotation.$$
mkdir "$temporary_directory"
cleanup() {
  rm -f "$temporary_directory/token-signing-next.crt" \
    "$temporary_directory/token-signing-next.key" \
    "$temporary_directory/token-root-bundle.crt"
  rmdir "$temporary_directory" 2>/dev/null || true
}
trap cleanup EXIT HUP INT TERM

certificate_public_key=$(
  openssl x509 -in "$current_certificate" -pubkey -noout |
    openssl pkey -pubin -outform DER 2>/dev/null |
    openssl dgst -sha256 | awk '{print $NF}'
)
private_public_key=$(
  openssl pkey -in "$current_private_key" -pubout -outform DER 2>/dev/null |
    openssl dgst -sha256 | awk '{print $NF}'
)
if [ -z "$certificate_public_key" ] || [ "$certificate_public_key" != "$private_public_key" ]; then
  echo "current Registry signing certificate and private key do not match" >&2
  exit 1
fi

openssl req -newkey rsa:3072 -nodes \
  -keyout "$temporary_directory/token-signing-next.key" \
  -x509 -days 825 -sha256 \
  -out "$temporary_directory/token-signing-next.crt" \
  -subj "/CN=OwnDock Registry Token Signer" \
  -addext "keyUsage=critical,digitalSignature" \
  -addext "basicConstraints=critical,CA:FALSE"
cat "$current_certificate" "$temporary_directory/token-signing-next.crt" \
  >"$temporary_directory/token-root-bundle.crt"
chmod 600 "$temporary_directory/token-signing-next.key"
chmod 644 "$temporary_directory/token-signing-next.crt" \
  "$temporary_directory/token-root-bundle.crt"

mv "$temporary_directory/token-signing-next.key" "$next_private_key"
mv "$temporary_directory/token-signing-next.crt" "$next_certificate"
mv "$temporary_directory/token-root-bundle.crt" "$trust_bundle"
trap - EXIT HUP INT TERM
rmdir "$temporary_directory"

echo "next Registry signing certificate created: $next_certificate"
echo "next Registry signing private key created: $next_private_key"
echo "overlap trust bundle created: $trust_bundle"
echo "no active signing material was modified"
