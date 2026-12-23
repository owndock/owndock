#!/bin/sh
set -eu

script_directory=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
output_directory=${1:-"$script_directory/registry/secrets"}
certificate="$output_directory/token-signing.crt"
private_key="$output_directory/token-signing.key"
http_secret="$output_directory/http-secret"
notification_token="$output_directory/notification-token"

if ! command -v openssl >/dev/null 2>&1; then
  echo "openssl is required" >&2
  exit 1
fi

umask 077
mkdir -p "$output_directory"
if [ -e "$certificate" ] || [ -e "$private_key" ] || [ -e "$http_secret" ]; then
	if [ ! -f "$certificate" ] || [ ! -f "$private_key" ] || [ ! -f "$http_secret" ]; then
		echo "refusing incomplete existing Registry signing material in $output_directory" >&2
		exit 1
	fi
	echo "Preserving existing Registry signing and upload material in $output_directory"
else
	openssl req -newkey rsa:3072 -nodes -keyout "$private_key" \
		-x509 -days 825 -sha256 -out "$certificate" \
		-subj "/CN=OwnDock Registry Token Signer" \
		-addext "keyUsage=critical,digitalSignature" \
		-addext "basicConstraints=critical,CA:FALSE"
	chmod 600 "$private_key"
	chmod 644 "$certificate"
	openssl rand -base64 -out "$http_secret" 48
	chmod 600 "$http_secret"
	echo "Registry signing certificate created: $certificate"
	echo "Registry signing private key created: $private_key"
	echo "Registry upload secret created: $http_secret"
fi

if [ -e "$notification_token" ]; then
	if [ ! -f "$notification_token" ]; then
		echo "Registry notification token path is not a regular file: $notification_token" >&2
		exit 1
	fi
	echo "Preserving existing Registry notification token: $notification_token"
else
	openssl rand -out "$notification_token" -hex 32
	chmod 600 "$notification_token"
	echo "Registry notification token created: $notification_token"
fi
