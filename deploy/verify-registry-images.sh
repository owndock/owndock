#!/bin/sh
set -eu

fail() {
    printf '%s\n' "OwnDock Registry image verification failed: $1" >&2
    exit 1
}

repository=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
lock=$repository/deploy/registry-images.lock.yaml
[ -f "$lock" ] && [ ! -L "$lock" ] || fail "image lock is missing or unsafe"
command -v docker >/dev/null 2>&1 || fail "docker is required"
command -v openssl >/dev/null 2>&1 || fail "openssl is required"

lock_reference() {
    awk -v requested="$1" '
    $0 == "  " requested ":" { selected = 1; next }
    selected && $0 ~ /^    reference: / { print $2; exit }
    selected && $0 ~ /^  [a-z0-9_]+:$/ { exit 1 }
    ' "$lock"
}

verify_reference() {
    name=$1
    reference=$2
    [ -n "$reference" ] || fail "$name image is absent from the lock"
    case "$reference" in
        docker.io/*:*@sha256:????????????????????????????????????????????????????????????????) ;;
        *) fail "$name image is not a fully qualified tag plus SHA-256 digest" ;;
    esac
    if docker image inspect "$reference" >/dev/null 2>&1; then
        return
    fi
    attempt=1
    while ! docker pull "$reference" >/dev/null; do
        [ "$attempt" -lt 3 ] || fail "$name image could not be pulled"
        attempt=$((attempt + 1))
        sleep 2
    done
}

distribution=$(lock_reference distribution)
edge=$(lock_reference edge)
verify_reference Distribution "$distribution"
verify_reference Caddy "$edge"

verification_directory=$(mktemp -d "${TMPDIR:-/tmp}/owndock-registry-verification.XXXXXX")
trap 'rm -rf "$verification_directory"' EXIT HUP INT TERM
openssl req -x509 -newkey rsa:2048 -nodes -days 1 \
    -subj /CN=registry.example.com \
    -keyout "$verification_directory/tls.key" \
    -out "$verification_directory/tls.crt" >/dev/null 2>&1

docker run --rm \
    -e OWNDOCK_REGISTRY_API_UPSTREAM=server:8000 \
    -e OWNDOCK_REGISTRY_EVENT_TOKEN=configuration-verification \
    -v "$repository/deploy/registry/Caddyfile:/etc/caddy/Caddyfile:ro" \
    "$edge" caddy validate --config /etc/caddy/Caddyfile --adapter caddyfile >/dev/null
docker run --rm \
    -e OWNDOCK_REGISTRY_DOMAIN=registry.example.com \
    -e OWNDOCK_REGISTRY_API_UPSTREAM=server:8000 \
    -e OWNDOCK_REGISTRY_EVENT_TOKEN=configuration-verification \
    -v "$repository/deploy/registry/Caddyfile.production:/etc/caddy/Caddyfile:ro" \
    -v "$verification_directory:/run/owndock-registry-tls:ro" \
    "$edge" caddy validate --config /etc/caddy/Caddyfile --adapter caddyfile >/dev/null
docker run --rm \
    --tmpfs /var/lib/registry:rw,noexec,nosuid,nodev,size=16777216 \
    -v "$repository/deploy/registry/config.yaml:/etc/distribution/config.yml:ro" \
    --entrypoint /bin/sh "$distribution" -c \
    'mkdir -p /var/lib/registry/docker/registry/v2/repositories /var/lib/registry/docker/registry/v2/blobs && registry garbage-collect --dry-run /etc/distribution/config.yml' \
    >/dev/null

printf '%s\n' "OwnDock Registry image lock and component configurations verified"
