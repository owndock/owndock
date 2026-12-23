#!/bin/sh
set -eu

fail() {
    printf '%s\n' "OwnDock observability image verification failed: $1" >&2
    exit 1
}

repository=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
lock=$repository/deploy/observability-images.lock.yaml
[ -f "$lock" ] && [ ! -L "$lock" ] || fail "image lock is missing or unsafe"
command -v docker >/dev/null 2>&1 || fail "docker is required"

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

loki=$(lock_reference loki)
prometheus=$(lock_reference prometheus)
tempo=$(lock_reference tempo)
collector=$(lock_reference otel_collector_contrib)

verify_reference Loki "$loki"
verify_reference Prometheus "$prometheus"
verify_reference Tempo "$tempo"
verify_reference Collector "$collector"

docker run --rm \
	-e OWNDOCK_LOGS_RETENTION=720h \
	-v "$repository/deploy/observability/loki.yaml:/etc/loki/loki.yaml:ro" \
	"$loki" -config.expand-env=true -verify-config -config.file=/etc/loki/loki.yaml >/dev/null
docker run --rm \
    -v "$repository/deploy/observability/prometheus.yaml:/etc/prometheus/prometheus.yaml:ro" \
    --entrypoint /bin/promtool "$prometheus" \
    check config /etc/prometheus/prometheus.yaml >/dev/null
docker run --rm \
	-e OWNDOCK_TRACES_RETENTION=720h \
	-v "$repository/deploy/observability/tempo.yaml:/etc/tempo/tempo.yaml:ro" \
	"$tempo" -config.expand-env=true -config.file=/etc/tempo/tempo.yaml -config.verify=true >/dev/null
docker run --rm \
    -e OWNDOCK_LOKI_S3_BUCKET=owndock-loki-verification \
    -e OWNDOCK_S3_ENDPOINT=s3.us-east-1.amazonaws.com \
    -e OWNDOCK_S3_REGION=us-east-1 \
	-e OWNDOCK_S3_FORCE_PATH_STYLE=false \
	-e OWNDOCK_LOGS_RETENTION=720h \
    -v "$repository/deploy/observability/loki-s3.yaml:/etc/loki/loki.yaml:ro" \
    "$loki" -config.expand-env=true -verify-config -config.file=/etc/loki/loki.yaml >/dev/null
docker run --rm \
    -e OWNDOCK_TEMPO_S3_BUCKET=owndock-tempo-verification \
    -e OWNDOCK_S3_ENDPOINT=s3.us-east-1.amazonaws.com \
    -e OWNDOCK_S3_REGION=us-east-1 \
	-e OWNDOCK_S3_FORCE_PATH_STYLE=false \
	-e OWNDOCK_TRACES_RETENTION=720h \
    -v "$repository/deploy/observability/tempo-s3.yaml:/etc/tempo/tempo.yaml:ro" \
    "$tempo" -config.expand-env=true -config.file=/etc/tempo/tempo.yaml -config.verify=true >/dev/null
docker run --rm \
    -e OWNDOCK_AGENT_METRICS_ENDPOINT=https://agent.invalid/api/v1/agent/metrics \
    -e OWNDOCK_AGENT_TRACES_ENDPOINT=https://agent.invalid/api/v1/agent/traces \
    -e OWNDOCK_ORGANIZATION_ID=000000000000000000000001 \
    -e OWNDOCK_MANAGED_HOST_ID=000000000000000000000002 \
    -v "$repository/packaging/agent/owndock-collector.yaml:/etc/owndock/collector.yaml:ro" \
    "$collector" validate --config=/etc/owndock/collector.yaml >/dev/null

printf '%s\n' "OwnDock observability image lock and component configurations verified"
