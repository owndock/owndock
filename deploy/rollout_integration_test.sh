#!/bin/sh
# Run from the repository root. No production ports, volumes or Docker sockets are shared.
set -eu
image=caddy:2.11.4-alpine@sha256:6aeddd44c3078b0f9a35206472a11420648a79c184603ef95957d0a20044cb2b
arch=$(docker image inspect "$image" --format '{{.Architecture}}')
dir=$(mktemp -d)
network=''
ids=""
cleanup() {
 for i in $ids; do docker stop -t 1 "$i" >/dev/null; done
 if [ -n "$network" ]; then docker network rm "$network" >/dev/null; fi
 rm -f "$dir/traffic.test" "$dir/init.json"
 rmdir "$dir"
}
trap cleanup EXIT
GOOS=linux GOARCH="$arch" CGO_ENABLED=0 go test -c -o "$dir/traffic.test" ./internal/agent/runtime
cd "$dir"
printf '%s' '{"admin":{"listen":"unix//tmp/admin.sock|0660"}}' > init.json
network=$(docker network create --internal "od-rollout-$$")
for name in stable candidate broken; do
 aliasname=deployment-$(printf %s "$name"|shasum -a 256|cut -c1-24)
 status=200
 if [ "$name" = broken ]; then status=503; fi
 id=$(docker run -d --rm --network "$network" --network-alias "$aliasname" "$image" caddy respond --listen :8080 --status "$status" --body "$name")
 ids="$ids $id"
done
aliasname=deployment-$(printf %s late-failure|shasum -a 256|cut -c1-24)
id=$(docker run -d --rm --network "$network" --network-alias "$aliasname" -e OWNDOCK_FAILING_FIXTURE=1 -v "$PWD/traffic.test:/tmp/traffic.test:ro" "$image" /tmp/traffic.test -test.run '^TestIsolatedFailingBackend$')
ids="$ids $id"
id=$(docker run -d --rm --network "$network" -v "$PWD/traffic.test:/tmp/traffic.test:ro" -v "$PWD/init.json:/tmp/init.json:ro" "$image" caddy run --config /tmp/init.json)
ids="$ids $id"
sleep 1
docker exec -e OWNDOCK_ROLLOUT_FIXTURE=1 "$id" /tmp/traffic.test -test.run '^TestIsolatedCaddyRollout$' -test.v -test.timeout=90s || { docker logs "$id" 2>&1|tail -6;exit 1; }
