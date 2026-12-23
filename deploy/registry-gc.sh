#!/bin/sh
# Only sweep unreachable blobs. Keep every manifest, including untagged releases.
set -eu
case "${1:-}" in preview|apply) ;; *) echo 'usage: registry-gc.sh preview|apply stopped-registry-container' >&2; exit 2;; esac
[ "$#" -eq 2 ] || exit 2
image=registry@sha256:6c5666b861f3505b116bb9aa9b25175e71210414bd010d92035ff64018f9457e
[ "$(docker inspect -f '{{.Image}}' "$2")" = "$(docker image inspect -f '{{.Id}}' "$image")" ] || exit 1
volume=$(docker inspect -f '{{range .Mounts}}{{if and (eq .Destination "/var/lib/registry") (eq .Type "volume")}}{{.Name}}{{end}}{{end}}' "$2")
[ -n "$volume" ] || exit 1
[ -z "$(docker ps --filter "volume=$volume" -q)" ] || { echo 'stop all writers before garbage collection' >&2; exit 1; }
config=$(CDPATH= cd -- "$(dirname "$0")" && pwd -P)/registry/config.yaml
collect(){
 docker run --rm --network none --read-only -v "$volume:/var/lib/registry" -v "$config:/gc.yaml:ro" --entrypoint registry "$image" garbage-collect /gc.yaml "$@"
}
collect --dry-run
if [ "$1" = apply ];then collect;fi
