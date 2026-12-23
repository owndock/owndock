#!/bin/sh
set -eu
[ "$#" = 2 ] || { echo 'usage: package-community.sh WEB_DIST NEW_RELEASE_DIR' >&2; exit 2; }
base=$(CDPATH= cd -- "$(dirname "$0")" && pwd -P)
web=$1
out=$2
test -s "$web/index.html" && test -d "$web/assets" || exit 2
[ -z "$(find "$web" -type l -print)" ] || exit 2
mkdir "$out"
mkdir "$out/web" "$out/mongodb"
cp "$base/mongodb/init-replica-set.sh" "$out/mongodb/"
mkdir "$out/registry" "$out/observability"
cp "$base/registry/config.yaml" "$base/registry/Caddyfile" "$out/registry/"
cp "$base/observability/loki.yaml" "$base/observability/community-prometheus.yaml" "$out/observability/"
cp "$base/registry/Caddyfile.community" "$out/registry/"
for file in communityctl community-online community-recovery.sh community.agent.compose.yaml community.agent.Caddyfile community.credentials.compose.yaml community.https.compose.yaml community.ca.compose.yaml empty-ca.crt community-platform.sh owndock-buildkit.apparmor community.full.compose.yaml community.build.yaml community.offsite.compose.yaml community-upload.sh community.registry.config.yaml registry.compose.yaml buildkitd.toml generate-buildkit-certs.sh prepare-registry-signing-key.sh community.config.yaml community.compose.yaml community.ops.compose.yaml community-ops.js preflight-community.sh prepare-community-secrets.sh check-mongodb-kernel.sh backup-community.sh offsite-community.sh restore-community.sh; do
 cp "$base/$file" "$out/"
done
cp -R "$web/assets" "$web/index.html" "$web/release.json" "$web/favicon.svg" "$web/dock-grid.svg" "$out/web/"
chmod -R a+rX "$out"
cd "$out"
find . -type f ! -name SHA256SUMS -exec shasum -a 256 {} + > SHA256SUMS
