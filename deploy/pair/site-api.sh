#!/bin/bash
set -euo pipefail
phase=$1
node=$2
umask 077
test "$(docker inspect -f '{{.HostConfig.NetworkMode}}' "$node")" = none
pid=$(docker inspect -f '{{.State.Pid}}' "$node")
test "$pid" -gt 1
if [[ "$phase" != secondary ]]; then
 test -S "$PWD/link"
 nsenter -t "$pid" -n socat TCP4-LISTEN:27017,bind=127.0.0.1,reuseaddr,fork UNIX-CONNECT:"$PWD/link" &
 proxy=$!
 trap 'kill "$proxy" || true' EXIT
fi
docker exec -i "$node" sh -ec 'mkdir -p /var/lib/owndock-control;cd /var/lib/owndock-control;tar xf -;sed -i "/^runtime:/,\$s/enabled: true/enabled: false/" cloud.yaml' <restored/services.tar
docker cp server "$node:/server"
docker exec -i -w /var/lib/owndock-control "$node" bash -s <<'END'
set -eu
export OWNDOCK_MONGODB_URI='mongodb://127.0.0.1:27017/owndock_demo?replicaSet=rs0&directConnection=true'
export OWNDOCK_BOOTSTRAP_TOKEN="$(cat demoboot)" OWNDOCK_TERMINAL_TOTP_KEY="$(cat terminal-admin/wrapping-key)"
export OWNDOCK_AGENT_CA_CERT_PEM="$(cat tls/ca.pem)" OWNDOCK_AGENT_CA_KEY_PEM="$(cat ca.key)" OWNDOCK_AGENT_SERVER_CERT_PEM="$(cat tls/server.pem)" OWNDOCK_AGENT_SERVER_KEY_PEM="$(cat tls/server.key)"
/server -conf cloud.yaml >/tmp/api.log 2>&1 &
echo "$!" >/tmp/api.pid
END
for i in {1..60};do
 if nsenter -t "$pid" -n curl --noproxy '*' -s -o /dev/null http://127.0.0.1:18000/;then break;fi
 sleep 1
done
env -u http_proxy -u HTTP_PROXY -u ALL_PROXY no_proxy=127.0.0.1 nsenter -t "$pid" -n "$(command -v python3 || command -v python)" site-probe.py "$phase"
if [[ "$phase" == secondary ]];then
 docker exec "$node" bash -ec 'p=$(cat /tmp/api.pid);kill -TERM "$p";for i in {1..30};do if ! kill -0 "$p" 2>/dev/null;then exit 0;fi;sleep 1;done;exit 1'
else
 docker kill "$node" >/dev/null
 test "$(docker inspect -f '{{.State.Running}}' "$node")" = false
fi
echo "$phase fenced"
