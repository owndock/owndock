#!/bin/bash
set -euo pipefail
cd "${1:?supply private lab directory}"
login=${2:?private login file}
test -f "$login"
umask 077
tmp=$(mktemp -d)
trap 'for id in "${nodes[@]}"; do docker rm --force --volumes "$id" >/dev/null; done; rm -rf -- "$tmp"' EXIT
nodes=()
archive=restored/db.gz
phases=(primary secondary failback)
if [[ -n ${3:-} ]]; then
 case "$3" in primary|secondary|failback) phases=("$3");; *) exit 2;; esac
 (cd restored && sha256sum -c oplog.sha256 --quiet)
 if [[ "$3" == failback ]]; then archive=return.gz;sha256sum -c return.sha256 --quiet;fi
fi
for phase in "${phases[@]}";do
node="od-isolated-$phase-$(date +%s)-$RANDOM"
docker run --network none --pull=never --cpus=0.65 --memory="${DR_MEMORY:-900m}" --memory-swap="${DR_MEMORY:-900m}" -e GOMEMLIMIT=48MiB -e GOMAXPROCS=1 -e NODE_OPTIONS=--max-old-space-size=96 --name "$node" --label net.owndock.drill=isolated --label net.owndock.disposable=true -d mongo:7.0.43-jammy mongod --bind_ip 127.0.0.1 --replSet rs0 --wiredTigerEngineConfigString cache_size=64M --setParameter diagnosticDataCollectionEnabled=false >/dev/null

nodes+=("$node")
sleep 4
docker exec "$node" mongosh --quiet --eval 'rs.initiate({_id:"rs0",members:[{_id:0,host:"127.0.0.1:27017"}]})' >/dev/null
sleep 5
docker exec -i "$node" mongorestore --numParallelCollections=1 --numInsertionWorkersPerCollection=1 --oplogReplay --archive --gzip --stopOnError --quiet <"$archive"
echo "archive restored"
docker exec "$node" mongosh --quiet owndock_demo --eval 'for(const c of db.getCollectionInfos({type:"collection"})){if(!db.runCommand({validate:c.name,full:true}).valid)throw Error("invalid")};print("collections",db.getCollectionNames().length,"projects",db.projects.countDocuments(),"deployments",db.deployments.countDocuments())'
docker exec -i "$node" sh -c 'mkdir -p /var/lib/owndock-control; cd /var/lib/owndock-control; tar xf -; sed -i "/^runtime:/,\$s/enabled: true/enabled: false/" cloud.yaml' <restored/services.tar
docker exec -i "$node" sh -ec 'mkdir -p /recovered;cd /recovered;tar xf -;find . -path "*/blobs/sha256/*/*/data" | while read -r file; do test "$(sha256sum "$file"|cut -d" " -f1)" = "$(basename "$(dirname "$file")")" || exit 1; done; echo "registry blobs $(find . -path "*/blobs/sha256/*/*/data"|wc -l)"' <restored/registries.tar
for volume in restored/volumes/*.tar; do
 test -f "$volume" || continue
 docker exec -i "$node" sh -ec 'mkdir -p "/recovered/$1";tar xf - -C "/recovered/$1"' sh "$(basename "$volume")" <"$volume"
done
docker cp server "$node:/server"
docker cp "$login" "$node:/tmp/login"
docker exec -i -e PHASE="$phase" -w /var/lib/owndock-control "$node" bash -s <<'EOF'
set -eu
export OWNDOCK_MONGODB_URI='mongodb://127.0.0.1:27017/owndock_demo?replicaSet=rs0&directConnection=true'
export OWNDOCK_BOOTSTRAP_TOKEN="$(cat demoboot)" OWNDOCK_TERMINAL_TOTP_KEY="$(cat terminal-admin/wrapping-key)"
export OWNDOCK_AGENT_CA_CERT_PEM="$(cat tls/ca.pem)" OWNDOCK_AGENT_CA_KEY_PEM="$(cat ca.key)" OWNDOCK_AGENT_SERVER_CERT_PEM="$(cat tls/server.pem)" OWNDOCK_AGENT_SERVER_KEY_PEM="$(cat tls/server.key)"
/server -conf cloud.yaml >/tmp/api.log 2>&1 &
pid=$!
sleep 10
if ! kill -0 "$pid";then tail -4 /tmp/api.log|cut -c1-170;exit 1;fi
mongosh --quiet --nodb --eval '
const http=require("http");
let port=18000;function call(path,body,token){return new Promise((resolve,reject)=>{
const req=http.request({host:"127.0.0.1",port,path:"/api/v1/"+path,method:body?"POST":"GET",headers:{"Content-Type":"application/json","Authorization":token?"Bearer "+token:""}},r=>{let s="";r.on("data",v=>s+=v);r.on("end",()=>{if(![200,201].includes(r.statusCode))reject(Error(String(r.statusCode)));else resolve(JSON.parse(s))})});req.on("error",reject);req.end(body)})}

(async()=>{
const auth=await call("auth/login",require("fs").readFileSync("/tmp/login","utf8"),"")
const rows=await call("projects",null,auth.access_token)
const phase=process.env.PHASE
if(!rows.items.length)throw Error("missing projects")
if(phase==="secondary"){
 const p=await call("projects",JSON.stringify({name:"dr-write-probe"}),auth.access_token)
 if(!p.id)throw Error("secondary write failed")
}
if(phase==="failback"&&!rows.items.some(p=>p.name==="dr-write-probe"))throw Error("lost secondary write")
print(phase,"login and read passed",rows.items.length)
})()'
EOF
if [[ "$phase" == secondary ]];then
 docker exec "$node" mongodump --quiet --oplog --archive --gzip >"$tmp/failback.gz"
 archive="$tmp/failback.gz"
 if [[ -n ${3:-} ]];then
   cp "$archive" return.gz
   sha256sum return.gz >return.sha256
 fi
fi
if [[ "$phase" == primary ]];then docker kill "$node" >/dev/null;else docker stop "$node" >/dev/null;fi
test "$(docker inspect -f '{{.State.Running}}' "$node")" = false
echo "$phase fenced"
done
