#!/bin/bash
set -euo pipefail
cd "${1:?supply private lab directory}"
node="od-standby-$(date +%s)"
docker run --network none --pull=never --memory=900m --name "$node" --label net.owndock.drill=isolated --label net.owndock.disposable=true -d mongo:7.0.43-jammy mongod --bind_ip 127.0.0.1 --replSet rs0 --wiredTigerCacheSizeGB 0.25 >/dev/null
trap 'docker rm --force --volumes "$node" >/dev/null' EXIT
sleep 4
docker exec "$node" mongosh --quiet --eval 'rs.initiate({_id:"rs0",members:[{_id:0,host:"127.0.0.1:27017"}]})' >/dev/null
sleep 5
docker exec -i "$node" mongorestore --oplogReplay --archive --gzip --stopOnError --quiet <restored/db.gz
docker exec "$node" mongosh --quiet owndock_demo --eval 'for(const c of db.getCollectionInfos({type:"collection"})){if(!db.runCommand({validate:c.name,full:true}).valid)throw Error("invalid")};print("collections",db.getCollectionNames().length,"projects",db.projects.countDocuments(),"deployments",db.deployments.countDocuments())'
docker exec -i "$node" sh -c 'mkdir -p /var/lib/owndock-control; cd /var/lib/owndock-control; tar xf -; sed -i "/^runtime:/,\$s/enabled: true/enabled: false/" cloud.yaml' <restored/services.tar
docker exec -i "$node" sh -ec 'mkdir -p /recovered;cd /recovered;tar xf -;find . -path "*/blobs/sha256/*/*/data" | while read -r file; do test "$(sha256sum "$file"|cut -d" " -f1)" = "$(basename "$(dirname "$file")")" || exit 1; done; echo "registry blobs $(find . -path "*/blobs/sha256/*/*/data"|wc -l)"' <restored/registries.tar
for volume in restored/volumes/*.tar; do
 test -f "$volume" || continue
 docker exec -i "$node" sh -ec 'mkdir -p "/recovered/$1";tar xf - -C "/recovered/$1"' sh "$(basename "$volume")" <"$volume"
done
docker cp server "$node:/server"
docker cp "${2:?supply isolated login file}" "$node:/tmp/login"
docker exec -i -w /var/lib/owndock-control "$node" bash -s <<'EOF'
set -eu
export OWNDOCK_MONGODB_URI='mongodb://127.0.0.1:27017/owndock_demo?replicaSet=rs0&directConnection=true'
export OWNDOCK_BOOTSTRAP_TOKEN="$(cat demoboot)" OWNDOCK_TERMINAL_TOTP_KEY="$(cat terminal-admin/wrapping-key)"
export OWNDOCK_AGENT_CA_CERT_PEM="$(cat tls/ca.pem)" OWNDOCK_AGENT_CA_KEY_PEM="$(cat ca.key)" OWNDOCK_AGENT_SERVER_CERT_PEM="$(cat tls/server.pem)" OWNDOCK_AGENT_SERVER_KEY_PEM="$(cat tls/server.key)"
/server -conf cloud.yaml >/tmp/api.log 2>&1 &
pid=$!
sleep 7
if ! kill -0 "$pid";then tail -4 /tmp/api.log|cut -c1-170;exit 1;fi
sed 's/127.0.0.1:18000/127.0.0.1:18001/;s/127.0.0.1:18443/127.0.0.1:18444/' cloud.yaml >standby.yaml
/server -conf standby.yaml >/tmp/standby.log 2>&1 &
standby=$!
sleep 6
kill -0 "$standby"
export PRIMARY_PID="$pid"
mongosh --quiet --nodb --eval '
const http=require("http");
let port=18000;function call(path,body,token){return new Promise((resolve,reject)=>{
const req=http.request({host:"127.0.0.1",port,path:"/api/v1/"+path,method:body?"POST":"GET",headers:{"Content-Type":"application/json","Authorization":token?"Bearer "+token:""}},r=>{let s="";r.on("data",v=>s+=v);r.on("end",()=>{if(![200,201].includes(r.statusCode))reject(Error(String(r.statusCode)));else resolve(JSON.parse(s))})});req.on("error",reject);req.end(body)})}
(async()=>{const auth=await call("auth/login",require("fs").readFileSync("/tmp/login","utf8"),"");
const projects=await call("projects",null,auth.access_token);
print("standby API authenticated project count",projects.items.length);
if(!projects.items.length)throw Error("missing projects")
const pid=Number(process.env.PRIMARY_PID)
process.kill(pid,"SIGKILL")
await new Promise(r=>setTimeout(r,500))
let offline=false
try{await call("projects",null,auth.access_token)}catch(e){offline=true}
if(!offline)throw Error("primary reachable")
port=18001
const next=await call("projects",null,auth.access_token)
const ids=x=>x.items.map(v=>v.id).sort().join(",")
if(ids(next)!==ids(projects))throw Error("different project IDs")
print("standby preserved session and project IDs",next.items.length)
const second=await call("auth/login",require("fs").readFileSync("/tmp/login","utf8"),"")
if(!second.access_token)throw Error("standby login failed")
print("standby new login passed")
const created=await call("projects",JSON.stringify({name:"standby-probe"}),second.access_token)
const readback=await call("projects",null,auth.access_token)
if(!created.id||!readback.items.some(x=>x.id===created.id))throw Error("standby write failed")
print("isolated standby write/read verified")})()'
kill -TERM "$standby"
wait "$standby" || true
/server -conf cloud.yaml >/tmp/failback.log 2>&1 &
sleep 7
mongosh --quiet --nodb --eval '
const http=require("http")
function request(path,body,token){return new Promise((resolve,reject)=>{
const req=http.request({host:"127.0.0.1",port:18000,path:"/api/v1/"+path,method:body?"POST":"GET",headers:{"Content-Type":"application/json","Authorization":token?"Bearer "+token:""}},r=>{let s="";r.on("data",v=>s+=v);r.on("end",()=>{if(r.statusCode!==200)reject(Error(String(r.statusCode)));else resolve(JSON.parse(s))})});req.on("error",reject);req.end(body)})}
(async()=>{const auth=await request("auth/login",require("fs").readFileSync("/tmp/login","utf8"),"")
const rows=await request("projects",null,auth.access_token)
if(!rows.items.some(x=>x.name==="standby-probe"))throw Error("missing standby write")
print("failback verified")})()'
EOF
