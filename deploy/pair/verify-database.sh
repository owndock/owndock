#!/bin/bash
# Stream a pinned remote backup to a disposable isolated replica set.
set -euo pipefail
[[ $# == 3 && $1 =~ ^[a-zA-Z0-9.-]+$ && $2 =~ ^[0-9]{8}T[0-9]{6}Z$ && $3 =~ ^[0-9a-f]{64}$ ]] || exit 2
node=$(docker run --network none --pull=never --memory=900m --label net.owndock.drill=isolated -d mongo:7.0.43-jammy mongod --bind_ip 127.0.0.1 --replSet rs0 --wiredTigerCacheSizeGB 0.25)
trap 'docker rm --force --volumes "$node" >/dev/null' EXIT
for i in {1..30}; do
 docker exec "$node" mongosh --quiet --eval 'db.adminCommand({ping:1})' >/dev/null 2>&1 && break
 sleep 1
done
docker exec "$node" mongosh --quiet --eval '
rs.initiate({_id:"rs0",members:[{_id:0,host:"127.0.0.1:27017"}]})
for(let i=0;i<60 && !db.hello().isWritablePrimary;i++) sleep(500)
if(!db.hello().isWritablePrimary) throw Error("no primary")' >/dev/null
ssh -T -o BatchMode=yes -o StrictHostKeyChecking=yes "root@$1" /usr/local/bin/od-control-backup stream-db "$2" "$3" |
 docker exec -i "$node" mongorestore --oplogReplay --archive --gzip --stopOnError --quiet
docker exec "$node" mongosh --quiet owndock_demo --eval '
const names=db.getCollectionInfos({type:"collection"})
if(!names.length || !db.projects.countDocuments()) throw Error("empty database")
for(const c of names) if(db.runCommand({validate:c.name,full:true}).valid!==true) throw Error("invalid collection")
printjson({collections:names.length,projects:db.projects.countDocuments(),deployments:db.deployments.countDocuments()})'
