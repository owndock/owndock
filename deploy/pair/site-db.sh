#!/bin/bash
set -euo pipefail
node=$1
archive=$2
test "$(awk '/MemAvailable/{print $2}' /proc/meminfo)" -gt 850000
mkdir -p sock; chown 999:999 sock
docker run --network none --pull=never --memory=510m --memory-swap=510m --cpus=0.8 --oom-score-adj=900 --name "$node" --label net.owndock.drill=isolated -v "$PWD/sock:/sock" -e GOMAXPROCS=1 -e GOMEMLIMIT=50MiB -d mongo:7.0.43-jammy mongod --bind_ip 127.0.0.1 --replSet rs0 --unixSocketPrefix /sock --wiredTigerEngineConfigString cache_size=64M --setParameter diagnosticDataCollectionEnabled=false >/dev/null
sleep 5
docker exec "$node" mongosh --quiet --eval 'rs.initiate({_id:"rs0",members:[{_id:0,host:"127.0.0.1:27017"}]})' >/dev/null
sleep 5
docker exec -i "$node" mongorestore --numParallelCollections=1 --oplogReplay --archive --gzip --stopOnError --quiet <"$archive"
docker exec "$node" mongosh --quiet owndock_demo --eval 'print("collections",db.getCollectionNames().length,"projects",db.projects.countDocuments(),"deployments",db.deployments.countDocuments())'
