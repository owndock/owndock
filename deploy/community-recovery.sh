# Save release inputs, not secrets. The original release directory must remain installed.
fingerprint(){
 compose exec -T mongodb mongosh --quiet --nodb --eval 'const fs=require("fs");const db=new Mongo(fs.readFileSync(0,"utf8").trim()).getDB("owndock");print(EJSON.stringify(db.schema_migrations.find().sort({_id:1}).toArray()))' <"$OWNDOCK_MONGODB_URI_PATH"
}
recover(){
 rc=$?
 trap - EXIT
 if [ "$rc" -ne 0 ] && [ -f "$state/recovery.pending" ];then
  echo 'Checking whether the previous release can resume' >&2
  set +e
  (set -e
   compose stop server ops >/dev/null
   if [ "$profile" = full ];then compose stop build-worker registry-edge >/dev/null;fi
   fingerprint >"$state/schema.after"
   cmp -s "$state/schema.before" "$state/schema.after" || exit 1
   base=$(cat "$state/active-base")
   if [ -f "$base/SHA256SUMS" ];then
    (cd "$base" && if command -v sha256sum >/dev/null;then sha256sum -c SHA256SUMS;else shasum -a 256 -c SHA256SUMS;fi) >/dev/null || exit 1
   fi
   [ -x "$base/communityctl" ] || exit 1
   export OWNDOCK_SERVER_IMAGE=$(cat "$state/current")
   export OWNDOCK_WEB_ROOT=$(cat "$state/active-web")
   cp "$state/config.previous" "$state/config.recovered"
   mv "$state/config.recovered" "$OWNDOCK_CONFIG_FILE"
   if [ "$profile" = full ];then
    if [ -s "$state/agent-directory" ];then
     compose up -d --no-deps --force-recreate agent-bootstrap
    else
     agent_dir=''
    fi
    export OWNDOCK_BUILD_WORKER_IMAGE=$(cat "$state/active-worker")
    export OWNDOCK_EGRESS_GATEWAY_IMAGE=$(cat "$state/active-gateway")
    if [ -s "$state/build.previous" ];then cp "$state/build.previous" "$state/build.yaml";fi
    if [ -s "$state/kit.previous" ];then cp "$state/kit.previous" "$state/kit.toml";fi
    compose up -d --no-deps --force-recreate registry loki prometheus build-egress-gateway buildkit
    compose up -d --no-deps --force-recreate registry-edge build-worker $optional
   fi
   compose up -d --no-deps --force-recreate server ops
   n=0
   until curl --noproxy '*' --max-time 2 -fsS "http://127.0.0.1:$port/readyz" >/dev/null 2>&1 && platform_ready;do
    n=$((n+1));[ "$n" -lt 90 ] || exit 1;sleep 1
   done
   printf '%s rollback %s\n' "$(date -u +%FT%TZ)" "$OWNDOCK_SERVER_IMAGE" >>"$state/releases"
   tail -20 "$state/releases" | compose exec -T ops sh -ec 'umask 077;cat >/ops/releases.tmp;mv /ops/releases.tmp /ops/releases'
   mv "$state/recovery.pending" "$state/recovery.completed"
  )
  if [ "$?" = 0 ];then echo 'Previous release restored' >&2
  else echo 'Recovery incomplete. Inspect database migrations and backup before restart.' >&2;fi
 fi
 rmdir "$state/.lock"
 exit "$rc"
}
