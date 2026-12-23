#!/bin/sh
set -eu
remote(){
 if grep -q "BEGIN CERTIFICATE" /remote/ca.crt;then set -- --cacert /remote/ca.crt "$@";fi
 restic --no-cache --repository-file /remote/repository --password-file /remote/password "$@" >/dev/null 2>&1
}
cd /snapshots
while :; do
 if remote cat config;then
  touch /tmp/ready
  failed=0
  for file in *;do
   [ -f "$file" ] && [ ! -f "/delivery/$file" ] || continue
   printf '%s\n' "$file" | grep -Eq '^[0-9a-f]{64}$' || continue
   if [ "$(sha256sum "$file"|cut -d' ' -f1)" = "$file" ] &&
      remote backup --host owndock --tag database -- "$file";then
    touch "/delivery/$file"
   else
    failed=1
   fi
  done
  echo "$failed" >/delivery/result.tmp
  mv /delivery/result.tmp /delivery/result
 else
  rm -f /tmp/ready
  echo 1 >/delivery/result
 fi
 sleep 30
done
