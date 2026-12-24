#!/bin/bash
# Offline preflight. No listener, no database promotion, no service credentials.
set -euo pipefail
cd /opt/owndock-standby
sha256sum --check --strict program.sha256
record=/var/lib/owndock-vault/verified.receipt
test -f "$record" && test ! -L "$record"
read -r stamp pin <"$record"
[[ $stamp =~ ^[0-9]{8}T[0-9]{6}Z$ && $pin =~ ^[a-f0-9]{64}$ ]]
file=/var/lib/owndock-vault/$stamp.tar
test -f "$file" && test ! -L "$file"
echo "$pin  $file"|sha256sum -c -
age=$(( $(date -u +%s) - $(stat -c %Y "$file") ))
(( age >= -60 && age <= 93600 ))
docker image inspect mongo:7.0.43-jammy >/dev/null
test "$(awk '/MemAvailable/{print $2}' /proc/meminfo)" -ge 983040
test "$(df -Pk /var/lib/docker|awk 'END{print $4}')" -ge 2097152
echo "Encrypted package verified. Manual isolation and approval required."
