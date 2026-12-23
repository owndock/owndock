# Sourced by communityctl. Never source user-provided settings as shell code.
profile=${OWNDOCK_PROFILE:-base}
if [ -s "$state/profile" ];then
 previous_profile=$(cat "$state/profile")
 profile=$previous_profile
 if [ "$previous_profile" = full ] && [ "$profile" != full ];then fail 'cannot downgrade a full installation';fi
fi
case "$profile" in base|full) ;; *) fail 'invalid profile';; esac
optional=''
compose(){
 if [ "$profile" = base ];then
  docker compose -f "$base/community.compose.yaml" -f "$base/community.ops.compose.yaml" "$@"
 else
  if [ -n "$agent_dir" ];then set -- -f "$base/community.agent.compose.yaml" "$@";fi
  if [ -n "$private_ca" ];then set -- -f "$base/community.ca.compose.yaml" "$@";fi
  if [ -n "$domain" ];then set -- -f "$base/community.https.compose.yaml" "$@";fi
  if [ -n "$credentials" ];then set -- -f "$base/community.credentials.compose.yaml" "$@";fi
  set -- -f "$base/community.full.compose.yaml" "$@"
  if [ -n "$optional" ];then set -- -f "$base/community.offsite.compose.yaml" "$@";fi
  docker compose -f "$base/community.compose.yaml" -f "$base/community.ops.compose.yaml" -f "$base/registry.compose.yaml" "$@"
 fi
}
[ "$profile" = full ] || return 0
export OWNDOCK_BUILDKIT_APPARMOR=unconfined
if [ "$(cat /proc/sys/kernel/apparmor_restrict_unprivileged_userns 2>/dev/null || true)" = 1 ];then
 # Ubuntu 24.04 restricts user namespaces even for unconfined processes.
 # Only the rootless BuildKit service opts into this named profile.
 command -v apparmor_parser >/dev/null || fail 'install AppArmor utilities for rootless BuildKit'
 export OWNDOCK_BUILDKIT_APPARMOR=owndock-buildkit
 policy=/etc/apparmor.d/owndock-buildkit
 if [ -e "$policy" ] || [ -L "$policy" ];then
  [ ! -L "$policy" ] && cmp -s "$base/owndock-buildkit.apparmor" "$policy" || fail 'review existing OwnDock BuildKit AppArmor profile'
 else
  install -m 0644 "$base/owndock-buildkit.apparmor" "$policy"
 fi
 apparmor_parser -r "$policy" || fail 'cannot load OwnDock BuildKit AppArmor profile'
fi
worker=${OWNDOCK_BUILD_WORKER_IMAGE:-}
gateway=${OWNDOCK_EGRESS_GATEWAY_IMAGE:-}
for role in build-worker egress-gateway;do
 if [ "$role" = build-worker ];then component=$worker;else component=$gateway;fi
 case "$image:$component" in
  owndock-community-integration:*:owndock-community-integration:*) docker image inspect "$component" >/dev/null;;
  *) printf '%s\n' "$component"|grep -Eq "^ghcr[.]io/owndock/owndock-$role@sha256:[a-f0-9]{64}$" || fail 'verified worker and gateway image digests required'
     docker pull "$component";;
 esac
done
regport=${OWNDOCK_REGISTRY_PORT:-5000}
if [ -s "$state/registry-port" ];then regport=$(cat "$state/registry-port");fi
case "$regport" in ''|*[!0-9]*) fail 'invalid registry port';; esac
[ "$regport" -gt 1023 ] && [ "$regport" -le 65535 ] && [ "$regport" != "$port" ] || fail 'invalid registry port'
export OWNDOCK_REGISTRY_BIND=127.0.0.1:$regport
export OWNDOCK_REGISTRY_TOKEN_REALM=http://127.0.0.1:$regport/api/v1/registry/token
export OWNDOCK_REGISTRY_SIGNING_DIRECTORY=$state/signing
export OWNDOCK_BUILDKIT_CERT_DIR=$state/buildkit
if [ -s "$state/remote-dir" ];then OWNDOCK_REMOTE_DIR=$(cat "$state/remote-dir");fi
if [ -n "${OWNDOCK_REMOTE_DIR:-}" ];then
 export OWNDOCK_REMOTE_DIR
 case "$OWNDOCK_REMOTE_DIR" in /*) ;; *) fail 'absolute remote directory required';; esac
 for key in repository password;do
  file=$OWNDOCK_REMOTE_DIR/$key
  [ -s "$file" ] && [ -f "$file" ] && [ ! -L "$file" ] || fail 'missing backup credentials'
  case "$(LC_ALL=C ls -ld "$file" | cut -c1-10)" in -r--------|-rw-------) ;; *) fail 'use private backup files';; esac
 done
 case "$(cat "$OWNDOCK_REMOTE_DIR/repository")" in
  rest:https://*) ;;
  *) fail 'use an initialized Restic HTTPS repository';;
 esac
 export OWNDOCK_REMOTE_CA=$base/empty-ca.crt
 if [ -s "$OWNDOCK_REMOTE_DIR/ca.crt" ];then export OWNDOCK_REMOTE_CA=$OWNDOCK_REMOTE_DIR/ca.crt;fi
 optional=offsite
fi
sh "$base/prepare-registry-signing-key.sh" "$state/signing"
if [ ! -d "$state/buildkit" ];then sh "$base/generate-buildkit-certs.sh" "$state/buildkit";fi

credentials=${OWNDOCK_CI_CREDENTIALS:-}
domain=${OWNDOCK_REGISTRY_DOMAIN:-}
private_ca=''
if [ -s "$state/ci-directory" ];then credentials=$(cat "$state/ci-directory");fi
if [ -n "$credentials" ];then
 case "$credentials" in /*) ;; *) fail 'absolute CI credentials path required';; esac
 [ -d "$credentials" ] && [ ! -L "$credentials" ] || fail 'invalid CI directory'
 export OWNDOCK_CI_CREDENTIALS=$credentials
fi
if [ -s "$state/registry-domain" ];then
 domain=$(cat "$state/registry-domain")
 OWNDOCK_REGISTRY_TLS_DIRECTORY=$(cat "$state/registry-tls")
 OWNDOCK_REGISTRY_TLS_BIND=$(cat "$state/registry-bind")
fi
if [ -n "$domain" ];then
 case "$domain" in *[!a-z0-9.-]*|.*|*..*|*.) fail 'invalid registry hostname';; esac
 printf '%s\n' "$domain"|grep -Eq '^[a-z0-9][a-z0-9.-]*[.][a-z]{2,}$' || fail 'registry DNS name required'
 export OWNDOCK_REGISTRY_DOMAIN=$domain OWNDOCK_REGISTRY_TLS_DIRECTORY
 export OWNDOCK_REGISTRY_TLS_BIND=${OWNDOCK_REGISTRY_TLS_BIND:-127.0.0.1:443}
 export OWNDOCK_REGISTRY_TOKEN_REALM=https://$domain/api/v1/registry/token
 export OWNDOCK_BUILD_CONFIG=$state/build.yaml OWNDOCK_KIT_CONFIG=$state/kit.toml
 tls=${OWNDOCK_REGISTRY_TLS_DIRECTORY:?TLS directory required}
 case "$tls" in /*) ;; *) fail 'absolute TLS directory required';; esac
 openssl x509 -in "$tls/tls.crt" -noout -checkend 3600 || fail 'expired TLS certificate'
 openssl x509 -in "$tls/tls.crt" -noout -checkhost "$domain" | grep -q 'does match' || fail 'wrong TLS host'
 pub=$(openssl x509 -in "$tls/tls.crt" -noout -pubkey)
 [ "$pub" = "$(openssl pkey -in "$tls/tls.key" -pubout -passin pass:)" ] || fail 'TLS key mismatch'
 awk -v domain="$domain" '{print} /allowed_destinations:/ {print "      - authority: " domain ":443";print "        allow_private: true"}' "$base/community.build.yaml" >"$state/build.next"
 if [ -s "$tls/ca.crt" ];then
  private_ca=1
  sed '/^product:/a\
  registry_ca_cert_file: /registry-ca.crt
' "$state/build.next" >"$state/build.ca"
  mv "$state/build.ca" "$state/build.next"
  cat "$base/buildkitd.toml" >"$state/kit.next"
  printf '\n[registry."%s"]\n ca=["/registry-ca.crt"]\n' "$domain" >>"$state/kit.next"
  chmod 644 "$state/kit.next"
  mv "$state/kit.next" "$OWNDOCK_KIT_CONFIG"
 fi
 chmod 644 "$state/build.next"
 mv "$state/build.next" "$OWNDOCK_BUILD_CONFIG"
fi

agent_dir=${OWNDOCK_AGENT_PKI_DIR:-}
if [ -s "$state/agent-directory" ];then agent_dir=$(cat "$state/agent-directory");fi
if [ -n "$agent_dir" ];then
 case "$agent_dir" in /*) ;; *) fail 'absolute Agent PKI directory required';; esac
 [ -d "$agent_dir" ] && [ ! -L "$agent_dir" ] || fail 'invalid Agent PKI directory'
 export OWNDOCK_AGENT_PKI_DIR=$agent_dir
 for role in CA SERVER;do
  prefix=$agent_dir/OWNDOCK_AGENT_$role
  for file in "${prefix}_CERT_PEM" "${prefix}_KEY_PEM";do
   [ -f "$file" ] && [ ! -L "$file" ] || fail 'missing Agent PKI file'
   case "$(LC_ALL=C ls -ld "$file" | cut -c1-10)" in -r--------|-rw-------) ;; *) fail 'use private Agent PKI files';; esac
  done
  openssl x509 -in "${prefix}_CERT_PEM" -noout -checkend 3600 || fail 'expired Agent certificate'
  pub=$(openssl x509 -in "${prefix}_CERT_PEM" -noout -pubkey)
  [ "$pub" = "$(openssl pkey -in "${prefix}_KEY_PEM" -pubout -passin pass:)" ] || fail 'Agent key mismatch'
 done
 openssl x509 -in "$agent_dir/OWNDOCK_AGENT_CA_CERT_PEM" -noout -ext keyUsage | grep -q 'Certificate Sign' || fail 'Agent CA must permit certificate signing'
 openssl verify -purpose sslserver -CAfile "$agent_dir/OWNDOCK_AGENT_CA_CERT_PEM" "$agent_dir/OWNDOCK_AGENT_SERVER_CERT_PEM" || fail 'invalid Agent certificate chain'
fi
