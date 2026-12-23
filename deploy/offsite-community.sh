#!/bin/sh
# Upload only a verified MongoDB archive and its checksum. Never send the secrets directory.
set -eu
umask 077
fail() { echo "$1" >&2; exit 1; }
[ -n "${RESTIC_REPOSITORY:-}" ] || fail "set RESTIC_REPOSITORY"
case "$RESTIC_REPOSITORY" in
  sftp:*|rest:https://*|s3:https://*) ;;
  rest:http://127.0.0.1:*)
    printf '%s\n' "$RESTIC_REPOSITORY" | grep -Eq '^rest:http://127[.]0[.]0[.]1:[0-9]{1,5}/[a-zA-Z0-9._/-]*$' || fail "invalid loopback repository"
    ;;
  *) fail "use SFTP or HTTPS for offsite storage" ;;
esac
case "${RESTIC_PASSWORD_FILE:-}" in /*) ;; *) fail "set an absolute RESTIC_PASSWORD_FILE" ;; esac
[ -f "$RESTIC_PASSWORD_FILE" ] && [ ! -L "$RESTIC_PASSWORD_FILE" ] && [ -s "$RESTIC_PASSWORD_FILE" ] || fail "invalid repository password file"
case "$(uname -s)" in Darwin) mode=$(stat -f "%Lp" "$RESTIC_PASSWORD_FILE") ;; *) mode=$(stat -c "%a" "$RESTIC_PASSWORD_FILE") ;; esac
case "$mode" in 400|600) ;; *) fail "repository password file must be private" ;; esac
command -v restic >/dev/null || fail "restic required"
# Limit traffic only for SFTP destinations. Encryption runs on the source.
run_restic() {
  case "$RESTIC_REPOSITORY" in
    sftp:*)
      rate=${OWNDOCK_SFTP_KIB_PER_SECOND:-512}
      case "$rate" in ''|0*|*[!0-9]*|????????*) fail "invalid SFTP rate in KiB/s" ;; esac
      restic -o sftp.connections=1 --limit-upload "$rate" --limit-download "$rate" "$@"
      ;;
    *) restic "$@" ;;
  esac
}
verify() {
  for file in "$1" "$1.sha256"; do
    [ -s "$file" ] && [ -f "$file" ] && [ ! -L "$file" ] || fail "invalid backup inputs"
  done
  digest=$(openssl dgst -sha256 "$1" | awk '{print $NF}')
  [ -n "$digest" ] && [ "$digest" = "$(awk 'NR==1 {print $1}' "$1.sha256")" ] || fail "archive checksum mismatch"
}
case "${1:-}" in
  push)
    [ "$#" = 2 ] || fail "push ABSOLUTE_PATH.archive.gz"
    case "$2" in /*.archive.gz) ;; *) fail "expected an absolute archive path" ;; esac
    verify "$2"
    name=$(basename "$2")
    case "$name" in *[!A-Za-z0-9._-]*|-*) fail "invalid archive name" ;; esac
    cd "$(dirname "$2")"
    run_restic backup --tag owndock-community --json -- "$name" "$name.sha256"
    ;;
  fetch)
    [ "$#" = 4 ] || fail "fetch FULL_SNAPSHOT_ID ARCHIVE_NAME NEW_DIRECTORY"
    case "$2" in *[!0-9a-f]*) fail "invalid snapshot" ;; esac
    [ "${#2}" = 64 ] || fail "use a full snapshot ID"
    case "$3" in *[!A-Za-z0-9._-]*|-*) fail "invalid archive name" ;; *.archive.gz) ;; *) fail "expected archive name" ;; esac
    case "$4" in /*) ;; *) fail "expected absolute directory" ;; esac
    mkdir -m 700 "$4"
    output=$4/$3
    run_restic dump "$2" "/$3" > "$output.partial"
    run_restic dump "$2" "/$3.sha256" > "$output.partial.sha256"
    verify "$output.partial"
    mv "$output.partial.sha256" "$output.sha256"
    mv "$output.partial" "$output"
    echo "verified $output"
    ;;
  *) fail "expected push or fetch" ;;
esac
