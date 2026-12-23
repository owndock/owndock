#!/bin/sh

set -eu

fail() {
    printf '%s: %s\n' check-mongodb-kernel "$1" >&2
    exit 1
}

[ "$#" -eq 1 ] || fail "exactly one Docker kernel version is required"

version=$1
[ "${#version}" -le 64 ] || fail "Docker kernel version is invalid"
case "$version" in
    ''|*[!0-9A-Za-z._+-]*) fail "Docker kernel version is invalid" ;;
esac

# Ubuntu publishes the upstream patch level separately from its ABI.
# Match MongoDB only for the local running kernel.
case "$version" in
    7.0.*)
        if [ "$(uname -r)" = "$version" ] && [ -r /proc/version_signature ] &&
            uname -v | grep -q Ubuntu; then
            upstream=$(awk 'NR == 1 && NF == 3 && $1 == "Ubuntu" && $3 ~ /^7[.]0[.][0-9]+$/ { print $3 }' /proc/version_signature)
            [ -z "$upstream" ] || version=$upstream
        fi
        ;;
esac
numeric=${version%%-*}
major=${numeric%%.*}
remainder=${numeric#*.}
[ "$remainder" != "$numeric" ] || fail "Docker kernel version is invalid"
case "$remainder" in
    *.*) ;;
    *) fail "Docker kernel version is invalid" ;;
esac
minor=${remainder%%.*}
remainder=${remainder#*.}
patch=${remainder%%.*}

case "$major:$minor:$patch" in
    *[!0-9:]*) fail "Docker kernel version is invalid" ;;
esac
[ -n "$major" ] && [ -n "$minor" ] && [ -n "$patch" ] || \
    fail "Docker kernel version is invalid"

# MongoDB 8.3.18 recognizes the kernel fix starting with 7.0.14.
# A distribution ABI suffix is not a patch number.
for part in "$major" "$minor" "$patch"; do
    case "$part" in
        0[0-9]*|???????*) fail "Docker kernel version is invalid" ;;
    esac
done
if { [ "$major" -eq 6 ] && [ "$minor" -ge 19 ]; } ||
    { [ "$major" -eq 7 ] && [ "$minor" -eq 0 ] && [ "$patch" -lt 14 ]; }; then
    fail "MongoDB 8.3.18 is incompatible with Docker kernel $version. Use a kernel below 6.19 or at least 7.0.14"
fi
exit 0
