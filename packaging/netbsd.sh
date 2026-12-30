#!/bin/sh
# Build a NetBSD package from a finished release build.
set -eu
cd "$(dirname "$0")/.."
version=$(packaging/version.sh)
stage=$PWD/target/pkg
rm -rf "$stage"
packaging/install.sh "$stage/root" /usr/pkg /usr/pkg/man
mkdir -p dist

echo 'Remote shell over QUIC with sessions that survive bad networks' > "$stage/comment"
cat > "$stage/desc" <<EOF
rssh does the everyday jobs of ssh with a new protocol built on QUIC. Shells
and transfers carry on after a lost connection or a change of network, traffic
is compressed, and keys are post-quantum. It is new and unaudited.
EOF
cat > "$stage/build-info" <<EOF
OPSYS=NetBSD
OS_VERSION=$(uname -r)
MACHINE_ARCH=$(uname -p)
PKGPATH=net/rssh-quic
PKGTOOLS_VERSION=$(pkg_info -V)
HOMEPAGE=https://github.com/Burger-tech/rssh
LICENSE=mit
EOF
(cd "$stage/root/usr/pkg" && find . -type f | sed 's,^\./,,' | sort) > "$stage/plist"
pkg_create -B "$stage/build-info" -c "$stage/comment" -d "$stage/desc" -f "$stage/plist" \
    -C 'rssh-[0-9]*' -u root -g wheel -I /usr/pkg -p "$stage/root/usr/pkg" "$stage/rssh-quic-$version.tgz"
mv "$stage/rssh-quic-$version.tgz" "dist/rssh-quic-$version-netbsd$(uname -r | cut -d. -f1)-$(uname -p).tgz"
