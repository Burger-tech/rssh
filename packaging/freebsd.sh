#!/bin/sh
# Build a FreeBSD package from a finished release build.
set -eu
cd "$(dirname "$0")/.."
version=$(packaging/version.sh)
stage=$PWD/target/pkg
rm -rf "$stage"
packaging/install.sh "$stage/root" /usr/local
mkdir -p "$stage/root/usr/local/etc/rc.d" dist
install -m 755 packaging/rsshd.freebsd "$stage/root/usr/local/etc/rc.d/rsshd"

cat > "$stage/+MANIFEST" <<EOF
name: rssh-quic
version: "$version"
origin: net/rssh-quic
comment: Remote shell over QUIC with sessions that survive bad networks
maintainer: Burger-tech@users.noreply.github.com
www: https://github.com/Burger-tech/rssh
prefix: /usr/local
licenselogic: single
licenses: [MIT]
categories: [net]
desc: <<EOD
rssh does the everyday jobs of ssh with a new protocol built on QUIC. Shells
and transfers carry on after a lost connection or a change of network, traffic
is compressed, and keys are post-quantum. It is new and unaudited.
EOD
EOF
(cd "$stage/root/usr/local" && find . -type f | sed 's,^\./,,' | sort) > "$stage/plist"
echo '@dir share/doc/rssh-quic' >> "$stage/plist"
chown -R root:wheel "$stage/root"
pkg create -M "$stage/+MANIFEST" -p "$stage/plist" -r "$stage/root" -o "$stage"
mv "$stage/rssh-quic-$version.pkg" "dist/rssh-quic-$version-freebsd$(uname -r | cut -d. -f1)-$(uname -p).pkg"
