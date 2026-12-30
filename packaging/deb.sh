#!/bin/sh
# Build a .deb from a finished release build. Needs dpkg-dev.
set -eu
cd "$(dirname "$0")/.."
version=$(packaging/version.sh)
arch=$(dpkg --print-architecture)
stage=$PWD/target/deb
rm -rf "$stage"
packaging/install.sh "$stage/root" /usr
root=$stage/root
gzip -9n "$root"/usr/share/man/man*/*
mv "$root/usr/share/doc/rssh-quic/LICENSE" "$root/usr/share/doc/rssh-quic/copyright"

# dpkg-shlibdeps works out the library versions, but insists on a source tree.
mkdir -p "$stage/debian" "$root/DEBIAN"
printf 'Source: rssh-quic\n\nPackage: rssh-quic\nArchitecture: any\n' > "$stage/debian/control"
depends=$(cd "$stage" && dpkg-shlibdeps -O root/usr/bin/rssh root/usr/bin/rsshd | sed -n 's/^shlibs:Depends=//p')

cat > "$root/DEBIAN/control" <<EOF
Package: rssh-quic
Version: $version-1
Architecture: $arch
Maintainer: Burger-tech <Burger-tech@users.noreply.github.com>
Installed-Size: $(du -sk "$root/usr" | cut -f1)
Depends: $depends
Suggests: rsync
Conflicts: rssh
Section: net
Priority: optional
Homepage: https://github.com/Burger-tech/rssh
Description: remote shell over QUIC with sessions that survive bad networks
 rssh does the everyday jobs of ssh with a new protocol built on QUIC. Shells
 and transfers carry on after a lost connection or a change of network,
 traffic is compressed, and keys are post-quantum. It is new and unaudited.
 .
 This package has the client, rssh, and the server, rsshd, which runs without
 root and serves one account.
EOF
mkdir -p dist
dpkg-deb --root-owner-group --build "$root" "dist/rssh-quic_$version-1_$arch.deb"
