#!/bin/sh
# Build an OpenBSD package from a finished release build. It is not signed, so
# install it with pkg_add -D unsigned.
set -eu
cd "$(dirname "$0")/.."
version=$(packaging/version.sh)
stage=$PWD/target/pkg
rm -rf "$stage"
packaging/install.sh "$stage/root" /usr/local /usr/local/man
mkdir -p "$stage/root/etc/rc.d" dist
install -m 755 packaging/rsshd.openbsd "$stage/root/etc/rc.d/rsshd"
chown -R root:wheel "$stage/root"

cat > "$stage/desc" <<EOF
rssh does the everyday jobs of ssh with a new protocol built on QUIC. Shells
and transfers carry on after a lost connection or a change of network, traffic
is compressed, and keys are post-quantum. It is new and unaudited.
EOF
{
    # The system libraries it was linked with, such as c.100.3.
    readelf -d "$stage/root/usr/local/bin/rssh" "$stage/root/usr/local/bin/rsshd" |
        sed -n 's/.*(NEEDED).*\[lib\(.*\)\.so\.\(.*\)\]/@wantlib \1.\2/p' | sort -u
    echo '@conflict rssh-*'
    echo '@bin bin/rssh'
    echo '@bin bin/rsshd'
    echo '@man man/man1/rssh.1'
    echo '@man man/man8/rsshd.8'
    echo 'share/doc/rssh-quic/'
    (cd "$stage/root/usr/local" && find share/doc/rssh-quic -type f | sort)
    echo '@rcscript /etc/rc.d/rsshd'
} > "$stage/plist"
cat "$stage/plist"
pkg_create -A "$(uname -p)" -B "$stage/root" -p /usr/local -f "$stage/plist" -d "$stage/desc" \
    -D COMMENT='remote shell over QUIC that survives bad networks' \
    -D FULLPKGPATH=net/rssh-quic -D HOMEPAGE=https://github.com/Burger-tech/rssh \
    -D MAINTAINER='Burger-tech <Burger-tech@users.noreply.github.com>' \
    "$stage/rssh-quic-$version.tgz"
# pkg_add refuses a file whose name differs from the package's.
mv "$stage/rssh-quic-$version.tgz" dist/
