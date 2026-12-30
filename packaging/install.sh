#!/bin/sh
# Copy a finished release build into place, for the package scripts and for
# installing by hand: install.sh DESTDIR PREFIX [MANDIR]
set -eu
cd "$(dirname "$0")/.."
root=$1$2
man=${3:-$2/share/man}
bin=${CARGO_TARGET_DIR:-target}/release

umask 022
mkdir -p "$root/bin" "$1$man/man1" "$1$man/man8" "$root/share/doc/rssh-quic"
install -m 755 "$bin/rssh" "$bin/rsshd" "$root/bin/"
install -m 644 man/rssh.1 "$1$man/man1/"
install -m 644 man/rsshd.8 "$1$man/man8/"
install -m 644 README.md docs/PROTOCOL.md LICENSE "$root/share/doc/rssh-quic/"
if [ "$(uname)" = Linux ]; then
    mkdir -p "$root/lib/systemd/user"
    install -m 644 packaging/rsshd.service "$root/lib/systemd/user/"
fi
