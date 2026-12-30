#!/bin/sh
# Check an installed package: run the server and use it, as an ordinary user.
set -eu
dir=$(mktemp -d "${TMPDIR:-/tmp}/rssh.XXXXXX")
export RSSH_HOME="$dir/config"
cd "$dir"
server=
trap '[ -z "$server" ] || kill $server; rm -rf "$dir"' EXIT

rssh --version
rsshd --version
rsshd authorize "$(rssh --pubkey)"
f=$(rsshd fingerprint)
rsshd --listen 127.0.0.1:7799 --listen '[::1]:7799' &
server=$!
sleep 2

# Every call needs the port and the key to expect.
remote() { rssh -p 7799 --fingerprint "$f" "$@"; }

[ "$(remote 127.0.0.1 'echo hello')" = hello ]
[ "$(echo piped | remote ::1 cat)" = piped ]
if remote 127.0.0.1 'exit 7'; then exit 1; else [ $? = 7 ]; fi
dd if=/dev/urandom of=data bs=1024 count=20000 2> /dev/null
remote --copy data "127.0.0.1:$dir/there"
remote --copy "127.0.0.1:$dir/there" back
cmp data back
remote -t 127.0.0.1 'tty && stty size' < /dev/null
echo "smoke test passed"
