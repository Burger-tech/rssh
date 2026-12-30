#!/bin/sh
# Build, test, package, install and try rssh on a BSD. CI runs this as root in
# a fresh virtual machine; the result lands in dist/.
set -eux
src=$(cd "$(dirname "$0")/.." && pwd)
os=$(uname)
case $os in
    FreeBSD) pw useradd ci -m -s /bin/sh ;;
    OpenBSD) useradd -m -L staff -s /bin/ksh ci ;;
    NetBSD) useradd -m -s /bin/sh ci ;;
esac

# rsshd refuses to run as root, so the tests need an ordinary account.
work=/home/ci/rssh
cp -R "$src" $work
chown -R ci $work
# /tmp can be too small, so use the disk.
su -l ci -c "mkdir tmp && cd rssh && export TMPDIR=\$HOME/tmp PATH=\$PATH:/usr/local/bin:/usr/pkg/bin && ulimit -n 1024 && cargo test --release && cargo build --release"

cd $work
case $os in
    FreeBSD)
        packaging/freebsd.sh
        pkg add dist/*.pkg
        ;;
    OpenBSD)
        packaging/openbsd.sh
        pkg_add -D unsigned "$PWD"/dist/*.tgz
        ;;
    NetBSD)
        packaging/netbsd.sh
        pkg_add dist/*.tgz
        ;;
esac
su -l ci -c "TMPDIR=\$HOME/tmp PATH=\$PATH:/usr/local/bin:/usr/pkg/bin sh rssh/packaging/smoke.sh"

# The service must serve the chosen account, not root.
case $os in
    FreeBSD)
        sysrc rsshd_enable=YES rsshd_account=ci
        service rsshd start
        sleep 2
        service rsshd status
        pgrep -u ci -x rsshd
        service rsshd stop
        ;;
    OpenBSD)
        rcctl enable rsshd
        rcctl set rsshd user ci
        rcctl start rsshd
        sleep 2
        rcctl check rsshd
        pgrep -u ci -x rsshd
        rcctl stop rsshd
        ;;
esac
sleep 1
if pgrep -x rsshd; then exit 1; fi

mkdir -p "$src/dist"
cp dist/* "$src/dist/"
