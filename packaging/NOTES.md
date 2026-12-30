| System | File | Install with |
|---|---|---|
| Arch | `.pkg.tar.zst` | `sudo pacman -U FILE`, or `makepkg -si` with the `PKGBUILD` |
| Debian 12+, Ubuntu 24.04+ | `.deb` | `sudo apt install ./FILE` |
| Windows (client only) | `.msi`, or `.zip` | open it |
| FreeBSD 14, 15 | `freebsd*.pkg` | `pkg add FILE` |
| OpenBSD 8.0 | `rssh-quic-VERSION.tgz` (keep this name) | `pkg_add -D unsigned FILE` |
| NetBSD 11 | `netbsd*.tgz` | `pkg_add FILE` |
| Other Linux | `linux-*.tar.gz` | unpack it; the programs need no libraries |

The packages are not signed, so Windows will warn about an unknown publisher.
`gh attestation verify FILE --repo Burger-tech/rssh` proves that this
repository's workflow built a file.

rssh is new and unaudited. Keep sshd as your way back in. The
[README](https://github.com/Burger-tech/rssh#readme) explains the setup.
