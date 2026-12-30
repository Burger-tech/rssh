<img src="assets/icon.svg" width="64" height="64" alt="">

# rssh

A remote shell that survives bad networks. It does the everyday jobs of ssh
(shells, commands, pipes, port forwarding, carrying rsync and git) with a new
protocol built on QUIC.

- **Sessions outlive connections.** Close the laptop, change networks, lose
  signal for an hour: the shell is still there, and an interrupted transfer
  continues at the exact byte where it stopped.
- **Less traffic where it counts.** Everything is compressed when that helps.
  When a terminal falls behind, rssh sends what the screen looks like now, not
  the backlog, so Ctrl-C works at once.
- **Fewer ways to be insecure.** One set of modern algorithms with post-quantum
  key exchange, keys only (no passwords), and a server that needs no root.

> **Status:** new and unaudited. The cryptography comes from established
> libraries (rustls, aws-lc), but the code around it has had no independent
> review. Keep sshd running as your way back in, and do not make this the only
> lock on something important yet.

## Install

Packages are on the [releases page](https://github.com/Burger-tech/rssh/releases/latest).
They are called `rssh-quic`, because several systems already have a different
`rssh`. The programs are `rssh` and `rsshd`.

| System | Install the downloaded file with |
|---|---|
| Arch | `sudo pacman -U rssh-quic-*.pkg.tar.zst`, or `makepkg -si` with the `PKGBUILD` |
| Debian 12+, Ubuntu 24.04+ | `sudo apt install ./rssh-quic_*.deb` |
| Windows | open the `.msi` (the client only; there is no server for Windows) |
| FreeBSD 14, 15 | `pkg add rssh-quic-*-freebsd*.pkg` |
| OpenBSD 8.0 | `pkg_add -D unsigned rssh-quic-VERSION.tgz` (the file without a system in its name) |
| NetBSD 11 | `pkg_add rssh-quic-*-netbsd*.tgz` |
| Other Linux | unpack `rssh-*-linux-*.tar.gz` |
| From source | `cargo install --path .` (needs Rust and a C compiler) |

The packages are not signed, so Windows warns about an unknown publisher. To
check that a file was built from this repository, run
`gh attestation verify FILE --repo Burger-tech/rssh`.

## Setup

On your machine, print your public key:

```sh
rssh --pubkey
```

On the server, as the user you want to log in as:

```sh
rsshd authorize 'ssh-ed25519 AAAA...'   # the key from above
rsshd fingerprint                       # compare this on first connect
rsshd                                   # listens on UDP port 7722
```

Open UDP port 7722 in the firewall. To keep the server running on Linux:

```sh
systemctl --user enable --now rsshd
loginctl enable-linger            # also while you are logged out
```

`man rsshd` has the equivalent for the BSDs.

## Use

```sh
rssh host                         # a shell
rssh host 'make 2>&1' | less      # a command; exit status and pipes work
rssh --copy notes.txt dir host:   # copy files and directories, both ways
rssh -L 5432:localhost:5432 host  # port forwarding, also -R and -N
rssh -D 1080 host                 # a SOCKS proxy
rssh --list host                  # sessions you left behind
rssh --attach 3f host             # return to one, from any machine with the key
rsync -a -e rssh dir/ host:dir/   # rsync and git work too
GIT_SSH=rssh GIT_SSH_VARIANT=simple git clone host:repo
```

At the start of a line, `~d` detaches, `~.` ends the session and `~?` helps.
Closing the terminal window ends the session, as with ssh. If the connection
just disappears, the server keeps a shell for 24 hours and a command for 15
minutes.

When a terminal is more than a second behind, skipped output does not reach
your scrollback. Use `--lossless` if you need all of it. Commands without a
terminal never skip anything.

`--hide-typing` hides when you press keys from anyone watching the network. It
raises the traffic to about 1700 B per key, so it is off by default.

Settings for each host go in `~/.config/rssh/config` (`%APPDATA%\rssh\config`
on Windows), in the style of ssh. `man rssh` lists them.

```
Host build
    HostName build.example.org
    LocalForward 8080 localhost:80
```

`authorized_keys` lines may start with `command="..."` or `no-forwarding`. A
line with any other option is rejected, not half-applied.

## Compared with OpenSSH

Measured by [bench/compare.py](bench/compare.py) against OpenSSH 10.6 on an
emulated link, counting IP bytes in both directions:

| | ssh | rssh |
|---|---|---|
| Run `true`, 100 ms round trip | 1.20 s, 10.0 KB | 0.27 s, 6.8 KB |
| Each key typed | 228 B | 184 B |
| The same, hiding when keys are pressed | 1400 B (its default) | 1700 B |
| Fetch a 20 MB log at 20 Mbit/s | 9.1 s, 21.1 MB | 2.1 s, 4.2 MB |
| Runaway output, 10 s at 2 Mbit/s | 2.5 MB, Ctrl-C takes 4.3 s | 94 KB, Ctrl-C takes 0.06 s |
| Fetch 10 MB of random data, no loss | 1.7 s | 1.4 s |
| The same with 2% packet loss | 48 s | 1.5 s |
| Client changes IP address | session lost | continues in 0.2 s |

Read these with care:

- `ssh -C` also compresses. It got the log to 13.1 MB here, but zlib can manage
  4.2 MB on that file, so another OpenSSH build may well match rssh.
- For data that does not compress, the two use the same bandwidth to within
  about a percent.
- The gain under loss comes from BBR congestion control, which you can also
  enable for TCP. On links with very small buffers, BBR itself causes extra
  packet loss.

## Where ssh is still better

- It has had 25 years of scrutiny.
- It hides the rhythm of your typing by default, at the cost
  shown above. rssh does so only with `--hide-typing`.
- It works over TCP. Some networks block UDP, and there rssh cannot connect.
- One sshd serves every user. Each rsshd serves only the account it runs as.
- It has agent and X11 forwarding, jump hosts, hardware keys, certificates and
  SFTP. rssh has none of these.
- It has a server for Windows.

## Development

```sh
cargo test                      # includes tests over a simulated bad network
cargo build --release && bench/compare.py
```

The protocol is described in [docs/PROTOCOL.md](docs/PROTOCOL.md).
