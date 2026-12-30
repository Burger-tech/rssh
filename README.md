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

## Setup

Linux; the code should also suit other Unixes, but that is untested. Building
needs Rust and a C compiler.

```sh
cargo install --path .
```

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

To keep it running, install [dist/rsshd.service](dist/rsshd.service). Open UDP
port 7722 in the firewall.

## Use

```sh
rssh host                         # a shell
rssh host 'make 2>&1' | less      # a command; exit status and pipes work
rssh -L 5432:localhost:5432 host  # port forwarding, also -R and -N
rssh --list host                  # sessions you left behind
rssh --attach 3f host             # return to one, from any machine with the key
rsync -a -e rssh dir/ host:dir/   # file transfer
GIT_SSH=rssh GIT_SSH_VARIANT=simple git clone host:repo
```

At the start of a line, `~d` detaches, `~.` ends the session and `~?` helps.
Closing the terminal window ends the session, as with ssh. If the connection
just disappears, the server keeps a shell for 24 hours and a command for 15
minutes.

When a terminal is more than a second behind, skipped output does not reach
your scrollback. Use `--lossless` if you need all of it. Commands without a
terminal never skip anything.

`authorized_keys` lines may start with `command="..."` or `no-forwarding`. A
line with any other option is rejected, not half-applied.

## Compared with OpenSSH

Measured by [bench/compare.py](bench/compare.py) against OpenSSH 10.6 on an
emulated link, counting IP bytes in both directions:

| | ssh | rssh |
|---|---|---|
| Run `true`, 100 ms round trip | 1.20 s, 10.0 KB | 0.27 s, 6.8 KB |
| Each key typed | 228 B (1400 B with its timing cover) | 184 B |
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
- It hides the rhythm of your typing from someone watching the network, which
  is what the 1400 B per key buys. rssh does not.
- It works over TCP. Some networks block UDP, and there rssh cannot connect.
- One sshd serves every user. Each rsshd serves only the account it runs as.
- It has agent and X11 forwarding, jump hosts, hardware keys, certificates,
  SFTP and `~/.ssh/config`. rssh has none of these.

## Development

```sh
cargo test                      # includes tests over a simulated bad network
cargo build --release && bench/compare.py
```

The protocol is described in [docs/PROTOCOL.md](docs/PROTOCOL.md).
