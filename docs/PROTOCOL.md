# The rssh protocol, version 1

rssh is a session protocol on top of QUIC (RFC 9000). QUIC supplies encryption,
loss recovery, independent streams and connection migration. This protocol adds
sessions that outlive a connection.

## Transport

| | |
|---|---|
| Port | UDP 7722 |
| ALPN | `rssh/1` |
| TLS | 1.3 only |
| Key exchange | X25519MLKEM768 only |
| Cipher | ChaCha20-Poly1305 |
| Authentication | Ed25519 raw public keys (RFC 7250), both sides |

There is no fallback for any of these. rustls insists that QUIC endpoints also
offer AES-128-GCM, which QUIC uses with a public key for its first packets; the
server never selects it for a session. Session tickets, 0-RTT and server name
indication are off.

The client checks the server's key before it sends its own, so an impostor does
not learn who is connecting. The server checks the client's key against
`authorized_keys` during the handshake, and again for every request.

## Encoding

`var` is an unsigned LEB128 integer of at most 64 bits. `bytes` is a `var`
length and that many bytes. `str` is `bytes` holding UTF-8. A message with
bytes left over is invalid.

## Requests

Each request is a new bidirectional stream. It starts with `bytes` holding a
type byte and these fields:

| Type | Request | Fields |
|---|---|---|
| 1 | Open | id (16 bytes), flags, user `str`, command `str`, [term `str`, cols `var`, rows `var`], env count `var`, (name `str`, value `str`)... |
| 2 | Resume | id, flags, received `var`, cols `var`, rows `var` |
| 3 | List | |
| 4 | Kill | id |
| 5 | Connect | host `str`, port `var` |
| 6 | Listen | host `str`, port `var`, tag `var` |
| 7 | Forwarded (server to client) | tag `var` |

Open flags: 1 = terminal (the bracketed fields are present), 2 = lossless,
4 = compress. Resume flags: 1 = `received` is valid, 2 = redraw, 4 = compress.

The reply is `bytes` holding 0 and a result, or 1 and an error message. After
Connect and Forwarded, the stream carries raw TCP data. A Listen lasts as long
as its stream.

## Sessions

The **client** chooses the random session id. If the reply to an Open is lost,
the client sends the same Open again, and the server attaches it to the session
that already exists. A retry therefore cannot run a command twice, unless the
server itself restarted in between.

Both directions of a session are byte streams with 64-bit offsets. Output
offsets count stdout and stderr together, in the order the server read them.
The reply to Open and Resume is two input offsets (`var` each): how much the
server has received, and how much of that the command has taken. The client
continues its input from the first, and the server continues output from
`received`. Each side keeps what it sent until the other confirms it.

The server confirms input when the command has taken it. The client may send at
most 4 MiB beyond that point. The server always reads what arrives and treats
more than 4 MiB as an error. This matters because output confirmations travel
behind the input: if a server stopped reading when a command stops taking
input, it would not hear that its output had arrived, and both could wait for
each other for ever.

After the reply, both sides send frames: a type byte, then `bytes`.

| Client to server | | Server to client | |
|---|---|---|---|
| 0 | input | 0 / 1 | stdout, plain / compressed |
| 1 | input, compressed | 2 / 3 | stderr, plain / compressed |
| 2 | end of input | 4 | snapshot: new output offset `var`, compressed data |
| 3 | resize: cols `var`, rows `var` | 5 | input confirmed: offset `var` |
| 4 | output confirmed: offset `var` | 6 | exit: code `var`, signal `var` |
| 5 | cover: padding | 7 | replaced: attached elsewhere, or ended |
| | | 8 | cover: padding |

A session has one attachment at a time, and a new one displaces the old. The
client closes the connection with code 0 when it is finished, 1 to hang up and
2 to detach. If the connection fails in any other way, the session waits.

### Compression

Compressed frames in each direction form one zstd stream with a 256 KiB window,
flushed after every frame. It starts afresh with each attachment. A sender may
leave any frame plain; plain data does not enter the zstd history. A data frame
holds at most 64 KiB once decompressed, a snapshot 4 MiB.

### Snapshots

The server models each terminal's screen. A snapshot is a series of escape
codes that brings any terminal to the current state, including modes, margins,
character sets and an unfinished escape sequence, so that plain output can
follow it. The server sends one in place of output when

- more than 64 KiB has been waiting for over a second, then at most ten times a
  second until output slows down;
- a client returns and the output it missed is no longer held (8 MiB is kept);
- a new client attaches, or a client asks for a redraw.

Lossless sessions and commands without a terminal never skip output. There the
server stops reading from the command when 8 MiB is unconfirmed.

Unconfirmed terminal output is limited to a window between 16 KiB and 4 MiB,
which halves when confirmations slow down. That keeps queues short, and with
them the delay before Ctrl-C shows an effect.

### Hiding when keys are pressed

Unless asked to, neither side sends cover frames. With `--hide-typing`, the
client sends a message every 20 ms from the first key press until one to two
seconds after the last (chosen at random), and the server answers each. Every message is
padded to 48 bytes with a cover frame, whether or not it carries a key or its
echo. An observer sees when a burst of typing starts and ends, but not the keys
within it. Output that does not fit, such as a file listing, is sent as usual
and does show.

### Detecting a dead connection

The client reconnects once something has gone unanswered for five seconds. It
sends a keep-alive every 25 seconds when idle, to hold NAT mappings open. A
change of address alone needs no reconnect: QUIC migrates the connection.

## Security

**An attacker on the network** cannot read or alter traffic, impersonate either
side to a peer that knows its key, or replay anything. Recorded traffic stays
secret if long-term keys leak later, and is meant to withstand a future quantum
computer. (Signatures are not post-quantum, so such a computer could
impersonate a host, but not decrypt recordings.)

**A stranger** without an authorized key gets no further than the TLS handshake,
handled by rustls and quinn. When handshakes pile up, clients must first prove
their address.

**An authorized user** can do whatever the account can, unless their key is
restricted. They see and control only sessions started with the same key.

**A malicious server** sees what you type and controls what your terminal
displays, as with ssh. It cannot choose where a `-R` forward leads: it can only
refer to the ones on your command line.

Known limits:

- Packet timing and sizes are visible. They reveal typing rhythm unless
  `--hide-typing` is used.
- Compression can leak secrets to someone who both controls part of a stream
  and watches its size. Use `--no-compress` for such data.
- First contact relies on you comparing the fingerprint, or on `--fingerprint`.
- A flood of real, unspoofed handshakes can keep new clients out. Existing
  sessions are not affected.
- Snapshots do not restore the kitty keyboard protocol, images, or text that
  only exists in the normal screen behind a full-screen program.
