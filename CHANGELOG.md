# Changelog

## 1.3.1 — 2026-12-16

A patch release: no export is added, no public signature changes, and nothing on
the wire moved — no frame, field or vector changed. Three fixes in the core, all
of them cases where a peer could drive the connection into a state the host
would read as its own failure.

### Fixed

- A `WINDOW` increment that would take the **session** window past 2^31-1 is
  answered with `ERROR`/`FLOW_CONTROL_ERROR` and the carrier is closed, instead
  of growing the ledger without limit. Draft 01 §7 gives every window that
  ceiling but only names a stream `RESET` as the remedy, and stream 0 is not a
  stream; draft 02 §9.3 rules the fault connection scoped. Landing exactly on
  the limit stays legal. (#21)
- `DATA` or `FIN` for a stream that has already ended — reset by either side,
  cleanly closed, or implicitly reset by `GOAWAY` — is a stream fault rather
  than an error out of `on_bytes`: the bytes are discarded, the credit they took
  on arrival returns to the session window so the peer's window refills, and
  nothing answers them, in particular not a second `RESET` (draft 02 §10.2,
  draft 01 §4.4 and §6). A peer that kept writing into a reset stream used to
  drive the host's `on_bytes` return negative, which a host reads as a
  connection failure, and its credit was never handed back. (#22)
- `on_bytes` consumes the frames it has already handled before returning an
  error: the buffer used to be drained after the loop, so a frame `handle`
  refused left the ones before it still buffered, and a host that retried
  applied them a second time — 40 bytes and a refused byte in one carrier
  message on a 64-byte window became an 80-byte overrun the peer never
  committed. The refused frame is dropped too, since re-refusing the same bytes
  forever is not progress; frames after it run exactly once on the next call.
  (#26)

## 1.3.0 — 2026-12-15

A minor release because the ABI gained two symbols, not because anything on the
wire moved. Audit findings in the data path, all of them cases where a v1 client
did something the peer can only read as a protocol violation, plus the two calls
a host needs to see a whole frame and to be told why a stream ended.

### Added

- `waf_pending_output_len(handle)`: bytes of frames waiting for
  `waf_take_output`, so a host can size its buffer for whole frames instead of
  guessing a growth factor. Additive; nothing declared before changes.
- `waf_peer_error(handle, stream, dst, cap)`: the reason the peer gave, as one
  record `code:u16 | retry_after:u32 | reason_len:u16 | reason`. `stream = 0`
  asks for the connection's error — the `ERROR` or `GOAWAY` — and any other id
  asks about that stream, keyed by the id the closed queue already reports.
  `retry_after` is the seconds §11 puts in `ERROR`'s reason as
  `retry-after=<n>`, or `0xffffffff` when the peer gave none; `cap = 0` answers
  the record's length so a host sizes first, and `-2` means the peer recorded
  nothing there. The core used to read the code and drop every byte after it, so
  no host could back off when a peer asked it to and a failed stream was a number
  with no explanation.

### Fixed

- `resolve()` is gated on the handshake the way `open()` already was: before the
  peer's `HELLO`, or on a connection the peer ended, it fails at the call
  instead of putting a `RESOLVE` ahead of the handshake (§4.1) and leaving the
  host to read an unexplained disconnect. A refused call spends no request id.
- An inbound `DATAGRAM` is answered with `RESET`/`BLOCKED_BY_POLICY` and the
  connection survives (§2.2, §16). It used to be recorded locally only: nothing
  on the wire, and the stream stayed open for later `DATA`.
- `waf_take_output` copies whole frames and stops at a frame boundary. One
  64 KiB write is a 65542-byte queue, so the old copy against a 65536-byte
  buffer left a half frame — a frame spanning two carrier messages, which §2
  forbids.
- A `WINDOW` increment that would take a stream's window past 2^31-1 resets that
  stream with `FLOW_CONTROL_ERROR` (§7) instead of growing the window.
- `fin()` on a stream the peer reset — explicitly or implicitly by `GOAWAY` —
  returns that reset's code and sends nothing. 1.2.0 already retired reset
  streams, which fixed this as a side effect; the audit's reproduction,
  `05 00 01 00` on a reset id, is now a regression test.
- A zero-length read no longer consumes the peer's end of stream. Reading into
  a zero-byte buffer marked it read, so a host that sized its buffer wrong lost
  the close and was never told to come back; the call now answers `0` and leaves
  the stream alone.
- The vendored vectors are pinned by digest. `the_vendored_vectors_are_the_contract`
  compared against `../spec/vectors.json`, which never exists now that this is its
  own repository, so it returned early on every run and a stale `tests/vectors.json`
  passed green while README and AGENTS both promised it could not. `VENDORED_SHA256`
  records the digest the file had in the contract repository at the copy, line
  endings normalised so a Windows checkout and a Linux one agree, and the `HELLO`
  and `CONNECT` vector sections — the fields the encoder writes by hand — are now
  encoded through the public API and compared field by field.
- Every `waf_*` export has a test. The whole surface crossed the boundary with
  none: nine tests now drive it the way a host does — handshake, open, write,
  poll, read, fin, reset, the close and peer-error records — and cover what a
  host reaches by accident: an unknown handle, null and zero-length buffers, a
  hostname that is not UTF-8, and a buffer too small for a whole record. The two
  worked examples compile on every `cargo test` instead of being marked `ignore`,
  so a signature change is a red build.
- The release job refuses a tag that disagrees with `Cargo.toml`. It took the tag
  name as the version and published whatever the commit built, so a tag pushed on
  a commit that forgot the bump shipped an artifact from the old version, and
  consumers pin the tag rather than the content. It also stops swallowing every
  failure with `|| true`, which turned an auth or API error into an empty release.

## 1.2.0 — 2026-12-15

A minor release because the ABI gained six symbols, not because anything on the
wire moved. Both of the defects behind it are flow-accounting defects: a stream
that ended kept spending a slot, and credit for data nobody would read was gone
for the life of the connection.

### Added

- The ABI can deliver everything the core reports. `waf_poll` used to keep only
  readiness and drop the rest, so `waf_resolve` had no way to hand a result back
  and closed streams accumulated inside the instance. Six exports, additive and
  with no declaration changed or removed:
  - `waf_readable_pending` — ready stream ids, `u32` each
  - `waf_closed_pending` / `waf_take_closed` — `stream:u32 | code:u16` records
  - `waf_resolved_pending` / `waf_resolved_len` / `waf_take_resolved` —
    `id:u32 | status:u8 | count:u8`, then `count` times
    `family:u8 | len:u8 | addr[len]`

  Each take writes whole records only and returns the count written, so a
  buffer that is too small costs nothing; the pending calls size it first.

### Fixed

- A stream releases its slot when it closes: both `FIN`s exchanged and its
  receive buffer drained, or a `RESET` from either side. `STREAM_LIMIT` counts
  concurrent streams again instead of every stream the connection ever opened.
- Credit for bytes that are discarded rather than read — a `RESET`, a local
  reset, or a `GOAWAY` that implicitly resets a stream — is returned to the
  session window at discard time, so one reset stream no longer starves the
  connection of credit.
- Readiness is a set of streams, not a list that grows per frame. It gained an
  entry for every inbound `DATA` frame and every `FIN`, and only `waf_poll`
  drained it, so a host using `waf_read` plus `waf_take_output` left one `u32`
  behind per frame — 8 million of them for 8 MiB of one-byte frames. A read now
  puts the stream back only while bytes or an unread end of stream remain, and a
  stream whose peer end has been read is no longer reported ready, so polling
  terminates at end of stream.
- The queues a host drains but does not feed — closed, resolved, and the
  answered-ends map — are capped at the configured stream limit, newest kept, so
  a host that stops taking events cannot grow them with traffic.
- `CONNECT` option values are checked against their one-byte length instead of
  being truncated into it. A 256-byte `ip` or a 255-byte `tag` wrapped its
  length to `0`, which put the value's bytes on the wire where a relay reads
  further options. Such a `CONNECT` is now refused with `PROTOCOL_VIOLATION`
  naming the field, along with the ranges §4.2 and §12 already name, and it no
  longer spends a stream id.

The wire did not change: no frame, field or vector moved.

## 1.1.0 — 2026-12-15

The crate's first release as its own repository, extracted from
[wayfarer](https://github.com/getwtp/wayfarer) with its history. The wire did not
change in this release: it is WTP v1, exactly the frames the vectors describe.

- Frames, coalescing, `HELLO`/ready handshake, streams with `FIN`/`RESET`/`GOAWAY`,
  window accounting enforced in both directions, and a decoder that survives the
  fuzz corpus.
- The `waf_*` C ABI, and `wtp.wasm` as the release artifact.
- The golden vectors are vendored as `tests/vectors.json` and read with
  `include_str!`; the contract repository checks the vendored copy against
  `spec/vectors.json` on every push.
