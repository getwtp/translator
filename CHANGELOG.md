# Changelog

## Unreleased

Audit findings in the data path, all of them cases where a v1 client did
something the peer can only read as a protocol violation.

### Added

- `waf_pending_output_len`: bytes of frames waiting for `waf_take_output`, so a
  host can size its buffer for whole frames. Additive; nothing declared before
  changes.

### Fixed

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
