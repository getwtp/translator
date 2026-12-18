# Changelog

## 1.11.4 — 2026-12-18

A resume that names a UDP association no longer traps the client.

**The resume path rewound every answered stream over a replay buffer only a byte
stream has (translator#62).** `Kind::Udp` never fills `Stream::replay` — §5.2
makes a datagram best effort, so nothing sent on an association is
retransmittable — but `on_resumed` called `rewind_for_resume` for every stream
the answer named, and that function indexed `replay.drain(at..)` on the byte
stream's invariant that the buffer covers exactly what was sent. The first
offset at or above the (empty) buffer's floor was a slice past its end: a panic
in the crate, and in a module built `panic = "abort"` a bare `unreachable` with
no code, no message and no stack. The handle was dead afterwards, so a host
could not even report the session as closed.

**Every release since the client's `RESUME` path shipped carries it.** The path
arrived in `v1.10.0`, and the defect is present in **`v1.11.2`** and
**`v1.11.3`**; driving each published `wtp.wasm` through the eleven bytes below
traps all six released artifacts from `v1.10.0` to `v1.11.3` (verified by
download and instantiate, not by a local build). In `v1.11.2` the frame traps
`waf_on_carrier_bytes`, and a second call on the same handle traps too.

**What the fix decides, for both kinds.** A stream that retains nothing to
resend cannot be rewound, so there are two cases and neither is silent:

- **It owes nothing** (`recv_offset` at or above what this side sent): the
  association is resumed onto the new carrier without a rewind. There is no
  buffer to walk and no byte to replay; datagrams already in flight are lost, as
  §5.2 allows, and nothing is denied.
- **It owes bytes it cannot produce** (`recv_offset` below what was sent): the
  stream is refused with `RESET`/`INTERNAL` on the carrier that asked, the
  association retires, and the session and that carrier survive. That is §7.4's
  own remedy — "if the replay buffer no longer holds the bytes, the stream ends"
  — and it is the same code a byte stream gets for a gap below its floor.

The rewind is now total for every kind: the offset a peer chooses is
bounds-checked against the buffer before anything is drained, so a future
invariant break is a refusal rather than a trap. No `expect`/`unwrap` remains on
the path. No wire change, no ABI change, no vector moved.

**The proof is the shipped module, not only the crate API.** Two new tests in
`tests/discriminator.rs` —
`a_resume_that_cannot_rewind_an_association_is_refused_rather_than_trapping`
and `an_association_that_owes_nothing_resumes_without_a_rewind` — pass on the
fix, and the first fails without it with exactly the release's message:
`range start index 50 out of range for slice of length 0`. Because the defect
was in the released artifact, a crate test is necessary and not sufficient: the
new `tools/wasm-resume-association.mjs` drives a built `wtp.wasm` through its
own `waf_*` exports (`waf_client_new_flags`, `waf_open_udp`, `waf_write`,
`waf_attach`, `waf_on_carrier_bytes`) and asserts the same three things from
outside Rust. It runs in CI against the module the release job publishes, and it
has a control mode: `--expect-trap` against `v1.11.3`'s own asset reports

```
ok …/wtp-v1.11.3.wasm: traps, as the defect says — TRAP in waf_on_carrier_bytes: unreachable;
follow-up also trapped: TRAP in waf_closed_pending: unreachable
```

while the same mode against the fixed build fails with "expected the RESUMED to
trap, and it did not" — so the gate can report a failure as well as a pass.
Against the fixed module:

```
ok …/wtp.wasm: an association resume with 100 bytes written and recv_offset 50 did not trap;
RESET INTERNAL to the peer, the association retired, the session alive;
an association that owes nothing resumed without a rewind
```

`cargo test` (core, fuzz and the vendored vectors), `cargo clippy --all-targets
-- -D warnings` and `cargo fmt --check` are clean, and the wasm builds on the
pinned rustc 1.100.1.

**Not in this release:** the offset a host can still put on an association with
`waf_write` (a `DATA` on an association is §6.5's violation for the relay to
refuse, and it stays reachable here) and the relay's half of the same seam
(posthouse#36).

## 1.11.3 — 2026-12-18

A misbound datagram is refused instead of delivered.

**`on_datagram` had no carrier-binding check (translator#65).** §8.3 binds every
stream-scoped frame to the carrier its stream is pinned to, and `on_data` refuses
one that arrives elsewhere. The datagram path checked the capability, the stream
kind and the stream table, then queued the payload — there was no ownership
branch — so a datagrams-capable carrier that was not the association's owner
delivered the datagram where §8.3 requires a refusal. The capability check above
it answers a different question (whether a carrier may carry datagrams at all)
and never answered this one.

**The defect was in the release, not only in `main`.** #65 is in `v1.11.2`
(annotated tag `9ada18c` → commit `f212106`) and in `main` after it, and in every
release that has shipped the datagram path, from 1.7.0. 1.11.2's section below
already records it as a known issue at that tag. It was not caught before
shipping, and nothing in these notes should be read as saying it was.

**Whether your build is affected, in one sentence:** the defect is present in
`v1.11.2` (`f212106`) and in main after it (`90c1b1e`), and the note's proof is
the reproducer going from **delivered** to `RESET`.

Measured by the WAYF-194 replay over 5,347 units: off-pin reachability 18.8 %,
misbound **delivery** 2.7 % — 143 units, every one a `DATAGRAM`, all of one
class. Across 9,318 replayed units no off-pin `DATA`, `FIN`, `WINDOW` or `RESET`
put a byte at the host. `DATAGRAM` was the one frame type whose binding rule was
missing, and so the only one a misbound send reached the application through.

A misbound datagram is now refused with `refuse_misbound(..., PROTOCOL_VIOLATION)`:
the same code and shape the `DATA` path uses, and **on the carrier the datagram
arrived on** — not the owning carrier, whose peer has nothing to explain — so a
peer can tell "not delivered" from "you sent it on the wrong carrier". The
session and the arriving carrier survive, as they do for a misbound `DATA`; the
association retires with that `RESET`, which is §4.4 either way.

No wire change, no ABI change, no vector moved. `cargo test` (core, fuzz and the
vendored vectors): 194 passed, 0 failed. `cargo clippy --all-targets -- -D
warnings` and `cargo fmt --check` clean, and the wasm builds on the pinned
rustc 1.100.1.

The proof is `a_datagram_on_a_capable_carrier_that_does_not_own_the_association_is_refused`
in `tests/datagrams.rs`, driven through the wire: delivered on the owning
carrier; on the capable non-owner one `RESET PROTOCOL_VIOLATION` on that
carrier's own output, nothing on the owning carrier, nothing queued for the
host, and the same carrier still exchanging datagrams on a fresh association
afterwards; `DATA` on the same two carriers behaves identically. Without the
branch it fails at the answer on the arriving carrier.

**Settled, not an open question: the association retires.** WAYF-194 has
recorded its own `Ok(None)` assertion as wrong against §8.3 — a stream-scoped
frame on a carrier its stream is not pinned to is `RESET PROTOCOL_VIOLATION`,
the session survives, and the rule applies uniformly across frame types; §4.4
makes that `RESET` the last frame the id carries. Retiring the association is
what keeps a peer's carrier mistake visible to the host instead of silent. It is
verified at `712f4ff` by three checks: the reader sees `PROTOCOL_VIOLATION`, the
`RESET` is on the arriving carrier with nothing on the owning one, and the
session opens a second association afterwards.

**Known issue, not fixed in this tag: translator#62 is in the 1.11.2 wasm and is
still in 1.11.3.** A `RESUMED` naming an association traps the instance with a
bare `unreachable` — `Kind::Udp` never fills `replay`, and `on_resumed` rewinds
every answered stream — and a follow-up call on the same handle traps too, so
the host loses the transport and cannot say why. It was driven through the
released artifact's own `waf_*` exports, not read from source. It has its own
fix and v1.11.4, stacked on `main`; this release does not carry it.

## 1.11.2 — 2026-12-17

Credit a client has already earned survives the carrier that would have carried
it. Before this, a client that was behind at a full window resumed onto a zero
window and never moved it again, which a user saw as a hang.

**A grant is credit the stream owes, not a frame emitted at read time
(translator#66).** `RESUMED` gives a stream a window that is its **total**, with
the bytes the relay still retains charged against it (§7.4, and the relay's half
in getwtp/posthouse#38: `init_stream_window − retained`). Only a `WINDOW`
releases a retained byte. The client emitted its grant onto whatever carrier
existed at the moment of the read and had no way to re-issue one, so four cases
spent the credit and lost it:

- bytes read whose grant had not crossed the half-window threshold — `rebind`
  zeroed `recv_consumed`, dropping the credit outright;
- bytes read after the transport died and before `RESUMED` — the `WINDOW` was
  queued onto a closed carrier and discarded, while `recv_window` moved anyway;
- a grant still queued in a dying carrier's output — the frame went with the
  carrier and nothing re-issued it;
- bytes buffered *unread* at the seam — read under the old "the fresh window
  covers them" reading, so they earned no grant and could never be released.

The credit is the stream's now. `close_carrier` gives back the grants a dead
transport took with it, a read on a carrier that takes no frames keeps the credit
in the stream, `rebind` carries `recv_consumed` across, and `RESUMED` issues it on
the carrier that resumes the stream. Bytes buffered unread at the seam earn their
grant when they are read — the relay retains them until a `WINDOW` releases them,
so a grant withheld for them is headroom the peer never gets back.

The failure was invisible from inside the client, whose own ledger reads a full
window; on the wire it was a stream running at `window − credit lost` and, for a
client behind at a full window, at zero. `tests/resume_credit.rs` measures the
relay's usable headroom instead, and `bytes_buffered_before_the_seam_do_not_earn_a_second_grant`
is replaced by its successor, which asserts both the new reading and the property
the old one protected — one window, never a second on top.

No wire change and no ABI change: a grant past 2^31−1 stays the stream's
`FLOW_CONTROL_ERROR`, and no vector moved.

**This pairs with getwtp/posthouse 0.1.5, and the two releases are one contract
change — neither is correct alone.** A client on 1.11.2 against a relay up to
0.1.4 overruns the client's window by the bytes still unread at the seam and is
refused `FLOW_CONTROL_ERROR`; a relay on 0.1.5 against a client up to 1.11.1
deadlocks a client that is behind at the seam.

Known issue, not fixed in this release: `on_datagram` has no carrier-binding
check, so a misbound datagram is delivered where draft 02 §8.3 requires a
refusal (translator#65, open and reproducible at this tag).

## 1.11.1 — 2026-12-17

Two defects on the resume path, both of them accounting: a window read as extra
credit, and an end assumed written.

**A resume no longer hands a stream a second window (translator#63).** §7.4's "a
stream resumed onto a carrier starts with that carrier's `init_stream_window`" is
the stream's **total** send window, not an allowance added to what either side
already holds — the rule the draft owner ratified for `WAYF-163`. Both directions
net out what is held now:

- outbound, `Stream::rebind` (`src/session/stream.rs`) charges the bytes the
  stream still owes against the window it is given, and answers `false` — the
  stream's `RESET`/`INTERNAL` — when they do not fit;
- inbound, the same call spends the bytes held unread against the window this
  side advertises, so a relay that reads the fresh window as a second one is
  refused with `FLOW_CONTROL_ERROR` rather than buffered.

What released a byte changed with it. `trim_replay` used to infer "consumed" from
the size of the window (`sent + remaining - initial`), which made every fresh
window look like an acknowledgement of bytes the peer had never received; the
ledger is now the explicit `consumed` offset, advanced only by a `WINDOW` grant or
by the offset a `RESUMED` reports (§7.6). Measured with a 1,024-byte window: 20
resumes retained 20,480 bytes and 200 retained 204,800 before this change — one
stale window per resume — and both now retain 1,024.

**A `FIN` that never went out is written after `RESUMED` (translator#60).** The
client kept one bit for "the `FIN` was sent", set when the frame was *queued*; a
carrier that died before the host drained it took the frame with it, and every
later `RESUME` reported an end the relay never saw, so the origin never observed
EOF. The state now records the two facts apart:

- `origin_ended` — the application half-closed the stream, which survives a dead
  carrier;
- `fin_written` — the host was actually handed the frame (`Carrier::fins_written`,
  tracked by the frame's offset in the carrier's output), which is the most WTP
  can know, since nothing acknowledges a `FIN`.

`RESUME` reports `fin_written`, never `origin_ended`. `RESUMED` is the authority
on what arrived: its bit0 says the relay received this side's `FIN`, and a flag
without it clears `fin_written` so `flush` re-derives the end behind the bytes the
stream still owes. Its bit1 — the relay's own `FIN` — is what sets `fin_recv`;
bit0 was being read there, so a relay that had merely received this side's end
made the client answer EOF to reads it still owed. A stream now retires only once
its `FIN` has been handed over, which is what keeps the end available to a resume
at all. `Client::fin_owed` answers the state for a host that logs it.

No wire change: the fields are the same and only their accounting moved, so no
vector moved either.

## 1.11.0 — 2026-12-17

A session can now be picked up where another host left it. Resumption inside one
host was already the core's: it holds the streams, loses a carrier and moves
them. Across hosts nothing carries that memory, so a second tab, a second
browser or a second machine that is handed a token had an empty stream table —
its `RESUME` named nothing, and §7.4 makes an id absent from `RESUME` an id the
relay ends. Every stream the departed host had died at the handoff, and no
export could say otherwise.

Four additive exports and no changed one:

- **`waf_session_token(handle, dst, cap)`** — copies the token this client would
  present on its next carrier (§8.4) without spending it. An empty buffer
  answers the token's length. The value a host shows to whoever picks the session
  up.
- **`waf_stream_offsets(handle, stream, dst)`** — the two offsets of one live
  stream as this side counted them, `sent` then `received`, each a little-endian
  `u32`. `-2` for an id this session does not hold.
- **`WAF_FLAG_PRIMARY_RESUME` (`0x8`) on `waf_client_new_flags`** — the first
  carrier is the recovery one, so its `RESUME` is the first frame after the
  relay's `HELLO` on the connection the client was created with. A host picking a
  session up has one transport, not two, and §7.1 asks nothing more of a recovery
  carrier than that ordering. The bit implies `WAF_FLAG_RESUME`.
- **`waf_client_new_session(max_streams, init_stream_window, init_session_window,
  max_frame, session_ptr, session_len, token_ptr, token_len, flags)`** — creates a
  client whose first carrier presents a **session** token someone else was issued,
  so the relay joins it to that session. It exists because a `HELLO` carries two
  different tokens and they are not interchangeable: `session` is the chain token
  a relay joins a session by (§8.4) and `token` is the credential it authenticates
  (§8.1). `waf_client_new_flags` can only carry the second, so a host handed a
  session had no way to say so and its `HELLO` started a fresh session instead.
  The chain token is seeded into the session once (`Config::session_token`,
  `Session::seed_token`, never a fork) and is bounded at **16 bytes**, which is
  what §8.4 puts on the wire; an empty or longer one yields no handle.
- **`waf_resume_adopt(handle, carrier, stream, recv_offset, sent_offset, flags)`**
  — adopts a retained stream this handle has never held, on the recovery carrier,
  so the `RESUME` that carrier sends names it. Adoption seeds what is *asked
  for*; `RESUMED` remains the authority on what survived, and an id it omits ends
  the stream with `INVALID_STREAM` as it always did. A stream this session
  already holds is refused rather than replaced, a reset stream is not
  resumable, and a client that will never send `RESUME` — no `WAF_FLAG_RESUME`,
  or a session that settled on version 1 — is refused with `BLOCKED_BY_POLICY`.

Adoption on the primary happens before that carrier's `HELLO` settles the
version, so a session that has not settled yet accepts one: if the answer is
version 1, no `RESUME` was ever legal and the adopted id ends with
`INVALID_STREAM` by name.

Two defects the handoff found, both of a kind that hides:

- **An offer that could not be built became a quiet one.** `handshake::offer`
  ended with `hello::encode(...).unwrap_or_default()`, so any refusal — a session
  token past its bound, for one — sent a `HELLO` with no payload, which reads on
  the wire as a session that said nothing. It now returns the error, the client
  records it as the session's end, and no frame goes out: `is_ready` stays false
  and `connection_error_detail` names the bound.
- **A carrier that presents a token is version 2, and its offer has to say so.**
  The caps encoding is keyed on what the frame settles (§3.4), and a session token
  settles version 2 by itself — a relay reads the encoding from the token's
  presence. The offer was written in the v1 encoding until the session settled,
  which a relay that had been handed a token could not parse; a first carrier that
  presents one now writes the v2 encoding, and one that does not still writes v1.

An adopted stream has no replay buffer here, so its `replay_base` starts at the
offset the host says it sent: a relay that asks for bytes below that gets
`RESET` with `INTERNAL` instead of a resume with a hole, and one that claims to
have sent fewer bytes than the host already received is the
`PROTOCOL_VIOLATION` fault §7.4 makes it. A handoff therefore fails loudly in
both directions rather than finishing a file that is short or duplicated.

The ABI is documented in `getwtp/wayfarer`'s `docs/design/002-translator-api.md`
(the file this crate never carried) in the pull request that brings those
signatures, before this code.

## 1.10.1 — 2026-12-17

Three lengths the peer chooses could stop every client, in the shipped wasm. The
wire decoders added a length from the frame to an offset in `usize`; where
`usize` is 32 bits, which is what the artifact has, the sum wraps, the check
against `buf.len()` passes, and the slice behind it panics. A 32-byte `HELLO`
with a caps length of `u32::MAX` was enough, and it is the first frame a relay
sends. `parse_frame`'s length check had the same shape once `max_frame` was
large enough, and `max_frame` is configuration: neither `Config` nor the flags
cap it. The third was not a wrap: `RESUMED`'s entry count went to
`Vec::with_capacity` before the payload had shown it could hold that many, so
nine bytes asked for four gigabytes of reservation.

None of the three fails on x86_64, so `cargo test` and the fuzzer stayed green
over them. The wire parser now has one bounds check — the offset is compared to
the buffer first and the length against what is left, never added to the offset
first — and CI runs the wire tests on `i686-unknown-linux-gnu`, where `usize` is
32 bits, so a red there is a red that native jobs cannot show.

### Fixed

- **A length added to an offset cannot wrap.** `frame::fits`/`frame::take` bound
  every "take N bytes at offset o" in the crate: `HELLO`'s session, token and
  caps, `CONNECT`'s options, the caps list, `parse_frame`, the string and
  integer readers, the resolved address list and the reason string. The old
  checks were load-bearing in the order they stood; they now live in the helper,
  which is the only place that has to stay right.
- **`RESUMED` reserves only for what arrived.** The entry count is clamped to the
  payload before `Vec::with_capacity`, and the wire count in `RESOLVED` is
  clamped the same way; the other reservations are entry lists already built
  from received data, or `waf_alloc`'s host-supplied length.
- **The wire tests run on a 32-bit target.** Job `wire tests on a 32-bit target
  (i686, where usize wraps)`. The wire format does not change: valid frames
  decode exactly as before and invalid ones now return an error instead of
  trapping. Export count stays at 37.

## 1.10.0 — 2026-12-17

A session that survives its primary carrier becomes usable from the ABI. Before
this release a host could only open a stream on the primary — after the loss
resumption exists for, `waf_open` still queued its `CONNECT` on a carrier nobody
drained, and the read timed out on a session that was otherwise healthy. Now a
host attaches a carrier, names it on open, retires the primary with the call it
already made, and learns a spent carrier from a code instead of a timeout
(getwtp/translator#46, wayfarer#112/#113).

### Added

- **`waf_open_on(handle, carrier, host, host_len, port)`.** A stream on a named
  carrier: the `CONNECT` goes out there and the stream is pinned to it for life
  (§8.3). `carrier = 0` is the primary, so `waf_open_on(handle, 0, …)` is
  `waf_open` and a host with one carrier passes 0. A new symbol rather than a
  fifth parameter on `waf_open`: `c/waf.h` and every host built against it call
  the four-argument form, and C has no default arguments that would let another
  appear behind it — the same precedent `waf_open_ex` set.
- **The rest of resumption's host surface, unreleased until now.**
  `waf_attach(handle, flags)` returns the id of a carrier the core built the
  `HELLO` for (`WAF_ATTACH_RESUME` for a recovery, zero for capacity);
  `waf_carrier_awaiting_resumed` says when `RESUMED` has cleared;
  `waf_on_carrier_bytes`, `waf_carrier_pending_len` and
  `waf_take_carrier_output` are the per-carrier I/O pair. `WAF_FLAG_RESUME`
  (`0x4`) on `waf_client_new_flags` offers the two session capabilities.
- **The export count moves by one, 36 to 37**, and no enumeration export
  arrived: every id a host can name came from `waf_client_new*` or from
  `waf_attach`'s return value, so a list would be convenience, not capability.

### Changed

- **`0` is the primary in every carrier argument** — a sentinel, not an id; ids
  start at `1` and `1` is the same carrier by its explicit id. This makes
  `waf_close_carrier(handle, 0)` retire the primary, which `browser/wtp.js`
  already calls on a lost transport and which used to answer `0` and close
  nothing. A host that never calls a carrier export sends the bytes it always
  did; the one call whose meaning changes is one no host could have relied on.
- **An id the session does not hold is `-22` (`WAF_INVALID`), and nothing is
  queued.** That replaces an id, a `CONNECT` in a dead carrier's buffer and a
  read that timed out. A host treats the id as spent: attach again and retry
  with a new stream id (§8.5). A draining carrier still answers
  `BLOCKED_BY_POLICY` and a recovery carrier waiting for `RESUMED` still
  answers the relay's `PROTOCOL_VIOLATION`. `waf_open` follows the same rule
  for the primary, because it is `waf_open_on(handle, 0, …)`.

### Fixed

- **`waf_carrier_ready` answers 0 for a closed carrier**, and
  `waf_carrier_awaiting_resumed` answers 0 too. A closed carrier keeps the
  `hello_recv` its handshake set, so readiness and liveness disagreed — the same
  silence as a close that reports success and closes nothing. A host whose
  transport died asks readiness, gets 0, and knows the id is spent.
- **A resume adopts the relay's fresh receive window** (#45). A client that was
  behind at the seam refused the relay's first post-seam burst with
  `FLOW_CONTROL_ERROR`; `rebind` now takes the window this side advertised,
  keeps the bytes buffered at the seam in their own bucket so draining them
  grants nothing a second time, and `src/client/resume.rs` passes it through.

## 1.9.0 — 2026-12-16

Carrier `3` and its datagram channel become two claims instead of one. No
frame, field or capability value changes and the export count stays at 29: the
ABI gains a bit of meaning, not a function. A host that sets nothing new sends
the bytes it sent on 1.8.0, so the split is compatible in both directions
(#40, #41).

### Added

- **A second ABI bit: carrier `3` without carrier `4`.** `FLAG_DATAGRAMS`
  (`0x1`) made one bit say two things — "I carry WebTransport" and "I carry the
  unreliable datagram channel of that connection, and can lose a datagram" — so
  a host that wanted the carrier and implemented no datagram send or receive had
  to claim the channel to get the carrier. `waf_client_new_flags` now takes
  `0x2` (`FLAG_WEBTRANSPORT`) for exactly that host: the `HELLO` offers carrier
  `3` alone, with no `4`, no `datagram-reliability` entry, and
  `max_datagram = 0` (§4.1: 0 = none). `attach` offers `3` when
  `Config::webtransport` says the host can carry it, where it previously offered
  no WebTransport at all; `attach_datagram` still requires `datagrams`.
- **`Config::webtransport`**, beside `Config::datagrams`. Datagram *legality*
  still keys on `datagrams` alone, so a `0x2` host refuses `waf_open_udp`,
  refuses `waf_send_datagram` with `BLOCKED_BY_POLICY` rather than dropping the
  datagram, and refuses an inbound `DATAGRAM` per §5.3 exactly as a v1 client
  does.
- **Compatibility, in both directions.** `0x1` keeps its exact meaning (carrier
  `3` and `4`, `datagram-reliability`, `max_datagram` 1200) and `0` keeps the
  pinned `caps-v1-downgrade` bytes, so nothing a 1.8.0 host sends or reads
  changes. A `0x2` host against a 1.8.0 relay is a bit that relay reserves and
  drops: no WebTransport there, never a violation.

## 1.8.0 — 2026-12-16

A wire artifact and a client fix. No frame, field or capability value changes,
and the export count stays at 29: the contract adds the
`caps-repeat-carrier-per-value` vector, and a client that asks for datagrams now
writes its `carrier` capabilities the way draft 02 §3.5 asks. A host that never
sets `Config::datagrams` sends the same bytes it sent on 1.7.0.

### Fixed

- **The datagram offer repeated the carrier entry the way §3.5 asks.** A client
  with `Config::datagrams` set packed all three carrier values into one
  `carrier` capability entry; §3.5 says the value list "may repeat. Repeat the
  entry once per value", and a relay reads one value per entry. Posthouse read
  the packed entry as no carrier at all and refused the `HELLO` with
  `PROTOCOL_VIOLATION`, so no translator-built client — the browser path
  included — could attach a WebTransport carrier. `client_caps` now emits one
  entry per value, in both caps encodings. Priority and datagram-reliability are
  unchanged. Every capability this crate writes goes through `Cap::new` and the
  rest carry a single byte each, so no other field packs multiple values into
  one entry.

### Vectors

- **`caps-repeat-carrier-per-value`, vendored.** `tests/vectors.json` is
  re-vendored from getwtp/wayfarer#95 with `VENDORED_SHA256` bumped in the same
  commit. It is the §3.5 repeat rule as wire: three `carrier` entries of one
  value each (`1`, `3`, `4`) next to `priority`, v1-encoded, decoding to four
  entries in that order. `the_repeat_rule_vector_is_what_the_client_offers`
  then asserts a datagram-capable client's own offer *is* those entries — the
  half that fails on the pre-#38 encoder with one entry `[1, 3, 4]`, the shape
  a relay reads as no carrier at all.

## 1.7.0 — 2026-12-16

Datagrams reachable from a host. No frame, field, vector or capability value
changes, and a host that creates its client exactly as before sends the same
bytes and sees the same behaviour: the datagram offer is off until it asks for
it. The export count goes from 24 to 29.

### Added

- **UDP associations.** `Config::datagrams` makes a client offer
  `webtransport-datagram` and `datagram-reliability` (§3.5.1) and accept
  `DATAGRAM` frames; `Client::open_udp` and `open_udp_on` send a `CONNECT` with
  `proto = 2` (§6.5) and pin the association to that carrier for life;
  `Client::attach_datagram` attaches a further carrier that carries them. A
  datagram that arrives on a carrier which offered none, or for a stream that is
  a byte stream, is refused with `BLOCKED_BY_POLICY` and `PROTOCOL_VIOLATION` on
  the named stream, exactly as §5.3 asks, and the session survives.
- **Datagrams, in both directions.** `Client::write_datagram` answers whether the
  datagram went out — `false` is §5.2's loss and never an error, whether the
  peer's limit or the carrier's is what it exceeded. `Client::read_datagram`
  gives one datagram's length and copies it only when the host's buffer holds
  all of it, so a boundary is never split; `Client::datagram_len` and
  `Client::datagram_pending` let a host size that buffer first.
- **Five ABI exports.** `waf_client_new_flags` (bit 0 asks for datagrams),
  `waf_open_udp`, `waf_send_datagram`, `waf_datagram_len` and
  `waf_recv_datagram`. `waf_client_new` keeps its signature and now calls the
  flagged constructor with a zero flags word, so every existing host is
  unchanged.

### Not in this release

- The browser's JS face and the C header in the contract repository do not name
  the new exports yet: that is the pin bump that follows a release, not part of
  it.
- No relay-side work. The relay has carried associations since wayfarer#71;
  this release is what lets a host enter one.

## 1.6.0 — 2026-12-16

A new export and a new option field. The export count goes from 23 to 24; no
frame, field, vector or capability value changes, and every existing export
behaves exactly as it did.

### Added

- **`parent` on `ConnectOpts`, and `waf_open_ex` to reach it from a host.**
  Draft 01 §4.2 defines the `parent` CONNECT option as the stream this one waits
  behind, and draft 02 §3.5 makes a relay honour it once it advertises
  `priority = 1`. The crate decoded neither and dropped the option: a host could
  set `weight` and had no way to name a parent. `ConnectOpts` now carries
  `parent: Option<u32>`, `Connect::parent()` reads it back, and `waf_open_ex`
  takes a weight and a parent (0 for none) so a host that only speaks the C ABI
  can ask for both. `waf_open` keeps its signature and its behaviour.

## 1.5.1 — 2026-12-16

One fix and nothing else. No frame, field, vector, capability value or `waf_*`
export changed; the export count is 23 before and after, and a host that reads
unconditionally sees the same bytes and the same `Ok(0)`.

### Fixed

- **The end of a half-closed stream is reported to the host.** When the peer's
  `FIN` completed a stream this side had already finished, `finish` retired it
  through `Session::retire`, which withdraws the stream's readiness event — the
  one `on_fin` had just set. A host that reads only when polled, which is what
  `waf_poll` and `browser/wtp.js` are for, then answered `WOULD_BLOCK` forever
  while the end of stream sat in the ended-stream table, unannounced; an
  unconditional read found it all along. A stream that retires cleanly with its
  end of stream unread now keeps that one readiness event — `finish` restores it
  after retirement and the read that takes the answer clears it, so the host sees
  exactly one announcement and one `Ok(0)`. `Session::retire` also drops the
  readiness of the ended-stream entry it evicts past the cap, so a poll never
  names a stream a read can no longer answer. (#31)

### Not in this release

Track A of draft 02 is still unfinished, exactly as in 1.5.0, and this patch
does not move any of it:

- **Resumption and replay buffers (A5).** `RESUME` and `RESUMED` decode and
  encode, but nothing stores what it would have to replay and no closed stream
  can be picked up again.
- **Datagrams and `CONNECT proto = 2` (A3).** `DATAGRAM` is a codec and a
  refusal; a session opens TCP streams only and the relay-side quotas an
  association would need do not exist.
- **Weight scheduling across carriers (A4).** A session may hold several
  carriers, but its streams are pinned where their `CONNECT` went and the
  session drains them; it does not choose among carriers by weight.

A stream closed by `GOAWAY` or `ERROR` is still reported only through the closed
queue, not as readiness, because it carries a code rather than a clean end.

## 1.5.0 — 2026-12-16

The session/carrier split of draft 02 §8, and version negotiation in `HELLO`
(§2). A minor release because the crate grew public API — six methods and two
`Config` fields — not because the wire moved: no frame, field, vector, capability
value or `waf_*` export changed, every v1 suite passes without an edit to its
behaviour, and a v2 client that meets a v1 relay is a v1 client on the wire.

### Added

- **`attach`, `open_on`, `on_carrier_bytes`, `take_carrier_output`**, with
  `carrier_ready`, `carrier_version`, `carrier_max_datagram`, `carrier_alive` and
  `close_carrier`: a session can hold several carriers, a stream is pinned to the
  carrier its `CONNECT` went out on, and each carrier's output is taken
  separately. `ping`/`ping_outstanding` give a carrier its own probe state.
- **`Config::version`** (default 2, `1` for a v1-only client) and
  **`Config::max_datagram`**. The offer is byte-identical to the pinned
  `caps-v1-downgrade` vector: version 2, v1-encoded caps, `carrier = 1` and
  `priority = 1`.
- **`selected_version`**: what the negotiation settled, once the relay answered.

### Changed

- **`src/session/`** now owns the identity, the single-use token chain, the
  session-wide stream id space, the stream table, the ended-stream table and the
  host's queues; **`src/carrier/`** owns one connection's `HELLO`, negotiated
  version, window ledgers, ping state and lifetime. `src/client/` is the façade
  over both, and `src/client/stream.rs` moved to `src/session/stream.rs`.
- **`WINDOW`, `GOAWAY` and `ERROR` are carrier-scoped.** A stream-scoped frame on
  a carrier its stream is not pinned to is refused with `PROTOCOL_VIOLATION` and
  the session survives; a session ends with its last carrier (§8.3, §8.6). With
  one carrier — what every v1 host has — nothing observable changed.
- **`HELLO` answers are decoded in the encoding their own version field
  implies** (§3.4), an unknown capability with `required` set ends the handshake
  with `ERROR`/`NO_COMMON_CAPABILITY` naming the id (§3.3), and a session-scoped
  capability that changes between carriers keeps that carrier out (§3.5).

### Not in this release

Track A of draft 02 is not finished, and this release should not be read as
saying it is. What is here is the carrier split and version negotiation only.

- **Resumption and replay buffers (A5).** `RESUME` and `RESUMED` decode and
  encode, but nothing here stores what it would have to replay, and no closed
  stream can be picked up again.
- **Datagrams and `CONNECT proto = 2` (A3).** `DATAGRAM` is a codec and a refusal;
  a session still opens TCP streams only, and the relay-side quotas an
  association would need do not exist.
- **Weight scheduling across carriers (A4).** A session may now hold several
  carriers, but its streams are pinned where their `CONNECT` went and the session
  drains them; it does not yet choose among carriers by weight.

## 1.4.0 — 2026-12-16

A minor release because the crate gained a codec, not because the wire moved: every
v1 frame, field and vector is byte-identical to 1.3.1 and the `waf_*` ABI is
untouched. What is new is that the version-2 frames of draft 02 can be read and
written here at all, and that the golden vectors they are checked against now
include them.

### Added

- **`src/wire/`** — encode and decode for the version-2 wire. `HELLO` in both
  versions, with the caps *encoding* an explicit parameter rather than a guess
  from the version field: draft 02 §3.4 keys it on the version the frame settles,
  so a client offering 2 still writes v1 caps and a v1 peer parses it. The v1 TLV
  and the v2 TLV with its flags byte, plus §3.3's unknown-required lookup that
  names the id an `ERROR`/`NO_COMMON_CAPABILITY` carries. `CONNECT` with
  `proto = 2` (one connected UDP association) and an `ip` option kept at all 4 or
  16 bytes instead of being flattened to a v4 string. `DATAGRAM` with the
  datagram boundary intact, a zero-length payload included. `RESUME`/`RESUMED` on
  one payload layout (§7.3) with §7.4's two stream faults: an offset past what we
  sent, and a stream id repeated in one frame. `frame::RESUME` (0x0f) and
  `frame::RESUMED` (0x10) sit above every v1 id. No session state, no carrier
  split, no client behaviour: negotiation and resumption are later work.
- **The nine version-2 vectors.** `tests/vectors.json` is re-copied from
  `spec/vectors.json` in the contract repository in the commit that reads them,
  and `VENDORED_SHA256` follows it. `tests/vectors.rs` decodes and re-encodes
  every one, so a codec that could not send what it reads fails too.

### Changed

- **One layout per message.** The v1 client now builds its `HELLO` and `CONNECT`
  through `wire`, and `ConnectOpts` moved to `wire::connect` (still exported as
  `wtp::ConnectOpts`). The bytes it sends are unchanged — the v1 vectors, core
  and fuzz suites pass without an edit.
- **Two bounds the spec states are enforced.** An auth token over 256 bytes is cut
  rather than wrapped into a length byte that disagrees with the bytes behind it
  (§4.1), and a `HELLO` without its caps length is refused rather than accepted
  (§4.1 makes the field mandatory, and every peer sends it).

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
