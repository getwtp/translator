//! The C ABI, for hosts that are not Rust: a browser's JS glue, or a program
//! compiled to WASM and linked against these symbols.
//!
//! Everything crosses the boundary as integers and pointers into WASM memory.
//! No callbacks, no Rust types, no panics across the boundary.
//!
//! Host pattern:
//! ```no_run
//! use wtp::abi::*;
//!
//! # unsafe {
//! let h = waf_client_new(256, 262144, 8388608, 65536, std::ptr::null(), 0);
//! let input = waf_alloc(4096);             // a carrier message arrives
//! let input_len = 4096;
//! waf_on_bytes(h, input, input_len);
//! // One carrier message may not split a frame, so size the buffer from the
//! // queue: a shorter buffer copies nothing rather than half a frame.
//! let len = waf_pending_output_len(h) as usize;
//! let out = waf_alloc(len);
//! let n = waf_take_output(h, out, len);    // send memory[out..out+n]
//! waf_dealloc(out, len);
//! let cap = waf_alloc(65536);              // buffer inside WASM
//! let count = waf_poll(h, cap, 256);       // ready stream ids, u32 each
//! let n = waf_take_closed(h, cap, 96);     // 6-byte records: stream, code
//! let n = waf_take_resolved(h, cap, 512);  // id, status, then addresses
//! let n = waf_peer_error(h, 0, cap, 512);  // why the connection ended
//! # let _ = (n, count);
//! # }
//! ```
//!
//! Each of the three is taken separately and leftovers stay queued, so a host
//! never loses an answer to a buffer that was too small: `waf_pending_output_len`,
//! `waf_readable_pending`, `waf_closed_pending` and `waf_resolved_len` size the
//! buffer first.

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::Mutex;

use crate::client::{MAX_TOKEN, SESSION_TOKEN_MAX};
use crate::{CarrierId, Client, Config, ConnectOpts, Error, PeerError, Resolved};

static CLIENTS: Mutex<BTreeMap<u32, Client>> = Mutex::new(BTreeMap::new());
static NEXT_HANDLE: AtomicU32 = AtomicU32::new(1);

/// Local condition: no data available right now. Mirrors `EAGAIN`.
const WOULD_BLOCK: i32 = -11;
/// Local condition: bad argument. Mirrors `EINVAL`.
const INVALID: i32 = -22;
/// Local condition: nothing recorded for that stream. Mirrors `ENOENT`.
const MISSING: i32 = -2;

fn map_err(e: Error) -> i32 {
    if e.code == 0 {
        WOULD_BLOCK
    } else {
        -(e.code as i32)
    }
}

unsafe fn bytes<'a>(ptr: *const u8, len: usize) -> &'a [u8] {
    if ptr.is_null() || len == 0 {
        &[]
    } else {
        std::slice::from_raw_parts(ptr, len)
    }
}

unsafe fn bytes_mut<'a>(ptr: *mut u8, len: usize) -> &'a mut [u8] {
    if ptr.is_null() || len == 0 {
        &mut []
    } else {
        std::slice::from_raw_parts_mut(ptr, len)
    }
}

/// Allocates `len` bytes inside WASM memory. The host frees it with `waf_dealloc`.
#[no_mangle]
pub extern "C" fn waf_alloc(len: usize) -> *mut u8 {
    // The length is the host's, not the wire's: it asks for the buffer it is
    // about to write into.
    let mut v: Vec<u8> = Vec::with_capacity(len);
    let p = v.as_mut_ptr();
    std::mem::forget(v);
    p
}

/// # Safety
/// `ptr` must come from `waf_alloc` with the same `len`.
#[no_mangle]
pub unsafe extern "C" fn waf_dealloc(ptr: *mut u8, len: usize) {
    if !ptr.is_null() {
        drop(Vec::from_raw_parts(ptr, 0, len));
    }
}

/// A `waf_client_new_flags` bit: carry WebTransport. The `HELLO` offers carrier
/// `3` alone — no `4`, no `datagram-reliability`, and `max_datagram = 0` — for a
/// host that has the carrier and no datagram send or receive. `waf_open_udp` and
/// `waf_send_datagram` stay refused, and an inbound `DATAGRAM` is refused too.
pub const FLAG_WEBTRANSPORT: u32 = 0x2;

/// A `waf_client_new_flags` bit: offer datagrams. Until it is set, this client
/// sends the `HELLO` it has always sent and refuses every `DATAGRAM` (§5.3).
///
/// It means what it has always meant — carrier `3` and `4` plus
/// `datagram-reliability` — and it implies [`FLAG_WEBTRANSPORT`], so setting
/// both asks for exactly what this bit alone asks for.
pub const FLAG_DATAGRAMS: u32 = 0x1;

/// A `waf_client_new_flags` bit: offer `session-resume` and `stream-resume`
/// (§3.5), so a carrier attached with [`waf_attach`] can send `RESUME`.
/// `waf_attach`'s flags decide whether a given carrier is a recovery or a
/// capacity attach; this bit only says the host can do the former at all.
pub const FLAG_RESUME: u32 = 0x4;

/// A `waf_client_new_flags` bit: the **primary** carrier is the recovery one.
/// It offers `session-resume` and `stream-resume` like [] — the
/// bit implies it — and sends `RESUME` as the first frame after the relay's
/// `HELLO` on the connection this client was created with.
///
/// This is the shape a host that is *picking a session up* has: it was handed a
/// token and an id, it holds one transport, and §7.1 asks nothing of a recovery
/// carrier beyond its `RESUME` coming first. A client that opens a second
/// carrier instead gets the same behaviour from [], and a client
/// with neither bit sends the `HELLO` it has always sent.
pub const FLAG_PRIMARY_RESUME: u32 = 0x8;

/// A `waf_attach` bit: this carrier is a **recovery**. Its `HELLO` presents the
/// token exactly like a capacity attach, and once the relay's `HELLO` confirms
/// `stream-resume` it sends `RESUME` as its first frame (§7.1), fencing the
/// carrier the resumed streams came off (§7.5). Clear means capacity: the
/// carrier joins the session and fences nothing.
pub const ATTACH_RESUME: u32 = 0x1;

/// Creates a client. Returns 0 when the arguments are unusable.
///
/// # Safety
/// `token_ptr`/`token_len` must describe a readable buffer, or be null and 0.
#[no_mangle]
pub unsafe extern "C" fn waf_client_new(
    max_streams: u32,
    init_stream_window: u32,
    init_session_window: u32,
    max_frame: u32,
    token_ptr: *const u8,
    token_len: usize,
) -> u32 {
    waf_client_new_flags(
        max_streams,
        init_stream_window,
        init_session_window,
        max_frame,
        token_ptr,
        token_len,
        0,
    )
}

/// Creates a client with a flags word.
///
/// A separate export, so every host that calls `waf_client_new` keeps the exact
/// behaviour it has: the ABI is a contract and this is an addition. Every bit
/// outside [`FLAG_DATAGRAMS`], [`FLAG_WEBTRANSPORT`] and [`FLAG_RESUME`] is
/// reserved and zero.
///
/// # Safety
/// `token_ptr`/`token_len` must describe a readable buffer, or be null and 0.
#[no_mangle]
pub unsafe extern "C" fn waf_client_new_flags(
    max_streams: u32,
    init_stream_window: u32,
    init_session_window: u32,
    max_frame: u32,
    token_ptr: *const u8,
    token_len: usize,
    flags: u32,
) -> u32 {
    let cfg = Config {
        max_streams: max_streams.max(1),
        init_stream_window: init_stream_window.max(1),
        init_session_window: init_session_window.max(1),
        max_frame: max_frame.max(1024),
        token: bytes(token_ptr, token_len).to_vec(),
        session_token: Vec::new(),
        // The newest version this build speaks. The relay answers with the one
        // it supports, and a v1 answer makes this an ordinary v1 client.
        version: crate::VERSION_MAX,
        max_datagram: crate::wire::MAX_DATAGRAM_V2,
        datagrams: flags & FLAG_DATAGRAMS != 0,
        webtransport: flags & FLAG_WEBTRANSPORT != 0,
        resume: flags & (FLAG_RESUME | FLAG_PRIMARY_RESUME) != 0,
        primary_resume: flags & FLAG_PRIMARY_RESUME != 0,
    };
    let handle = NEXT_HANDLE.fetch_add(1, Ordering::Relaxed);
    if let Ok(mut clients) = CLIENTS.lock() {
        clients.insert(handle, Client::new(cfg));
        return handle;
    }
    0
}

/// Creates a client that is **picking a session up**: its first carrier presents
/// `session_ptr`/`session_len` as the chain token §8.4 issued to another host, so
/// the relay joins this client to that session rather than starting one.
///
/// This is a second constructor because the two tokens a `HELLO` carries are not
/// the same field and must not be confused: `token` is the credential a relay
/// authenticates (§8.1), and `session` is the chain token that names an existing
/// session (§8.4). [`waf_client_new_flags`] can only carry the first; a host
/// handed a session has the second, so it needs both to be sayable at once.
///
/// `flags` is the same word [`waf_client_new_flags`] takes — [`FLAG_RESUME`],
/// [`FLAG_PRIMARY_RESUME`], the carrier bits. Answers a handle, or `0` when the
/// arguments are unusable: a session token of no bytes or past §8.4's 16.
///
/// # Safety
/// `session_ptr`/`session_len` and `token_ptr`/`token_len` must describe
/// readable buffers, or be null and 0.
#[no_mangle]
pub unsafe extern "C" fn waf_client_new_session(
    max_streams: u32,
    init_stream_window: u32,
    init_session_window: u32,
    max_frame: u32,
    session_ptr: *const u8,
    session_len: usize,
    token_ptr: *const u8,
    token_len: usize,
    flags: u32,
) -> u32 {
    let session_token = bytes(session_ptr, session_len);
    if session_token.is_empty() || session_token.len() > SESSION_TOKEN_MAX {
        // A client with no token is not picking anything up, and one past §8.4's
        // 16 bytes could not be presented: the `HELLO` encoder refuses it, and a
        // refused offer is an empty `HELLO` rather than the error it should be.
        return 0;
    }
    let cfg = Config {
        max_streams: max_streams.max(1),
        init_stream_window: init_stream_window.max(1),
        init_session_window: init_session_window.max(1),
        max_frame: max_frame.max(1024),
        token: bytes(token_ptr, token_len).to_vec(),
        session_token: session_token.to_vec(),
        version: crate::VERSION_MAX,
        max_datagram: crate::wire::MAX_DATAGRAM_V2,
        datagrams: flags & FLAG_DATAGRAMS != 0,
        webtransport: flags & FLAG_WEBTRANSPORT != 0,
        resume: flags & (FLAG_RESUME | FLAG_PRIMARY_RESUME) != 0,
        primary_resume: flags & FLAG_PRIMARY_RESUME != 0,
    };
    let handle = NEXT_HANDLE.fetch_add(1, Ordering::Relaxed);
    if let Ok(mut clients) = CLIENTS.lock() {
        clients.insert(handle, Client::new(cfg));
        return handle;
    }
    0
}

/// Carrier ids: `0` is a sentinel meaning the primary carrier, never an id of
/// its own (§002). Ids start at `1`, and `1` is that same primary by its
/// explicit id, so both spellings reach the same carrier.
fn carrier_id(c: &Client, carrier: u32) -> CarrierId {
    if carrier == 0 {
        c.primary_carrier()
    } else {
        carrier
    }
}

/// Attaches another carrier to the session, presenting the token the last
/// `HELLO` response issued. Returns the carrier id, or a negative code. The host
/// never supplies the token: the core built it from the session it already holds
/// (§7.6), which is why this is an attach and not a token setter.
///
/// `flags` is [`ATTACH_RESUME`] or zero, and that bit is the whole
/// discriminator: zero joins the session as capacity and fences nothing; set
/// sends `RESUME` after the relay's `HELLO` and fences the carrier the streams
/// came off (§7.1, §7.5).
#[no_mangle]
pub extern "C" fn waf_attach(handle: u32, flags: u32) -> i32 {
    with(handle, |c| {
        let attached = if flags & ATTACH_RESUME != 0 {
            c.attach_resume()
        } else {
            c.attach()
        };
        match attached {
            Ok(id) => id as i32,
            Err(e) => map_err(e),
        }
    })
    .unwrap_or(INVALID)
}

/// Bytes of frames waiting for one carrier, so a host can size the buffer it
/// hands to [`waf_take_carrier_output`]. `waf_pending_output_len` is the primary
/// carrier's, and `carrier` 0 is the same carrier (§002). A carrier the session
/// no longer holds has nothing queued, so this answers 0 rather than a code.
#[no_mangle]
pub extern "C" fn waf_carrier_pending_len(handle: u32, carrier: u32) -> i32 {
    with(handle, |c| {
        c.carrier_output_len(carrier_id(c, carrier)) as i32
    })
    .unwrap_or(INVALID)
}

/// Copies one carrier's queued frames into `dst`, stopping at a frame boundary
/// exactly like [`waf_take_output`]. A buffer too small for the next whole frame
/// copies nothing and that frame stays queued. `carrier` 0 is the primary.
///
/// # Safety
/// `dst`/`cap` must describe a writable buffer.
#[no_mangle]
pub unsafe extern "C" fn waf_take_carrier_output(
    handle: u32,
    carrier: u32,
    dst: *mut u8,
    cap: usize,
) -> i32 {
    let out = bytes_mut(dst, cap);
    match with(handle, |c| {
        c.drain_carrier_output(carrier_id(c, carrier), out)
    }) {
        None => INVALID,
        Some(n) => n as i32,
    }
}

/// Feeds bytes from one carrier's transport. Returns 0, or a negative WTP code.
/// `carrier` 0 is the primary; an id the session never held is `-22`, because
/// no carrier exists to have produced the bytes.
///
/// # Safety
/// `ptr`/`len` must describe a readable buffer.
#[no_mangle]
pub unsafe extern "C" fn waf_on_carrier_bytes(
    handle: u32,
    carrier: u32,
    ptr: *const u8,
    len: usize,
) -> i32 {
    let input = bytes(ptr, len);
    // An id this session never issued is a bad argument. A carrier the host
    // retired still accepts what its transport had in flight — `feed` takes
    // nothing for it, and a close that races a message must not turn a session
    // that is otherwise healthy into an error.
    match with(handle, |c| c.carrier(carrier_id(c, carrier)).is_ok()) {
        Some(true) => {}
        Some(false) | None => return INVALID,
    }
    match with(handle, |c| {
        c.on_carrier_bytes(carrier_id(c, carrier), input)
    }) {
        None => INVALID,
        Some(Err(e)) => map_err(e),
        Some(Ok(())) => 0,
    }
}

/// 1 once both `HELLO`s have been exchanged on this carrier.
///
/// Readiness is not liveness: a carrier the host retired, or one the session
/// never held, answers 0 (§002). A host whose transport died asks this, gets 0,
/// and knows the id is spent.
#[no_mangle]
pub extern "C" fn waf_carrier_ready(handle: u32, carrier: u32) -> i32 {
    with(handle, |c| {
        i32::from(c.carrier_ready(carrier_id(c, carrier)))
    })
    .unwrap_or(INVALID)
}

/// 1 while a recovery carrier is waiting for `RESUMED` (§7.1): the host must not
/// open streams on it until this clears. A carrier the session no longer holds
/// is waiting for nothing, so this answers 0.
#[no_mangle]
pub extern "C" fn waf_carrier_awaiting_resumed(handle: u32, carrier: u32) -> i32 {
    with(handle, |c| {
        let id = carrier_id(c, carrier);
        i32::from(c.holds_carrier(id) && c.carrier_awaiting_resumed(id))
    })
    .unwrap_or(INVALID)
}

/// §8.4: the token this client would present on its next carrier, copied into
/// `dst` and **not spent**. This is the value a host shows to whoever picks the
/// session up — a second tab, a second browser, a second machine — so it can
/// spend it there; the attach export still builds its own `HELLO` from the
/// session it holds, which is why this is a copy and not a handoff of state.
///
/// Answers the number of bytes copied (at most §4.1's 256), `0` when the session
/// holds no token yet, or `-22` for a handle this module does not have. A buffer
/// with no room is how a host asks for the size: `waf_session_token(handle, NULL,
/// 0)` answers the token's length and copies nothing.
///
/// # Safety
/// `dst`/`cap` must describe a writable buffer.
#[no_mangle]
pub unsafe extern "C" fn waf_session_token(handle: u32, dst: *mut u8, cap: usize) -> i32 {
    let token = match with(handle, |c| c.handoff_token().to_vec()) {
        None => return INVALID,
        Some(token) => token,
    };
    let out = bytes_mut(dst, cap);
    if out.is_empty() {
        return token.len() as i32;
    }
    let n = token.len().min(out.len());
    out[..n].copy_from_slice(&token[..n]);
    n as i32
}

/// §7.2: the two offsets of one live stream as this side counted them, written to
/// `dst` as `sent` then `received`, each a little-endian `u32`. Answers `0`, `-2`
/// (`WAF_MISSING`) for an id this session does not hold, or `-22` for a handle
/// this module does not have.
///
/// # Safety
/// `dst` must describe 8 writable bytes.
#[no_mangle]
pub unsafe extern "C" fn waf_stream_offsets(handle: u32, stream: u32, dst: *mut u8) -> i32 {
    let out = bytes_mut(dst, 8);
    if out.len() < 8 {
        return INVALID;
    }
    match with(handle, |c| c.stream_offsets(stream)) {
        None => INVALID,
        Some(None) => MISSING,
        Some(Some((sent, recv))) => {
            out[..4].copy_from_slice(&sent.to_le_bytes());
            out[4..8].copy_from_slice(&recv.to_le_bytes());
            0
        }
    }
}

/// §7.1, §7.6: adopt a stream this handle has never held, so the `RESUME` its
/// next recovery carrier sends names it — the arriving half of a session that
/// another host began.
///
/// `carrier` is that recovery carrier, already attached with [`ATTACH_RESUME`]
/// and not yet fed its first bytes, because `RESUME` is composed the moment its
/// `HELLO` arrives. `recv_offset` and `sent_offset` are the departing host's
/// numbers, unverified here: [`waf_carrier_awaiting_resumed`] clears only when
/// `RESUMED` says what survived, and an id it omits ends the stream as if it had
/// never been retained (§7.4). `flags` is zero or the entry bits
/// [`crate::wire::resume::FIN_RECEIVED`] (`0x01`) and
/// [`crate::wire::resume::FIN_SENT`] (`0x02`).
///
/// Answers `0`, or a negative code:
///
/// - `-22` (`WAF_INVALID`): a handle or carrier this client does not have, an id
///   outside `1..2^31-1`, an id **this session already holds** (adoption never
///   replaces), the `RESET` bit (`0x04`, a reset stream is not resumable), or an
///   unknown flag bit.
/// - `-0x0104` (`BLOCKED_BY_POLICY`): this client will never send `RESUME` —
///   it was created without [`FLAG_RESUME`], or its session settled on version 1,
///   which §2.3 gives neither a second carrier nor a resume.
#[no_mangle]
pub extern "C" fn waf_resume_adopt(
    handle: u32,
    carrier: u32,
    stream: u32,
    recv_offset: u32,
    sent_offset: u32,
    flags: u32,
) -> i32 {
    if flags > u32::from(u8::MAX) {
        return INVALID;
    }
    match with(handle, |c| {
        c.adopt_retained(
            carrier_id(c, carrier),
            stream,
            recv_offset,
            sent_offset,
            flags as u8,
        )
    }) {
        None => INVALID,
        // A local refusal carries no WTP code (AGENTS.md rule 3), and every one
        // of them is a bad argument rather than something to retry.
        Some(Err(e)) if e.code == 0 => INVALID,
        Some(Err(e)) => map_err(e),
        Some(Ok(())) => 0,
    }
}

/// The host's transport for this carrier is gone. The session continues on its
/// other carriers and ends when this was the last one.
///
/// `0` is the primary, so a host that never attached anything retires the one
/// carrier it has with the call it already makes. An id the session does not
/// hold — never attached, or already closed — is `-22`: a close that closed
/// nothing must not report success (§002).
#[no_mangle]
pub extern "C" fn waf_close_carrier(handle: u32, carrier: u32) -> i32 {
    match with(handle, |c| {
        let id = carrier_id(c, carrier);
        if !c.holds_carrier(id) {
            return INVALID;
        }
        c.close_carrier(id);
        0
    }) {
        None => INVALID,
        Some(n) => n,
    }
}

#[no_mangle]
pub extern "C" fn waf_client_free(handle: u32) {
    if let Ok(mut clients) = CLIENTS.lock() {
        clients.remove(&handle);
    }
}

/// 1 once both HELLOs have been exchanged.
#[no_mangle]
pub extern "C" fn waf_ready(handle: u32) -> i32 {
    with(handle, |c| i32::from(c.is_ready())).unwrap_or(INVALID)
}

/// The last connection-level error code, or 0.
#[no_mangle]
pub extern "C" fn waf_last_error(handle: u32) -> u32 {
    with(handle, |c| c.connection_error().unwrap_or(0) as u32).unwrap_or(0)
}

/// Feeds bytes from the carrier. Returns 0, or a negative WTP code.
///
/// # Safety
/// `ptr`/`len` must describe a readable buffer.
#[no_mangle]
pub unsafe extern "C" fn waf_on_bytes(handle: u32, ptr: *const u8, len: usize) -> i32 {
    let input = bytes(ptr, len);
    match with(handle, |c| c.on_bytes(input)) {
        None => INVALID,
        Some(Err(e)) => map_err(e),
        Some(Ok(())) => 0,
    }
}

/// Opens a stream. Returns the stream id, or a negative code.
///
/// This is [`waf_open_on`] with `carrier` 0, the primary: the same call in one
/// argument less, so a host that never attaches anything keeps the spelling it
/// has (§002, "`0` is the primary, in every carrier argument").
///
/// # Safety
/// `host_ptr`/`host_len` must describe a UTF-8 buffer.
#[no_mangle]
pub unsafe extern "C" fn waf_open(
    handle: u32,
    host_ptr: *const u8,
    host_len: usize,
    port: u16,
) -> i32 {
    waf_open_on(handle, 0, host_ptr, host_len, port)
}

/// Opens a stream with the scheduling metadata draft 01 §9 defines: `weight` is
/// 1..=255, and `parent` is the stream this one waits behind, or 0 for none.
/// Returns the stream id, or a negative code.
///
/// A separate export, so `waf_open` keeps working for every host that already
/// calls it: the ABI is a contract and this is an addition, not a change.
///
/// # Safety
/// `host_ptr`/`host_len` must describe a readable buffer.
#[no_mangle]
pub unsafe extern "C" fn waf_open_ex(
    handle: u32,
    host_ptr: *const u8,
    host_len: usize,
    port: u16,
    weight: u8,
    parent: u32,
) -> i32 {
    let host = match std::str::from_utf8(bytes(host_ptr, host_len)) {
        Ok(h) => h.to_string(),
        Err(_) => return INVALID,
    };
    let opts = ConnectOpts {
        weight: Some(weight),
        parent: (parent != 0).then_some(parent),
        ..ConnectOpts::default()
    };
    match with(handle, |c| c.open(&host, port, opts)) {
        None => INVALID,
        Some(Err(e)) => map_err(e),
        Some(Ok(id)) => id as i32,
    }
}

/// Opens a stream on a named carrier. `carrier` 0 is the primary, so
/// `waf_open_on(handle, 0, ...)` is [`waf_open`]; an id `waf_attach` returned
/// puts the `CONNECT` on that carrier and pins the stream to it for life
/// (§8.3).
///
/// A separate export rather than a fifth parameter on [`waf_open`]: the ABI is
/// a contract, `c/waf.h` and every host built against it call the four-argument
/// form, and C has no default arguments that would let another appear behind
/// it. [`waf_open_ex`] is the same precedent.
///
/// An id the session does not hold — never attached, or closed with
/// [`waf_close_carrier`] — is a bad argument: this answers `-22` and queues
/// nothing, so a carrier that is gone is a code rather than a stream id whose
/// `CONNECT` goes into a buffer nobody reads. A carrier that is draining after
/// `GOAWAY` answers `-BLOCKED_BY_POLICY`, and one still waiting for `RESUMED`
/// answers the `PROTOCOL_VIOLATION` the relay would have answered (§002).
///
/// # Safety
/// `host_ptr`/`host_len` must describe a UTF-8 buffer.
#[no_mangle]
pub unsafe extern "C" fn waf_open_on(
    handle: u32,
    carrier: u32,
    host_ptr: *const u8,
    host_len: usize,
    port: u16,
) -> i32 {
    let host = match std::str::from_utf8(bytes(host_ptr, host_len)) {
        Ok(h) => h.to_string(),
        Err(_) => return INVALID,
    };
    match with(handle, |c| {
        let id = carrier_id(c, carrier);
        if !c.holds_carrier(id) {
            return INVALID;
        }
        match c.open_on(id, &host, port, ConnectOpts::default()) {
            Ok(stream) => stream as i32,
            Err(e) => map_err(e),
        }
    }) {
        None => INVALID,
        Some(n) => n,
    }
}

/// Opens a UDP association: a stream whose frames are `DATAGRAM`, one address
/// pair (draft 02 §6.5). Returns the stream id, or a negative code — including
/// `-BLOCKED_BY_POLICY` when this client was not created with
/// [`FLAG_DATAGRAMS`], so a host learns before a `CONNECT` goes out rather than
/// from a reset it cannot act on.
///
/// # Safety
/// `host_ptr`/`host_len` must describe a UTF-8 buffer.
#[no_mangle]
pub unsafe extern "C" fn waf_open_udp(
    handle: u32,
    host_ptr: *const u8,
    host_len: usize,
    port: u16,
) -> i32 {
    let host = match std::str::from_utf8(bytes(host_ptr, host_len)) {
        Ok(h) => h.to_string(),
        Err(_) => return INVALID,
    };
    match with(handle, |c| c.open_udp(&host, port, ConnectOpts::default())) {
        None => INVALID,
        Some(Err(e)) => map_err(e),
        Some(Ok(id)) => id as i32,
    }
}

/// Sends one datagram on an association. Returns 1 when it went out, 0 when it
/// was dropped (§5.2 makes a datagram best effort: over the peer's limit is a
/// loss, not an error), or a negative code.
///
/// # Safety
/// `ptr`/`len` must describe a readable buffer.
#[no_mangle]
pub unsafe extern "C" fn waf_send_datagram(
    handle: u32,
    stream: u32,
    ptr: *const u8,
    len: usize,
) -> i32 {
    let data = bytes(ptr, len);
    match with(handle, |c| c.write_datagram(stream, data)) {
        None => INVALID,
        Some(Err(e)) => map_err(e),
        Some(Ok(true)) => 1,
        Some(Ok(false)) => 0,
    }
}

/// The length of the datagram waiting on an association, or 0 when none is
/// queued, so a host can size the buffer for a whole boundary.
#[no_mangle]
pub extern "C" fn waf_datagram_len(handle: u32, stream: u32) -> i32 {
    with(handle, |c| c.datagram_len(stream).unwrap_or(0) as i32).unwrap_or(INVALID)
}

/// Reads one datagram from an association. Returns its length, `-11` when none
/// is queued, or a negative code.
///
/// The datagram is consumed only when `cap` holds all of it: a shorter buffer
/// gets the length back and the datagram stays queued, so the boundary is never
/// cut into two reads the host would have to guess how to join.
///
/// # Safety
/// `ptr`/`cap` must describe a writable buffer.
#[no_mangle]
pub unsafe extern "C" fn waf_recv_datagram(
    handle: u32,
    stream: u32,
    ptr: *mut u8,
    cap: usize,
) -> i32 {
    let out = bytes_mut(ptr, cap);
    match with(handle, |c| c.read_datagram(stream, out)) {
        None => INVALID,
        Some(Err(e)) => map_err(e),
        Some(Ok(None)) => WOULD_BLOCK,
        Some(Ok(Some(n))) => n as i32,
    }
}

/// Writes into a stream, bounded by credit. Returns bytes accepted, 0, or a
/// negative code.
///
/// # Safety
/// `ptr`/`len` must describe a readable buffer.
#[no_mangle]
pub unsafe extern "C" fn waf_write(handle: u32, stream: u32, ptr: *const u8, len: usize) -> i32 {
    let data = bytes(ptr, len);
    match with(handle, |c| c.write(stream, data)) {
        None => INVALID,
        Some(Err(e)) => map_err(e),
        Some(Ok(n)) => n as i32,
    }
}

/// Reads from a stream. Returns bytes read, 0 at end of stream, or a negative
/// code (`-11` means wait).
///
/// A zero-length read asks for nothing and answers `0` without touching the
/// stream: it must not be what consumes the end of stream, or the host whose
/// buffer was zero is the one that never learns the peer closed.
///
/// # Safety
/// `ptr`/`len` must describe a writable buffer.
#[no_mangle]
pub unsafe extern "C" fn waf_read(handle: u32, stream: u32, ptr: *mut u8, len: usize) -> i32 {
    let out = bytes_mut(ptr, len);
    if out.is_empty() {
        return with(handle, |_| 0).unwrap_or(INVALID);
    }
    match with(handle, |c| c.read(stream, out)) {
        None => INVALID,
        Some(Err(e)) => map_err(e),
        Some(Ok(n)) => n as i32,
    }
}

#[no_mangle]
pub extern "C" fn waf_fin(handle: u32, stream: u32) -> i32 {
    match with(handle, |c| c.fin(stream)) {
        None => INVALID,
        Some(Err(e)) => map_err(e),
        Some(Ok(())) => 0,
    }
}

#[no_mangle]
pub extern "C" fn waf_reset(handle: u32, stream: u32, code: u32) -> i32 {
    match with(handle, |c| c.reset(stream, code as u16)) {
        None => INVALID,
        Some(Err(e)) => map_err(e),
        Some(Ok(())) => 0,
    }
}

/// Asks the relay to resolve a name. Returns the request id, or a negative code.
///
/// # Safety
/// `ptr`/`len` must describe a UTF-8 buffer.
#[no_mangle]
pub unsafe extern "C" fn waf_resolve(handle: u32, ptr: *const u8, len: usize) -> i32 {
    let host = match std::str::from_utf8(bytes(ptr, len)) {
        Ok(h) => h.to_string(),
        Err(_) => return INVALID,
    };
    match with(handle, |c| c.resolve(&host)) {
        None => INVALID,
        Some(Err(e)) => map_err(e),
        Some(Ok(id)) => id as i32,
    }
}

/// Copies pending frames into `dst`, stopping at a frame boundary. §2 forbids a
/// frame spanning two carrier messages, so a buffer too small for the next whole
/// frame copies nothing and that frame stays queued. Returns the count; size the
/// buffer from `waf_pending_output_len`.
///
/// # Safety
/// `dst`/`cap` must describe a writable buffer.
#[no_mangle]
pub unsafe extern "C" fn waf_take_output(handle: u32, dst: *mut u8, cap: usize) -> i32 {
    let out = bytes_mut(dst, cap);
    match with(handle, |c| c.drain_output(out)) {
        None => INVALID,
        Some(n) => n as i32,
    }
}

/// Bytes of frames waiting for `waf_take_output`, so a host can size its buffer
/// for whole frames.
#[no_mangle]
pub extern "C" fn waf_pending_output_len(handle: u32) -> i32 {
    with(handle, |c| c.pending_output_len() as i32).unwrap_or(INVALID)
}

/// Writes readable stream ids as `u32` into `dst`. Returns how many. Readiness
/// only: the closed and resolved queues are taken by their own calls.
///
/// # Safety
/// `dst`/`cap` must describe a writable buffer of at least `cap` bytes.
#[no_mangle]
pub unsafe extern "C" fn waf_poll(handle: u32, dst: *mut u8, cap: usize) -> i32 {
    let max = cap / 4;
    let out = bytes_mut(dst, max * 4);
    match with(handle, |c| c.take_readable(max)) {
        None => INVALID,
        Some(readable) => {
            for (i, id) in readable.iter().enumerate() {
                out[i * 4..i * 4 + 4].copy_from_slice(&id.to_le_bytes());
            }
            readable.len() as i32
        }
    }
}

/// Streams waiting to be reported ready, so a host can size its `waf_poll`
/// buffer.
#[no_mangle]
pub extern "C" fn waf_readable_pending(handle: u32) -> i32 {
    with(handle, |c| c.pending_readable() as i32).unwrap_or(INVALID)
}

/// Streams that have closed, waiting for `waf_take_closed`. Each record is
/// [`CLOSED_RECORD`] bytes.
#[no_mangle]
pub extern "C" fn waf_closed_pending(handle: u32) -> i32 {
    with(handle, |c| c.pending_closed() as i32).unwrap_or(INVALID)
}

/// Copies whole closed-stream records into `dst`, oldest first, as
/// `stream:u32 | code:u16` little-endian. Returns how many; what does not fit
/// stays queued.
///
/// # Safety
/// `dst`/`cap` must describe a writable buffer of at least `cap` bytes.
#[no_mangle]
pub unsafe extern "C" fn waf_take_closed(handle: u32, dst: *mut u8, cap: usize) -> i32 {
    let max = cap / CLOSED_RECORD;
    let out = bytes_mut(dst, max * CLOSED_RECORD);
    match with(handle, |c| c.take_closed(max)) {
        None => INVALID,
        Some(closed) => {
            for (i, (id, code)) in closed.iter().enumerate() {
                let at = i * CLOSED_RECORD;
                out[at..at + 4].copy_from_slice(&id.to_le_bytes());
                out[at + 4..at + CLOSED_RECORD].copy_from_slice(&code.to_le_bytes());
            }
            closed.len() as i32
        }
    }
}

/// Resolution results waiting for `waf_take_resolved`.
#[no_mangle]
pub extern "C" fn waf_resolved_pending(handle: u32) -> i32 {
    with(handle, |c| c.pending_resolved().len() as i32).unwrap_or(INVALID)
}

/// Bytes the pending resolution records occupy together, so a host can size its
/// buffer for `waf_take_resolved`.
#[no_mangle]
pub extern "C" fn waf_resolved_len(handle: u32) -> i32 {
    with(handle, |c| resolved_len(c.pending_resolved()) as i32).unwrap_or(INVALID)
}

/// Copies whole resolution records into `dst`, oldest first, as
/// `id:u32 | status:u8 | count:u8`, then `count` times
/// `family:u8 | len:u8 | addr[len]`. Returns how many records were written;
/// what does not fit stays queued.
///
/// # Safety
/// `dst`/`cap` must describe a writable buffer of at least `cap` bytes.
#[no_mangle]
pub unsafe extern "C" fn waf_take_resolved(handle: u32, dst: *mut u8, cap: usize) -> i32 {
    let out = bytes_mut(dst, cap);
    match with(handle, |c| {
        // Count what fits before taking anything, so a short buffer leaves the
        // rest queued instead of dropping it.
        let mut bytes = 0;
        let mut fit = 0;
        for r in c.pending_resolved() {
            let size = resolved_record_len(r);
            if bytes + size > cap {
                break;
            }
            bytes += size;
            fit += 1;
        }
        let taken = c.take_resolved(fit);
        let mut at = 0;
        for r in &taken {
            at += put_resolved_record(&mut out[at..], r);
        }
        taken.len() as i32
    }) {
        None => INVALID,
        Some(n) => n,
    }
}

/// One closed-stream record: `stream:u32 | code:u16`.
const CLOSED_RECORD: usize = 6;

/// A peer-error record's fixed part: `code:u16 | retry_after:u32 | reason_len:u16`.
const ERROR_HEAD: usize = 8;

/// `retry_after` in a peer-error record when the peer gave no hint.
const NO_RETRY_AFTER: u32 = u32::MAX;

fn error_record_len(e: &PeerError) -> usize {
    ERROR_HEAD + e.reason.len()
}

/// Writes the whole record when `cap` holds it, and always answers how long the
/// record is: `cap = 0` is how a host sizes its buffer before the real call.
fn put_error_record(dst: &mut [u8], e: &PeerError, cap: usize) -> i32 {
    let len = error_record_len(e);
    if cap >= len {
        dst[..2].copy_from_slice(&e.code.to_le_bytes());
        dst[2..6].copy_from_slice(&e.retry_after.unwrap_or(NO_RETRY_AFTER).to_le_bytes());
        dst[6..8].copy_from_slice(&(e.reason.len() as u16).to_le_bytes());
        dst[ERROR_HEAD..len].copy_from_slice(e.reason.as_bytes());
    }
    len as i32
}

/// The peer's error as one record:
/// `code:u16 | retry_after:u32 | reason_len:u16 | reason`.
///
/// `stream = 0` asks for the connection's error, the way stream 0 carries
/// connection-level frames; any other id asks for that stream's, which is the
/// reason behind the code `waf_take_closed` reported. `retry_after` is seconds,
/// or `0xffffffff` when the peer gave no hint (bare numbers, so the field reads
/// as a `u32` at offset 2 without parsing).
///
/// Returns the record's length, so `cap = 0` sizes the buffer first; a record
/// that does not fit in `cap` is not written at all. `-2` (`ENOENT`) means the
/// peer recorded nothing there — a clean close, or an id it never reset — and
/// `-22` (`EINVAL`) an unknown handle.
///
/// # Safety
/// `dst`/`cap` must describe a writable buffer of at least `cap` bytes.
#[no_mangle]
pub unsafe extern "C" fn waf_peer_error(handle: u32, stream: u32, dst: *mut u8, cap: usize) -> i32 {
    let out = bytes_mut(dst, cap);
    match with(handle, |c| {
        let found = if stream == 0 {
            c.connection_error_detail()
        } else {
            c.stream_error(stream)
        };
        match found {
            Some(e) => put_error_record(out, e, cap),
            None => MISSING,
        }
    }) {
        None => INVALID,
        Some(n) => n,
    }
}

/// A resolution record before its addresses: `id:u32 | status:u8 | count:u8`.
const RESOLVED_HEAD: usize = 6;

fn resolved_record_len(r: &Resolved) -> usize {
    RESOLVED_HEAD
        + r.addrs
            .iter()
            .map(|(_, addr)| 2 + addr.len())
            .sum::<usize>()
}

fn resolved_len(resolved: &[Resolved]) -> usize {
    resolved.iter().map(resolved_record_len).sum()
}

fn put_resolved_record(dst: &mut [u8], r: &Resolved) -> usize {
    dst[..4].copy_from_slice(&r.id.to_le_bytes());
    dst[4] = r.status;
    dst[5] = r.addrs.len() as u8;
    let mut at = RESOLVED_HEAD;
    for (family, addr) in &r.addrs {
        dst[at] = *family;
        dst[at + 1] = addr.len() as u8;
        dst[at + 2..at + 2 + addr.len()].copy_from_slice(addr);
        at += 2 + addr.len();
    }
    at
}

fn with<T>(handle: u32, f: impl FnOnce(&mut Client) -> T) -> Option<T> {
    let mut clients = CLIENTS.lock().ok()?;
    let c = clients.get_mut(&handle)?;
    Some(f(c))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{code, frame};

    fn hello() -> Vec<u8> {
        let mut payload = Vec::new();
        frame::put_u16(&mut payload, 1);
        payload.push(0);
        frame::put_u16(&mut payload, 0);
        frame::put_u32(&mut payload, 256);
        frame::put_u32(&mut payload, 262_144);
        frame::put_u32(&mut payload, 8_388_608);
        frame::put_u32(&mut payload, 65_536);
        frame::put_u16(&mut payload, 0);
        frame::put_varint(&mut payload, 0);

        let mut out = frame::PREFACE.to_vec();
        frame::put_frame(&mut out, frame::HELLO, 0, 0, &payload);
        out
    }

    fn new_client() -> u32 {
        let handle =
            unsafe { waf_client_new(256, 262_144, 8_388_608, 65_536, std::ptr::null(), 0) };
        assert_ne!(handle, 0);
        feed(handle, &hello());
        handle
    }

    fn feed(handle: u32, msg: &[u8]) {
        assert_eq!(unsafe { waf_on_bytes(handle, msg.as_ptr(), msg.len()) }, 0);
    }

    fn open(handle: u32) -> i32 {
        unsafe { waf_open(handle, b"example.com".as_ptr(), 11, 443) }
    }

    fn data(id: u32, payload: &[u8]) -> Vec<u8> {
        let mut msg = Vec::new();
        frame::put_frame(&mut msg, frame::DATA, 0, id, payload);
        msg
    }

    /// A version-2 relay's `HELLO`: one `ws` carrier, a one-time session token,
    /// and the 1200-byte datagram limit §11 puts in a v2 `HELLO`.
    fn hello_v2() -> Vec<u8> {
        use crate::wire::caps::{Encoding, CARRIER};
        use crate::wire::hello::{encode, Hello};
        let h = Hello {
            version: 2,
            session: b"tok-1".to_vec(),
            token: Vec::new(),
            max_streams: 256,
            init_stream_window: 262_144,
            init_session_window: 8_388_608,
            max_frame: 65_536,
            max_datagram: crate::wire::MAX_DATAGRAM_V2,
            caps: vec![crate::wire::caps::Cap::new(CARRIER, false, &[1])],
        };
        let mut out = frame::PREFACE.to_vec();
        frame::put_frame(
            &mut out,
            frame::HELLO,
            0,
            0,
            &encode(&h, Encoding::V2).unwrap(),
        );
        out
    }

    /// A version-2 relay's `HELLO` that serves the resume handshake: the two
    /// session-scoped capabilities next to the carrier it answers on (§3.5).
    fn hello_v2_resume(token: &[u8]) -> Vec<u8> {
        use crate::wire::caps::{Encoding, CARRIER, SESSION_RESUME, STREAM_RESUME};
        use crate::wire::hello::{encode, Hello};
        let h = Hello {
            version: 2,
            session: token.to_vec(),
            token: Vec::new(),
            max_streams: 256,
            init_stream_window: 262_144,
            init_session_window: 8_388_608,
            max_frame: 65_536,
            max_datagram: crate::wire::MAX_DATAGRAM_V2,
            caps: vec![
                crate::wire::caps::Cap::new(CARRIER, false, &[1]),
                crate::wire::caps::Cap::new(SESSION_RESUME, false, &[]),
                crate::wire::caps::Cap::new(STREAM_RESUME, false, &[]),
            ],
        };
        let mut out = frame::PREFACE.to_vec();
        frame::put_frame(
            &mut out,
            frame::HELLO,
            0,
            0,
            &encode(&h, Encoding::V2).unwrap(),
        );
        out
    }

    /// Everything queued for one carrier, taken whole.
    fn carrier_output(handle: u32, carrier: u32) -> Vec<u8> {
        let len = waf_carrier_pending_len(handle, carrier);
        assert!(len >= 0, "a known carrier: {len}");
        if len == 0 {
            return Vec::new();
        }
        let mut buf = vec![0u8; len as usize];
        let n = unsafe { waf_take_carrier_output(handle, carrier, buf.as_mut_ptr(), buf.len()) }
            as usize;
        buf.truncate(n);
        buf
    }

    fn datagram(id: u32, payload: &[u8]) -> Vec<u8> {
        let mut msg = Vec::new();
        frame::put_frame(&mut msg, frame::DATAGRAM, 0, id, payload);
        msg
    }

    /// Everything queued for the host's carrier, taken whole.
    fn output(handle: u32) -> Vec<u8> {
        let len = waf_pending_output_len(handle) as usize;
        let mut buf = vec![0u8; len];
        let n = unsafe { waf_take_output(handle, buf.as_mut_ptr(), len) } as usize;
        buf.truncate(n);
        buf
    }

    /// The frames in `bytes` as `(kind, flags, stream, payload)`.
    fn out_frames(bytes: &[u8]) -> Vec<(u8, u8, u32, Vec<u8>)> {
        let mut buf = bytes;
        if buf.starts_with(frame::PREFACE) {
            buf = &buf[frame::PREFACE.len()..];
        }
        let mut out = Vec::new();
        let mut offset = 0;
        while offset < buf.len() {
            let (f, used) = frame::parse_frame(&buf[offset..], 1 << 20)
                .unwrap()
                .expect("frame");
            out.push((f.kind, f.flags, f.stream, f.payload.to_vec()));
            offset += used;
        }
        out
    }

    fn new_client_flags(flags: u32) -> u32 {
        let handle = unsafe {
            waf_client_new_flags(256, 262_144, 8_388_608, 65_536, std::ptr::null(), 0, flags)
        };
        assert_ne!(handle, 0);
        feed(handle, &hello_v2());
        output(handle);
        handle
    }

    /// The whole datagram path as a host reaches it: a flag on creation, an
    /// association, a datagram in, a datagram out. Every step is a `waf_*` call
    /// because a host that cannot ask through them is a host with no UDP at all.
    #[test]
    fn a_host_can_ask_for_a_datagram_through_the_abi() {
        let handle = new_client_flags(FLAG_DATAGRAMS);
        let id = unsafe { waf_open_udp(handle, b"127.0.0.1".as_ptr(), 9, 5000) };
        assert!(id > 0, "waf_open_udp returns a stream id, got {id}");

        let sent = out_frames(&output(handle));
        assert_eq!(sent.len(), 1);
        assert_eq!(sent[0].0, frame::CONNECT);
        assert_eq!(sent[0].2, id as u32);
        let req = crate::wire::connect::parse(&sent[0].3).unwrap();
        assert_eq!(req.proto, crate::wire::connect::UDP, "§6.5: proto = 2");

        feed(handle, &datagram(id as u32, b"hi"));
        assert_eq!(waf_datagram_len(handle, id as u32), 2);
        assert_eq!(
            unsafe { waf_recv_datagram(handle, id as u32, std::ptr::null_mut(), 0) },
            2,
            "a zero buffer sizes the datagram without taking it"
        );
        let mut buf = [0u8; 16];
        assert_eq!(
            unsafe { waf_recv_datagram(handle, id as u32, buf.as_mut_ptr(), buf.len()) },
            2
        );
        assert_eq!(&buf[..2], b"hi");
        assert_eq!(
            unsafe { waf_recv_datagram(handle, id as u32, buf.as_mut_ptr(), buf.len()) },
            WOULD_BLOCK,
            "and then there is nothing left to read"
        );

        assert_eq!(
            unsafe { waf_send_datagram(handle, id as u32, b"ping".as_ptr(), 4) },
            1
        );
        let sent = out_frames(&output(handle));
        assert_eq!(sent.len(), 1);
        assert_eq!(sent[0].0, frame::DATAGRAM);
        assert_eq!(sent[0].2, id as u32);
        assert_eq!(sent[0].3, b"ping");

        let big = vec![0xa5u8; usize::from(crate::wire::MAX_DATAGRAM_V2) + 1];
        assert_eq!(
            unsafe { waf_send_datagram(handle, id as u32, big.as_ptr(), big.len()) },
            0,
            "§5.2: over the peer's limit is a loss, not an error"
        );
        assert_eq!(waf_pending_output_len(handle), 0, "and it never went out");
        waf_client_free(handle);
    }

    #[test]
    fn a_host_that_never_asked_is_told_no_before_a_connect_goes_out() {
        let handle = new_client_flags(0);
        output(handle);
        let refused = unsafe { waf_open_udp(handle, b"127.0.0.1".as_ptr(), 9, 5000) };
        assert_eq!(refused, -(code::BLOCKED_BY_POLICY as i32));
        assert_eq!(
            waf_pending_output_len(handle),
            0,
            "no CONNECT for an association this client never offered"
        );
        waf_client_free(handle);
    }

    #[test]
    fn a_take_output_never_ends_mid_frame() {
        // translator#9, §2: "A frame MUST NOT span two carrier messages." A
        // 64 KiB write is one DATA frame of 65536 payload bytes plus its
        // header, which is more than the 65536-byte buffer the host example
        // used to allocate.
        let handle = new_client();
        let id = open(handle);

        let mut buf = vec![0u8; 65536];
        assert!(unsafe { waf_take_output(handle, buf.as_mut_ptr(), buf.len()) } > 0);
        assert_eq!(
            waf_pending_output_len(handle),
            0,
            "the preface and HELLO fit whole"
        );

        let data = vec![0xab; 65536];
        assert_eq!(
            unsafe { waf_write(handle, id as u32, data.as_ptr(), data.len()) },
            65536
        );

        let queued = waf_pending_output_len(handle) as usize;
        assert!(queued > 65536, "a header rides in front of the payload");

        let mut small = vec![0u8; 65536];
        assert_eq!(
            unsafe { waf_take_output(handle, small.as_mut_ptr(), small.len()) },
            0,
            "a frame is never split across messages"
        );
        assert_eq!(
            waf_pending_output_len(handle) as usize,
            queued,
            "and nothing was taken"
        );

        let mut whole = vec![0u8; queued];
        let n = unsafe { waf_take_output(handle, whole.as_mut_ptr(), whole.len()) } as usize;
        assert_eq!(n, queued);
        let (f, used) = frame::parse_frame(&whole[..n], 1 << 20)
            .unwrap()
            .expect("one whole frame");
        assert_eq!(used, n, "the take ends exactly at the frame boundary");
        assert_eq!(f.kind, frame::DATA);
        assert_eq!(f.stream, id as u32);
        assert_eq!(f.payload.len(), 65536);
        assert_eq!(waf_pending_output_len(handle), 0);
        waf_client_free(handle);
    }

    #[test]
    fn a_resolution_reaches_the_host_through_the_abi() {
        let handle = new_client();
        let want = unsafe { waf_resolve(handle, b"example.com".as_ptr(), 11) };
        assert!(want > 0, "waf_resolve returns a request id");

        let mut payload = Vec::new();
        frame::put_u32(&mut payload, want as u32);
        payload.push(0); // ok
        payload.push(1); // one address
        payload.push(4); // family A
        frame::put_u32(&mut payload, 60); // ttl
        payload.extend_from_slice(&[93, 184, 216, 34]);
        let mut msg = Vec::new();
        frame::put_frame(&mut msg, frame::RESOLVED, 0, 0, &payload);
        feed(handle, &msg);

        // Readiness never carried the answer; polling must not eat it either.
        let mut ids = [0u8; 16];
        assert_eq!(unsafe { waf_poll(handle, ids.as_mut_ptr(), ids.len()) }, 0);

        assert_eq!(waf_resolved_pending(handle), 1);
        assert_eq!(waf_resolved_len(handle), 12, "6 byte head, 6 byte entry");

        let mut buf = [0u8; 64];
        assert_eq!(
            unsafe { waf_take_resolved(handle, buf.as_mut_ptr(), buf.len()) },
            1
        );
        assert_eq!(
            u32::from_le_bytes([buf[0], buf[1], buf[2], buf[3]]),
            want as u32,
            "the request id answers the one waf_resolve returned"
        );
        assert_eq!(buf[4], 0, "status ok");
        assert_eq!(buf[5], 1, "one address");
        assert_eq!(buf[6], 4, "IPv4");
        assert_eq!(buf[7], 4, "address length");
        assert_eq!(&buf[8..12], &[93, 184, 216, 34]);
        assert_eq!(waf_resolved_pending(handle), 0, "taken once, not twice");
        waf_client_free(handle);
    }

    #[test]
    fn every_export_refuses_an_unknown_handle() {
        let unknown = 0xdead_beef;
        let mut buf = [0u8; 64];
        unsafe {
            assert_eq!(waf_on_bytes(unknown, buf.as_ptr(), 0), INVALID);
            assert_eq!(waf_open(unknown, buf.as_ptr(), 0, 80), INVALID);
            assert_eq!(waf_write(unknown, 1, buf.as_ptr(), 0), INVALID);
            assert_eq!(waf_read(unknown, 1, buf.as_mut_ptr(), buf.len()), INVALID);
            assert_eq!(waf_fin(unknown, 1), INVALID);
            assert_eq!(waf_reset(unknown, 1, 0), INVALID);
            assert_eq!(waf_resolve(unknown, buf.as_ptr(), 0), INVALID);
            assert_eq!(
                waf_take_output(unknown, buf.as_mut_ptr(), buf.len()),
                INVALID
            );
            assert_eq!(waf_poll(unknown, buf.as_mut_ptr(), buf.len()), INVALID);
            assert_eq!(
                waf_take_closed(unknown, buf.as_mut_ptr(), buf.len()),
                INVALID
            );
            assert_eq!(
                waf_take_resolved(unknown, buf.as_mut_ptr(), buf.len()),
                INVALID
            );
            assert_eq!(
                waf_peer_error(unknown, 0, buf.as_mut_ptr(), buf.len()),
                INVALID
            );
            assert_eq!(waf_attach(unknown, 0), INVALID);
            assert_eq!(
                waf_take_carrier_output(unknown, 2, buf.as_mut_ptr(), buf.len()),
                INVALID
            );
            assert_eq!(waf_on_carrier_bytes(unknown, 2, buf.as_ptr(), 0), INVALID);
        }
        assert_eq!(waf_carrier_pending_len(unknown, 2), INVALID);
        assert_eq!(waf_carrier_ready(unknown, 2), INVALID);
        assert_eq!(waf_carrier_awaiting_resumed(unknown, 2), INVALID);
        assert_eq!(waf_close_carrier(unknown, 2), INVALID);
        assert_eq!(waf_ready(unknown), INVALID);
        assert_eq!(waf_readable_pending(unknown), INVALID);
        assert_eq!(waf_closed_pending(unknown), INVALID);
        assert_eq!(waf_resolved_pending(unknown), INVALID);
        assert_eq!(waf_resolved_len(unknown), INVALID);
        // No connection, no error: 0 is "nothing to report", not a valid code.
        assert_eq!(waf_last_error(unknown), 0);
        // Freeing a handle that never existed is a no-op, not a panic.
        waf_client_free(unknown);
    }

    #[test]
    fn null_and_empty_buffers_are_answered_not_dereferenced() {
        let handle = new_client();
        unsafe {
            assert_eq!(
                waf_on_bytes(handle, std::ptr::null(), 0),
                0,
                "no bytes to feed"
            );
            assert_eq!(waf_take_output(handle, std::ptr::null_mut(), 0), 0);
            assert_eq!(waf_poll(handle, std::ptr::null_mut(), 0), 0);
            assert_eq!(waf_take_closed(handle, std::ptr::null_mut(), 0), 0);
            assert_eq!(waf_take_resolved(handle, std::ptr::null_mut(), 0), 0);
        }

        let id = open(handle);
        feed(handle, &data(id as u32, b"abc"));
        let mut msg = Vec::new();
        frame::put_frame(&mut msg, frame::FIN, 0, id as u32, &[]);
        feed(handle, &msg);

        // A zero-length read asks for nothing. It must not consume the end of
        // stream, or a host whose buffer was zero is the one that loses the
        // news that the peer closed.
        unsafe {
            assert_eq!(waf_read(handle, id as u32, std::ptr::null_mut(), 0), 0);
        }
        let mut ids = [0u8; 8];
        assert_eq!(
            unsafe { waf_poll(handle, ids.as_mut_ptr(), ids.len()) },
            1,
            "the bytes and the end of stream are both still to be read"
        );
        let mut got = [0u8; 3];
        assert_eq!(
            unsafe { waf_read(handle, id as u32, got.as_mut_ptr(), got.len()) },
            3
        );
        assert_eq!(&got, b"abc");
        // Drained, but the peer's end of stream has not been read yet: the
        // host has to be told to come back, or it never sees the close.
        assert_eq!(
            unsafe { waf_poll(handle, ids.as_mut_ptr(), ids.len()) },
            1,
            "the end of stream is still to be read"
        );
        assert_eq!(
            unsafe { waf_read(handle, id as u32, got.as_mut_ptr(), got.len()) },
            0,
            "and reading it is the answer"
        );
        assert_eq!(
            unsafe { waf_poll(handle, ids.as_mut_ptr(), ids.len()) },
            0,
            "with the end read, the stream is no longer ready"
        );
        waf_client_free(handle);
    }

    #[test]
    fn a_half_closed_stream_reaches_the_host_as_an_end_of_stream() {
        // translator#31 through the ABI: the host writes a request, sends its
        // `FIN`, and then waits for the poll to tell it there is more. The peer's
        // `FIN` is the last event and completes the stream, so the poll must name
        // the stream and the read must answer end of stream — once.
        let handle = new_client();
        let id = open(handle);
        let mut out = [0u8; 128];
        unsafe { waf_take_output(handle, out.as_mut_ptr(), out.len()) };

        assert_eq!(
            unsafe { waf_write(handle, id as u32, b"GET /".as_ptr(), 5) },
            5
        );
        assert_eq!(waf_fin(handle, id as u32), 0);
        unsafe { waf_take_output(handle, out.as_mut_ptr(), out.len()) };

        feed(handle, &data(id as u32, b"bye"));
        let mut ids = [0u8; 4];
        assert_eq!(
            unsafe { waf_poll(handle, ids.as_mut_ptr(), ids.len()) },
            1,
            "the bytes are ready"
        );
        let mut buf = [0u8; 8];
        assert_eq!(
            unsafe { waf_read(handle, id as u32, buf.as_mut_ptr(), buf.len()) },
            3
        );

        let mut msg = Vec::new();
        frame::put_frame(&mut msg, frame::FIN, 0, id as u32, &[]);
        feed(handle, &msg);

        assert_eq!(
            unsafe { waf_poll(handle, ids.as_mut_ptr(), ids.len()) },
            1,
            "the end of stream is the news the host is waiting for"
        );
        assert_eq!(
            u32::from_le_bytes([ids[0], ids[1], ids[2], ids[3]]),
            id as u32
        );
        assert_eq!(
            unsafe { waf_read(handle, id as u32, buf.as_mut_ptr(), buf.len()) },
            0,
            "and the read answers it"
        );
        assert_eq!(
            unsafe { waf_poll(handle, ids.as_mut_ptr(), ids.len()) },
            0,
            "reported exactly once"
        );
        assert_eq!(
            unsafe { waf_read(handle, id as u32, buf.as_mut_ptr(), buf.len()) },
            -(code::INVALID_STREAM as i32),
            "the id is answered once and is then unknown"
        );
        waf_client_free(handle);
    }

    #[test]
    fn a_host_drives_a_stream_end_to_end_through_the_exports() {
        let handle = new_client();
        assert_eq!(waf_ready(handle), 1, "the handshake is done");
        let mut opening = [0u8; 128];
        unsafe { waf_take_output(handle, opening.as_mut_ptr(), opening.len()) };

        let id = open(handle);
        assert!(id > 0);
        // The CONNECT goes out first, and the host ships it like anything else.
        let mut out = [0u8; 128];
        let n = unsafe { waf_take_output(handle, out.as_mut_ptr(), out.len()) } as usize;
        let (f, _) = frame::parse_frame(&out[..n], 1 << 16)
            .unwrap()
            .expect("a whole frame");
        assert_eq!(f.kind, frame::CONNECT);
        assert_eq!(f.stream, id as u32);

        assert_eq!(
            unsafe { waf_write(handle, id as u32, b"GET /".as_ptr(), 5) },
            5
        );

        // The host ships what the client queued, and it is our DATA frame.
        let n = unsafe { waf_take_output(handle, out.as_mut_ptr(), out.len()) } as usize;
        assert!(n > 0);
        let (f, used) = frame::parse_frame(&out[..n], 1 << 16)
            .unwrap()
            .expect("a whole frame");
        assert_eq!(f.kind, frame::DATA);
        assert_eq!(f.stream, id as u32);
        assert_eq!(f.payload, b"GET /");
        assert_eq!(used, n, "the host was handed whole frames");

        feed(handle, &data(id as u32, b"HTTP/1.1 200 OK"));

        let mut ids = [0u8; 4];
        assert_eq!(
            unsafe { waf_poll(handle, ids.as_mut_ptr(), ids.len()) },
            1,
            "one stream is ready"
        );
        assert_eq!(
            u32::from_le_bytes([ids[0], ids[1], ids[2], ids[3]]),
            id as u32
        );

        let mut body = [0u8; 16];
        let n = unsafe { waf_read(handle, id as u32, body.as_mut_ptr(), body.len()) } as usize;
        assert_eq!(&body[..n], b"HTTP/1.1 200 OK");

        // A read of a drained stream is "wait", not an error and not an end.
        assert_eq!(
            unsafe { waf_read(handle, id as u32, body.as_mut_ptr(), body.len()) },
            WOULD_BLOCK
        );

        assert_eq!(waf_fin(handle, id as u32), 0);
        assert_eq!(waf_closed_pending(handle), 0, "our own FIN is not a close");
        assert_eq!(waf_reset(handle, id as u32, code::INTERNAL as u32), 0);
        assert_eq!(
            waf_reset(handle, id as u32, code::INTERNAL as u32),
            -(code::INTERNAL as i32),
            "a second reset reports the code the stream ended with"
        );
        waf_client_free(handle);
    }

    #[test]
    fn a_host_string_that_is_not_utf8_is_a_bad_argument() {
        let handle = new_client();
        let bad = [0xff, 0xfe];
        unsafe {
            assert_eq!(waf_open(handle, bad.as_ptr(), bad.len(), 80), INVALID);
            assert_eq!(waf_resolve(handle, bad.as_ptr(), bad.len()), INVALID);
        }
        waf_client_free(handle);
    }

    #[test]
    fn a_peer_error_reaches_the_host_with_its_retry_hint() {
        let handle = new_client();
        let id = open(handle);

        let reason = b"try later; retry-after=30";
        let mut payload = Vec::new();
        frame::put_u16(&mut payload, code::THROTTLED);
        payload.push(reason.len() as u8);
        payload.extend_from_slice(reason);
        let mut msg = Vec::new();
        frame::put_frame(&mut msg, frame::RESET, 0, id as u32, &payload);
        feed(handle, &msg);

        // Size first: the count and the code came through waf_take_closed, the
        // reason and the hint are this record.
        let want = unsafe { waf_peer_error(handle, id as u32, std::ptr::null_mut(), 0) };
        assert_eq!(want as usize, 8 + reason.len(), "head plus reason");

        let mut short = [0u8; 8];
        assert_eq!(
            unsafe { waf_peer_error(handle, id as u32, short.as_mut_ptr(), short.len()) },
            want,
            "a buffer too small still learns the size"
        );
        assert_eq!(short, [0u8; 8], "and is not written into");

        let mut buf = vec![0u8; want as usize];
        assert_eq!(
            unsafe { waf_peer_error(handle, id as u32, buf.as_mut_ptr(), buf.len()) },
            want
        );
        assert_eq!(u16::from_le_bytes([buf[0], buf[1]]), code::THROTTLED);
        assert_eq!(
            u32::from_le_bytes([buf[2], buf[3], buf[4], buf[5]]),
            30,
            "retry-after is a bare number at offset 2"
        );
        let len = u16::from_le_bytes([buf[6], buf[7]]) as usize;
        assert_eq!(len, reason.len());
        assert_eq!(&buf[8..8 + len], reason);

        // The connection's error is the same record on stream 0.
        let mut payload = Vec::new();
        frame::put_u16(&mut payload, code::UNAUTHORIZED);
        payload.push(9);
        payload.extend_from_slice(b"bad token");
        let mut msg = Vec::new();
        frame::put_frame(&mut msg, frame::ERROR, 0, 0, &payload);
        feed(handle, &msg);

        assert_eq!(waf_last_error(handle), code::UNAUTHORIZED as u32);
        let want = unsafe { waf_peer_error(handle, 0, std::ptr::null_mut(), 0) };
        assert_eq!(want, 8 + 9);
        let mut buf = vec![0u8; want as usize];
        assert_eq!(
            unsafe { waf_peer_error(handle, 0, buf.as_mut_ptr(), buf.len()) },
            want
        );
        assert_eq!(u16::from_le_bytes([buf[0], buf[1]]), code::UNAUTHORIZED);
        assert_eq!(
            u32::from_le_bytes([buf[2], buf[3], buf[4], buf[5]]),
            NO_RETRY_AFTER,
            "no hint given, no hint claimed"
        );
        assert_eq!(&buf[8..], b"bad token");

        // A stream the peer never reset has no error, and an unknown handle is
        // an invalid argument rather than a missing record.
        assert_eq!(
            unsafe { waf_peer_error(handle, 99, std::ptr::null_mut(), 0) },
            MISSING
        );
        assert_eq!(
            unsafe { waf_peer_error(0xdead, 0, std::ptr::null_mut(), 0) },
            INVALID
        );
        waf_client_free(handle);
    }

    #[test]
    fn a_stream_we_close_reaches_the_host_through_the_abi() {
        let handle = new_client();
        let id = open(handle);
        assert_eq!(id, 1);
        feed(handle, &data(id as u32, b"xyz"));

        let mut ids = [0u8; 16];
        assert_eq!(waf_readable_pending(handle), 1);
        assert_eq!(unsafe { waf_poll(handle, ids.as_mut_ptr(), ids.len()) }, 1);
        assert_eq!(
            u32::from_le_bytes([ids[0], ids[1], ids[2], ids[3]]) as i32,
            id
        );
        assert_eq!(waf_readable_pending(handle), 0, "polling drains readiness");

        assert_eq!(waf_reset(handle, id as u32, code::DEST_REFUSED as u32), 0);

        // Polling reports readiness; the close is the host's to take.
        assert_eq!(unsafe { waf_poll(handle, ids.as_mut_ptr(), ids.len()) }, 0);
        assert_eq!(waf_closed_pending(handle), 1);

        let mut rec = [0u8; 6];
        assert_eq!(
            unsafe { waf_take_closed(handle, rec.as_mut_ptr(), rec.len()) },
            1
        );
        assert_eq!(u32::from_le_bytes([rec[0], rec[1], rec[2], rec[3]]), 1);
        assert_eq!(u16::from_le_bytes([rec[4], rec[5]]), code::DEST_REFUSED);
        assert_eq!(waf_closed_pending(handle), 0);
        waf_client_free(handle);
    }

    #[test]
    fn a_peer_reset_reaches_the_host_and_what_does_not_fit_stays_queued() {
        let handle = new_client();
        let one = open(handle);
        let two = open(handle);
        assert_eq!((one, two), (1, 2));

        for id in [one, two] {
            let mut payload = Vec::new();
            frame::put_u16(&mut payload, code::DEST_TIMEOUT);
            payload.push(0);
            let mut msg = Vec::new();
            frame::put_frame(&mut msg, frame::RESET, 0, id as u32, &payload);
            feed(handle, &msg);
        }

        assert_eq!(waf_closed_pending(handle), 2);
        let mut rec = [0u8; 6];
        assert_eq!(
            unsafe { waf_take_closed(handle, rec.as_mut_ptr(), rec.len()) },
            1,
            "a six-byte buffer holds one whole record"
        );
        assert_eq!(
            u32::from_le_bytes([rec[0], rec[1], rec[2], rec[3]]),
            one as u32
        );
        assert_eq!(u16::from_le_bytes([rec[4], rec[5]]), code::DEST_TIMEOUT);
        assert_eq!(
            waf_closed_pending(handle),
            1,
            "the record that did not fit is still there"
        );
        waf_client_free(handle);
    }

    // ---- the two flags, one capability each (translator#40) -------------

    fn fresh_client_flags(flags: u32) -> u32 {
        let handle = unsafe {
            waf_client_new_flags(256, 262_144, 8_388_608, 65_536, std::ptr::null(), 0, flags)
        };
        assert_ne!(handle, 0);
        handle
    }

    /// The `HELLO` a fresh handle offered, as `(max_datagram, entries)`.
    fn offer_of(handle: u32) -> (u16, Vec<(u8, bool, Vec<u8>)>) {
        let sent = out_frames(&output(handle));
        assert_eq!(sent.len(), 1, "the preface and one HELLO");
        assert_eq!(sent[0].0, frame::HELLO);
        let h = crate::wire::hello::decode(&sent[0].3, crate::wire::caps::Encoding::V1)
            .expect("a decodable HELLO");
        let entries = h
            .caps
            .iter()
            .map(|c| (c.id, c.required, c.value.clone()))
            .collect();
        (h.max_datagram, entries)
    }

    fn carriers_offered(entries: &[(u8, bool, Vec<u8>)]) -> Vec<u8> {
        use crate::wire::caps::CARRIER;
        entries
            .iter()
            .filter(|(id, _, value)| *id == CARRIER && value.len() == 1)
            .map(|(_, _, value)| value[0])
            .collect()
    }

    /// `waf_client_new_flags(..., 0x2)`: carrier `3`, no `4`, no
    /// `datagram-reliability`, and `max_datagram = 0` (§4.1: 0 = none).
    #[test]
    fn a_carrier_only_handle_offers_webtransport_and_withdraws_the_channel() {
        use crate::wire::caps::{CARRIER_WEBTRANSPORT, CARRIER_WS, DATAGRAM_RELIABILITY};
        let handle = fresh_client_flags(FLAG_WEBTRANSPORT);
        let (max_datagram, entries) = offer_of(handle);
        assert_eq!(
            carriers_offered(&entries),
            vec![CARRIER_WS, CARRIER_WEBTRANSPORT],
            "0x2 is carrier 3 alone"
        );
        assert_eq!(max_datagram, 0, "no datagram will be accepted");
        assert!(
            !entries.iter().any(|(id, _, _)| *id == DATAGRAM_RELIABILITY),
            "no datagram-reliability for a host with no datagram channel"
        );
        waf_client_free(handle);
    }

    /// The compatibility claim, byte for byte: `0x1` still offers what it
    /// offered before the split, so `0x3` is `0x1`.
    #[test]
    fn both_flags_offer_the_bytes_the_datagram_flag_alone_offers() {
        let alone = fresh_client_flags(FLAG_DATAGRAMS);
        let both = fresh_client_flags(FLAG_DATAGRAMS | FLAG_WEBTRANSPORT);
        assert_eq!(
            output(alone),
            output(both),
            "setting the new bit beside the old one changes nothing"
        );
        waf_client_free(alone);
        waf_client_free(both);
    }

    /// A `0x2` host is told no by the ABI's own datagram calls, before
    /// anything goes on the wire — the refusal is the point of the split.
    #[test]
    fn a_carrier_only_handle_is_refused_both_datagram_calls() {
        let handle = new_client_flags(FLAG_WEBTRANSPORT);
        assert_eq!(
            unsafe { waf_open_udp(handle, b"127.0.0.1".as_ptr(), 9, 5000) },
            -(code::BLOCKED_BY_POLICY as i32),
            "no association: the channel was never offered"
        );

        let tcp = open(handle);
        assert!(tcp > 0);
        output(handle);
        assert_eq!(
            unsafe { waf_send_datagram(handle, tcp as u32, b"x".as_ptr(), 1) },
            -(code::BLOCKED_BY_POLICY as i32),
            "and no send either, rather than a silent drop"
        );
        assert_eq!(
            waf_pending_output_len(handle),
            0,
            "nothing went out for a datagram that was refused"
        );
        waf_client_free(handle);
    }

    /// §7.1, §7.5: the attach export takes no token — the core built the `HELLO`
    /// from the session it holds — and its one flag is the whole discriminator.
    /// Zero joins as capacity and sends one `HELLO`; the bit sends `RESUME`.
    #[test]
    fn a_host_attaches_a_carrier_and_the_flag_decides_attach_from_resume() {
        use crate::wire::caps::{SESSION_RESUME, STREAM_RESUME};
        let handle = fresh_client_flags(FLAG_RESUME);
        let (_, entries) = offer_of(handle);
        assert!(entries.iter().any(|(id, _, _)| *id == SESSION_RESUME));
        assert!(entries.iter().any(|(id, _, _)| *id == STREAM_RESUME));

        feed(handle, &hello_v2_resume(b"tok-1"));

        // Capacity: preface and one HELLO, then nothing.
        let capacity = waf_attach(handle, 0);
        assert!(capacity > 0, "a carrier id, not a code: {capacity}");
        let sent = out_frames(&carrier_output(handle, capacity as u32));
        assert_eq!(sent.len(), 1);
        assert_eq!(sent[0].0, frame::HELLO);
        let hello = hello_v2_resume(b"tok-2");
        assert_eq!(
            unsafe { waf_on_carrier_bytes(handle, capacity as u32, hello.as_ptr(), hello.len()) },
            0
        );
        assert_eq!(waf_carrier_ready(handle, capacity as u32), 1);
        assert_eq!(
            waf_carrier_pending_len(handle, capacity as u32),
            0,
            "zero flags: a capacity attach fences nothing"
        );

        // Recovery: the same export, the one bit that says why.
        let recovery = waf_attach(handle, ATTACH_RESUME);
        assert!(recovery > 0);
        assert_eq!(waf_carrier_awaiting_resumed(handle, recovery as u32), 0);
        let _ = carrier_output(handle, recovery as u32);
        let hello = hello_v2_resume(b"tok-3");
        assert_eq!(
            unsafe { waf_on_carrier_bytes(handle, recovery as u32, hello.as_ptr(), hello.len()) },
            0
        );
        assert_eq!(waf_carrier_awaiting_resumed(handle, recovery as u32), 1);
        let sent = out_frames(&carrier_output(handle, recovery as u32));
        assert_eq!(sent.len(), 1);
        assert_eq!(
            sent[0].0,
            frame::RESUME,
            "the first frame after the relay's HELLO"
        );

        assert_eq!(waf_close_carrier(handle, capacity as u32), 0);
        assert_eq!(waf_carrier_pending_len(handle, capacity as u32), 0);
        waf_client_free(handle);
    }

    /// A version-2 session, its `HELLO` answered, with one capacity carrier
    /// attached and settled: `(handle, carrier)`. The primary is carrier 1 and
    /// `0` is the sentinel that means it.
    fn client_with_second_carrier() -> (u32, u32) {
        let handle = fresh_client_flags(FLAG_RESUME);
        feed(handle, &hello_v2_resume(b"tok-1"));
        output(handle);
        let second = waf_attach(handle, 0);
        assert!(second > 0, "a carrier id, not a code: {second}");
        assert_eq!(
            out_frames(&carrier_output(handle, second as u32)).len(),
            1,
            "the attached carrier offers its HELLO"
        );
        let hello = hello_v2_resume(b"tok-2");
        assert_eq!(
            unsafe { waf_on_carrier_bytes(handle, second as u32, hello.as_ptr(), hello.len()) },
            0
        );
        assert_eq!(waf_carrier_ready(handle, second as u32), 1);
        assert_eq!(carrier_output(handle, second as u32), Vec::<u8>::new());
        (handle, second as u32)
    }

    /// §002: `waf_close_carrier(handle, 0)` retires the primary. The test that
    /// matters is the one after the loss: the open that used to allocate an id
    /// and queue `CONNECT` into a dead buffer is refused, and the stream that
    /// comes next goes out on the carrier that survived.
    #[test]
    fn closing_carrier_zero_retires_the_primary_and_silences_its_wire() {
        let (handle, second) = client_with_second_carrier();
        assert_eq!(
            waf_carrier_ready(handle, 0),
            1,
            "0 is the primary, not an id"
        );
        assert_eq!(
            waf_carrier_ready(handle, 1),
            1,
            "and 1 is that same carrier"
        );

        assert_eq!(waf_close_carrier(handle, 0), 0);
        assert_eq!(
            waf_carrier_ready(handle, 0),
            0,
            "a carrier whose transport the host retired is not ready"
        );
        assert_eq!(waf_carrier_ready(handle, 1), 0);
        assert_eq!(
            waf_close_carrier(handle, 0),
            INVALID,
            "a close that closes nothing must not report success"
        );

        // The open the old primary would have swallowed: a code, and no stream.
        assert_eq!(
            unsafe { waf_open_on(handle, 0, b"example.com".as_ptr(), 11, 443) },
            INVALID,
            "carrier 0 is the retired primary: -22, never a stream id"
        );
        assert_eq!(
            unsafe { waf_open(handle, b"example.com".as_ptr(), 11, 443) },
            INVALID,
            "waf_open is waf_open_on(handle, 0, ...)"
        );
        assert_eq!(
            waf_pending_output_len(handle),
            0,
            "nothing went out on the old primary's wire"
        );
        assert_eq!(
            waf_closed_pending(handle),
            0,
            "and no stream was allocated to be closed"
        );

        // The session is healthy: the next stream opens on the survivor.
        let id = unsafe { waf_open_on(handle, second, b"example.com".as_ptr(), 11, 443) };
        assert!(id > 0, "stream id, got {id}");
        let sent = out_frames(&carrier_output(handle, second));
        assert_eq!(sent.len(), 1);
        assert_eq!((sent[0].0, sent[0].2), (frame::CONNECT, id as u32));
        assert_eq!(
            waf_pending_output_len(handle),
            0,
            "and the retired primary's wire is still quiet"
        );
        waf_client_free(handle);
    }

    /// §002: an id the session does not hold is a bad argument — `-22` and no
    /// frame anywhere. The replaced behaviour was an id, a `CONNECT` in a dead
    /// carrier's buffer, and a read that timed out on a healthy session.
    #[test]
    fn an_unknown_carrier_is_a_code_and_puts_no_frame_anywhere() {
        let (handle, second) = client_with_second_carrier();

        assert_eq!(
            unsafe { waf_open_on(handle, 9, b"example.com".as_ptr(), 11, 443) },
            INVALID,
            "a code, not a stream id"
        );
        assert_eq!(
            waf_pending_output_len(handle),
            0,
            "the primary wrote nothing"
        );
        assert_eq!(
            waf_carrier_pending_len(handle, second),
            0,
            "and neither did the carrier that is alive"
        );
        assert_eq!(
            waf_carrier_pending_len(handle, 9),
            0,
            "nothing queued there"
        );
        assert_eq!(waf_closed_pending(handle), 0, "no stream to report closed");

        // The other calls that name a carrier follow the same rule, and the
        // readiness query answers 0 rather than a code.
        assert_eq!(waf_close_carrier(handle, 9), INVALID);
        assert_eq!(
            unsafe { waf_on_carrier_bytes(handle, 9, b"x".as_ptr(), 1) },
            INVALID
        );
        assert_eq!(waf_carrier_ready(handle, 9), 0);
        assert_eq!(waf_carrier_awaiting_resumed(handle, 9), 0);

        // The refusal spent nothing: a stream still opens on a real carrier.
        let id = unsafe { waf_open_on(handle, second, b"example.com".as_ptr(), 11, 443) };
        assert!(id > 0, "stream id, got {id}");
        waf_client_free(handle);
    }

    /// §8.3: a stream lives and dies on the carrier its `CONNECT` went out on.
    /// Asserted at the byte level, in both directions.
    #[test]
    fn a_named_carrier_carries_the_connect_and_the_primary_wire_stays_empty() {
        let (handle, second) = client_with_second_carrier();
        output(handle);

        let id = unsafe { waf_open_on(handle, second, b"example.com".as_ptr(), 11, 443) };
        assert!(id > 0, "stream id, got {id}");
        let sent = out_frames(&carrier_output(handle, second));
        assert_eq!(sent.len(), 1, "exactly one frame, on the named carrier");
        assert_eq!(sent[0].0, frame::CONNECT);
        assert_eq!(sent[0].2, id as u32);
        let req = crate::wire::connect::parse(&sent[0].3).unwrap();
        assert_eq!((req.host.as_str(), req.port), ("example.com", 443));
        assert_eq!(
            waf_pending_output_len(handle),
            0,
            "the primary's wire was not touched"
        );

        // The stream is pinned: its DATA follows the same carrier.
        assert_eq!(
            unsafe { waf_write(handle, id as u32, b"GET /".as_ptr(), 5) },
            5
        );
        assert_eq!(waf_pending_output_len(handle), 0);
        let sent = out_frames(&carrier_output(handle, second));
        assert_eq!(sent.len(), 1);
        assert_eq!((sent[0].0, sent[0].2), (frame::DATA, id as u32));
        assert_eq!(sent[0].3, b"GET /");

        // `1` is the primary by its explicit id, so this is carrier 0 again.
        let on_primary = unsafe { waf_open_on(handle, 1, b"example.com".as_ptr(), 11, 443) };
        assert!(on_primary > 0);
        let sent = out_frames(&output(handle));
        assert_eq!(sent.len(), 1);
        assert_eq!((sent[0].0, sent[0].2), (frame::CONNECT, on_primary as u32));
        waf_client_free(handle);
    }

    /// §002: readiness is not liveness. A closed carrier keeps its `hello_recv`,
    /// so the answer has to come from its lifetime too.
    #[test]
    fn a_closed_carrier_is_not_ready_while_an_open_one_is() {
        let (handle, second) = client_with_second_carrier();
        assert_eq!(waf_carrier_ready(handle, second), 1);
        assert_eq!(waf_close_carrier(handle, second), 0);
        assert_eq!(
            waf_carrier_ready(handle, second),
            0,
            "a dead transport must not look open"
        );
        assert_eq!(
            waf_carrier_ready(handle, 1),
            1,
            "the carrier the session still holds is unchanged"
        );
        assert_eq!(
            unsafe { waf_open_on(handle, second, b"example.com".as_ptr(), 11, 443) },
            INVALID,
            "and the retired id is spent"
        );
        waf_client_free(handle);
    }

    /// §002: a recovery carrier refuses a `CONNECT` until `RESUMED` clears, with
    /// the code the relay would have answered, and a carrier the host then
    /// retires is waiting for nothing.
    #[test]
    fn a_recovery_carrier_waiting_for_resumed_refuses_an_open() {
        let handle = fresh_client_flags(FLAG_RESUME);
        feed(handle, &hello_v2_resume(b"tok-1"));
        output(handle);
        let recovery = waf_attach(handle, ATTACH_RESUME);
        assert!(recovery > 0, "a carrier id, not a code: {recovery}");
        let _ = carrier_output(handle, recovery as u32);

        let hello = hello_v2_resume(b"tok-2");
        assert_eq!(
            unsafe { waf_on_carrier_bytes(handle, recovery as u32, hello.as_ptr(), hello.len()) },
            0
        );
        assert_eq!(waf_carrier_awaiting_resumed(handle, recovery as u32), 1);
        let sent = out_frames(&carrier_output(handle, recovery as u32));
        assert_eq!(sent.len(), 1, "RESUME is the first frame, and the only one");
        assert_eq!(sent[0].0, frame::RESUME);

        assert_eq!(
            unsafe { waf_open_on(handle, recovery as u32, b"example.com".as_ptr(), 11, 443) },
            -(code::PROTOCOL_VIOLATION as i32),
            "§7.4: a CONNECT before RESUMED is the relay's violation, refused locally"
        );
        assert_eq!(
            waf_carrier_pending_len(handle, recovery as u32),
            0,
            "and nothing was queued for it"
        );

        assert_eq!(waf_close_carrier(handle, recovery as u32), 0);
        assert_eq!(
            waf_carrier_awaiting_resumed(handle, recovery as u32),
            0,
            "a carrier the host retired is waiting for nothing"
        );
        waf_client_free(handle);
    }

    /// A client created with the token another host handed it, its primary
    /// `HELLO` answered by a relay that serves resumption.
    fn fresh_client_with_token(flags: u32, token: &[u8]) -> u32 {
        let handle = unsafe {
            waf_client_new_flags(
                256,
                262_144,
                8_388_608,
                65_536,
                token.as_ptr(),
                token.len(),
                flags,
            )
        };
        assert_ne!(handle, 0);
        feed(handle, &hello_v2_resume(b"tok-issued"));
        output(handle);
        handle
    }

    /// A recovering client with its recovery carrier attached and its `HELLO`
    /// still unanswered: `(handle, carrier)`. Adoption has to happen here,
    /// because `RESUME` is composed the moment that `HELLO` arrives.
    fn recovering_client(token: &[u8]) -> (u32, u32) {
        let handle = fresh_client_with_token(FLAG_RESUME, token);
        let recovery = waf_attach(handle, ATTACH_RESUME);
        assert!(recovery > 0, "a carrier id, not a code: {recovery}");
        let _ = carrier_output(handle, recovery as u32);
        (handle, recovery as u32)
    }

    fn feed_carrier(handle: u32, carrier: u32, msg: &[u8]) {
        assert_eq!(
            unsafe { waf_on_carrier_bytes(handle, carrier, msg.as_ptr(), msg.len()) },
            0
        );
    }

    fn resume_entries(payload: &[u8]) -> Vec<crate::wire::resume::StreamState> {
        crate::wire::resume::decode(payload).expect("one payload, two frames")
    }

    /// A `RESUMED` carrying these entries, as the relay would answer.
    fn resumed_frame(entries: &[crate::wire::resume::StreamState]) -> Vec<u8> {
        let payload = crate::wire::resume::encode(entries).expect("encodable");
        let mut msg = Vec::new();
        frame::put_frame(&mut msg, frame::RESUMED, 0, 0, &payload);
        msg
    }

    fn closed_records(handle: u32) -> Vec<(u32, u16)> {
        let pending = waf_closed_pending(handle);
        if pending <= 0 {
            return Vec::new();
        }
        let mut buf = vec![0u8; pending as usize * CLOSED_RECORD];
        let n = unsafe { waf_take_closed(handle, buf.as_mut_ptr(), buf.len()) } as usize;
        (0..n)
            .map(|i| {
                let at = i * CLOSED_RECORD;
                let id = u32::from_le_bytes(buf[at..at + 4].try_into().expect("id"));
                let why = u16::from_le_bytes(buf[at + 4..at + 6].try_into().expect("code"));
                (id, why)
            })
            .collect()
    }

    fn offsets_of(handle: u32, id: u32) -> (u32, u32) {
        let mut buf = [0u8; 8];
        assert_eq!(
            unsafe { waf_stream_offsets(handle, id, buf.as_mut_ptr()) },
            0
        );
        (
            u32::from_le_bytes(buf[..4].try_into().expect("sent")),
            u32::from_le_bytes(buf[4..].try_into().expect("recv")),
        )
    }

    /// §7.6: the arriving host names a stream it never held, and the `RESUME` it
    /// sends is the whole of what it asks for. `RESUMED` then says what survived,
    /// and the bytes after the seam arrive on that id at the offset the first
    /// host counted.
    #[test]
    fn an_adopted_stream_is_named_in_the_resume_a_second_host_sends() {
        use crate::wire::resume::StreamState;
        let (handle, recovery) = recovering_client(b"tok-handed-over");
        assert_eq!(
            waf_resume_adopt(handle, recovery, 7, 1_000, 22, 0),
            0,
            "recv 1000, sent 22"
        );

        feed_carrier(handle, recovery, &hello_v2_resume(b"tok-rotated"));
        assert_eq!(waf_carrier_awaiting_resumed(handle, recovery), 1);
        let sent = out_frames(&carrier_output(handle, recovery));
        assert_eq!(
            sent.len(),
            1,
            "`RESUME` is the first frame, and the only one"
        );
        assert_eq!(sent[0].0, frame::RESUME);
        let asked = resume_entries(&sent[0].3);
        assert_eq!(asked.len(), 1, "one stream, the one adopted");
        assert_eq!(asked[0].stream, 7);
        assert_eq!(asked[0].recv_offset, 1_000);
        assert_eq!(asked[0].sent_offset, 22);
        assert_eq!(asked[0].flags, 0);

        // The relay's answer: it took all 22 bytes and sent 1000 of them.
        feed_carrier(
            handle,
            recovery,
            &resumed_frame(&[StreamState {
                stream: 7,
                recv_offset: 22,
                sent_offset: 1_000,
                flags: 0,
                code: 0,
            }]),
        );
        assert_eq!(
            waf_carrier_awaiting_resumed(handle, recovery),
            0,
            "`RESUMED` clears the wait, and that is the only thing that does"
        );
        assert_eq!(offsets_of(handle, 7), (22, 1_000), "the offsets as asked");

        feed_carrier(handle, recovery, &data(7, b"tail"));
        let mut buf = [0u8; 16];
        let n = unsafe { waf_read(handle, 7, buf.as_mut_ptr(), buf.len()) };
        assert_eq!(n, 4, "the bytes after the seam belong to the adopted id");
        assert_eq!(&buf[..4], b"tail");
        assert_eq!(offsets_of(handle, 7), (22, 1_004));
        waf_client_free(handle);
    }

    /// Adoption is for a stream this handle has never had: a second adopt of the
    /// same id is a refusal, not a quiet replacement of the first numbers.
    #[test]
    fn adopting_an_id_this_session_holds_is_refused_and_changes_nothing() {
        let (handle, recovery) = recovering_client(b"tok");
        assert_eq!(waf_resume_adopt(handle, recovery, 7, 1_000, 22, 0), 0);
        assert_eq!(
            waf_resume_adopt(handle, recovery, 7, 4, 4, 0),
            INVALID,
            "§7.6: one id, one stream; a second adopt may not overwrite it"
        );
        assert_eq!(
            offsets_of(handle, 7),
            (22, 1_000),
            "the first numbers stand"
        );
        waf_client_free(handle);
    }

    /// §7.4: an id `RESUMED` does not name is not retained, so the stream is
    /// over by name — the host is told, rather than left waiting for bytes that
    /// have no carrier.
    #[test]
    fn a_resumed_without_the_adopted_stream_ends_it_with_a_code() {
        let (handle, recovery) = recovering_client(b"tok");
        assert_eq!(waf_resume_adopt(handle, recovery, 7, 1_000, 22, 0), 0);
        feed_carrier(handle, recovery, &hello_v2_resume(b"tok-2"));
        let _ = carrier_output(handle, recovery);
        feed_carrier(handle, recovery, &resumed_frame(&[]));
        assert_eq!(
            closed_records(handle),
            vec![(7, code::INVALID_STREAM)],
            "absent from `RESUMED` is a reset the host can name"
        );
    }

    /// §7.4: the relay cannot have sent fewer bytes than the host already says it
    /// received. That is a fault on the stream, and the host hears it as one.
    #[test]
    fn an_offset_the_relay_cannot_have_sent_is_a_stream_fault() {
        use crate::wire::resume::StreamState;
        let (handle, recovery) = recovering_client(b"tok");
        assert_eq!(waf_resume_adopt(handle, recovery, 7, 1_000, 22, 0), 0);
        feed_carrier(handle, recovery, &hello_v2_resume(b"tok-2"));
        let _ = carrier_output(handle, recovery);
        feed_carrier(
            handle,
            recovery,
            &resumed_frame(&[StreamState {
                stream: 7,
                recv_offset: 22,
                // The relay claims it sent less than the host already read.
                sent_offset: 999,
                flags: 0,
                code: 0,
            }]),
        );
        assert_eq!(
            closed_records(handle),
            vec![(7, code::PROTOCOL_VIOLATION)],
            "an impossible offset fails loudly instead of shortening the file"
        );
        let mut buf = [0u8; 16];
        assert!(
            unsafe { waf_read(handle, 7, buf.as_mut_ptr(), buf.len()) } < 0,
            "and the id reads nothing afterwards"
        );
    }

    /// §7.4: an adopted stream has no replay buffer here, so a relay that asks
    /// for bytes below what the host says it sent gets `INTERNAL` rather than a
    /// resume with a hole in it.
    #[test]
    fn a_relay_asking_for_bytes_this_host_never_sent_is_refused() {
        use crate::wire::resume::StreamState;
        let (handle, recovery) = recovering_client(b"tok");
        assert_eq!(waf_resume_adopt(handle, recovery, 7, 1_000, 22, 0), 0);
        feed_carrier(handle, recovery, &hello_v2_resume(b"tok-2"));
        let _ = carrier_output(handle, recovery);
        feed_carrier(
            handle,
            recovery,
            &resumed_frame(&[StreamState {
                stream: 7,
                // It took 10 of the 22 bytes the host says it sent.
                recv_offset: 10,
                sent_offset: 1_000,
                flags: 0,
                code: 0,
            }]),
        );
        assert_eq!(
            closed_records(handle),
            vec![(7, code::INTERNAL)],
            "nothing to replay is a refusal, not a hole"
        );
    }

    /// Every refusal `waf_resume_adopt` makes, and the code a host acts on.
    #[test]
    fn adopt_refuses_what_it_cannot_resume() {
        // A host that asked for resumption and was answered by a v1 relay: the
        // capability is there, the session is not the kind that can use it.
        let v1 = unsafe {
            waf_client_new_flags(
                256,
                262_144,
                8_388_608,
                65_536,
                std::ptr::null(),
                0,
                FLAG_RESUME,
            )
        };
        feed(v1, &hello());
        output(v1);
        assert_eq!(
            waf_resume_adopt(v1, 1, 7, 0, 0, 0),
            -(code::BLOCKED_BY_POLICY as i32),
            "§2.3: a v1 session has no `RESUME`"
        );
        waf_client_free(v1);

        let handle = fresh_client_flags(0);
        feed(handle, &hello_v2_resume(b"tok"));
        output(handle);
        let capacity = waf_attach(handle, 0);
        assert!(capacity > 0);
        assert_eq!(
            waf_resume_adopt(handle, capacity as u32, 7, 0, 0, 0),
            -(code::BLOCKED_BY_POLICY as i32),
            "a client that never offered `stream-resume` cannot adopt"
        );
        waf_client_free(handle);

        let (handle, recovery) = recovering_client(b"tok");
        assert_eq!(
            waf_resume_adopt(handle, recovery, 7, 0, 0, 0x04),
            INVALID,
            "a reset stream is not resumable"
        );
        assert_eq!(
            waf_resume_adopt(handle, recovery, 7, 0, 0, 0x08),
            INVALID,
            "an unknown entry flag is a bad argument"
        );
        assert_eq!(
            waf_resume_adopt(handle, recovery, 0, 0, 0, 0),
            INVALID,
            "stream ids start at 1"
        );
        assert_eq!(
            waf_resume_adopt(handle, 99, 7, 0, 0, 0),
            INVALID,
            "a carrier this session does not hold"
        );
        assert_eq!(
            waf_resume_adopt(97_777, recovery, 7, 0, 0, 0),
            INVALID,
            "an unknown handle"
        );
        waf_client_free(handle);
    }

    /// §8.4: the token export copies the chain's token without spending it, and
    /// an empty buffer asks for its length.
    #[test]
    fn the_token_export_copies_without_spending_it() {
        let handle = fresh_client_flags(FLAG_RESUME);
        assert_eq!(
            unsafe { waf_session_token(handle, std::ptr::null_mut(), 0) },
            0,
            "no `HELLO`, no chain"
        );
        feed(handle, &hello_v2_resume(b"tok-chain"));
        assert_eq!(
            unsafe { waf_session_token(handle, std::ptr::null_mut(), 0) },
            b"tok-chain".len() as i32,
            "an empty buffer is how a host sizes its own"
        );
        let mut buf = [0u8; 32];
        let n = unsafe { waf_session_token(handle, buf.as_mut_ptr(), buf.len()) };
        assert_eq!(&buf[..n as usize], b"tok-chain");
        // Copied, not spent: the attach that follows still has one to present.
        let second = waf_attach(handle, 0);
        assert!(second > 0, "the token was not consumed by reading it");
        waf_client_free(handle);
    }

    /// §7.2: an id this session does not hold has no offsets to report.
    #[test]
    fn the_offsets_of_an_unknown_stream_are_missing_not_zero() {
        let handle = fresh_client_flags(FLAG_RESUME);
        feed(handle, &hello_v2_resume(b"tok"));
        let mut buf = [0u8; 8];
        assert_eq!(
            unsafe { waf_stream_offsets(handle, 7, buf.as_mut_ptr()) },
            MISSING
        );
        waf_client_free(handle);
    }

    /// §7.1: the *first* carrier can be the recovery one. That is the shape a
    /// host picking a session up has — one transport, a token, and a stream it
    /// never opened — and the `RESUME` it sends must be the first frame after
    /// the relay's `HELLO`, so the adopt happens before that `HELLO` arrives.
    #[test]
    fn a_primary_carrier_can_be_the_recovery_one_and_names_the_adopted_stream() {
        use crate::wire::resume::StreamState;
        let handle = unsafe {
            waf_client_new_flags(
                256,
                262_144,
                8_388_608,
                65_536,
                b"tok-handed-over".as_ptr(),
                b"tok-handed-over".len(),
                FLAG_RESUME | FLAG_PRIMARY_RESUME,
            )
        };
        assert_ne!(handle, 0);
        // The offer carries both capabilities even though the carrier it rides
        // is the one the session starts on.
        let hello = out_frames(&output(handle));
        assert_eq!(hello.len(), 1);
        assert_eq!(hello[0].0, frame::HELLO);
        let offer = crate::wire::hello::decode(&hello[0].3, crate::wire::caps::Encoding::V1)
            .expect("the offer");
        assert!(offer
            .caps
            .iter()
            .any(|c| c.id == crate::wire::caps::SESSION_RESUME));

        assert_eq!(
            waf_resume_adopt(handle, 0, 7, 1_000, 22, 0),
            0,
            "the primary, by the `0` sentinel, before its `HELLO` settles anything"
        );

        // The relay answers with a token rotation and both capabilities: the
        // adoption is what the `RESUME` now names.
        feed(handle, &hello_v2_resume(b"tok-rotated"));
        let sent = out_frames(&output(handle));
        assert_eq!(sent.len(), 1, "`RESUME` and nothing else");
        assert_eq!(sent[0].0, frame::RESUME);
        let asked = resume_entries(&sent[0].3);
        assert_eq!(asked.len(), 1);
        assert_eq!(asked[0].stream, 7);
        assert_eq!(asked[0].recv_offset, 1_000);
        assert_eq!(asked[0].sent_offset, 22);
        assert_eq!(waf_carrier_awaiting_resumed(handle, 0), 1);

        feed(
            handle,
            &resumed_frame(&[StreamState {
                stream: 7,
                recv_offset: 22,
                sent_offset: 1_000,
                flags: 0,
                code: 0,
            }]),
        );
        assert_eq!(waf_carrier_awaiting_resumed(handle, 0), 0);
        feed(handle, &data(7, b"tail"));
        let mut buf = [0u8; 16];
        assert_eq!(
            unsafe { waf_read(handle, 7, buf.as_mut_ptr(), buf.len()) },
            4
        );
        assert_eq!(&buf[..4], b"tail");
        assert_eq!(offsets_of(handle, 7), (22, 1_004));
        waf_client_free(handle);
    }

    /// A session that settled on version 1 never sends `RESUME`, so a stream
    /// adopted before the answer is ended by name rather than left waiting.
    #[test]
    fn an_adopted_stream_on_a_v1_answer_ends_with_a_code() {
        let handle = unsafe {
            waf_client_new_flags(
                256,
                262_144,
                8_388_608,
                65_536,
                b"tok".as_ptr(),
                3,
                FLAG_RESUME | FLAG_PRIMARY_RESUME,
            )
        };
        assert_eq!(waf_resume_adopt(handle, 0, 7, 1_000, 22, 0), 0);
        feed(handle, &hello());
        assert_eq!(
            closed_records(handle),
            vec![(7, code::INVALID_STREAM)],
            "no `RESUME` was legal, so nothing was retained"
        );
        waf_client_free(handle);
    }

    /// §8.4 against §8.1: the two tokens a `HELLO` carries are different fields.
    /// A host picking a session up has the **chain** token, which rides `session`
    /// — the field a relay reads to join one — and the credential rides `token`.
    /// A client built with only the credential joins nothing, which is exactly the
    /// defect this export exists to make impossible to write by accident.
    #[test]
    fn a_client_built_from_a_session_token_presents_it_in_the_session_field() {
        let session_token = b"sixteen-byte-tok";
        let credential = b"credential";
        let handle = unsafe {
            waf_client_new_session(
                256,
                262_144,
                8_388_608,
                65_536,
                session_token.as_ptr(),
                session_token.len(),
                credential.as_ptr(),
                credential.len(),
                FLAG_PRIMARY_RESUME,
            )
        };
        assert_ne!(handle, 0);
        let hello = out_frames(&output(handle));
        assert_eq!(hello.len(), 1, "the offer is the whole of it");
        assert_eq!(hello[0].0, frame::HELLO);
        // A carrier that presents a token settles version 2 by itself, so the
        // offer is written in the v2 caps encoding (§3.4).
        let offer = crate::wire::hello::decode(&hello[0].3, crate::wire::caps::Encoding::V2)
            .expect("the offer");
        assert_eq!(
            offer.session,
            session_token.to_vec(),
            "the chain token is what a relay joins a session by"
        );
        assert_eq!(
            offer.token,
            credential.to_vec(),
            "and the credential is its own field"
        );
        waf_client_free(handle);

        // An empty session token is not a session to pick up, and one past §8.4's
        // 16 bytes could not be presented either: both answer 0, not a handle.
        let long = [7u8; SESSION_TOKEN_MAX + 1];
        assert_eq!(
            unsafe {
                waf_client_new_session(
                    256,
                    262_144,
                    8_388_608,
                    65_536,
                    std::ptr::null(),
                    0,
                    std::ptr::null(),
                    0,
                    FLAG_PRIMARY_RESUME,
                )
            },
            0
        );
        assert_eq!(
            unsafe {
                waf_client_new_session(
                    256,
                    262_144,
                    8_388_608,
                    65_536,
                    long.as_ptr(),
                    long.len(),
                    std::ptr::null(),
                    0,
                    FLAG_PRIMARY_RESUME,
                )
            },
            0
        );
    }

    /// §8.4: a token the encoder refuses must name its bound and produce **no**
    /// `HELLO`, not a quiet empty one. The swallowing version sent a `HELLO` with
    /// no payload, which reads on the wire as "a session that said nothing" and
    /// passed a test that only looked at capabilities.
    #[test]
    fn an_offer_that_cannot_be_built_names_the_bound_and_sends_nothing() {
        let cfg = crate::Config {
            session_token: vec![7u8; SESSION_TOKEN_MAX + 1],
            ..crate::Config::default()
        };
        let mut client = crate::Client::new(cfg);
        let error = client
            .connection_error_detail()
            .expect("a session that could not offer says why");
        assert_eq!(error.code, code::PROTOCOL_VIOLATION);
        assert_eq!(error.reason, "session token over 16 bytes");
        assert!(!client.is_ready(), "nothing was handshaken");
        assert!(
            out_frames(&client.take_output()).is_empty(),
            "and not one `HELLO` went out"
        );
    }
}
