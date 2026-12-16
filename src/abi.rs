//! The C ABI, for hosts that are not Rust: a browser's JS glue, or a program
//! compiled to WASM and linked against these symbols.
//!
//! Everything crosses the boundary as integers and pointers into WASM memory.
//! No callbacks, no Rust types, no panics across the boundary.
//!
//! Host pattern:
//! ```ignore
//! let cap = waf_alloc(65536);             // buffer inside WASM
//! let h = waf_client_new(256, 262144, 8388608, 65536, 0, 0);
//! waf_on_bytes(h, input_ptr, input_len);
//! // One carrier message may not split a frame, so size the buffer from the
//! // queue: a shorter buffer copies nothing rather than half a frame.
//! let len = waf_pending_output_len(h) as usize;
//! let out = waf_alloc(len);
//! let n = waf_take_output(h, out, len);    // send memory[out..out+n]
//! waf_dealloc(out, len);
//! let count = waf_poll(h, cap, 256);       // ready stream ids, u32 each
//! let n = waf_take_closed(h, cap, 96);     // 6-byte records: stream, code
//! let n = waf_take_resolved(h, cap, 512);  // id, status, then address entries
//! ```
//!
//! Each of the three is taken separately and leftovers stay queued, so a host
//! never loses an answer to a buffer that was too small: `waf_pending_output_len`,
//! `waf_readable_pending`, `waf_closed_pending` and `waf_resolved_len` size the
//! buffer first.

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::Mutex;

use crate::{Client, Config, ConnectOpts, Error, Resolved};

static CLIENTS: Mutex<BTreeMap<u32, Client>> = Mutex::new(BTreeMap::new());
static NEXT_HANDLE: AtomicU32 = AtomicU32::new(1);

/// Local condition: no data available right now. Mirrors `EAGAIN`.
const WOULD_BLOCK: i32 = -11;
/// Local condition: bad argument. Mirrors `EINVAL`.
const INVALID: i32 = -22;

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
    let cfg = Config {
        max_streams: max_streams.max(1),
        init_stream_window: init_stream_window.max(1),
        init_session_window: init_session_window.max(1),
        max_frame: max_frame.max(1024),
        token: bytes(token_ptr, token_len).to_vec(),
    };
    let handle = NEXT_HANDLE.fetch_add(1, Ordering::Relaxed);
    if let Ok(mut clients) = CLIENTS.lock() {
        clients.insert(handle, Client::new(cfg));
        return handle;
    }
    0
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
/// # Safety
/// `host_ptr`/`host_len` must describe a UTF-8 buffer.
#[no_mangle]
pub unsafe extern "C" fn waf_open(
    handle: u32,
    host_ptr: *const u8,
    host_len: usize,
    port: u16,
) -> i32 {
    let host = match std::str::from_utf8(bytes(host_ptr, host_len)) {
        Ok(h) => h.to_string(),
        Err(_) => return INVALID,
    };
    match with(handle, |c| c.open(&host, port, ConnectOpts::default())) {
        None => INVALID,
        Some(Err(e)) => map_err(e),
        Some(Ok(id)) => id as i32,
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
/// # Safety
/// `ptr`/`len` must describe a writable buffer.
#[no_mangle]
pub unsafe extern "C" fn waf_read(handle: u32, stream: u32, ptr: *mut u8, len: usize) -> i32 {
    let out = bytes_mut(ptr, len);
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
}
