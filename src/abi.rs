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
//! let n = waf_take_output(h, cap, 65536);  // send memory[cap..cap+n]
//! let count = waf_poll(h, cap, 256);       // ready stream ids, u32 each
//! ```

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::Mutex;

use crate::{Client, Config, ConnectOpts, Error};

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

/// Copies pending frames into `dst`. Returns the count; leftovers stay queued.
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

/// Writes readable stream ids as `u32` into `dst`. Returns how many.
///
/// # Safety
/// `dst`/`cap` must describe a writable buffer of at least `cap` bytes.
#[no_mangle]
pub unsafe extern "C" fn waf_poll(handle: u32, dst: *mut u8, cap: usize) -> i32 {
    let max = cap / 4;
    let out = bytes_mut(dst, max * 4);
    match take_poll(handle) {
        None => INVALID,
        Some(readable) => {
            let n = readable.len().min(max);
            for (i, id) in readable.iter().take(n).enumerate() {
                out[i * 4..i * 4 + 4].copy_from_slice(&id.to_le_bytes());
            }
            n as i32
        }
    }
}

fn take_poll(handle: u32) -> Option<Vec<u32>> {
    let mut clients = CLIENTS.lock().ok()?;
    let c = clients.get_mut(&handle)?;
    Some(c.poll().readable)
}

fn with<T>(handle: u32, f: impl FnOnce(&mut Client) -> T) -> Option<T> {
    let mut clients = CLIENTS.lock().ok()?;
    let c = clients.get_mut(&handle)?;
    Some(f(c))
}
