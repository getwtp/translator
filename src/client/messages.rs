use crate::frame;
use crate::wire::caps::Encoding;
use crate::wire::{connect, hello};
use crate::{Error, Result};

use super::{Config, ConnectOpts, Resolved};

/// Payload of a `HELLO` frame. The client sends the highest version it speaks;
/// the relay answers with the version it chose.
///
/// A v1 client writes v1 caps: §3.4 of draft 02 makes that the encoding of
/// every version-offering `HELLO`, so a v1 peer parses it unchanged.
pub fn hello_payload(cfg: &Config) -> Vec<u8> {
    let h = hello::Hello {
        version: crate::VERSION,
        session: Vec::new(),
        // §4.1 bounds the credential at 256 bytes. A longer one is cut here
        // rather than wrapped into a length byte that disagrees with the bytes
        // behind it.
        token: cfg.token.iter().take(MAX_TOKEN).copied().collect(),
        max_streams: cfg.max_streams,
        init_stream_window: cfg.init_stream_window,
        init_session_window: cfg.init_session_window,
        max_frame: cfg.max_frame,
        max_datagram: 0, // reserved in v1
        caps: Vec::new(),
    };
    // Every field above is inside the encoder's limits by construction: no
    // session token, at most MAX_TOKEN bytes of credential, version 1 with no
    // datagrams, and no capabilities.
    hello::encode(&h, Encoding::V1).unwrap_or_default()
}

/// §4.1: the longest auth token a `HELLO` may carry.
const MAX_TOKEN: usize = 256;

#[derive(Debug, Clone, Copy)]
pub struct PeerHello {
    pub version: u16,
    pub max_streams: u32,
    pub init_stream_window: u32,
    pub session_window: u32,
    pub max_frame: u32,
}

pub fn parse_hello(payload: &[u8]) -> Result<PeerHello> {
    let h = hello::decode(payload, Encoding::V1)?;
    Ok(PeerHello {
        version: h.version,
        max_streams: h.max_streams,
        init_stream_window: h.init_stream_window,
        session_window: h.init_session_window,
        max_frame: h.max_frame,
    })
}

/// `CONNECT` payload: proto, port, host, then TLV options.
///
/// Every option is length-prefixed with one byte, so every value is checked
/// against that byte in the codec. A value that does not fit is an error the
/// caller can see, never a wrapped length that makes the relay read the value's
/// bytes as further options.
pub fn connect_payload(host: &str, port: u16, opts: &ConnectOpts) -> Result<Vec<u8>> {
    connect::encode(connect::TCP, host, port, opts)
}

pub fn resolve_payload(id: u32, host: &str) -> Result<Vec<u8>> {
    let mut p = Vec::new();
    frame::put_u32(&mut p, id);
    p.push(3); // want both A and AAAA
    frame::put_string(&mut p, host)?;
    Ok(p)
}

pub fn parse_resolved(payload: &[u8]) -> Result<Resolved> {
    let mut o = 0usize;
    let id = frame::get_u32(payload, &mut o)?;
    let status = *payload
        .get(o)
        .ok_or_else(|| Error::protocol("short resolved"))?;
    o += 1;
    let count = *payload
        .get(o)
        .ok_or_else(|| Error::protocol("short resolved"))? as usize;
    o += 1;

    let mut addrs = Vec::with_capacity(count);
    for _ in 0..count {
        let family = *payload
            .get(o)
            .ok_or_else(|| Error::protocol("short address entry"))?;
        o += 1;
        let _ttl = frame::get_u32(payload, &mut o)?;
        let len = if family == 6 { 16 } else { 4 };
        if o + len > payload.len() {
            return Err(Error::protocol("short address"));
        }
        addrs.push((family, payload[o..o + len].to_vec()));
        o += len;
    }

    Ok(Resolved { id, status, addrs })
}

/// §12: max `reason` length, in bytes.
pub const MAX_REASON: usize = 128;

/// The `reason:string` that follows a code in `RESET`, `GOAWAY` and `ERROR`:
/// one length byte plus that many bytes. Short, absent or overlong lengths are
/// read as whatever bytes are actually there rather than failing the frame —
/// the code travelled with it and is the part a host acts on.
pub fn parse_reason(payload: &[u8], at: usize) -> &[u8] {
    let Some(&len) = payload.get(at) else {
        return &[];
    };
    let start = (at + 1).min(payload.len());
    let end = (start + len as usize).min(payload.len());
    &payload[start..end]
}

/// `RESET` payload: code plus an empty reason string.
pub fn reset_payload(code: u16) -> Vec<u8> {
    let mut p = Vec::new();
    frame::put_u16(&mut p, code);
    p.push(0);
    p
}

/// `ERROR` payload: the same `code:u16, reason:string` layout as `RESET` (§4.8),
/// with the reason §12 bounds so a long one cannot overflow its length byte.
pub fn error_payload(code: u16, reason: &str) -> Vec<u8> {
    let mut p = Vec::new();
    frame::put_u16(&mut p, code);
    let mut end = reason.len().min(MAX_REASON);
    while !reason.is_char_boundary(end) {
        end -= 1;
    }
    p.push(end as u8);
    p.extend_from_slice(&reason.as_bytes()[..end]);
    p
}
