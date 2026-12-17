//! The payloads this half writes and reads. The wire codecs live in
//! [`crate::wire`]; this is the session's use of them.

use crate::frame;
use crate::wire::connect;
use crate::{Error, Result};

use super::{ConnectOpts, Resolved};

/// `CONNECT` payload: proto, port, host, then TLV options.
///
/// Every option is length-prefixed with one byte, so every value is checked
/// against that byte in the codec. A value that does not fit is an error the
/// caller can see, never a wrapped length that makes the relay read the value's
/// bytes as further options.
pub fn connect_payload(proto: u8, host: &str, port: u16, opts: &ConnectOpts) -> Result<Vec<u8>> {
    connect::encode(proto, host, port, opts)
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

    // One entry is at least five bytes before its address, so the payload is the
    // bound on how many this frame can name.
    let mut addrs = Vec::with_capacity(count.min(payload.len() / 5));
    for _ in 0..count {
        let family = *payload
            .get(o)
            .ok_or_else(|| Error::protocol("short address entry"))?;
        o += 1;
        let _ttl = frame::get_u32(payload, &mut o)?;
        let len = if family == 6 { 16 } else { 4 };
        let addr =
            frame::take(payload, &mut o, len).ok_or_else(|| Error::protocol("short address"))?;
        addrs.push((family, addr.to_vec()));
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
    let rest = payload.get(at + 1..).unwrap_or(&[]);
    &rest[..(len as usize).min(rest.len())]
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
