use crate::frame;
use crate::{Error, Result};

use super::{Config, ConnectOpts, Resolved};

/// Payload of a `HELLO` frame. The client sends the highest version it speaks;
/// the relay answers with the version it chose.
pub fn hello_payload(cfg: &Config) -> Vec<u8> {
    let mut p = Vec::new();
    frame::put_u16(&mut p, crate::VERSION);
    p.push(0); // session token length, v1 always 0
    frame::put_u16(&mut p, cfg.token.len() as u16);
    p.extend_from_slice(&cfg.token);
    frame::put_u32(&mut p, cfg.max_streams);
    frame::put_u32(&mut p, cfg.init_stream_window);
    frame::put_u32(&mut p, cfg.init_session_window);
    frame::put_u32(&mut p, cfg.max_frame);
    frame::put_u16(&mut p, 0); // max_datagram is reserved in v1
    frame::put_varint(&mut p, 0); // no capabilities in v1
    p
}

#[derive(Debug, Clone, Copy)]
pub struct PeerHello {
    pub version: u16,
    pub max_streams: u32,
    pub init_stream_window: u32,
    pub session_window: u32,
    pub max_frame: u32,
}

pub fn parse_hello(payload: &[u8]) -> Result<PeerHello> {
    let mut o = 0usize;
    let version = frame::get_u16(payload, &mut o)?;

    let session_len = *payload
        .get(o)
        .ok_or_else(|| Error::protocol("short hello"))? as usize;
    o += 1 + session_len;

    let token_len = frame::get_u16(payload, &mut o)? as usize;
    o += token_len;

    let max_streams = frame::get_u32(payload, &mut o)?;
    let init_stream_window = frame::get_u32(payload, &mut o)?;
    let session_window = frame::get_u32(payload, &mut o)?;
    let max_frame = frame::get_u32(payload, &mut o)?;
    let _max_datagram = frame::get_u16(payload, &mut o)?;

    Ok(PeerHello {
        version,
        max_streams,
        init_stream_window,
        session_window,
        max_frame,
    })
}

/// `CONNECT` payload: proto, port, host, then TLV options.
///
/// Every option is length-prefixed with one byte, so every value is checked
/// against that byte here. A value that does not fit is an error the caller can
/// see, never a wrapped length that makes the relay read the value's bytes as
/// further options.
pub fn connect_payload(host: &str, port: u16, opts: &ConnectOpts) -> Result<Vec<u8>> {
    let mut p = Vec::new();
    p.push(1); // tcp
    frame::put_u16(&mut p, port);
    frame::put_string(&mut p, host)?;

    let mut tlvs = Vec::new();
    if let Some(ip) = &opts.ip {
        // §4.2: an address literal is 4 or 16 bytes, nothing else.
        if ip.len() != 4 && ip.len() != 16 {
            return Err(Error::protocol("connect ip must be 4 or 16 bytes"));
        }
        put_option(&mut tlvs, IP_OPTION, ip)?;
    }
    if let Some(weight) = opts.weight {
        // §4.2 and §9: weight is an advisory scheduling weight, 1..=255.
        if weight == 0 {
            return Err(Error::protocol("connect weight must be 1..=255"));
        }
        put_option(&mut tlvs, WEIGHT_OPTION, &[weight])?;
    }
    if let Some(tag) = &opts.tag {
        // §12 bounds a tag at 64 bytes, and the value is a string, whose own
        // length byte has to hold one more than that.
        if tag.len() > MAX_TAG {
            return Err(Error::protocol("connect tag over 64 bytes"));
        }
        let mut t = Vec::new();
        frame::put_string(&mut t, tag)?;
        put_option(&mut tlvs, TAG_OPTION, &t)?;
    }

    frame::put_varint(&mut p, tlvs.len() as u32);
    p.extend_from_slice(&tlvs);
    Ok(p)
}

const IP_OPTION: u8 = 0x01;
const WEIGHT_OPTION: u8 = 0x02;
const TAG_OPTION: u8 = 0x04;

/// §12: max `tag` length, in bytes.
const MAX_TAG: usize = 64;

/// One option: `type:u8 | len:u8 | value`. The length is checked at the encode
/// boundary, so no option can go out with a length byte that disagrees with the
/// bytes behind it.
fn put_option(tlvs: &mut Vec<u8>, kind: u8, value: &[u8]) -> Result<()> {
    let len = match u8::try_from(value.len()) {
        Ok(len) => len,
        Err(_) => return Err(Error::protocol("connect option over 255 bytes")),
    };
    tlvs.push(kind);
    tlvs.push(len);
    tlvs.extend_from_slice(value);
    Ok(())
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
