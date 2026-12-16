//! `HELLO` (draft 01 §4.1, draft 02 §4.1).
//!
//! Same layout in both versions; v2 reads two fields as live rather than
//! reserved (`max_datagram`) and lets the caps list carry flags (§3.4). The
//! caps *encoding* is a separate choice from the `version` field, because a
//! client that offers version 2 still writes v1 caps until the selection is
//! known.

use crate::frame;
use crate::wire::caps::{self, Cap, Encoding};
use crate::wire::{MAX_DATAGRAM_V2, VERSION_V2};
use crate::{Error, Result};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Hello {
    /// Highest version the sender supports, not the version it selected.
    pub version: u16,
    /// Session token from the previous `HELLO`; empty on a fresh connection.
    pub session: Vec<u8>,
    /// Opaque credential. v1 relays may ignore it.
    pub token: Vec<u8>,
    pub max_streams: u32,
    pub init_stream_window: u32,
    pub init_session_window: u32,
    pub max_frame: u32,
    /// Largest `DATAGRAM` payload accepted, `0` for none (§4.1, §11).
    pub max_datagram: u16,
    pub caps: Vec<Cap>,
}

impl Hello {
    /// §11's defaults for a v2 `HELLO`, so a caller can describe one without
    /// restating the numbers.
    pub fn v2(caps: Vec<Cap>) -> Self {
        Self {
            version: VERSION_V2,
            session: Vec::new(),
            token: Vec::new(),
            max_streams: 256,
            init_stream_window: 262_144,
            init_session_window: 8_388_608,
            max_frame: 65_536,
            max_datagram: MAX_DATAGRAM_V2,
            caps,
        }
    }
}

pub fn encode(h: &Hello, encoding: Encoding) -> Result<Vec<u8>> {
    if h.session.len() > 16 {
        return Err(Error::protocol("session token over 16 bytes"));
    }
    if h.token.len() > 256 {
        return Err(Error::protocol("auth token over 256 bytes"));
    }
    if h.version < VERSION_V2 && h.max_datagram != 0 {
        // draft 01 §4.1: reserved in v1 and must be 0 there.
        return Err(Error::protocol("max_datagram is reserved in v1"));
    }

    let mut p = Vec::new();
    frame::put_u16(&mut p, h.version);
    p.push(h.session.len() as u8);
    p.extend_from_slice(&h.session);
    frame::put_u16(&mut p, h.token.len() as u16);
    p.extend_from_slice(&h.token);
    frame::put_u32(&mut p, h.max_streams);
    frame::put_u32(&mut p, h.init_stream_window);
    frame::put_u32(&mut p, h.init_session_window);
    frame::put_u32(&mut p, h.max_frame);
    frame::put_u16(&mut p, h.max_datagram);

    let caps = caps::encode(&h.caps, encoding)?;
    frame::put_varint(&mut p, caps.len() as u32);
    p.extend_from_slice(&caps);
    Ok(p)
}

pub fn decode(payload: &[u8], encoding: Encoding) -> Result<Hello> {
    let mut o = 0usize;
    let version = frame::get_u16(payload, &mut o)?;

    let session_len = *payload
        .get(o)
        .ok_or_else(|| Error::protocol("short hello"))? as usize;
    o += 1;
    if session_len > 16 {
        return Err(Error::protocol("session token over 16 bytes"));
    }
    let session = take(payload, &mut o, session_len)?.to_vec();

    let token_len = frame::get_u16(payload, &mut o)? as usize;
    if token_len > 256 {
        return Err(Error::protocol("auth token over 256 bytes"));
    }
    let token = take(payload, &mut o, token_len)?.to_vec();

    let max_streams = frame::get_u32(payload, &mut o)?;
    let init_stream_window = frame::get_u32(payload, &mut o)?;
    let init_session_window = frame::get_u32(payload, &mut o)?;
    let max_frame = frame::get_u32(payload, &mut o)?;
    let max_datagram = frame::get_u16(payload, &mut o)?;

    let (caps_len, used) = frame::get_varint(&payload[o..])?;
    o += used;
    let caps_bytes = take(payload, &mut o, caps_len as usize)?;
    let caps = caps::decode(caps_bytes, encoding)?;
    if o != payload.len() {
        return Err(Error::protocol("trailing bytes after hello"));
    }

    Ok(Hello {
        version,
        session,
        token,
        max_streams,
        init_stream_window,
        init_session_window,
        max_frame,
        max_datagram,
        caps,
    })
}

fn take<'a>(buf: &'a [u8], o: &mut usize, len: usize) -> Result<&'a [u8]> {
    let end = *o + len;
    if end > buf.len() {
        return Err(Error::protocol("short hello"));
    }
    let slice = &buf[*o..end];
    *o = end;
    Ok(slice)
}
