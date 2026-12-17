//! `RESUME` / `RESUMED` (draft 02 §7).
//!
//! One payload layout serves both frames (§7.3), so the codec and the vectors
//! have one shape. The Frames are only meaningful on a session where both sides
//! advertised `stream-resume` (§7.4); that rule belongs to the session.

use crate::frame;
use crate::{Error, Result};

/// §7.2: entry flags.
pub const FIN_RECEIVED: u8 = 0x01;
pub const FIN_SENT: u8 = 0x02;
pub const RESET: u8 = 0x04;

/// One retained stream: what this side received in order, what it sent in
/// order, how it ended, and the reset code that ended it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StreamState {
    pub stream: u32,
    pub recv_offset: u32,
    pub sent_offset: u32,
    pub flags: u8,
    pub code: u16,
}

pub fn encode(entries: &[StreamState]) -> Result<Vec<u8>> {
    let mut p = Vec::new();
    frame::put_varint(&mut p, entries.len() as u32);
    for e in entries {
        if e.stream == 0 || e.stream > 0x7fff_ffff {
            // §7.2: a stream id is 1..2^31-1, and client streams are the only ones.
            return Err(Error::protocol("resume stream out of range"));
        }
        frame::put_varint(&mut p, e.stream);
        frame::put_varint(&mut p, e.recv_offset);
        frame::put_varint(&mut p, e.sent_offset);
        p.push(e.flags);
        frame::put_u16(&mut p, e.code);
    }
    Ok(p)
}

pub fn decode(payload: &[u8]) -> Result<Vec<StreamState>> {
    let mut o = 0usize;
    let count = frame::get_varint_at(payload, &mut o)?;
    // Each entry is at least six bytes, so a count past what the payload can
    // hold is not a table this frame carries: reserve for the bytes that
    // arrived, never for the count the peer named.
    let mut out = Vec::with_capacity((count as usize).min(payload.len()));
    for _ in 0..count {
        let stream = frame::get_varint_at(payload, &mut o)?;
        let recv_offset = frame::get_varint_at(payload, &mut o)?;
        let sent_offset = frame::get_varint_at(payload, &mut o)?;
        let flags = *payload
            .get(o)
            .ok_or_else(|| Error::protocol("short resume entry"))?;
        o += 1;
        let code = frame::get_u16(payload, &mut o)?;
        if stream == 0 || stream > 0x7fff_ffff {
            return Err(Error::protocol("resume stream out of range"));
        }
        out.push(StreamState {
            stream,
            recv_offset,
            sent_offset,
            flags,
            code,
        });
    }
    if o != payload.len() {
        return Err(Error::protocol("trailing bytes after resume entries"));
    }
    Ok(out)
}

/// §7.4: `recv_offset` above what this side actually sent is a stream fault,
/// never a silent overlap.
pub fn impossible_offset(entry: &StreamState, own_sent: u32) -> bool {
    entry.recv_offset > own_sent
}

/// §7.4: a stream named twice in one frame is a stream fault on that stream.
/// Returns the first repeated id.
pub fn duplicate_stream(entries: &[StreamState]) -> Option<u32> {
    // `entries` is already bounded by what arrived, so its length is the bound.
    let mut seen = Vec::with_capacity(entries.len());
    for e in entries {
        if seen.contains(&e.stream) {
            return Some(e.stream);
        }
        seen.push(e.stream);
    }
    None
}
