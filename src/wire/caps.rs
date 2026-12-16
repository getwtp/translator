//! Capability TLVs (draft 02 §3).
//!
//! One list, two encodings, chosen by the version that settled (§3.4):
//!
//! ```text
//! v1:  entry := id:u8 | len:u8 | value[len]
//! v2:  entry := id:u8 | flags:u8 | len:u8 | value[len]
//! ```
//!
//! The v1 encoding is what both v1 implementations read and write, and it has
//! no flags byte, so `required` needs the v2 shape. A client's version-offering
//! `HELLO` is therefore always v1-encoded and a v1 peer never parses the v2
//! encoding.

use crate::{Error, Result};

pub const CARRIER: u8 = 0x01;
pub const DATAGRAM_RELIABILITY: u8 = 0x02;
pub const PRIORITY: u8 = 0x03;
pub const RESOLVE: u8 = 0x04;
pub const QUOTA: u8 = 0x05;
pub const SESSION_RESUME: u8 = 0x06;
pub const STREAM_RESUME: u8 = 0x07;

/// §3.5: the ids this draft defines. Anything else is unknown (§3.3).
pub const KNOWN: &[u8] = &[
    CARRIER,
    DATAGRAM_RELIABILITY,
    PRIORITY,
    RESOLVE,
    QUOTA,
    SESSION_RESUME,
    STREAM_RESUME,
];

/// §3.2: flags bit 0. Bits 1..7 are reserved, zero on send and ignored here.
pub const REQUIRED: u8 = 0x01;

/// §3.5.1: the carrier values this draft defines. `TCP` is reserved and unbuilt,
/// so it is never advertised and always ignored when received.
pub const CARRIER_WS: u8 = 1;
pub const CARRIER_TCP: u8 = 2;
pub const CARRIER_WEBTRANSPORT: u8 = 3;
pub const CARRIER_WEBTRANSPORT_DATAGRAM: u8 = 4;

/// §3.5's `scope` column: the capabilities that describe one carrier rather than
/// the session. Every other known id is session-scoped and must carry the same
/// value on every carrier of a session.
pub const CARRIER_SCOPED: &[u8] = &[DATAGRAM_RELIABILITY];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Encoding {
    V1,
    V2,
}

impl Encoding {
    /// The negotiated version this encoding belongs to.
    pub fn version(self) -> u16 {
        match self {
            Encoding::V1 => 1,
            Encoding::V2 => 2,
        }
    }
}

/// One capability. Reserved flag bits are dropped on decode, since §3.2 makes
/// them zero on send and meaningless on receive.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Cap {
    pub id: u8,
    pub required: bool,
    pub value: Vec<u8>,
}

impl Cap {
    pub fn new(id: u8, required: bool, value: &[u8]) -> Self {
        Self {
            id,
            required,
            value: value.to_vec(),
        }
    }
}

pub fn encode(caps: &[Cap], encoding: Encoding) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    for cap in caps {
        if cap.value.len() > 255 {
            return Err(Error::protocol("caps value over 255 bytes"));
        }
        out.push(cap.id);
        if encoding == Encoding::V2 {
            out.push(if cap.required { REQUIRED } else { 0 });
        }
        out.push(cap.value.len() as u8);
        out.extend_from_slice(&cap.value);
    }
    Ok(out)
}

pub fn decode(buf: &[u8], encoding: Encoding) -> Result<Vec<Cap>> {
    let mut out = Vec::new();
    let mut o = 0usize;
    while o < buf.len() {
        let id = buf[o];
        o += 1;
        let required = if encoding == Encoding::V2 {
            let flags = *buf.get(o).ok_or_else(|| Error::protocol("short caps"))?;
            o += 1;
            flags & REQUIRED != 0
        } else {
            false
        };
        let len = *buf.get(o).ok_or_else(|| Error::protocol("short caps"))? as usize;
        o += 1;
        let end = o + len;
        if end > buf.len() {
            return Err(Error::protocol("short caps value"));
        }
        out.push(Cap {
            id,
            required,
            value: buf[o..end].to_vec(),
        });
        o = end;
    }
    Ok(out)
}

/// §3.3: the first capability whose id is not `known` and whose `required` bit
/// is set. That is the id an `ERROR`/`NO_COMMON_CAPABILITY` names; an unknown
/// id without the bit is skipped by its length and nothing else happens.
pub fn unknown_required(caps: &[Cap], known: &[u8]) -> Option<u8> {
    caps.iter()
        .find(|cap| cap.required && !known.contains(&cap.id))
        .map(|cap| cap.id)
}
