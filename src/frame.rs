//! Frame encoding and decoding for WTP v1.
//!
//! Wire format (little-endian):
//!   frame := type:u8 | flags:u8 | stream:varint | length:varint | payload[length]
//!
//! A carrier message may hold any number of frames, so decoding is a loop over a
//! buffer and must tolerate a frame split across messages.

use crate::Error;

pub const HELLO: u8 = 0x01;
pub const CONNECT: u8 = 0x02;
pub const DATA: u8 = 0x03;
pub const WINDOW: u8 = 0x04;
pub const FIN: u8 = 0x05;
pub const RESET: u8 = 0x06;
pub const DATAGRAM: u8 = 0x07;
pub const PING: u8 = 0x08;
pub const PONG: u8 = 0x09;
pub const GOAWAY: u8 = 0x0a;
pub const ERROR: u8 = 0x0b;
pub const RESOLVE: u8 = 0x0c;
pub const RESOLVED: u8 = 0x0d;
pub const EXT: u8 = 0x0e;
/// draft 02 §4: above every v1 id, so a v1 peer reads them as unknown frames it
/// ignores rather than as anything it must answer.
pub const RESUME: u8 = 0x0f;
pub const RESUMED: u8 = 0x10;

pub const FIN_FLAG: u8 = 0x01;

pub const PREFACE: &[u8; 8] = b"WFAR/1\r\n";

#[derive(Debug, Clone, Copy)]
pub struct Frame<'a> {
    pub kind: u8,
    pub flags: u8,
    pub stream: u32,
    pub payload: &'a [u8],
}

pub fn put_varint(out: &mut Vec<u8>, mut value: u32) {
    while value >= 0x80 {
        out.push((value as u8 & 0x7f) | 0x80);
        value >>= 7;
    }
    out.push(value as u8);
}

pub fn get_varint(buf: &[u8]) -> Result<(u32, usize), Error> {
    let mut value: u64 = 0;
    let mut shift = 0;
    let mut count = 0;
    for (i, &byte) in buf.iter().enumerate() {
        if count == 5 {
            return Err(Error::protocol("varint too long"));
        }
        value |= ((byte & 0x7f) as u64) << shift;
        shift += 7;
        count += 1;
        if byte & 0x80 == 0 {
            if count > 1 && byte == 0 {
                return Err(Error::protocol("non-minimal varint"));
            }
            if value > u32::MAX as u64 {
                return Err(Error::protocol("varint overflow"));
            }
            return Ok((value as u32, i + 1));
        }
    }
    Err(Error::protocol("truncated varint"))
}

pub fn put_frame(out: &mut Vec<u8>, kind: u8, flags: u8, stream: u32, payload: &[u8]) {
    out.push(kind);
    out.push(flags);
    put_varint(out, stream);
    put_varint(out, payload.len() as u32);
    out.extend_from_slice(payload);
}

/// Returns `None` when the buffer holds only part of a frame.
pub fn parse_frame(buf: &[u8], max_frame: usize) -> Result<Option<(Frame<'_>, usize)>, Error> {
    if buf.len() < 2 {
        return Ok(None);
    }
    let kind = buf[0];
    let flags = buf[1];
    let (stream, used) = get_varint(&buf[2..])?;
    let mut offset = 2 + used;
    let (len, used) = get_varint(&buf[offset..])?;
    offset += used;
    let len = len as usize;
    if len > max_frame {
        return Err(Error::new(crate::code::FRAME_TOO_LARGE, "frame too large"));
    }
    if buf.len() < offset + len {
        return Ok(None);
    }
    Ok(Some((
        Frame {
            kind,
            flags,
            stream,
            payload: &buf[offset..offset + len],
        },
        offset + len,
    )))
}

pub fn put_string(out: &mut Vec<u8>, s: &str) -> Result<(), Error> {
    let bytes = s.as_bytes();
    if bytes.len() > 255 {
        return Err(Error::protocol("string too long"));
    }
    out.push(bytes.len() as u8);
    out.extend_from_slice(bytes);
    Ok(())
}

pub fn get_string(buf: &[u8], offset: &mut usize) -> Result<String, Error> {
    if *offset >= buf.len() {
        return Err(Error::protocol("truncated string"));
    }
    let len = buf[*offset] as usize;
    *offset += 1;
    if *offset + len > buf.len() {
        return Err(Error::protocol("truncated string"));
    }
    let s = std::str::from_utf8(&buf[*offset..*offset + len])
        .map_err(|_| Error::protocol("invalid utf-8"))?
        .to_string();
    *offset += len;
    Ok(s)
}

pub fn put_u16(out: &mut Vec<u8>, v: u16) {
    out.extend_from_slice(&v.to_le_bytes());
}
pub fn put_u32(out: &mut Vec<u8>, v: u32) {
    out.extend_from_slice(&v.to_le_bytes());
}

pub fn get_u16(buf: &[u8], offset: &mut usize) -> Result<u16, Error> {
    if *offset + 2 > buf.len() {
        return Err(Error::protocol("truncated u16"));
    }
    let v = u16::from_le_bytes([buf[*offset], buf[*offset + 1]]);
    *offset += 2;
    Ok(v)
}

pub fn get_u32(buf: &[u8], offset: &mut usize) -> Result<u32, Error> {
    if *offset + 4 > buf.len() {
        return Err(Error::protocol("truncated u32"));
    }
    let v = u32::from_le_bytes([
        buf[*offset],
        buf[*offset + 1],
        buf[*offset + 2],
        buf[*offset + 3],
    ]);
    *offset += 4;
    Ok(v)
}
