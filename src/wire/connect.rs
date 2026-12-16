//! `CONNECT` (draft 01 §4.2, extended by draft 02 §6).
//!
//! `proto = 1` opens a TCP stream; `proto = 2` one connected UDP association.
//! The options keep the v1 TLV shape (`type:u8 | len:u8 | value`) in both
//! versions, and `ip` is 4 bytes for IPv4 or 16 for IPv6 with every byte used
//! (§6.2).

use crate::frame;
use crate::{Error, Result};

pub const TCP: u8 = 1;
pub const UDP: u8 = 2;

pub const IP: u8 = 0x01;
pub const WEIGHT: u8 = 0x02;
pub const PARENT: u8 = 0x03;
pub const TAG: u8 = 0x04;

/// §4.2: the weight a stream gets when the option is absent.
pub const DEFAULT_WEIGHT: u8 = 16;
/// §12: the longest tag, before its own length byte.
pub const MAX_TAG: usize = 64;

#[derive(Debug, Clone, Default)]
pub struct ConnectOpts {
    /// IPv4 (4 bytes) or IPv6 (16 bytes). The relay MUST NOT resolve when present.
    pub ip: Option<Vec<u8>>,
    /// Scheduling weight, 1..=255 (draft 01 §9). Advisory unless the relay
    /// advertises `priority = 1` (draft 02 §3.5).
    pub weight: Option<u8>,
    /// The stream whose completion this one waits behind: a relay that honours
    /// `priority` never serves this stream ahead of a live parent.
    pub parent: Option<u32>,
    /// Opaque label for logs and attribution.
    pub tag: Option<String>,
}

/// A decoded `CONNECT`. The options stay raw so one this version does not know
/// survives a decode/encode round trip.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Connect {
    pub proto: u8,
    pub port: u16,
    pub host: String,
    pub opts: Vec<(u8, Vec<u8>)>,
}

impl Connect {
    pub fn option(&self, kind: u8) -> Option<&[u8]> {
        self.opts
            .iter()
            .find(|(k, _)| *k == kind)
            .map(|(_, v)| &v[..])
    }

    /// §4.2, §6.2: the address literal in full — 4 bytes or 16, never truncated.
    pub fn ip(&self) -> Option<&[u8]> {
        self.option(IP)
    }

    /// §4.2: the scheduling weight, or its default when the option is absent.
    pub fn weight(&self) -> u8 {
        self.option(WEIGHT)
            .and_then(|v| v.first().copied())
            .unwrap_or(DEFAULT_WEIGHT)
    }

    /// §4.2: the stream this one waits behind, when it named one.
    pub fn parent(&self) -> Option<u32> {
        self.option(PARENT)
            .and_then(|v| frame::get_varint(v).ok())
            .map(|(id, _)| id)
    }

    /// The `tag` option, which is a `string` inside the option value (§4.2).
    pub fn tag(&self) -> Option<&str> {
        let value = self.option(TAG)?;
        let len = *value.first()? as usize;
        std::str::from_utf8(value.get(1..1 + len)?).ok()
    }
}

pub fn encode(proto: u8, host: &str, port: u16, opts: &ConnectOpts) -> Result<Vec<u8>> {
    if proto != TCP && proto != UDP {
        return Err(Error::protocol("connect proto must be 1 or 2"));
    }
    let mut p = Vec::new();
    p.push(proto);
    frame::put_u16(&mut p, port);
    frame::put_string(&mut p, host)?;

    let tlvs = options(opts)?;
    frame::put_varint(&mut p, tlvs.len() as u32);
    p.extend_from_slice(&tlvs);
    Ok(p)
}

pub fn parse(payload: &[u8]) -> Result<Connect> {
    let mut o = 0usize;
    let proto = *payload
        .first()
        .ok_or_else(|| Error::protocol("short connect"))?;
    o += 1;
    let port = frame::get_u16(payload, &mut o)?;
    let host = frame::get_string(payload, &mut o)?;

    let (opts_len, used) = frame::get_varint(&payload[o..])?;
    o += used;
    let end = o + opts_len as usize;
    if end > payload.len() {
        return Err(Error::protocol("short connect options"));
    }
    if end != payload.len() {
        return Err(Error::protocol("trailing bytes after connect options"));
    }

    Ok(Connect {
        proto,
        port,
        host,
        opts: parse_options(&payload[o..end])?,
    })
}

fn options(opts: &ConnectOpts) -> Result<Vec<u8>> {
    let mut tlvs = Vec::new();
    if let Some(ip) = &opts.ip {
        // §4.2: an address literal is 4 or 16 bytes, nothing else.
        if ip.len() != 4 && ip.len() != 16 {
            return Err(Error::protocol("connect ip must be 4 or 16 bytes"));
        }
        put_option(&mut tlvs, IP, ip)?;
    }
    if let Some(weight) = opts.weight {
        // §4.2 and §9: weight is a scheduling weight, 1..=255.
        if weight == 0 {
            return Err(Error::protocol("connect weight must be 1..=255"));
        }
        put_option(&mut tlvs, WEIGHT, &[weight])?;
    }
    if let Some(parent) = opts.parent {
        // §4.2: the parent is a varint, so the option value is that encoding.
        let mut value = Vec::new();
        frame::put_varint(&mut value, parent);
        put_option(&mut tlvs, PARENT, &value)?;
    }
    if let Some(tag) = &opts.tag {
        // §12 bounds a tag at 64 bytes, and the value is a string, whose own
        // length byte has to hold one more than that.
        if tag.len() > MAX_TAG {
            return Err(Error::protocol("connect tag over 64 bytes"));
        }
        let mut t = Vec::new();
        frame::put_string(&mut t, tag)?;
        put_option(&mut tlvs, TAG, &t)?;
    }
    Ok(tlvs)
}

fn parse_options(buf: &[u8]) -> Result<Vec<(u8, Vec<u8>)>> {
    let mut out = Vec::new();
    let mut o = 0usize;
    while o < buf.len() {
        let kind = buf[o];
        let len = *buf
            .get(o + 1)
            .ok_or_else(|| Error::protocol("short connect option"))? as usize;
        o += 2;
        let end = o + len;
        if end > buf.len() {
            return Err(Error::protocol("short connect option value"));
        }
        // §6.2: a width that is neither 4 nor 16 is a malformed CONNECT, not an
        // address to resolve the host for instead.
        if kind == IP && len != 4 && len != 16 {
            return Err(Error::protocol("connect ip must be 4 or 16 bytes"));
        }
        out.push((kind, buf[o..end].to_vec()));
        o = end;
    }
    Ok(out)
}

/// One option: `type:u8 | len:u8 | value`. The length is checked at the encode
/// boundary, so no option goes out with a length byte that disagrees with the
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
