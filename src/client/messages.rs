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
pub fn connect_payload(host: &str, port: u16, opts: &ConnectOpts) -> Result<Vec<u8>> {
    let mut p = Vec::new();
    p.push(1); // tcp
    frame::put_u16(&mut p, port);
    frame::put_string(&mut p, host)?;

    let mut tlvs = Vec::new();
    if let Some(ip) = &opts.ip {
        tlvs.push(0x01);
        tlvs.push(ip.len() as u8);
        tlvs.extend_from_slice(ip);
    }
    if let Some(weight) = opts.weight {
        tlvs.push(0x02);
        tlvs.push(1);
        tlvs.push(weight);
    }
    if let Some(tag) = &opts.tag {
        let mut t = Vec::new();
        frame::put_string(&mut t, tag)?;
        tlvs.push(0x04);
        tlvs.push(t.len() as u8);
        tlvs.extend_from_slice(&t);
    }

    frame::put_varint(&mut p, tlvs.len() as u32);
    p.extend_from_slice(&tlvs);
    Ok(p)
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

/// `RESET` payload: code plus an empty reason string.
pub fn reset_payload(code: u16) -> Vec<u8> {
    let mut p = Vec::new();
    frame::put_u16(&mut p, code);
    p.push(0);
    p
}
