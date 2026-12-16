#![allow(dead_code)]

//! A relay the tests can talk to, and the helpers that read what a client says.
//!
//! Everything here goes through the crate's public API, so the interop matrix
//! and the carrier tests exercise the same surface a host does.

use wtp::wire::caps::{Cap, Encoding};
use wtp::wire::{hello, MAX_DATAGRAM_V2, VERSION_V2};
use wtp::{frame, Client};

pub const CARRIER: u8 = 1;
pub const PRIORITY: u8 = 3;
pub const RESOLVE: u8 = 4;

pub fn cap(id: u8, required: bool, value: &[u8]) -> Cap {
    Cap::new(id, required, value)
}

/// A relay's `HELLO` for one carrier, preface included. `session` is the token
/// it issues, which is what a client attaches its next carrier with.
pub fn relay_hello(version: u16, session: &[u8], caps: &[Cap], session_window: u32) -> Vec<u8> {
    let encoding = if version >= VERSION_V2 {
        Encoding::V2
    } else {
        Encoding::V1
    };
    let h = hello::Hello {
        version,
        session: session.to_vec(),
        token: Vec::new(),
        max_streams: 256,
        init_stream_window: 4096,
        init_session_window: session_window,
        max_frame: 65_536,
        max_datagram: if version >= VERSION_V2 {
            MAX_DATAGRAM_V2
        } else {
            0
        },
        caps: caps.to_vec(),
    };
    let mut out = frame::PREFACE.to_vec();
    frame::put_frame(
        &mut out,
        frame::HELLO,
        0,
        0,
        &hello::encode(&h, encoding).unwrap(),
    );
    out
}

/// A v1 relay's answer: version 1, no session, v1-encoded caps.
pub fn v1_relay(session_window: u32) -> Vec<u8> {
    relay_hello(1, b"", &[], session_window)
}

/// A v2 relay's answer that advertises one `ws` carrier and issues `session`.
pub fn v2_relay(session: &[u8], caps: &[Cap], session_window: u32) -> Vec<u8> {
    let mut all = vec![cap(CARRIER, false, &[1])];
    all.extend_from_slice(caps);
    relay_hello(2, session, &all, session_window)
}

/// What the client wants to send: `(kind, flags, stream, payload)`.
pub fn frames(bytes: &[u8]) -> Vec<(u8, u8, u32, Vec<u8>)> {
    let mut buf = bytes;
    if buf.starts_with(frame::PREFACE) {
        buf = &buf[frame::PREFACE.len()..];
    }
    let mut out = Vec::new();
    let mut offset = 0;
    while offset < buf.len() {
        let (f, used) = frame::parse_frame(&buf[offset..], 1 << 20)
            .expect("parse")
            .expect("frame");
        out.push((f.kind, f.flags, f.stream, f.payload.to_vec()));
        offset += used;
    }
    out
}

/// The `HELLO` the primary carrier offered, as `(version, session, caps)`.
///
/// Its caps are read with the v1 encoding whatever its version field says: §3.4
/// makes a client's version-offering `HELLO` v1-encoded on purpose, so a v1 peer
/// can parse it.
pub fn offer(client: &mut Client) -> (u16, Vec<u8>, Vec<Cap>) {
    let out = client.take_output();
    let f = frames(&out);
    assert_eq!(f.len(), 1, "the preface and one HELLO");
    assert_eq!(f[0].0, frame::HELLO);
    hello_fields(&f[0].3, Encoding::V1)
}

/// The same for one attached carrier, whose caps are v2-encoded because the
/// session already knows it is v2 (§3.4).
pub fn carrier_offer(client: &mut Client, carrier: u32) -> (u16, Vec<u8>, Vec<Cap>) {
    let out = client.take_carrier_output(carrier);
    let f = frames(&out);
    assert_eq!(f.len(), 1, "the preface and one HELLO");
    assert_eq!(f[0].0, frame::HELLO);
    hello_fields(&f[0].3, Encoding::V2)
}

/// `(version, session token, caps)` out of a `HELLO` payload, with the caps
/// encoding the caller knows the frame was written with.
pub fn hello_fields(payload: &[u8], encoding: Encoding) -> (u16, Vec<u8>, Vec<Cap>) {
    let mut o = 0usize;
    let version = frame::get_u16(payload, &mut o).unwrap();
    let session_len = payload[o] as usize;
    o += 1;
    let session = payload[o..o + session_len].to_vec();
    o += session_len;
    let token_len = frame::get_u16(payload, &mut o).unwrap() as usize;
    o += token_len;
    o += 4 * 4 + 2; // limits and max_datagram
    let (caps_len, used) = frame::get_varint(&payload[o..]).unwrap();
    o += used;
    let caps = wtp::wire::caps::decode(&payload[o..o + caps_len as usize], encoding).unwrap();
    (version, session, caps)
}

pub fn one(kind: u8, flags: u8, id: u32, payload: &[u8]) -> Vec<u8> {
    let mut msg = Vec::new();
    frame::put_frame(&mut msg, kind, flags, id, payload);
    msg
}

/// The frame ids draft 02 adds: a peer that selected version 1 must never see one
/// (§2.3), and `DATAGRAM` is the only one v1 already has an id for.
pub fn is_v2_only(kind: u8) -> bool {
    matches!(kind, frame::DATAGRAM | frame::RESUME | frame::RESUMED)
}

pub fn goaway(last_stream: u32, code: u16, reason: &str) -> Vec<u8> {
    let mut payload = Vec::new();
    frame::put_varint(&mut payload, last_stream);
    frame::put_u16(&mut payload, code);
    payload.push(reason.len() as u8);
    payload.extend_from_slice(reason.as_bytes());
    one(frame::GOAWAY, 0, 0, &payload)
}

pub fn window(stream: u32, increment: u32) -> Vec<u8> {
    one(frame::WINDOW, 0, stream, &increment.to_le_bytes())
}
