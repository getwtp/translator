use std::fs;

use serde_json::Value;
use sha2::{Digest, Sha256};
use wtp::{frame, Client, Config, ConnectOpts};

// The vectors are vendored into this crate so it can leave the repository they
// were written in. The copy here is what the tests read; the contract's copy is
// the source, and two tests keep the copy honest: the digest below pins the
// bytes it was vendored from, which fails wherever this crate is checked out
// alone, and `the_vendored_vectors_are_the_contract` compares against
// `spec/vectors.json` directly wherever both copies exist.
//
// SHA-256 of `spec/vectors.json` at the commit this copy was taken from, as
// the contract repository stores it. Bumped only in the commit that re-vendors
// the file, never to make a failing test green.
const VENDORED_SHA256: &str = "090d4540d88a954a3a41343d860e07e863efddbecca84020c1811ed414b9af35";

fn load() -> Value {
    serde_json::from_str(include_str!("vectors.json")).expect("parse vectors")
}

fn hex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("hex"))
        .collect()
}

/// The bytes with line endings normalised to LF: a Windows checkout reads the
/// file with CRLF, CI reads it with LF, and JSON says nothing either way.
fn contract_bytes(bytes: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'\r' && bytes.get(i + 1) == Some(&b'\n') {
            i += 1;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    out
}

fn sha256_hex(bytes: &[u8]) -> String {
    let mut hash = Sha256::new();
    hash.update(bytes);
    hash.finalize()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect::<String>()
}

#[test]
fn the_vendored_vectors_are_the_pinned_contract() {
    // The parity test below only runs where both copies exist, and after the
    // split they never do in this repository. The digest is what fails here:
    // an edit to the vendored file, or a contract change nobody followed,
    // breaks it wherever the crate is checked out.
    assert_eq!(
        sha256_hex(&contract_bytes(include_bytes!("vectors.json"))),
        VENDORED_SHA256,
        "translator/tests/vectors.json is not the copy that was vendored: \
         re-copy spec/vectors.json from the contract repository and bump \
         VENDORED_SHA256 in the same commit"
    );
}

#[test]
fn the_vendored_vectors_are_the_contract() {
    let contract = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../spec/vectors.json");
    // Absent once this crate is its own repository: the digest above is the
    // check there, and the contract repository runs its own parity check.
    if !contract.exists() {
        return;
    }
    let source = fs::read(&contract).expect("read spec/vectors.json");
    assert_eq!(
        contract_bytes(&source),
        contract_bytes(include_str!("vectors.json").as_bytes()),
        "translator/tests/vectors.json is stale"
    );
}

#[test]
fn varints_match_the_shared_vectors() {
    let v = load();
    for entry in v["varints"].as_array().unwrap() {
        let value = entry["value"].as_u64().unwrap() as u32;
        let expected = entry["hex"].as_str().unwrap();

        let mut out = Vec::new();
        frame::put_varint(&mut out, value);
        assert_eq!(hex(expected), out, "encode {value}");

        let (decoded, used) = frame::get_varint(&hex(expected)).expect("decode");
        assert_eq!(value, decoded, "decode {value}");
        assert_eq!(used, expected.len() / 2);
    }
}

#[test]
fn invalid_varints_are_rejected() {
    let v = load();
    for entry in v["invalidVarints"].as_array().unwrap() {
        let bytes = hex(entry["hex"].as_str().unwrap());
        assert!(
            frame::get_varint(&bytes).is_err(),
            "{} ({}) should be rejected",
            entry["hex"],
            entry["why"]
        );
    }
}

#[test]
fn frames_match_the_shared_vectors() {
    let v = load();
    for entry in v["frames"].as_array().unwrap() {
        let bytes = hex(entry["hex"].as_str().unwrap());
        let (f, used) = frame::parse_frame(&bytes, 65536)
            .unwrap()
            .expect("complete frame");
        assert_eq!(used, bytes.len(), "{} length", entry["name"]);
        assert_eq!(
            f.kind as u64,
            entry["type"].as_u64().unwrap(),
            "{} type",
            entry["name"]
        );
        assert_eq!(
            f.flags as u64,
            entry["flags"].as_u64().unwrap(),
            "{} flags",
            entry["name"]
        );
        assert_eq!(
            f.stream as u64,
            entry["stream"].as_u64().unwrap(),
            "{} stream",
            entry["name"]
        );
        assert_eq!(
            f.payload,
            &hex(entry["payloadHex"].as_str().unwrap())[..],
            "{} payload",
            entry["name"]
        );
    }
}

#[test]
fn coalesced_frames_decode_in_order() {
    let v = load();
    let bytes = hex(v["coalesced"]["hex"].as_str().unwrap());
    let expected = v["coalesced"]["count"].as_u64().unwrap() as usize;

    let mut count = 0;
    let mut offset = 0;
    while offset < bytes.len() {
        let (f, used) = frame::parse_frame(&bytes[offset..], 65536)
            .unwrap()
            .expect("frame");
        if count == 0 {
            assert_eq!(f.kind, frame::DATA);
            assert_eq!(f.payload, b"a");
        }
        count += 1;
        offset += used;
    }
    assert_eq!(expected, count);
}

/// A relay's `HELLO` with the defaults the vectors name, so the client reaches
/// the state where it may send a `CONNECT`.
fn peer_hello() -> Vec<u8> {
    let mut payload = Vec::new();
    frame::put_u16(&mut payload, 1);
    payload.push(0);
    frame::put_u16(&mut payload, 0);
    frame::put_u32(&mut payload, 256);
    frame::put_u32(&mut payload, 262_144);
    frame::put_u32(&mut payload, 8_388_608);
    frame::put_u32(&mut payload, 65_536);
    frame::put_u16(&mut payload, 0);
    frame::put_varint(&mut payload, 0);

    let mut out = frame::PREFACE.to_vec();
    frame::put_frame(&mut out, frame::HELLO, 0, 0, &payload);
    out
}

/// Whatever the client wants to send, as (kind, flags, stream, payload).
fn frames_of(bytes: &[u8]) -> Vec<(u8, u8, u32, Vec<u8>)> {
    let buf = match bytes.strip_prefix(&frame::PREFACE[..]) {
        Some(rest) => rest,
        None => bytes,
    };
    let mut out = Vec::new();
    let mut offset = 0;
    while offset < buf.len() {
        let (f, used) = frame::parse_frame(&buf[offset..], 1 << 20)
            .unwrap()
            .expect("frame");
        out.push((f.kind, f.flags, f.stream, f.payload.to_vec()));
        offset += used;
    }
    out
}

#[test]
fn hello_vector_matches_the_encoder() {
    // §16's HELLO round-trip: empty session, empty token, default limits. The
    // vector is the only thing that pins those bytes, so each field is read
    // back against it rather than trusted to the encoder that wrote it.
    let v = load();
    let want = &v["hello"];

    let mut c = Client::new(Config::default());
    let sent = frames_of(&c.take_output());
    assert_eq!(sent.len(), 1, "the preface and nothing else");
    let (kind, flags, stream, payload) = &sent[0];
    assert_eq!(*kind, frame::HELLO);
    assert_eq!(*flags, 0);
    assert_eq!(*stream, 0);

    let mut o = 0usize;
    let field = |got: u32, name: &str, want: &Value| {
        assert_eq!(got as u64, want[name].as_u64().unwrap(), "{name}");
    };
    field(
        frame::get_u16(payload, &mut o).unwrap() as u32,
        "version",
        want,
    );
    let session_len = payload[o];
    o += 1;
    assert_eq!(session_len, 0, "empty session token");
    let token_len = frame::get_u16(payload, &mut o).unwrap();
    assert_eq!(token_len, 0, "empty token");
    field(frame::get_u32(payload, &mut o).unwrap(), "maxStreams", want);
    field(
        frame::get_u32(payload, &mut o).unwrap(),
        "initStreamWindow",
        want,
    );
    field(
        frame::get_u32(payload, &mut o).unwrap(),
        "initSessionWindow",
        want,
    );
    field(frame::get_u32(payload, &mut o).unwrap(), "maxFrame", want);
    field(
        frame::get_u16(payload, &mut o).unwrap() as u32,
        "maxDatagram",
        want,
    );
    let (caps, used) = frame::get_varint(&payload[o..]).unwrap();
    assert_eq!(caps, 0, "no capabilities in v1");
    o += used;
    assert_eq!(o, payload.len(), "no bytes the vectors do not describe");
}

#[test]
fn connect_vector_matches_the_encoder() {
    let v = load();
    let want = &v["connect"];
    let host = want["host"].as_str().unwrap();
    let port = want["port"].as_u64().unwrap() as u16;

    let mut c = Client::new(Config::default());
    c.on_bytes(&peer_hello()).unwrap();
    c.take_output();
    let id = c.open(host, port, ConnectOpts::default()).unwrap();

    let sent = frames_of(&c.take_output());
    assert_eq!(sent.len(), 1);
    let (kind, _, stream, payload) = &sent[0];
    assert_eq!(*kind, frame::CONNECT);
    assert_eq!(*stream, id);

    let mut o = 0usize;
    assert_eq!(payload[o] as u64, want["proto"].as_u64().unwrap(), "proto");
    o += 1;
    assert_eq!(
        frame::get_u16(payload, &mut o).unwrap() as u64,
        want["port"].as_u64().unwrap(),
        "port"
    );
    assert_eq!(frame::get_string(payload, &mut o).unwrap(), host, "host");
    let (options, used) = frame::get_varint(&payload[o..]).unwrap();
    assert_eq!(options, 0, "no option asked for, none sent");
    o += used;
    assert_eq!(o, payload.len());

    // The vectors' CONNECT carries an address literal, which §4.2 lets a
    // client claim so the relay does not resolve the name itself.
    let ip = hex(want["ipHex"].as_str().unwrap());
    assert_eq!(want["ip"].as_str().unwrap(), "93.184.216.34");
    c.open(
        host,
        port,
        ConnectOpts {
            ip: Some(ip.clone()),
            ..Default::default()
        },
    )
    .unwrap();

    let sent = frames_of(&c.take_output());
    let payload = &sent[0].3;
    let mut o = 0usize;
    o += 1;
    frame::get_u16(payload, &mut o).unwrap();
    frame::get_string(payload, &mut o).unwrap();
    let (options, used) = frame::get_varint(&payload[o..]).unwrap();
    assert_eq!(options as usize, 2 + ip.len(), "one option, type and len");
    o += used;
    assert_eq!(payload[o], 0x01, "ip option");
    assert_eq!(payload[o + 1] as usize, ip.len());
    assert_eq!(&payload[o + 2..], &ip[..]);
}
