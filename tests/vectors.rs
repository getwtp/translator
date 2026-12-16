use std::fs;

use serde_json::Value;
use sha2::{Digest, Sha256};
use wtp::wire::{caps, connect, datagram, hello, resume};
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
const VENDORED_SHA256: &str = "84b64564dd0107f1c4299b627021ebb9602fbca6cceb3719fc98033eddee6673";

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

    // The v1 offer, from a v1-only client: `hello` pins draft 01 §4.1's fields,
    // and a client that offers version 2 writes a different frame on purpose
    // (`the_offer_is_the_pinned_downgrade_vector` below pins that one).
    let mut c = Client::new(Config {
        version: 1,
        ..Config::default()
    });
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
fn the_offer_is_the_pinned_downgrade_vector() {
    // `caps-v1-downgrade` is what the contract says a v2 client's offer looks
    // like: version 2, the v2 datagram default, and a *v1-encoded* caps list, so
    // a v1 relay parses it and answers version 1 (§3.4, §12). Byte-for-byte,
    // because a client that drifts here breaks the only graceful downgrade the
    // protocol has.
    let v = load();
    let want = &v["v2"]["hello"][1];
    assert_eq!(want["name"], "caps-v1-downgrade");

    let mut c = Client::new(Config::default());
    let sent = frames_of(&c.take_output());
    assert_eq!(sent.len(), 1);
    assert_eq!(sent[0].0, frame::HELLO);

    let mut whole = Vec::new();
    frame::put_frame(&mut whole, frame::HELLO, 0, 0, &sent[0].3);
    assert_eq!(
        whole,
        hex(want["hex"].as_str().unwrap()),
        "the offer must be the vector, frame for frame"
    );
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

// ---- draft 02: the nine version-2 vectors (§14) ----

fn u64_of(v: &Value, key: &str) -> u64 {
    v[key].as_u64().unwrap_or_else(|| panic!("{key}"))
}

#[test]
fn v2_hello_vectors_round_trip() {
    let v = load();
    for entry in v["v2"]["hello"].as_array().unwrap() {
        let name = entry["name"].as_str().unwrap();
        let bytes = hex(entry["hex"].as_str().unwrap());
        let (f, used) = frame::parse_frame(&bytes, 1 << 20).unwrap().unwrap();
        assert_eq!(used, bytes.len(), "{name} length");
        assert_eq!(f.kind, frame::HELLO, "{name} kind");
        assert_eq!(f.flags, 0, "{name} flags");
        assert_eq!(f.stream, 0, "{name} stream");

        let encoding = match entry["capsVersion"].as_u64().unwrap() {
            2 => caps::Encoding::V2,
            1 => caps::Encoding::V1,
            other => panic!("{name}: unknown caps encoding {other}"),
        };
        let h = hello::decode(f.payload, encoding).unwrap();
        assert_eq!(h.version as u64, u64_of(entry, "version"), "{name} version");
        assert_eq!(
            h.session,
            hex(entry["sessionHex"].as_str().unwrap()),
            "{name} session"
        );
        assert_eq!(
            h.token,
            hex(entry["tokenHex"].as_str().unwrap()),
            "{name} token"
        );
        assert_eq!(
            h.max_streams as u64,
            u64_of(entry, "maxStreams"),
            "{name} maxStreams"
        );
        assert_eq!(
            h.init_stream_window as u64,
            u64_of(entry, "initStreamWindow"),
            "{name} initStreamWindow"
        );
        assert_eq!(
            h.init_session_window as u64,
            u64_of(entry, "initSessionWindow"),
            "{name} initSessionWindow"
        );
        assert_eq!(
            h.max_frame as u64,
            u64_of(entry, "maxFrame"),
            "{name} maxFrame"
        );
        assert_eq!(
            h.max_datagram as u64,
            u64_of(entry, "maxDatagram"),
            "{name} maxDatagram"
        );
        assert_eq!(
            caps::encode(&h.caps, encoding).unwrap(),
            hex(entry["capsHex"].as_str().unwrap()),
            "{name} caps"
        );

        let mut out = Vec::new();
        frame::put_frame(
            &mut out,
            frame::HELLO,
            0,
            0,
            &hello::encode(&h, encoding).unwrap(),
        );
        assert_eq!(out, bytes, "{name} re-encodes");
    }
}

#[test]
fn v2_caps_vectors_pin_the_flags_byte() {
    let v = load();
    for entry in v["v2"]["caps"].as_array().unwrap() {
        let name = entry["name"].as_str().unwrap();
        let encoding = match entry["encoding"].as_u64().unwrap() {
            2 => caps::Encoding::V2,
            1 => caps::Encoding::V1,
            other => panic!("{name}: unknown caps encoding {other}"),
        };
        let blob = hex(entry["hex"].as_str().unwrap());
        let decoded = caps::decode(&blob, encoding).unwrap();

        let got: Vec<(u8, bool, Vec<u8>)> = decoded
            .iter()
            .map(|c| (c.id, c.required, c.value.clone()))
            .collect();
        let want: Vec<(u8, bool, Vec<u8>)> = entry["entries"]
            .as_array()
            .unwrap()
            .iter()
            .map(|e| {
                (
                    u64_of(e, "id") as u8,
                    e["required"].as_bool().unwrap(),
                    hex(e["valueHex"].as_str().unwrap()),
                )
            })
            .collect();
        assert_eq!(got, want, "{name}");
        assert_eq!(
            caps::encode(&decoded, encoding).unwrap(),
            blob,
            "{name} re-encodes"
        );

        if let Some(id) = entry["unknownRequiredId"].as_u64() {
            assert_eq!(
                caps::unknown_required(&decoded, caps::KNOWN),
                Some(id as u8),
                "{name}: the unknown required id is what the ERROR names"
            );
            for ignored in entry["ignoredIds"].as_array().unwrap() {
                let id = ignored.as_u64().unwrap() as u8;
                assert!(!caps::KNOWN.contains(&id), "{name}: {id} is unknown");
                assert!(
                    decoded.iter().any(|c| c.id == id && !c.required),
                    "{name}: {id} without the bit is ignored, not refused"
                );
            }
            assert_eq!(
                u64_of(entry, "code") as u16,
                wtp::code::NO_COMMON_CAPABILITY,
                "{name}"
            );
        }
    }
}

#[test]
fn the_repeat_rule_vector_is_what_the_client_offers() {
    // §3.5: `carrier`'s value list "may repeat. Repeat the entry once per
    // value." The vector is decode-first — these bytes decode to three
    // `carrier` entries of one value each — and the client's own
    // version-offering `HELLO` has to be able to write them: before #38
    // `client_caps` packed all three values into one entry, which decodes to a
    // single entry whose value is `01 03 04`, so this is the assertion that
    // would have caught it.
    let v = load();
    let entry = v["v2"]["caps"]
        .as_array()
        .unwrap()
        .iter()
        .find(|e| e["name"] == "caps-repeat-carrier-per-value")
        .expect("the repeat-rule vector");
    let encoding = match entry["encoding"].as_u64().unwrap() {
        2 => caps::Encoding::V2,
        1 => caps::Encoding::V1,
        other => panic!("the repeat-rule vector: unknown caps encoding {other}"),
    };
    let want: Vec<(u8, bool, Vec<u8>)> = entry["entries"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| {
            (
                u64_of(e, "id") as u8,
                e["required"].as_bool().unwrap(),
                hex(e["valueHex"].as_str().unwrap()),
            )
        })
        .collect();
    let decoded = caps::decode(&hex(entry["hex"].as_str().unwrap()), encoding).unwrap();
    let got: Vec<(u8, bool, Vec<u8>)> = decoded
        .iter()
        .map(|c| (c.id, c.required, c.value.clone()))
        .collect();
    assert_eq!(got, want, "the repeats decode as the vector lists them");

    let mut c = Client::new(Config {
        datagrams: true,
        ..Config::default()
    });
    let sent = frames_of(&c.take_output());
    assert_eq!(sent.len(), 1, "the preface and one HELLO");
    let offer = hello::decode(&sent[0].3, caps::Encoding::V1).unwrap();
    let offered: Vec<(u8, bool, Vec<u8>)> = offer
        .caps
        .iter()
        .filter(|c| c.id == caps::CARRIER)
        .map(|c| (c.id, c.required, c.value.clone()))
        .collect();
    let expected: Vec<(u8, bool, Vec<u8>)> = want
        .iter()
        .filter(|c| c.0 == caps::CARRIER)
        .cloned()
        .collect();
    assert_eq!(
        offered, expected,
        "§3.5: the offer carries each carrier value in its own entry"
    );
}

#[test]
fn v2_caps_v1_decoder_cannot_read_the_v2_encoding() {
    // §3.2 and §3.4: the flags byte makes the v2 blob unreadable to a v1 peer,
    // which is why a version-offering HELLO must use the v1 encoding.
    let v = load();
    let hello_entry = v["v2"]["hello"]
        .as_array()
        .unwrap()
        .iter()
        .find(|e| e["name"] == "caps-v1-downgrade")
        .expect("the downgrade vector");
    let blob = hex(hello_entry["capsHex"].as_str().unwrap());

    let as_v1 = caps::decode(&blob, caps::Encoding::V1).unwrap();
    let ids: Vec<u8> = as_v1.iter().map(|c| c.id).collect();
    assert_eq!(
        ids,
        vec![caps::CARRIER, caps::PRIORITY],
        "a v1 peer reads it"
    );

    let flags = v["v2"]["caps"]
        .as_array()
        .unwrap()
        .iter()
        .find(|e| e["name"] == "caps-v2-flags")
        .unwrap();
    let as_v1 = caps::decode(&hex(flags["hex"].as_str().unwrap()), caps::Encoding::V1).unwrap();
    let ids: Vec<u8> = as_v1.iter().map(|c| c.id).collect();
    assert_ne!(
        ids,
        vec![caps::PRIORITY, caps::CARRIER],
        "garbled, not the same list"
    );
}

#[test]
fn v2_datagram_vectors_keep_one_datagram_per_frame() {
    let v = load();
    for entry in v["v2"]["datagrams"].as_array().unwrap() {
        let name = entry["name"].as_str().unwrap();
        let bytes = hex(entry["hex"].as_str().unwrap());
        let (f, _) = frame::parse_frame(&bytes, 1 << 20).unwrap().unwrap();
        assert_eq!(f.kind, frame::DATAGRAM, "{name}");
        assert_eq!(f.stream as u64, u64_of(entry, "stream"), "{name}");
        assert_eq!(
            datagram::payload(&f).unwrap(),
            &hex(entry["payloadHex"].as_str().unwrap())[..],
            "{name} payload"
        );

        let mut out = Vec::new();
        datagram::put(&mut out, f.stream, f.payload).unwrap();
        assert_eq!(out, bytes, "{name} re-encodes");
        if f.payload.is_empty() {
            assert_eq!(
                bytes.len(),
                4,
                "{name}: zero-length is a datagram, not an empty frame"
            );
        }
    }
}

#[test]
fn v2_connect_udp_ip6_keeps_all_16_bytes() {
    let v = load();
    let entry = &v["v2"]["connect"];
    let bytes = hex(entry["hex"].as_str().unwrap());
    let (f, _) = frame::parse_frame(&bytes, 1 << 20).unwrap().unwrap();
    assert_eq!(f.kind, frame::CONNECT);
    assert_eq!(f.stream as u64, u64_of(entry, "stream"));

    let req = connect::parse(f.payload).unwrap();
    assert_eq!(req.proto, connect::UDP);
    assert_eq!(req.proto as u64, u64_of(entry, "proto"));
    assert_eq!(req.port as u64, u64_of(entry, "port"));
    assert_eq!(req.host, entry["host"].as_str().unwrap());
    assert_eq!(
        req.ip().expect("the vector carries an address literal"),
        &hex(entry["ipHex"].as_str().unwrap())[..],
        "all 16 bytes, in order"
    );
    assert_eq!(req.weight(), connect::DEFAULT_WEIGHT, "no weight option");

    let opts = connect::ConnectOpts {
        ip: req.ip().map(<[u8]>::to_vec),
        ..Default::default()
    };
    let mut out = Vec::new();
    frame::put_frame(
        &mut out,
        frame::CONNECT,
        0,
        f.stream,
        &connect::encode(req.proto, &req.host, req.port, &opts).unwrap(),
    );
    assert_eq!(out, bytes, "re-encodes");
}

#[test]
fn v2_resume_vectors_share_one_layout() {
    let v = load();
    for entry in v["v2"]["resume"].as_array().unwrap() {
        let name = entry["name"].as_str().unwrap();
        let bytes = hex(entry["hex"].as_str().unwrap());
        let (f, _) = frame::parse_frame(&bytes, 1 << 20).unwrap().unwrap();
        assert_eq!(f.kind as u64, u64_of(entry, "type"), "{name} type");
        assert_eq!(f.stream as u64, u64_of(entry, "stream"), "{name} stream");

        let entries = resume::decode(f.payload).unwrap();
        let want: Vec<resume::StreamState> = entry["entries"]
            .as_array()
            .unwrap()
            .iter()
            .map(|e| resume::StreamState {
                stream: u64_of(e, "stream") as u32,
                recv_offset: u64_of(e, "recvOffset") as u32,
                sent_offset: u64_of(e, "sentOffset") as u32,
                flags: u64_of(e, "flags") as u8,
                code: u64_of(e, "code") as u16,
            })
            .collect();
        assert_eq!(entries.len() as u64, u64_of(entry, "count"), "{name} count");
        assert_eq!(entries, want, "{name} entries");
        assert_eq!(
            resume::encode(&entries).unwrap(),
            f.payload,
            "{name} re-encodes"
        );

        if let Some(resumed) = entry["resumedHex"].as_str() {
            let resumed_bytes = hex(resumed);
            let (g, _) = frame::parse_frame(&resumed_bytes, 1 << 20)
                .unwrap()
                .unwrap();
            assert_eq!(g.kind as u64, u64_of(entry, "resumedType"), "{name}");
            assert_eq!(g.payload, f.payload, "{name}: one payload, two frame types");
        }
    }
}

#[test]
fn v2_resume_impossible_offset_is_a_stream_fault() {
    let v = load();
    let entry = v["v2"]["resume"]
        .as_array()
        .unwrap()
        .iter()
        .find(|e| e["name"] == "resume-impossible-offset")
        .expect("the rejection vector");
    let bytes = hex(entry["hex"].as_str().unwrap());
    let (f, _) = frame::parse_frame(&bytes, 1 << 20).unwrap().unwrap();
    let entries = resume::decode(f.payload).unwrap();
    let own_sent = u64_of(entry, "ownSentOffset") as u32;

    let faulty: Vec<u32> = entries
        .iter()
        .filter(|e| resume::impossible_offset(e, own_sent))
        .map(|e| e.stream)
        .collect();
    assert_eq!(faulty, vec![u64_of(entry, "faultyStream") as u32]);
    assert!(
        !resume::impossible_offset(&entries[0], entries[0].recv_offset),
        "an offset equal to what we sent is not a fault"
    );
    assert_eq!(resume::duplicate_stream(&entries), None);
    assert_eq!(
        resume::duplicate_stream(&[entries[0], entries[0]]),
        Some(entries[0].stream),
        "§7.4: one id twice in a frame"
    );
}
