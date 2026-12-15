use std::fs;

use serde_json::Value;
use wtp::frame;

fn load() -> Value {
    let raw = fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/../spec/vectors.json"))
        .expect("read spec/vectors.json");
    serde_json::from_str(&raw).expect("parse vectors")
}

fn hex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("hex"))
        .collect()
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
