//! UDP associations: a stream that carries `DATAGRAM` frames instead of bytes
//! (draft 02 §6.5), reachable from a host through the crate's own API.
//!
//! The point of every case here is that a host can *ask*: open one, send one,
//! receive one, and find out why not when the answer is no. A datagram that
//! cannot be sent stays a loss and never an error (§5.2), which is why the
//! oversize case asserts `Ok(false)` rather than a code.

mod common;

use common::*;
use wtp::wire::caps::{self, Cap};
use wtp::wire::{connect, hello};
use wtp::{code, frame, Client, Config, ConnectOpts};

fn hex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("hex"))
        .collect()
}

fn datagram_client() -> Client {
    let cfg = Config {
        datagrams: true,
        ..Config::default()
    };
    Client::new(cfg)
}

fn settled() -> Client {
    let mut c = datagram_client();
    c.take_output();
    c.on_bytes(&v2_relay(b"tok-1", &[], 65_536)).unwrap();
    c
}

/// A host that carries WebTransport and no datagram channel: the second flag
/// bit's client (translator#40).
fn carrier_only_client() -> Client {
    Client::new(Config {
        webtransport: true,
        ..Config::default()
    })
}

fn settled_carrier_only() -> Client {
    let mut c = carrier_only_client();
    c.take_output();
    c.on_bytes(&v2_relay(b"tok-1", &[], 65_536)).unwrap();
    c
}

/// The `max_datagram` field of the `HELLO` this client offered.
fn offered_max_datagram(client: &mut Client) -> u16 {
    let sent = frames(&client.take_output());
    assert_eq!(sent.len(), 1, "the preface and one HELLO");
    assert_eq!(sent[0].0, frame::HELLO);
    hello::decode(&sent[0].3, caps::Encoding::V1)
        .expect("a decodable HELLO")
        .max_datagram
}

fn datagram_frame(id: u32, payload: &[u8]) -> Vec<u8> {
    one(frame::DATAGRAM, 0, id, payload)
}

/// The carrier values a caps list advertises, one per repeated entry (§3.5).
/// An entry with more than one byte in its value is the packing defect: a relay
/// reads exactly one value per entry and would see only the first.
fn carrier_values(caps: &[Cap]) -> Vec<u8> {
    caps.iter()
        .filter(|c| c.id == caps::CARRIER)
        .map(|c| {
            assert_eq!(
                c.value.len(),
                1,
                "§3.5: repeat the entry once per value, never pack them"
            );
            c.value[0]
        })
        .collect()
}

#[test]
fn the_offer_names_a_carrier_that_can_lose_a_datagram() {
    let (version, _session, caps) = offer(&mut datagram_client());
    assert_eq!(version, 2, "datagrams are a version-2 capability");
    assert_eq!(
        carrier_values(&caps),
        vec![
            caps::CARRIER_WS,
            caps::CARRIER_WEBTRANSPORT,
            caps::CARRIER_WEBTRANSPORT_DATAGRAM
        ],
        "value 4 is what makes the carrier's own loss meaningful (§3.5.1)"
    );
    let reliability = caps
        .iter()
        .find(|c| c.id == caps::DATAGRAM_RELIABILITY)
        .expect("the offer names a datagram reliability");
    assert_eq!(reliability.value, vec![0], "§3.5.2: best effort");
}

#[test]
fn every_carrier_value_is_its_own_entry_in_both_encodings() {
    // §3.5: the value list "may repeat. Repeat the entry once per value", and a
    // relay reads one value per entry. The version-offering HELLO is v1-encoded;
    // the carrier that attaches after the session settles is v2-encoded (§3.4).
    let mut c = datagram_client();
    let (_version, _session, v1) = offer(&mut c);
    let entries: Vec<(u8, bool, Vec<u8>)> = v1
        .iter()
        .map(|c| (c.id, c.required, c.value.clone()))
        .collect();
    assert_eq!(
        entries,
        vec![
            (caps::CARRIER, false, vec![caps::CARRIER_WS]),
            (caps::CARRIER, false, vec![caps::CARRIER_WEBTRANSPORT]),
            (
                caps::CARRIER,
                false,
                vec![caps::CARRIER_WEBTRANSPORT_DATAGRAM]
            ),
            (caps::PRIORITY, false, vec![1]),
            (caps::DATAGRAM_RELIABILITY, false, vec![0]),
        ],
        "the v1 offer: one carrier value per entry, priority and reliability intact"
    );

    c.on_bytes(&v2_relay(b"tok-1", &[], 65_536)).unwrap();
    let second = c.attach_datagram().unwrap();
    let (_version, _session, v2) = carrier_offer(&mut c, second);
    assert_eq!(
        v2.iter()
            .map(|c| (c.id, c.required, c.value.clone()))
            .collect::<Vec<_>>(),
        entries,
        "the v2 attach repeats the same entries, flags byte and all"
    );
}

#[test]
fn the_hand_off_hello_block_carries_three_carrier_values_in_one_entry() {
    // WAYF-60's repro, frame for frame: the client's first send as it went on the
    // wire with the packing defect. Its caps block was
    // `0b 0103010304030101020100`: 11 bytes holding one `carrier` entry whose
    // value was `01 03 04`. Decoded with the v1 encoding a version-offering
    // HELLO uses, the three carrier values are all there — the defect is the
    // entry's width, which is what a relay reads one value from.
    let wire = hex(concat!(
        "574641522f310d0a01000023020000000000010000000004000000800000000100b004",
        "0b0103010304030101020100"
    ));
    let sent = frames(&wire);
    assert_eq!(sent.len(), 1, "the preface and one HELLO");
    assert_eq!(sent[0].0, frame::HELLO);
    let decoded = hello::decode(&sent[0].3, caps::Encoding::V1).unwrap();

    let carrier_entries: Vec<&Cap> = decoded
        .caps
        .iter()
        .filter(|c| c.id == caps::CARRIER)
        .collect();
    assert_eq!(carrier_entries.len(), 1, "the defect: one packed entry");
    assert_eq!(
        carrier_entries[0].value,
        vec![
            caps::CARRIER_WS,
            caps::CARRIER_WEBTRANSPORT,
            caps::CARRIER_WEBTRANSPORT_DATAGRAM
        ],
        "and it carries all three values"
    );
    // The value list is three carriers; §3.5 wants one entry per value, which is
    // what the client in this crate now writes (asserted above, in both
    // encodings).
    assert_eq!(carrier_entries[0].value.len(), 3);
    assert_eq!(
        decoded
            .caps
            .iter()
            .map(|c| (c.id, c.required, c.value.clone()))
            .collect::<Vec<_>>(),
        vec![
            (caps::CARRIER, false, vec![1, 3, 4]),
            (caps::PRIORITY, false, vec![1]),
            (caps::DATAGRAM_RELIABILITY, false, vec![0]),
        ],
        "three caps entries; priority and reliability were never the problem"
    );
}

/// Posthouse's `negotiate::advertised_carriers` (`getwtp/posthouse`,
/// `src/negotiate.rs:141`), byte for byte: an entry contributes its value only
/// when the entry holds exactly one, and repeats union. `session::join`
/// (`src/session/mod.rs:321`) refuses a `HELLO` whose own transport is not in
/// that union, which is §3.5.1: "the carrier a `HELLO` arrives on MUST be in the
/// list its sender advertises."
fn relay_advertised_carriers(caps: &[Cap]) -> Vec<u8> {
    let mut out = Vec::new();
    for entry in caps {
        if entry.id == caps::CARRIER && entry.value.len() == 1 && !out.contains(&entry.value[0]) {
            out.push(entry.value[0]);
        }
    }
    out.sort_unstable();
    out
}

fn relay_accepts(caps: &[Cap], kind: u8) -> bool {
    relay_advertised_carriers(caps).contains(&kind)
}

#[test]
fn the_relay_accepts_our_repeated_entries_and_refuses_the_packed_one() {
    // What this crate sends, read the way posthouse reads it: every carrier a
    // client may attach or be served on is in the union.
    let mut c = datagram_client();
    let (_version, _session, caps) = offer(&mut c);
    assert_eq!(
        relay_advertised_carriers(&caps),
        vec![
            caps::CARRIER_WS,
            caps::CARRIER_WEBTRANSPORT,
            caps::CARRIER_WEBTRANSPORT_DATAGRAM
        ]
    );
    for kind in [
        caps::CARRIER_WS,
        caps::CARRIER_WEBTRANSPORT,
        caps::CARRIER_WEBTRANSPORT_DATAGRAM,
    ] {
        assert!(relay_accepts(&caps, kind), "carrier {kind} is refused");
    }

    // The old packing, as the hand-off's wire carried it: one entry whose value
    // is three bytes. Posthouse reads one value per entry and this entry holds
    // none it can read, so every attach is refused — the WebTransport attach the
    // hand-off saw ("webtransport is not in the offered carriers") and the
    // WebSocket handshake alike.
    let packed = vec![
        Cap::new(
            caps::CARRIER,
            false,
            &[
                caps::CARRIER_WS,
                caps::CARRIER_WEBTRANSPORT,
                caps::CARRIER_WEBTRANSPORT_DATAGRAM,
            ],
        ),
        Cap::new(caps::PRIORITY, false, &[1]),
        Cap::new(caps::DATAGRAM_RELIABILITY, false, &[0]),
    ];
    assert!(
        relay_advertised_carriers(&packed).is_empty(),
        "a packed value is not a carrier posthouse can read"
    );
    for kind in [
        caps::CARRIER_WS,
        caps::CARRIER_WEBTRANSPORT,
        caps::CARRIER_WEBTRANSPORT_DATAGRAM,
    ] {
        assert!(
            !relay_accepts(&packed, kind),
            "carrier {kind} must be refused from the packed form"
        );
    }
}

#[test]
fn a_client_that_did_not_ask_for_datagrams_offers_none() {
    let (version, _session, caps) = offer(&mut Client::new(Config::default()));
    assert_eq!(version, 2);
    assert!(
        !caps.iter().any(|c| c.id == caps::DATAGRAM_RELIABILITY),
        "no new capability on the HELLO every existing host already sends"
    );
    let carrier = caps.iter().find(|c| c.id == caps::CARRIER).unwrap();
    assert_eq!(carrier.value, vec![caps::CARRIER_WS]);
}

#[test]
fn an_association_is_asked_for_with_proto_two() {
    let mut c = settled();
    let id = c
        .open_udp("127.0.0.1", 5000, ConnectOpts::default())
        .unwrap();
    let sent = frames(&c.take_output());
    let (kind, _flags, stream, payload) = sent.last().expect("a CONNECT went out");
    assert_eq!(*kind, frame::CONNECT);
    assert_eq!(*stream, id);
    let req = connect::parse(payload).unwrap();
    assert_eq!(req.proto, connect::UDP);
    assert_eq!(req.port, 5000);
    assert!(!c.datagram_pending(id), "nothing has arrived yet");
}

#[test]
fn a_host_without_the_flag_cannot_open_one() {
    let mut c = Client::new(Config::default());
    c.take_output();
    c.on_bytes(&v2_relay(b"tok-1", &[], 65_536)).unwrap();
    let err = c
        .open_udp("127.0.0.1", 5000, ConnectOpts::default())
        .expect_err("no datagram capability was offered");
    assert_eq!(err.code, code::BLOCKED_BY_POLICY);
    assert!(
        c.take_output().is_empty(),
        "nothing was sent for a stream that was refused"
    );
}

#[test]
fn datagrams_reach_the_host_with_their_boundaries() {
    let mut c = settled();
    let id = c
        .open_udp("127.0.0.1", 5000, ConnectOpts::default())
        .unwrap();
    c.take_output();

    c.on_bytes(&datagram_frame(id, b"one")).unwrap();
    c.on_bytes(&datagram_frame(id, b"two-two")).unwrap();

    let readable = c.poll().readable;
    assert_eq!(readable, vec![id], "a queued datagram is readiness");

    let mut buf = [0u8; 16];
    assert_eq!(c.read_datagram(id, &mut buf).unwrap(), Some(3));
    assert_eq!(&buf[..3], b"one");
    assert_eq!(
        c.read_datagram(id, &mut buf).unwrap(),
        Some(7),
        "a boundary is never joined to the one behind it"
    );
    assert_eq!(&buf[..7], b"two-two");
    assert_eq!(c.read_datagram(id, &mut buf).unwrap(), None);
}

#[test]
fn a_short_buffer_gets_the_length_and_keeps_the_datagram() {
    let mut c = settled();
    let id = c
        .open_udp("127.0.0.1", 5000, ConnectOpts::default())
        .unwrap();
    c.take_output();
    c.on_bytes(&datagram_frame(id, b"payload")).unwrap();

    let mut small = [0u8; 2];
    assert_eq!(c.read_datagram(id, &mut small).unwrap(), Some(7));
    assert_eq!(
        c.datagram_len(id),
        Some(7),
        "the datagram is still queued, so the host can size its buffer"
    );

    let mut whole = [0u8; 8];
    assert_eq!(c.read_datagram(id, &mut whole).unwrap(), Some(7));
    assert_eq!(&whole[..7], b"payload");
    assert!(!c.datagram_pending(id));
}

#[test]
fn a_zero_length_datagram_is_a_datagram() {
    let mut c = settled();
    let id = c
        .open_udp("127.0.0.1", 5000, ConnectOpts::default())
        .unwrap();
    c.take_output();
    c.on_bytes(&datagram_frame(id, b"")).unwrap();

    let mut buf = [0u8; 4];
    assert_eq!(c.read_datagram(id, &mut buf).unwrap(), Some(0));
    assert_eq!(c.read_datagram(id, &mut buf).unwrap(), None);
}

#[test]
fn a_host_can_send_one_and_it_goes_out_as_a_datagram() {
    let mut c = settled();
    let id = c
        .open_udp("127.0.0.1", 5000, ConnectOpts::default())
        .unwrap();
    c.take_output();

    assert!(c.write_datagram(id, b"ping").unwrap());
    let sent = frames(&c.take_output());
    assert_eq!(sent.len(), 1);
    assert_eq!(sent[0].0, frame::DATAGRAM);
    assert_eq!(sent[0].2, id);
    assert_eq!(sent[0].3, b"ping");
}

#[test]
fn an_oversize_datagram_is_dropped_not_refused() {
    let mut c = settled();
    let id = c
        .open_udp("127.0.0.1", 5000, ConnectOpts::default())
        .unwrap();
    c.take_output();

    let too_big = vec![0u8; usize::from(wtp::wire::MAX_DATAGRAM_V2) + 1];
    assert!(
        !c.write_datagram(id, &too_big).unwrap(),
        "§5.2: a loss, reported as dropped"
    );
    assert!(c.take_output().is_empty(), "and nothing went on the wire");
    assert!(
        c.write_datagram(id, b"fits").unwrap(),
        "the association still works"
    );
}

#[test]
fn a_datagram_for_a_byte_stream_is_a_protocol_violation() {
    let mut c = settled();
    let tcp = c.open("example.com", 443, ConnectOpts::default()).unwrap();
    c.take_output();

    assert_eq!(
        c.write_datagram(tcp, b"nope").unwrap_err().code,
        code::PROTOCOL_VIOLATION
    );
    c.on_bytes(&datagram_frame(tcp, b"nope")).unwrap();
    let sent = frames(&c.take_output());
    assert_eq!(sent.len(), 1);
    assert_eq!(sent[0].0, frame::RESET);
    assert_eq!(sent[0].2, tcp);
    let reset = u16::from_le_bytes([sent[0].3[0], sent[0].3[1]]);
    assert_eq!(reset, code::PROTOCOL_VIOLATION);
}

#[test]
fn a_datagram_on_a_carrier_that_offered_none_is_refused() {
    let mut c = settled();
    let plain = c.attach().unwrap();
    c.take_carrier_output(plain);
    c.on_carrier_bytes(plain, &v2_relay(b"tok-2", &[], 65_536))
        .unwrap();

    let id = c
        .open_udp("127.0.0.1", 5000, ConnectOpts::default())
        .unwrap();
    c.take_output();
    c.on_carrier_bytes(plain, &datagram_frame(id, b"across"))
        .unwrap();

    // §5.3: the answer is on the stream's own carrier, because the stream is
    // what the peer must stop sending datagrams for.
    let sent = frames(&c.take_output());
    assert_eq!(sent.len(), 1, "exactly one answer");
    assert_eq!(sent[0].0, frame::RESET);
    assert_eq!(sent[0].2, id);
    let reset = u16::from_le_bytes([sent[0].3[0], sent[0].3[1]]);
    assert_eq!(reset, code::BLOCKED_BY_POLICY);
    assert_eq!(c.poll().closed, vec![(id, code::BLOCKED_BY_POLICY)]);
    assert_eq!(c.connection_error(), None, "the session survived");
}

#[test]
fn a_datagram_on_a_capable_carrier_that_does_not_own_the_association_is_refused() {
    // translator#65. §8.3 binds every stream-scoped frame to the carrier its
    // stream is pinned to, and `DATAGRAM` is the one frame that had no such
    // branch: a datagrams-capable carrier that was not the owner pushed the
    // payload anyway. Two things have to be true of the refuser, and both go
    // through the wire: nothing reaches the host, and the `RESET` is observable
    // on the carrier the datagram arrived on — a `RESET` on the owning carrier
    // would leave the peer never learning which carrier was misbound.
    let mut c = settled();
    let second = c.attach_datagram().unwrap();
    c.take_carrier_output(second);
    c.on_carrier_bytes(second, &v2_relay(b"tok-2", &[], 65_536))
        .unwrap();

    let id = c
        .open_udp("127.0.0.1", 5000, ConnectOpts::default())
        .unwrap();
    c.take_output();
    c.take_carrier_output(second);

    // On the carrier that owns the association the datagram is delivered.
    let mut buf = [0u8; 16];
    c.on_bytes(&datagram_frame(id, b"home")).unwrap();
    assert_eq!(c.read_datagram(id, &mut buf).unwrap(), Some(4));
    assert_eq!(&buf[..4], b"home");

    // On a carrier that can carry datagrams but does not own the association,
    // the same frame is refused.
    c.on_carrier_bytes(second, &datagram_frame(id, b"astray"))
        .unwrap();
    assert!(
        c.take_output().is_empty(),
        "the owning carrier answers nothing: it never saw the frame"
    );
    let sent = frames(&c.take_carrier_output(second));
    assert_eq!(sent.len(), 1, "exactly one answer, on the arriving carrier");
    assert_eq!(sent[0].0, frame::RESET);
    assert_eq!(sent[0].2, id);
    let reset = u16::from_le_bytes([sent[0].3[0], sent[0].3[1]]);
    assert_eq!(
        reset,
        code::PROTOCOL_VIOLATION,
        "the code the `DATA` path refuses a misbound frame with"
    );
    assert_eq!(
        c.poll().closed,
        vec![(id, code::PROTOCOL_VIOLATION)],
        "a refusal, not a silent drop: the host is told too"
    );
    assert!(!c.datagram_pending(id));
    assert!(
        c.read_datagram(id, &mut buf).is_err(),
        "the payload was never queued for the host"
    );
    assert_eq!(c.connection_error(), None, "the session survived");
    assert!(
        c.carrier_alive(second),
        "the arriving carrier is still open"
    );

    // And it is still serving: a fresh association on that same carrier works.
    let next = c
        .open_udp_on(second, "127.0.0.1", 5001, ConnectOpts::default())
        .unwrap();
    c.take_output();
    c.take_carrier_output(second);
    c.on_carrier_bytes(second, &datagram_frame(next, b"after"))
        .unwrap();
    assert_eq!(c.read_datagram(next, &mut buf).unwrap(), Some(5));
    assert_eq!(&buf[..5], b"after");

    // `DATA` on the same two carriers behaves identically: delivered on the
    // owner, refused on the capable non-owner with the same code and the same
    // arriving carrier.
    let tcp = c.open("example.com", 443, ConnectOpts::default()).unwrap();
    c.take_output();
    c.take_carrier_output(second);
    c.on_bytes(&one(frame::DATA, 0, tcp, b"home")).unwrap();
    let mut bytes = [0u8; 16];
    assert_eq!(c.read(tcp, &mut bytes).unwrap(), 4);
    assert_eq!(&bytes[..4], b"home");
    c.take_output();

    c.on_carrier_bytes(second, &one(frame::DATA, 0, tcp, b"astray"))
        .unwrap();
    assert!(c.take_output().is_empty(), "no delivery, no answer there");
    let sent = frames(&c.take_carrier_output(second));
    assert_eq!(sent.len(), 1);
    assert_eq!(sent[0].0, frame::RESET);
    assert_eq!(sent[0].2, tcp);
    let reset = u16::from_le_bytes([sent[0].3[0], sent[0].3[1]]);
    assert_eq!(reset, code::PROTOCOL_VIOLATION);
    assert_eq!(c.connection_error(), None);
}

#[test]
fn a_reliable_carrier_can_be_asked_for_outright() {
    let mut c = settled();
    let second = c.attach_datagram().unwrap();
    let (_version, _session, caps) = carrier_offer(&mut c, second);
    let carrier: &Cap = caps.iter().find(|c| c.id == caps::CARRIER).unwrap();
    assert_eq!(carrier.value, vec![caps::CARRIER_WS]);
    assert!(
        carrier_values(&caps).contains(&caps::CARRIER_WEBTRANSPORT_DATAGRAM),
        "the attached carrier says it can carry datagrams"
    );
    assert!(caps.iter().any(|c| c.id == caps::DATAGRAM_RELIABILITY));

    c.on_carrier_bytes(second, &v2_relay(b"tok-2", &[], 65_536))
        .unwrap();
    let id = c
        .open_udp_on(second, "127.0.0.1", 5000, ConnectOpts::default())
        .unwrap();
    c.take_carrier_output(second);
    c.on_carrier_bytes(second, &datagram_frame(id, b"ok"))
        .unwrap();
    let mut buf = [0u8; 4];
    assert_eq!(c.read_datagram(id, &mut buf).unwrap(), Some(2));
    assert_eq!(&buf[..2], b"ok");
}

// ---- the two bits, one capability each (translator#40) --------------------
//
// `datagrams` and `webtransport` are separate claims: the first is "offer the
// carrier and its datagram channel", the second "offer the carrier, nothing
// else". Every flag value has its own offer, and a host that offers carrier `3`
// without offering `4` is refused datagrams rather than silently dropping them.

#[test]
fn the_carrier_only_offer_is_the_webtransport_carrier_and_no_channel() {
    let mut c = carrier_only_client();
    let (version, _session, caps) = offer(&mut c);
    assert_eq!(version, 2);
    assert_eq!(
        carrier_values(&caps),
        vec![caps::CARRIER_WS, caps::CARRIER_WEBTRANSPORT],
        "§3.5.1: carrier 3 alone, and never 4 without the channel behind it"
    );
    assert!(
        !caps.iter().any(|c| c.id == caps::DATAGRAM_RELIABILITY),
        "no reliability entry: this host has no datagram to be reliable about"
    );
    assert_eq!(
        caps.iter()
            .find(|c| c.id == caps::PRIORITY)
            .expect("priority")
            .value,
        vec![1],
        "priority is unchanged, which is what keeps the offer a subset of today's"
    );

    let mut fresh = carrier_only_client();
    assert_eq!(
        offered_max_datagram(&mut fresh),
        0,
        "draft 02 §4.1: 0 = none, which is what this host accepts"
    );
}

#[test]
fn both_bits_offer_exactly_what_datagrams_alone_offer() {
    // 0x1 keeps its exact meaning, so 0x3 is 0x1: a host that asks for both
    // capabilities asks for the offer it already had.
    let mut both = Client::new(Config {
        webtransport: true,
        datagrams: true,
        ..Config::default()
    });
    let (both_version, _session, both_caps) = offer(&mut both);
    let mut alone = datagram_client();
    let (alone_version, _session2, alone_caps) = offer(&mut alone);

    let entries = |caps: &[Cap]| -> Vec<(u8, bool, Vec<u8>)> {
        caps.iter()
            .map(|c| (c.id, c.required, c.value.clone()))
            .collect()
    };
    assert_eq!(both_version, alone_version);
    assert_eq!(
        entries(&both_caps),
        entries(&alone_caps),
        "0x1 | 0x2 is 0x1: no fourth entry, no second reliability, no reordering"
    );
    assert_eq!(carrier_values(&both_caps).len(), 3);

    let mut fresh = Client::new(Config {
        webtransport: true,
        datagrams: true,
        ..Config::default()
    });
    assert_eq!(
        offered_max_datagram(&mut fresh),
        1200,
        "a datagram-capable host still advertises the §11 size"
    );
}

#[test]
fn the_carrier_only_host_keeps_the_offer_every_host_already_sends_without_either_bit() {
    // 0x0 is untouched, field for field: the pinned `caps-v1-downgrade` offer
    // (`tests/vectors.rs`), including the 1200-byte datagram limit.
    let mut c = Client::new(Config::default());
    assert_eq!(
        offered_max_datagram(&mut c),
        1200,
        "flags 0 keeps the max_datagram it has always sent"
    );
}

#[test]
fn a_carrier_only_host_cannot_open_an_association() {
    let mut c = settled_carrier_only();
    let err = c
        .open_udp("127.0.0.1", 5000, ConnectOpts::default())
        .expect_err("no datagram capability was offered");
    assert_eq!(err.code, code::BLOCKED_BY_POLICY);
    assert!(
        c.take_output().is_empty(),
        "nothing was sent for an association that was refused"
    );
}

#[test]
fn a_carrier_only_host_is_refused_a_datagram_send() {
    // The honesty the split exists for: a host that withdrew the channel is told
    // no through the ABI's own call, not left to watch its datagrams vanish.
    let mut c = settled_carrier_only();
    let tcp = c.open("example.com", 443, ConnectOpts::default()).unwrap();
    c.take_output();
    let err = c
        .write_datagram(tcp, b"nope")
        .expect_err("datagrams were never offered");
    assert_eq!(err.code, code::BLOCKED_BY_POLICY);
    assert!(c.take_output().is_empty(), "and nothing went on the wire");
}

#[test]
fn a_datagram_on_a_carrier_only_session_is_refused() {
    let mut c = settled_carrier_only();
    let tcp = c.open("example.com", 443, ConnectOpts::default()).unwrap();
    c.take_output();

    c.on_bytes(&datagram_frame(tcp, b"across")).unwrap();
    let sent = frames(&c.take_output());
    assert_eq!(sent.len(), 1, "exactly one answer");
    assert_eq!(sent[0].0, frame::RESET);
    assert_eq!(sent[0].2, tcp);
    let reset = u16::from_le_bytes([sent[0].3[0], sent[0].3[1]]);
    assert_eq!(
        reset,
        code::BLOCKED_BY_POLICY,
        "§5.3: refused, never queued for a host that has no way to read it"
    );
    assert_eq!(c.poll().closed, vec![(tcp, code::BLOCKED_BY_POLICY)]);
    assert_eq!(c.connection_error(), None, "the session survived");
}

#[test]
fn attach_offers_the_carrier_this_host_can_carry() {
    // Today `attach` offered no WebTransport at all; a carrier-only host is the
    // one that needs it, because it can serve `3` and must not claim `4`.
    let mut c = settled_carrier_only();
    let second = c.attach().unwrap();
    let (version, _session, caps) = carrier_offer(&mut c, second);
    assert_eq!(version, 2);
    assert_eq!(
        carrier_values(&caps),
        vec![caps::CARRIER_WS, caps::CARRIER_WEBTRANSPORT],
        "the attached carrier offers 3 and not 4"
    );
    assert!(!caps.iter().any(|c| c.id == caps::DATAGRAM_RELIABILITY));
}

#[test]
fn a_carrier_only_host_cannot_attach_a_datagram_carrier() {
    let mut c = settled_carrier_only();
    let err = c
        .attach_datagram()
        .expect_err("no datagram capability to attach one for");
    assert_eq!(err.code, code::BLOCKED_BY_POLICY);
}

#[test]
fn a_plain_websocket_host_still_offers_no_webtransport() {
    // `attach` on a host that asked for neither bit is what it has always been:
    // the WebSocket carrier, so no relay reads a WebTransport offer from a
    // WebSocket-only host.
    let mut c = Client::new(Config::default());
    c.take_output();
    c.on_bytes(&v2_relay(b"tok-1", &[], 65_536)).unwrap();
    let second = c.attach().unwrap();
    let (_version, _session, caps) = carrier_offer(&mut c, second);
    assert_eq!(carrier_values(&caps), vec![caps::CARRIER_WS]);
}
