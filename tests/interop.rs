//! A1's gate: the v2↔v1 interop matrix, from the client side.
//!
//! Draft 02 §12's table, cell by cell: a v2 client against a v1 relay, a v1
//! client against a v2 relay, both directions of the negotiation, and the rule
//! that decides whether any of it is safe — a v2 endpoint that selected version 1
//! behaves exactly as draft 01 says and sends no v2-only frame (§2.3).

mod common;

use common::*;
use wtp::wire::MAX_DATAGRAM_V2;
use wtp::{code, frame, Client, Config, ConnectOpts};

/// Every frame a client produced, checked against §2.3: no `DATAGRAM`, no
/// `RESUME`/`RESUMED`, no `CONNECT` with `proto = 2`.
fn assert_v1_only(bytes: &[u8]) -> Vec<(u8, u8, u32, Vec<u8>)> {
    let sent = frames(bytes);
    for (kind, _, _, payload) in &sent {
        assert!(!is_v2_only(*kind), "frame {kind:#04x} exists only in v2");
        if *kind == frame::CONNECT {
            assert_eq!(payload[0], 1, "CONNECT proto 2 exists only in v2");
        }
    }
    sent
}

#[test]
fn a_v2_client_against_a_v1_relay_keeps_every_frame_v1() {
    // The offer is v2, and v1-encoded caps, so a v1 relay can parse it and say 1.
    let mut c = Client::new(Config::default());
    let (version, _, caps) = offer(&mut c);
    assert_eq!(version, 2, "a v2 client offers 2");
    assert_eq!(
        caps[0].id, CARRIER,
        "and its carrier list is readable by v1"
    );

    c.on_bytes(&v1_relay(65_536)).unwrap();
    assert_eq!(c.selected_version(), Some(1), "the relay answered 1");
    assert!(
        c.is_ready(),
        "a downgraded connection is a working connection"
    );

    let id = c.open("example.com", 443, ConnectOpts::default()).unwrap();
    c.write(id, b"hello").unwrap();
    let mut buf = [0u8; 8];
    c.on_bytes(&one(frame::DATA, frame::FIN_FLAG, id, b"hi"))
        .unwrap();
    assert_eq!(c.read(id, &mut buf).unwrap(), 2);
    c.fin(id).unwrap();
    c.resolve("example.com").unwrap();
    c.ping(c.primary_carrier()).unwrap();

    assert_v1_only(&c.take_output());

    // §2.3: version 1 is one connection, one session, one carrier.
    assert_eq!(c.attach().unwrap_err().code, code::PROTOCOL_VIOLATION);
}

#[test]
fn a_v1_client_against_a_v2_relay_settles_on_version_one() {
    // §2.2: a v2 server answering a v1 client selects 1. The client offers 1 and
    // nothing else, so no v2 encoding is ever on the wire from this side.
    let mut c = Client::new(Config {
        version: 1,
        ..Config::default()
    });
    let (version, _, caps) = offer(&mut c);
    assert_eq!(version, 1);
    assert!(caps.is_empty(), "a v1 client advertises no capabilities");

    c.on_bytes(&relay_hello(1, b"", &[], 65_536)).unwrap();
    assert_eq!(c.selected_version(), Some(1));
    let id = c.open("example.com", 443, ConnectOpts::default()).unwrap();
    c.write(id, b"GET /").unwrap();
    assert_v1_only(&c.take_output());
}

#[test]
fn a_v2_client_and_a_v2_relay_settle_on_two() {
    let mut c = Client::new(Config::default());
    c.take_output();
    c.on_bytes(&v2_relay(b"token", &[], 65_536)).unwrap();
    assert_eq!(c.selected_version(), Some(2), "both sides offer 2");
    assert_eq!(c.selected_version(), c.carrier_version(c.primary_carrier()));
    assert_eq!(
        c.carrier_max_datagram(c.primary_carrier()),
        MAX_DATAGRAM_V2,
        "the relay's own limit was read out of its HELLO"
    );

    let id = c.open("example.com", 443, ConnectOpts::default()).unwrap();
    c.write(id, b"x").unwrap();
    let sent = frames(&c.take_output());
    assert_eq!(sent[0].0, frame::CONNECT);
    assert_eq!(sent[1].0, frame::DATA);
}

#[test]
fn an_unknown_required_capability_ends_the_handshake() {
    // §3.3: unknown with `required` set is fatal, and the reason names the id.
    let mut c = Client::new(Config::default());
    c.take_output();
    c.on_bytes(&v2_relay(b"", &[cap(0x7f, true, &[])], 65_536))
        .unwrap();

    assert_eq!(c.connection_error(), Some(code::NO_COMMON_CAPABILITY));
    let why = c.connection_error_detail().expect("the reason");
    assert!(why.reason.contains("0x7f"), "reason: {}", why.reason);
    let sent = frames(&c.take_output());
    assert_eq!(sent.last().map(|f| f.0), Some(frame::ERROR));
    assert_eq!(
        u16::from_le_bytes([sent.last().unwrap().3[0], sent.last().unwrap().3[1]]),
        code::NO_COMMON_CAPABILITY
    );
    assert!(
        c.open("example.com", 443, ConnectOpts::default()).is_err(),
        "a failed handshake opens nothing"
    );
}

#[test]
fn a_required_capability_this_side_implements_is_accepted() {
    // The other half of §3.3: `required` is about ids we do not know, not about
    // the ones we do, so this handshake must stand.
    let mut c = Client::new(Config::default());
    c.take_output();
    c.on_bytes(&v2_relay(
        b"",
        &[cap(RESOLVE, true, &[]), cap(PRIORITY, true, &[1])],
        65_536,
    ))
    .unwrap();
    assert_eq!(c.selected_version(), Some(2));
    assert_eq!(c.connection_error(), None);
    assert!(c.open("example.com", 443, ConnectOpts::default()).is_ok());
}

#[test]
fn a_relay_that_speaks_no_version_we_know_ends_the_handshake() {
    let mut c = Client::new(Config::default());
    c.take_output();
    c.on_bytes(&relay_hello(0, b"", &[], 65_536)).unwrap();
    assert_eq!(c.connection_error(), Some(code::UNSUPPORTED_VERSION));
    let sent = frames(&c.take_output());
    assert_eq!(sent.last().map(|f| f.0), Some(frame::ERROR));
}

#[test]
fn a_downgraded_v2_client_refuses_a_datagram_and_keeps_the_session() {
    // §2.2 and §5.3: v1 has no datagrams, so one arrives only from a peer newer
    // than the connection; the stream is refused and the connection survives.
    let mut c = Client::new(Config::default());
    c.on_bytes(&v1_relay(65_536)).unwrap();
    let id = c.open("example.com", 443, ConnectOpts::default()).unwrap();
    c.take_output();

    c.on_bytes(&one(frame::DATAGRAM, 0, id, b"hi")).unwrap();

    let sent = frames(&c.take_output());
    assert_eq!(sent.len(), 1);
    assert_eq!(sent[0].0, frame::RESET);
    assert_eq!(sent[0].2, id);
    assert_eq!(
        u16::from_le_bytes([sent[0].3[0], sent[0].3[1]]),
        code::BLOCKED_BY_POLICY
    );
    assert_eq!(c.connection_error(), None, "the session is still a session");
    assert!(c.open("example.com", 443, ConnectOpts::default()).is_ok());
}
