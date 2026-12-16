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
use wtp::wire::connect;
use wtp::{code, frame, Client, Config, ConnectOpts};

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

fn datagram_frame(id: u32, payload: &[u8]) -> Vec<u8> {
    one(frame::DATAGRAM, 0, id, payload)
}

#[test]
fn the_offer_names_a_carrier_that_can_lose_a_datagram() {
    let (version, _session, caps) = offer(&mut datagram_client());
    assert_eq!(version, 2, "datagrams are a version-2 capability");
    let carrier = caps
        .iter()
        .find(|c| c.id == caps::CARRIER)
        .expect("the offer names its carriers");
    assert!(carrier.value.contains(&caps::CARRIER_WEBTRANSPORT));
    assert!(
        carrier.value.contains(&caps::CARRIER_WEBTRANSPORT_DATAGRAM),
        "value 4 is what makes the carrier's own loss meaningful (§3.5.1)"
    );
    let reliability = caps
        .iter()
        .find(|c| c.id == caps::DATAGRAM_RELIABILITY)
        .expect("the offer names a datagram reliability");
    assert_eq!(reliability.value, vec![0], "§3.5.2: best effort");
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
fn a_reliable_carrier_can_be_asked_for_outright() {
    let mut c = settled();
    let second = c.attach_datagram().unwrap();
    let (_version, _session, caps) = carrier_offer(&mut c, second);
    let carrier: &Cap = caps.iter().find(|c| c.id == caps::CARRIER).unwrap();
    assert!(
        carrier.value.contains(&caps::CARRIER_WEBTRANSPORT_DATAGRAM),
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
