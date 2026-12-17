//! The session/carrier split, as draft 02 §8 states it: one session with its
//! token chain, stream id space and stream table; one or more carriers, each with
//! its own `HELLO`, windows and lifetime; and a stream pinned for life to the
//! carrier its `CONNECT` went out on (§8.3).

mod common;

use common::*;
use wtp::{code, frame, Client, Config, ConnectOpts, StreamId};

/// A session on version 2 with a second carrier attached and settled.
fn two_carriers() -> (Client, u32) {
    let mut c = Client::new(Config::default());
    c.take_output();
    c.on_bytes(&v2_relay(b"tok-1", &[], 65_536)).unwrap();
    let second = c.attach().unwrap();
    c.take_carrier_output(second);
    c.on_carrier_bytes(second, &v2_relay(b"tok-2", &[], 65_536))
        .unwrap();
    (c, second)
}

fn reset_code(sent: &[(u8, u8, u32, Vec<u8>)]) -> Option<u16> {
    let f = sent.iter().find(|f| f.0 == frame::RESET)?;
    Some(u16::from_le_bytes([f.3[0], f.3[1]]))
}

#[test]
fn a_frame_for_a_stream_on_another_carrier_is_reset_and_the_session_survives() {
    let (mut c, second) = two_carriers();
    let a = c.open("a.example", 443, ConnectOpts::default()).unwrap();
    let b = c
        .open_on(second, "b.example", 443, ConnectOpts::default())
        .unwrap();
    c.take_output();
    c.take_carrier_output(second);

    // `a` belongs to the primary carrier; data for it on the other one is a
    // binding fault, not a stream the other carrier ever served.
    c.on_carrier_bytes(second, &one(frame::DATA, 0, a, b"wrong"))
        .unwrap();

    let sent = frames(&c.take_carrier_output(second));
    assert_eq!(sent.len(), 1, "exactly one answer");
    assert_eq!(sent[0].0, frame::RESET);
    assert_eq!(sent[0].2, a);
    assert_eq!(reset_code(&sent), Some(code::PROTOCOL_VIOLATION));
    assert!(
        c.take_output().is_empty(),
        "the offending carrier is told, not the stream's own"
    );

    assert_eq!(c.poll().closed, vec![(a, code::PROTOCOL_VIOLATION)]);
    let mut buf = [0u8; 8];
    assert_eq!(
        c.read(a, &mut buf).unwrap_err().code,
        code::PROTOCOL_VIOLATION
    );
    assert_eq!(c.connection_error(), None, "the session survived");

    // `b` was never in doubt: its own carrier still carries it.
    c.on_carrier_bytes(second, &one(frame::DATA, 0, b, b"ok"))
        .unwrap();
    assert_eq!(c.read(b, &mut buf).unwrap(), 2);
}

#[test]
fn a_window_on_another_carrier_cannot_drive_a_stream() {
    // §8.3 is explicit that `WINDOW` is included: a stream's flow control must
    // not be steerable from a carrier that is not carrying it.
    let (mut c, second) = two_carriers();
    let a = c.open("a.example", 443, ConnectOpts::default()).unwrap();
    c.take_output();

    c.on_carrier_bytes(second, &window(a, 4096)).unwrap();

    let sent = frames(&c.take_carrier_output(second));
    assert_eq!(sent[0].0, frame::RESET);
    assert_eq!(reset_code(&sent), Some(code::PROTOCOL_VIOLATION));
    assert_eq!(c.connection_error(), None);
}

#[test]
fn carrier_windows_are_not_shared_between_carriers() {
    // §9.1 and §11: both windows are per carrier. A grant on one carrier moves
    // nothing on the other, and the spend is the carrier's own.
    let mut c = Client::new(Config::default());
    c.take_output();
    c.on_bytes(&v2_relay(b"tok-1", &[], 8)).unwrap();
    let second = c.attach().unwrap();
    c.take_carrier_output(second);
    c.on_carrier_bytes(second, &v2_relay(b"tok-2", &[], 8))
        .unwrap();

    let a = c.open("a.example", 443, ConnectOpts::default()).unwrap();
    c.take_output();
    assert_eq!(c.write(a, &[7u8; 16]).unwrap(), 8, "the carrier's window");

    assert_eq!(c.write(a, b"more").unwrap(), 0, "exhausted there");
    c.on_carrier_bytes(second, &window(0, 100)).unwrap();
    assert_eq!(
        c.write(a, b"more").unwrap(),
        0,
        "a grant on the other carrier is not this stream's credit"
    );
    c.on_bytes(&window(0, 100)).unwrap();
    assert_eq!(
        c.write(a, b"more").unwrap(),
        4,
        "its own carrier's grant lands"
    );
}

#[test]
fn goaway_drains_only_the_carrier_it_arrived_on() {
    let (mut c, second) = two_carriers();
    let b = c
        .open_on(second, "b.example", 443, ConnectOpts::default())
        .unwrap();
    c.take_carrier_output(second);

    c.on_carrier_bytes(second, &goaway(0, code::THROTTLED, "retry-after=5"))
        .unwrap();

    let mut buf = [0u8; 8];
    assert_eq!(
        c.read(b, &mut buf).unwrap_err().code,
        code::THROTTLED,
        "ids above last_stream are reset on that carrier"
    );
    assert_eq!(c.connection_error(), None, "the session outlives it");
    assert!(
        c.carrier_alive(second),
        "draining is still serving the ids it kept"
    );
    assert_eq!(
        c.open_on(second, "c.example", 443, ConnectOpts::default())
            .unwrap_err()
            .code,
        code::BLOCKED_BY_POLICY
    );

    let a = c.open("a.example", 443, ConnectOpts::default()).unwrap();
    assert!(
        c.write(a, b"still here").is_ok(),
        "the other carrier is fine"
    );
}

#[test]
fn an_error_ends_only_the_carrier_it_arrived_on() {
    let (mut c, second) = two_carriers();
    let mut payload = Vec::new();
    frame::put_u16(&mut payload, code::QUOTA_EXCEEDED);
    payload.push(0);

    c.on_carrier_bytes(second, &one(frame::ERROR, 0, 0, &payload))
        .unwrap();
    assert!(!c.carrier_alive(second));
    assert!(c.carrier_alive(c.primary_carrier()));
    assert_eq!(c.connection_error(), None);
    assert!(c.open("a.example", 443, ConnectOpts::default()).is_ok());

    // The last carrier is the session (§8.6).
    c.on_bytes(&one(frame::ERROR, 0, 0, &payload)).unwrap();
    assert_eq!(c.connection_error(), Some(code::QUOTA_EXCEEDED));
}

#[test]
fn a_carrier_the_host_drops_leaves_the_session_on_its_others() {
    let (mut c, second) = two_carriers();
    c.close_carrier(second);
    assert!(!c.carrier_alive(second));
    assert_eq!(c.connection_error(), None);
    assert!(c.open("a.example", 443, ConnectOpts::default()).is_ok());
}

/// §002: readiness is not liveness. A closed carrier keeps the `hello_recv` its
/// handshake set, so a host that asked only "did this carrier say HELLO" would
/// be told its dead transport is open — the same silence as a close that
/// answers success and closes nothing.
#[test]
fn a_carrier_the_host_dropped_is_not_ready() {
    let (mut c, second) = two_carriers();
    assert!(
        c.carrier_ready(second),
        "settled its HELLO while the host held it"
    );
    c.close_carrier(second);
    assert!(
        !c.carrier_ready(second),
        "a carrier whose transport is gone is not ready"
    );
    assert!(c.carrier_ready(c.primary_carrier()));
}

#[test]
fn the_session_token_chain_is_single_use_and_forward_only() {
    let mut c = Client::new(Config::default());
    c.take_output();
    c.on_bytes(&v2_relay(b"tok-1", &[], 65_536)).unwrap();

    let second = c.attach().unwrap();
    let (version, session, caps) = carrier_offer(&mut c, second);
    assert_eq!(version, 2, "a later carrier offers the version it knows");
    assert_eq!(session, b"tok-1", "and presents the token it was issued");
    assert_eq!(caps.first().map(|c| c.id), Some(CARRIER));

    // §8.4: the token is single-use, so until the relay answers there is none.
    assert_eq!(
        c.attach().unwrap_err().code,
        0,
        "a local condition, no wire code"
    );

    c.on_carrier_bytes(second, &v2_relay(b"tok-2", &[], 65_536))
        .unwrap();
    let third = c.attach().unwrap();
    let (_, session, _) = carrier_offer(&mut c, third);
    assert_eq!(session, b"tok-2", "the chain rotates, it does not repeat");
}

#[test]
fn a_carrier_that_settles_a_different_version_never_joins() {
    let mut c = Client::new(Config::default());
    c.take_output();
    c.on_bytes(&v2_relay(b"tok-1", &[], 65_536)).unwrap();
    let second = c.attach().unwrap();
    c.take_carrier_output(second);

    c.on_carrier_bytes(second, &v1_relay(65_536)).unwrap();

    assert!(!c.carrier_alive(second), "it closed its own handshake");
    let sent = frames(&c.take_carrier_output(second));
    assert_eq!(sent.first().map(|f| f.0), Some(frame::ERROR));
    assert_eq!(
        u16::from_le_bytes([sent[0].3[0], sent[0].3[1]]),
        code::PROTOCOL_VIOLATION
    );
    assert_eq!(c.connection_error(), None, "§8.2: the session is untouched");
    assert!(c.open("a.example", 443, ConnectOpts::default()).is_ok());
}

#[test]
fn a_session_capability_that_disagrees_keeps_the_carrier_out() {
    let mut c = Client::new(Config::default());
    c.take_output();
    c.on_bytes(&v2_relay(b"tok-1", &[cap(PRIORITY, false, &[1])], 65_536))
        .unwrap();
    let second = c.attach().unwrap();
    c.take_carrier_output(second);

    c.on_carrier_bytes(
        second,
        &v2_relay(b"tok-2", &[cap(PRIORITY, false, &[0])], 65_536),
    )
    .unwrap();

    assert!(!c.carrier_alive(second));
    assert_eq!(c.connection_error(), None, "the existing carrier stands");
    let a = c.open("a.example", 443, ConnectOpts::default()).unwrap();
    assert_ne!(a, 0);
}

#[test]
fn stream_ids_are_the_sessions_and_are_never_reused_across_carriers() {
    let (mut c, second) = two_carriers();
    let a = c.open("a.example", 443, ConnectOpts::default()).unwrap();
    let b: StreamId = c
        .open_on(second, "b.example", 443, ConnectOpts::default())
        .unwrap();
    assert_eq!((a, b), (1, 2), "one sequence for the whole session (§8.5)");

    c.reset(a, code::INTERNAL).unwrap();
    let cc = c
        .open_on(second, "c.example", 443, ConnectOpts::default())
        .unwrap();
    assert_eq!(cc, 3, "a closed id is not handed out again");
}

#[test]
fn a_second_hello_on_one_carrier_is_refused() {
    // §8.2: a carrier has one HELLO — its limits are what the streams already
    // pinned to it were sized from. A second one is not a renegotiation.
    let mut c = Client::new(Config::default());
    c.take_output();
    c.on_bytes(&v2_relay(b"tok-1", &[], 65_536)).unwrap();
    let again = &v2_relay(b"tok-2", &[], 65_536)[frame::PREFACE.len()..];
    let err = c.on_bytes(again).unwrap_err();
    assert_eq!(err.code, code::PROTOCOL_VIOLATION);
}
