use wtp::wire::connect::parse as parse_connect;
use wtp::{code, frame, Client, Config, ConnectOpts, Error};

fn client() -> Client {
    Client::new(Config {
        init_stream_window: 8,
        init_session_window: 64,
        ..Config::default()
    })
}

fn server_hello(init_stream_window: u32, session_window: u32, max_frame: u32) -> Vec<u8> {
    server_hello_with(256, init_stream_window, session_window, max_frame)
}

fn server_hello_with(
    max_streams: u32,
    init_stream_window: u32,
    session_window: u32,
    max_frame: u32,
) -> Vec<u8> {
    let mut payload = Vec::new();
    frame::put_u16(&mut payload, 1);
    payload.push(0);
    frame::put_u16(&mut payload, 0);
    frame::put_u32(&mut payload, max_streams);
    frame::put_u32(&mut payload, init_stream_window);
    frame::put_u32(&mut payload, session_window);
    frame::put_u32(&mut payload, max_frame);
    frame::put_u16(&mut payload, 0);
    frame::put_varint(&mut payload, 0);

    let mut out = frame::PREFACE.to_vec();
    frame::put_frame(&mut out, frame::HELLO, 0, 0, &payload);
    out
}

/// Parses whatever the client wants to send into (kind, flags, stream, payload).
fn frames(bytes: &[u8]) -> Vec<(u8, u8, u32, Vec<u8>)> {
    let mut buf = bytes;
    if buf.starts_with(frame::PREFACE) {
        buf = &buf[frame::PREFACE.len()..];
    }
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

fn ready(init_stream_window: u32, session_window: u32) -> Client {
    let mut c = client();
    c.on_bytes(&server_hello(init_stream_window, session_window, 65536))
        .unwrap();
    c.take_output();
    c
}

#[test]
fn hello_is_sent_with_a_preface() {
    let mut c = client();
    let out = c.take_output();
    assert!(out.starts_with(frame::PREFACE), "preface must come first");
    let f = frames(&out);
    assert_eq!(f.len(), 1);
    assert_eq!(f[0].0, frame::HELLO);
    assert!(!c.is_ready(), "not ready until the server's HELLO arrives");
    assert_eq!(c.connection_error(), None);
}

#[test]
fn open_after_handshake_emits_connect() {
    let mut c = ready(4096, 65536);
    assert!(c.is_ready());
    let id = c.open("example.com", 443, ConnectOpts::default()).unwrap();
    assert_eq!(id, 1);

    let f = frames(&c.take_output());
    assert_eq!(f.len(), 1);
    assert_eq!(f[0].0, frame::CONNECT);
    assert_eq!(f[0].2, 1);

    let p = &f[0].3;
    assert_eq!(p[0], 1, "tcp");
    assert_eq!(u16::from_le_bytes([p[1], p[2]]), 443);
    assert_eq!(p[3] as usize, "example.com".len());
    assert_eq!(&p[4..4 + 11], b"example.com");
}

#[test]
fn open_before_hello_is_refused() {
    let mut c = client();
    let err = c
        .open("example.com", 443, ConnectOpts::default())
        .unwrap_err();
    assert_eq!(err.code, code::PROTOCOL_VIOLATION);
}

#[test]
fn write_is_bounded_by_peer_credit_and_resumes_on_window() {
    let mut c = ready(10, 65536);
    let id = c.open("example.com", 443, ConnectOpts::default()).unwrap();
    c.take_output();

    assert_eq!(
        c.write(id, &[7u8; 100]).unwrap(),
        10,
        "accepts only the granted window"
    );
    let f = frames(&c.take_output());
    assert_eq!(f.len(), 1);
    assert_eq!(f[0].0, frame::DATA);
    assert_eq!(f[0].3.len(), 10);

    assert_eq!(c.write(id, b"more").unwrap(), 0, "nothing left to spend");

    let mut win = Vec::new();
    frame::put_u32(&mut win, 90);
    let mut msg = Vec::new();
    frame::put_frame(&mut msg, frame::WINDOW, 0, id, &win);
    c.on_bytes(&msg).unwrap();

    assert_eq!(c.write(id, &[1u8; 90]).unwrap(), 90);
    let f = frames(&c.take_output());
    assert_eq!(f.iter().map(|x| x.3.len()).sum::<usize>(), 90);
}

#[test]
fn large_writes_split_at_max_frame() {
    let mut c = Client::new(Config {
        max_frame: 4,
        init_stream_window: 1024,
        ..Config::default()
    });
    c.on_bytes(&server_hello(1024, 1024, 4)).unwrap();
    let id = c.open("example.com", 443, ConnectOpts::default()).unwrap();
    c.take_output();

    c.write(id, b"0123456789").unwrap();
    let f = frames(&c.take_output());
    assert_eq!(f.len(), 3, "10 bytes at 4 per frame");
    assert_eq!(f[0].3, b"0123");
    assert_eq!(f[2].3, b"89");
}

#[test]
fn read_grants_window_at_half_of_what_is_left() {
    // Client grants 8 bytes. The threshold is half of the remaining window, so
    // every consumed half comes back and the pipe never runs dry.
    let mut c = ready(4096, 65536);
    let id = c.open("example.com", 443, ConnectOpts::default()).unwrap();
    c.take_output();

    let mut buf = [0u8; 16];
    for round in 0..4 {
        let mut msg = Vec::new();
        frame::put_frame(&mut msg, frame::DATA, 0, id, b"abcd");
        c.on_bytes(&msg).unwrap();
        assert_eq!(c.poll().readable, vec![id]);
        assert_eq!(c.read(id, &mut buf).unwrap(), 4);

        let f = frames(&c.take_output());
        assert_eq!(f.len(), 1, "round {round}: four of eight consumed");
        assert_eq!(f[0].0, frame::WINDOW);
        assert_eq!(
            u32::from_le_bytes([f[0].3[0], f[0].3[1], f[0].3[2], f[0].3[3]]),
            4
        );
    }
}

#[test]
fn window_credits_are_not_lost_over_a_long_transfer() {
    // Regression: a cumulative half-window threshold outgrows what the peer can
    // hold, credit stops arriving, and both sides wait forever.
    let mut c = Client::new(Config {
        init_stream_window: 1024,
        init_session_window: 1 << 20,
        ..Config::default()
    });
    c.on_bytes(&server_hello(1 << 20, 1 << 20, 65536)).unwrap();
    let id = c.open("example.com", 443, ConnectOpts::default()).unwrap();
    c.take_output();

    let mut granted = 0u32;
    let mut buf = [0u8; 4096];
    for _ in 0..200 {
        let mut msg = Vec::new();
        frame::put_frame(&mut msg, frame::DATA, 0, id, &[0u8; 512]);
        c.on_bytes(&msg).unwrap();
        assert_eq!(c.read(id, &mut buf).unwrap(), 512);
        for (kind, _, _, payload) in frames(&c.take_output()) {
            if kind == frame::WINDOW {
                granted += u32::from_le_bytes([payload[0], payload[1], payload[2], payload[3]]);
            }
        }
    }
    assert!(
        granted >= 100_000,
        "credit must keep flowing, got {granted}"
    );
}

#[test]
fn connection_credit_is_topped_up_too() {
    // Regression: with only per-stream credit, the peer's session window drains
    // to zero after init_session_window bytes and it stops sending for good.
    let mut c = Client::new(Config {
        init_stream_window: 1 << 20,
        init_session_window: 4096,
        ..Config::default()
    });
    c.on_bytes(&server_hello(1 << 20, 1 << 20, 65536)).unwrap();
    let id = c.open("example.com", 443, ConnectOpts::default()).unwrap();
    c.take_output();

    let mut buf = [0u8; 4096];
    let mut session_credit = 0u32;
    for _ in 0..40 {
        let mut msg = Vec::new();
        frame::put_frame(&mut msg, frame::DATA, 0, id, &[0u8; 1024]);
        c.on_bytes(&msg).unwrap();
        while c.read(id, &mut buf).is_ok() {}

        for (kind, _, stream, payload) in frames(&c.take_output()) {
            if kind == frame::WINDOW && stream == 0 {
                session_credit +=
                    u32::from_le_bytes([payload[0], payload[1], payload[2], payload[3]]);
            }
        }
    }
    assert!(
        session_credit >= 20_000,
        "session window never refilled, got {session_credit}"
    );
}

#[test]
fn stream_limit_comes_from_the_peer_hello() {
    // The peer's HELLO is the authority on how many streams it will accept; our
    // own configured maximum is not. Opening past the peer's number fails here
    // rather than as a stream reset from the far side.
    let mut c = Client::new(Config {
        max_streams: 64,
        ..Config::default()
    });
    c.on_bytes(&server_hello_with(2, 65_536, 65_536, 65_536))
        .unwrap();
    assert!(c.open("example.com", 443, ConnectOpts::default()).is_ok());
    assert!(c.open("example.com", 443, ConnectOpts::default()).is_ok());
    let err = c
        .open("example.com", 443, ConnectOpts::default())
        .unwrap_err();
    assert_eq!(err.code, code::STREAM_LIMIT);
}

#[test]
fn peer_exceeding_the_window_is_a_flow_control_error() {
    let mut c = ready(4096, 65536);
    let id = c.open("example.com", 443, ConnectOpts::default()).unwrap();
    c.take_output();

    let mut msg = Vec::new();
    frame::put_frame(&mut msg, frame::DATA, 0, id, &[0u8; 9]);
    let err = c.on_bytes(&msg).unwrap_err();
    assert_eq!(err.code, code::FLOW_CONTROL_ERROR);
}

#[test]
fn fin_gives_eof_after_the_last_bytes() {
    let mut c = ready(4096, 65536);
    let id = c.open("example.com", 443, ConnectOpts::default()).unwrap();
    c.take_output();

    let mut msg = Vec::new();
    frame::put_frame(&mut msg, frame::DATA, frame::FIN_FLAG, id, b"bye");
    c.on_bytes(&msg).unwrap();

    let mut buf = [0u8; 8];
    assert_eq!(c.read(id, &mut buf).unwrap(), 3);
    assert_eq!(&buf[..3], b"bye");
    assert_eq!(c.read(id, &mut buf).unwrap(), 0, "eof");
}

#[test]
fn reset_is_reported_and_blocks_further_writes() {
    let mut c = ready(4096, 65536);
    let id = c.open("example.com", 443, ConnectOpts::default()).unwrap();
    c.take_output();

    let mut payload = Vec::new();
    frame::put_u16(&mut payload, code::DEST_REFUSED);
    payload.push(0);
    let mut msg = Vec::new();
    frame::put_frame(&mut msg, frame::RESET, 0, id, &payload);
    c.on_bytes(&msg).unwrap();

    assert_eq!(c.poll().closed, vec![(id, code::DEST_REFUSED)]);
    assert!(c.write(id, b"x").is_err());
}

#[test]
fn resolve_round_trip() {
    let mut c = ready(4096, 65536);
    let id = c.resolve("example.com").unwrap();
    let f = frames(&c.take_output());
    assert_eq!(f[0].0, frame::RESOLVE);
    assert_eq!(
        u32::from_le_bytes([f[0].3[0], f[0].3[1], f[0].3[2], f[0].3[3]]),
        id
    );

    let mut payload = Vec::new();
    frame::put_u32(&mut payload, id);
    payload.push(0);
    payload.push(1);
    payload.push(4);
    frame::put_u32(&mut payload, 60);
    payload.extend_from_slice(&[93, 184, 216, 34]);
    let mut msg = Vec::new();
    frame::put_frame(&mut msg, frame::RESOLVED, 0, 0, &payload);
    c.on_bytes(&msg).unwrap();

    let out = c.poll();
    assert_eq!(out.resolved.len(), 1);
    assert_eq!(out.resolved[0].addrs[0].1, vec![93, 184, 216, 34]);
}

#[test]
fn resolve_before_hello_is_refused() {
    // §4.1: until HELLO has been received and accepted, no other frame may be
    // sent. A host that resolves a name at setup must be told here rather than
    // by a relay that silently drops the connection.
    let mut c = client();
    let opening = frames(&c.take_output());
    assert_eq!(opening.len(), 1, "the preface and HELLO, and nothing else");
    let err = c.resolve("example.com").unwrap_err();
    assert_eq!(err.message, "RESOLVE before HELLO");
    assert!(
        c.take_output().is_empty(),
        "no frame may go out before the handshake is done"
    );

    // A refused call spends no request id: the first resolve after the
    // handshake still answers 1.
    let mut c = ready(4096, 65536);
    let mut payload = Vec::new();
    frame::put_u16(&mut payload, code::UNAUTHORIZED);
    payload.push(0);
    let mut msg = Vec::new();
    frame::put_frame(&mut msg, frame::ERROR, 0, 0, &payload);
    c.on_bytes(&msg).unwrap();
    c.take_output();
    assert_eq!(
        c.resolve("example.com").unwrap_err().code,
        code::UNAUTHORIZED
    );
    assert!(
        c.take_output().is_empty(),
        "a dead connection emits nothing"
    );
}

#[test]
fn a_refused_resolve_spends_no_request_id() {
    let mut c = client();
    assert!(c.resolve("example.com").is_err());
    let mut c = ready(4096, 65536);
    assert_eq!(c.resolve("example.com").unwrap(), 1);
}

#[test]
fn a_reset_carries_its_reason_and_retry_hint_to_the_host() {
    // §11: a client that cannot tell "blocked forever" from "try again in 30s"
    // hammers the relay, so the hint has to survive the trip to the host.
    let mut c = ready(4096, 65536);
    let id = c.open("example.com", 443, ConnectOpts::default()).unwrap();
    c.take_output();

    let reason = b"quota window; retry-after=30";
    let mut payload = Vec::new();
    frame::put_u16(&mut payload, code::THROTTLED);
    payload.push(reason.len() as u8);
    payload.extend_from_slice(reason);
    let mut msg = Vec::new();
    frame::put_frame(&mut msg, frame::RESET, 0, id, &payload);
    c.on_bytes(&msg).unwrap();

    assert_eq!(c.poll().closed, vec![(id, code::THROTTLED)]);
    let err = c.stream_error(id).expect("the peer's reason is kept");
    assert_eq!(err.code, code::THROTTLED);
    assert_eq!(err.reason, "quota window; retry-after=30");
    assert_eq!(err.retry_after, Some(30));
}

#[test]
fn a_goaway_reason_reaches_the_streams_it_resets() {
    let mut c = ready(4096, 65536);
    let kept = c.open("example.com", 443, ConnectOpts::default()).unwrap();
    let gone = c.open("example.com", 443, ConnectOpts::default()).unwrap();
    c.take_output();

    let mut payload = Vec::new();
    frame::put_varint(&mut payload, kept);
    frame::put_u16(&mut payload, code::THROTTLED);
    let reason = b"retry-after=120 slow";
    payload.push(reason.len() as u8);
    payload.extend_from_slice(reason);
    let mut msg = Vec::new();
    frame::put_frame(&mut msg, frame::GOAWAY, 0, 0, &payload);
    c.on_bytes(&msg).unwrap();

    let connection = c.connection_error_detail().expect("GOAWAY says why");
    assert_eq!(connection.code, code::THROTTLED);
    assert_eq!(connection.reason, "retry-after=120 slow");
    assert_eq!(connection.retry_after, Some(120));

    // A stream the GOAWAY implicitly reset ends the same way the connection
    // did, reason and hint included.
    let reset = c.stream_error(gone).expect("the implicitly reset stream");
    assert_eq!(reset.code, code::THROTTLED);
    assert_eq!(reset.retry_after, Some(120));
    assert_eq!(
        c.stream_error(kept),
        None,
        "a stream still being served has no error"
    );
}

#[test]
fn an_error_frame_reason_reaches_the_host() {
    let mut c = ready(4096, 65536);
    let mut payload = Vec::new();
    frame::put_u16(&mut payload, code::UNAUTHORIZED);
    payload.push(9);
    payload.extend_from_slice(b"bad token");
    let mut msg = Vec::new();
    frame::put_frame(&mut msg, frame::ERROR, 0, 0, &payload);
    c.on_bytes(&msg).unwrap();

    let err = c.connection_error_detail().expect("ERROR says why");
    assert_eq!(err.code, code::UNAUTHORIZED);
    assert_eq!(err.reason, "bad token");
    assert_eq!(err.retry_after, None, "no hint in this reason");
    assert_eq!(c.connection_error(), Some(code::UNAUTHORIZED));
}

#[test]
fn a_reason_past_the_limit_is_cut_to_the_limit_and_a_bad_hint_is_no_hint() {
    // §12 caps a reason at 128 bytes; a peer that sends more is cut, not
    // trusted. A retry hint that is not a number is not a hint.
    let mut c = ready(4096, 65536);
    let id = c.open("example.com", 443, ConnectOpts::default()).unwrap();
    c.take_output();

    let long = format!("{}retry-after=soon", "x".repeat(200));
    assert_eq!(long.len(), 216, "within one length byte");
    let mut payload = Vec::new();
    frame::put_u16(&mut payload, code::DEST_TIMEOUT);
    payload.push(long.len() as u8);
    payload.extend_from_slice(long.as_bytes());
    let mut msg = Vec::new();
    frame::put_frame(&mut msg, frame::RESET, 0, id, &payload);
    c.on_bytes(&msg).unwrap();

    let err = c
        .stream_error(id)
        .expect("the cut reason is still a reason");
    assert_eq!(err.reason.len(), 128);
    assert_eq!(err.reason, "x".repeat(128));
    assert_eq!(err.retry_after, None, "the hint was past the cut");
}

#[test]
fn a_clean_close_records_no_peer_error() {
    let mut c = ready(4096, 65536);
    let id = c.open("example.com", 443, ConnectOpts::default()).unwrap();
    c.take_output();
    let mut msg = Vec::new();
    frame::put_frame(&mut msg, frame::FIN, 0, id, &[]);
    c.on_bytes(&msg).unwrap();
    c.fin(id).unwrap();
    assert_eq!(c.stream_error(id), None);
}

#[test]
fn bad_preface_is_rejected() {
    let mut c = client();
    let err = c.on_bytes(b"NOPE/9\r\n").unwrap_err();
    assert_eq!(err.code, code::PROTOCOL_VIOLATION);
}

#[test]
fn partial_frames_are_buffered_until_complete() {
    let mut c = Client::new(Config {
        init_stream_window: 4096,
        init_session_window: 65536,
        ..Config::default()
    });
    c.on_bytes(&server_hello(4096, 65536, 65536)).unwrap();
    let id = c.open("example.com", 443, ConnectOpts::default()).unwrap();
    c.take_output();

    let mut msg = Vec::new();
    frame::put_frame(&mut msg, frame::DATA, 0, id, b"hello world");
    c.on_bytes(&msg[..5]).unwrap();
    let mut buf = [0u8; 32];
    assert!(c.read(id, &mut buf).is_err(), "nothing readable yet");

    c.on_bytes(&msg[5..]).unwrap();
    assert_eq!(c.read(id, &mut buf).unwrap(), 11);
    assert_eq!(&buf[..11], b"hello world");
}

#[test]
fn unknown_frame_types_are_ignored() {
    let mut c = ready(4096, 65536);
    let mut msg = Vec::new();
    frame::put_frame(&mut msg, 0x7f, 0, 0, b"whatever");
    assert!(c.on_bytes(&msg).is_ok());
    assert!(c.connection_error().is_none());
}

#[test]
fn server_may_not_open_streams() {
    let mut c = ready(4096, 65536);
    let mut msg = Vec::new();
    frame::put_frame(&mut msg, frame::CONNECT, 0, 1, &[1, 0xbb, 0x01, 0]);
    let err = c.on_bytes(&msg).unwrap_err();
    assert_eq!(err.code, code::PROTOCOL_VIOLATION);
}

#[test]
fn ping_is_answered_with_pong() {
    let mut c = ready(4096, 65536);
    let mut msg = Vec::new();
    frame::put_frame(&mut msg, frame::PING, 0, 0, &[1, 2, 3, 4, 5, 6, 7, 8]);
    c.on_bytes(&msg).unwrap();
    let f = frames(&c.take_output());
    assert_eq!(f.len(), 1);
    assert_eq!(f[0].0, frame::PONG);
    assert_eq!(f[0].3, vec![1, 2, 3, 4, 5, 6, 7, 8]);
}

#[test]
fn error_frame_sets_connection_error() {
    let mut c = ready(4096, 65536);
    let mut payload = Vec::new();
    frame::put_u16(&mut payload, code::UNAUTHORIZED);
    payload.push(0);
    let mut msg = Vec::new();
    frame::put_frame(&mut msg, frame::ERROR, 0, 0, &payload);
    c.on_bytes(&msg).unwrap();
    assert_eq!(c.connection_error(), Some(code::UNAUTHORIZED));
}

#[test]
fn goaway_sets_the_error_resets_streams_past_last_and_refuses_new_ones() {
    // GOAWAY's last_stream is a promise: streams at or below it are still
    // served, streams above it were never processed and are implicitly reset,
    // and no new stream may be opened on a draining connection.
    let mut c = ready(4096, 65536);
    let one = c.open("example.com", 443, ConnectOpts::default()).unwrap();
    let two = c.open("example.com", 443, ConnectOpts::default()).unwrap();
    let three = c.open("example.com", 443, ConnectOpts::default()).unwrap();
    c.take_output();

    let mut payload = Vec::new();
    frame::put_varint(&mut payload, two);
    frame::put_u16(&mut payload, code::THROTTLED);
    payload.extend_from_slice(&[0]); // empty reason
    let mut msg = Vec::new();
    frame::put_frame(&mut msg, frame::GOAWAY, 0, 0, &payload);
    c.on_bytes(&msg).unwrap();

    assert_eq!(c.connection_error(), Some(code::THROTTLED));
    let mut buf = [0u8; 16];
    assert!(c.write(one, b"still here").is_ok());
    assert!(c.write(two, b"still here").is_ok());
    assert!(c.write(three, b"nope").is_err());
    assert_eq!(c.read(three, &mut buf).unwrap_err().code, code::THROTTLED);
    assert_eq!(
        c.open("example.com", 443, ConnectOpts::default())
            .unwrap_err()
            .code,
        code::THROTTLED
    );
}

#[test]
fn write_after_fin_is_refused() {
    let mut c = ready(4096, 65536);
    let id = c.open("example.com", 443, ConnectOpts::default()).unwrap();
    c.take_output();
    c.fin(id).unwrap();
    let err = c.write(id, b"late").unwrap_err();
    assert_eq!(err.code, code::PROTOCOL_VIOLATION);
}

#[test]
fn equivalent_errors_compare_equal() {
    assert_eq!(Error::protocol("x"), Error::protocol("x"));
}

/// One frame, ready to feed to `on_bytes`.
fn one(kind: u8, flags: u8, id: u32, payload: &[u8]) -> Vec<u8> {
    let mut msg = Vec::new();
    frame::put_frame(&mut msg, kind, flags, id, payload);
    msg
}

fn reset_frame(id: u32, code: u16) -> Vec<u8> {
    let mut payload = Vec::new();
    frame::put_u16(&mut payload, code);
    payload.push(0);
    one(frame::RESET, 0, id, &payload)
}

fn session_grants(bytes: &[u8]) -> Vec<u32> {
    frames(bytes)
        .into_iter()
        .filter(|f| f.0 == frame::WINDOW && f.2 == 0)
        .map(|f| u32::from_le_bytes([f.3[0], f.3[1], f.3[2], f.3[3]]))
        .collect()
}

#[test]
fn closed_streams_release_their_slot() {
    // translator#1, the reproduction from the issue: with max_streams = 2, two
    // streams that closed cleanly used to make the next open() fail with
    // STREAM_LIMIT, because the table counted every stream ever opened.
    let mut c = Client::new(Config {
        max_streams: 2,
        ..Config::default()
    });
    c.on_bytes(&server_hello_with(2, 4096, 65_536, 65_536))
        .unwrap();
    c.take_output();

    let mut ids = Vec::new();
    for _ in 0..2 {
        ids.push(
            c.open("example.com", 443, ConnectOpts::default())
                .expect("open while a slot is free"),
        );
    }
    assert_eq!(
        c.open("example.com", 443, ConnectOpts::default())
            .unwrap_err()
            .code,
        code::STREAM_LIMIT,
        "two live streams fill two slots"
    );

    let mut buf = [0u8; 8];
    for id in ids {
        c.fin(id).unwrap();
        c.on_bytes(&one(frame::FIN, 0, id, &[])).unwrap();
        assert_eq!(c.read(id, &mut buf).unwrap(), 0, "eof on {id}");
    }
    assert!(
        session_grants(&c.take_output()).is_empty(),
        "closing a drained stream releases nothing: there was nothing unread"
    );

    for _ in 0..2 {
        let id = c
            .open("example.com", 443, ConnectOpts::default())
            .expect("a closed stream must not hold its slot");
        c.fin(id).unwrap();
        c.on_bytes(&one(frame::FIN, 0, id, &[])).unwrap();
        assert_eq!(c.read(id, &mut buf).unwrap(), 0);
    }
}

#[test]
fn an_inbound_datagram_is_answered_with_reset_and_the_connection_survives() {
    // translator#4, §2.2: a v1 client that receives a DATAGRAM MUST RESET the
    // stream with BLOCKED_BY_POLICY, and §16 requires that the connection
    // survive a refused reserved feature.
    let mut c = ready(4096, 65536);
    let id = c.open("example.com", 443, ConnectOpts::default()).unwrap();
    c.take_output();

    c.on_bytes(&one(frame::DATAGRAM, 0, id, b"one datagram"))
        .unwrap();

    let f = frames(&c.take_output());
    assert_eq!(f.len(), 1, "the DATAGRAM must be answered on the wire");
    assert_eq!(f[0].0, frame::RESET);
    assert_eq!(f[0].2, id, "the RESET is on the stream the peer named");
    assert_eq!(
        u16::from_le_bytes([f[0].3[0], f[0].3[1]]),
        code::BLOCKED_BY_POLICY
    );
    assert_eq!(c.poll().closed, vec![(id, code::BLOCKED_BY_POLICY)]);
    assert!(c.connection_error().is_none());

    // The stream is refused, not the session: the next stream still works.
    let next = c.open("example.com", 443, ConnectOpts::default()).unwrap();
    c.take_output();
    assert_eq!(c.write(next, b"still here").unwrap(), 10);
}

#[test]
fn fin_on_a_stream_the_peer_reset_is_refused_and_emits_nothing() {
    // translator#5, §4.4: "After `RESET`, no further frames may reference that
    // stream id, and the id MUST NOT be reused." §6: a reset stream is closed
    // and silent. A FIN on one used to go out; it must be an error instead.
    let mut c = ready(4096, 65536);
    let id = c.open("example.com", 443, ConnectOpts::default()).unwrap();
    c.take_output();

    c.on_bytes(&reset_frame(id, code::DEST_REFUSED)).unwrap();
    c.take_output();

    let err = c.fin(id).unwrap_err();
    assert_eq!(err.code, code::DEST_REFUSED, "the reset's own code");
    assert!(
        c.take_output().is_empty(),
        "no frame may reference the id after RESET"
    );
}

#[test]
fn fin_on_a_stream_goaway_implicitly_reset_is_refused_too() {
    // §4.7: a GOAWAY resets every stream above last_stream, which is exactly
    // when an application tears down everything it holds and calls fin().
    let mut c = ready(4096, 65536);
    let id = c.open("example.com", 443, ConnectOpts::default()).unwrap();
    c.take_output();

    let mut payload = Vec::new();
    frame::put_varint(&mut payload, 0);
    frame::put_u16(&mut payload, code::THROTTLED);
    payload.push(0);
    c.on_bytes(&one(frame::GOAWAY, 0, 0, &payload)).unwrap();
    c.take_output();

    let err = c.fin(id).unwrap_err();
    assert_eq!(err.code, code::THROTTLED);
    assert!(
        c.take_output().is_empty(),
        "a draining connection stays quiet"
    );
}

#[test]
fn a_window_that_would_pass_the_limit_resets_the_stream() {
    // translator#10, §7: "If the sum of a window and its increments would
    // exceed 2^31−1, the receiver MUST `RESET` the stream with
    // `FLOW_CONTROL_ERROR`." A peer that has lost track of what it granted is
    // the case the rule exists to catch; the window must not just get bigger.
    let mut c = ready(4096, 65536);
    let id = c.open("example.com", 443, ConnectOpts::default()).unwrap();
    c.take_output();

    // The rule is about the sum, so exactly the limit is still legal.
    let room = i32::MAX as u32 - 4096;
    c.on_bytes(&one(frame::WINDOW, 0, id, &room.to_le_bytes()))
        .unwrap();
    assert!(c.take_output().is_empty(), "a legal grant is not answered");

    c.on_bytes(&one(frame::WINDOW, 0, id, &1u32.to_le_bytes()))
        .unwrap();

    let f = frames(&c.take_output());
    assert_eq!(f.len(), 1, "the overflow is refused on the wire");
    assert_eq!(f[0].0, frame::RESET);
    assert_eq!(f[0].2, id);
    assert_eq!(
        u16::from_le_bytes([f[0].3[0], f[0].3[1]]),
        code::FLOW_CONTROL_ERROR
    );
    assert_eq!(c.poll().closed, vec![(id, code::FLOW_CONTROL_ERROR)]);
    assert!(c.connection_error().is_none(), "the connection survives");

    let next = c.open("example.com", 443, ConnectOpts::default()).unwrap();
    c.take_output();
    assert!(c.write(next, b"still here").is_ok());
}

#[test]
fn a_session_window_that_would_pass_the_limit_is_a_connection_error() {
    // translator#21, draft 02 §9.3: the session ledger takes the same 2^31-1
    // ceiling as a stream's. Stream 0 cannot be reset, so the remedy is
    // connection scoped — `ERROR`/`FLOW_CONTROL_ERROR`, which draft 01 §4.8
    // reserves for failures that belong to the whole connection — and the
    // carrier is closed after it.
    let mut c = ready(4096, 65_536);
    let room = i32::MAX as u32 - 65_536;

    // The rule is about the sum, so exactly the limit is still legal.
    c.on_bytes(&one(frame::WINDOW, 0, 0, &room.to_le_bytes()))
        .unwrap();
    assert!(c.take_output().is_empty(), "a legal grant is not answered");
    assert!(c.connection_error().is_none());

    c.on_bytes(&one(frame::WINDOW, 0, 0, &1u32.to_le_bytes()))
        .unwrap();

    let f = frames(&c.take_output());
    assert_eq!(f.len(), 1, "the overflow is refused on the wire");
    assert_eq!(f[0].0, frame::ERROR, "there is no stream to RESET");
    assert_eq!(f[0].2, 0);
    assert_eq!(
        u16::from_le_bytes([f[0].3[0], f[0].3[1]]),
        code::FLOW_CONTROL_ERROR
    );
    assert_eq!(c.connection_error(), Some(code::FLOW_CONTROL_ERROR));
    assert!(
        c.open("example.com", 443, ConnectOpts::default()).is_err(),
        "the connection is over"
    );
}

#[test]
fn reset_streams_release_their_slot() {
    // The other half of translator#1: a stream the peer reset is closed and
    // silent (§6), so it must not hold a slot either.
    let mut c = Client::new(Config {
        max_streams: 2,
        ..Config::default()
    });
    c.on_bytes(&server_hello_with(2, 4096, 65_536, 65_536))
        .unwrap();
    c.take_output();

    let one_ = c.open("example.com", 443, ConnectOpts::default()).unwrap();
    let two = c.open("example.com", 443, ConnectOpts::default()).unwrap();
    c.on_bytes(&reset_frame(one_, code::DEST_REFUSED)).unwrap();
    c.on_bytes(&reset_frame(two, code::DEST_REFUSED)).unwrap();
    c.take_output();

    let mut buf = [0u8; 8];
    assert_eq!(
        c.read(one_, &mut buf).unwrap_err().code,
        code::DEST_REFUSED,
        "the reset code still reaches the application"
    );
    assert!(
        c.open("example.com", 443, ConnectOpts::default()).is_ok(),
        "reset streams must not hold their slots"
    );
    assert!(
        c.open("example.com", 443, ConnectOpts::default()).is_ok(),
        "both slots are free again"
    );
}

#[test]
fn reset_refunds_credit_for_the_bytes_it_discards() {
    // translator#3, the reproduction from the issue: a 64-byte session window,
    // one reset leaving 40 unread bytes, and the connection kept only 24 for
    // everything that followed.
    let mut c = Client::new(Config {
        init_stream_window: 64,
        init_session_window: 64,
        ..Config::default()
    });
    c.on_bytes(&server_hello(64, 64, 65_536)).unwrap();
    let a = c.open("example.com", 443, ConnectOpts::default()).unwrap();
    c.take_output();

    c.on_bytes(&one(frame::DATA, 0, a, &[0u8; 40])).unwrap();
    assert!(
        session_grants(&c.take_output()).is_empty(),
        "nothing is released while the bytes are unread"
    );

    c.on_bytes(&reset_frame(a, code::DEST_REFUSED)).unwrap();
    assert_eq!(
        session_grants(&c.take_output()),
        vec![40],
        "discarding 40 bytes must hand the window back once"
    );

    // The reset bytes are gone, so a later read gets the code, not a second refund.
    let mut buf = [0u8; 64];
    assert_eq!(c.read(a, &mut buf).unwrap_err().code, code::DEST_REFUSED);
    assert!(
        session_grants(&c.take_output()).is_empty(),
        "credit must not be refunded twice"
    );

    let b = c.open("example.com", 443, ConnectOpts::default()).unwrap();
    c.on_bytes(&one(frame::DATA, 0, b, &[0u8; 40]))
        .unwrap_or_else(|e| panic!("the next stream must fit: {e}"));
    assert_eq!(c.read(b, &mut buf).unwrap(), 40);
}

#[test]
fn a_reset_leaves_the_whole_window_for_the_next_stream() {
    // translator#3 again, at the level the issue states: reset N streams with
    // unread data, then move a full session window on a fresh stream with no
    // FLOW_CONTROL_ERROR.
    let mut c = Client::new(Config {
        init_stream_window: 64,
        init_session_window: 64,
        ..Config::default()
    });
    c.on_bytes(&server_hello(64, 64, 65_536)).unwrap();
    c.take_output();

    for code in [code::DEST_REFUSED, code::THROTTLED, code::QUOTA_EXCEEDED] {
        let id = c.open("example.com", 443, ConnectOpts::default()).unwrap();
        c.on_bytes(&one(frame::DATA, 0, id, &[0u8; 40])).unwrap();
        c.on_bytes(&reset_frame(id, code)).unwrap();
        c.take_output();
    }

    let id = c.open("example.com", 443, ConnectOpts::default()).unwrap();
    c.on_bytes(&one(frame::DATA, 0, id, &[0u8; 64]))
        .unwrap_or_else(|e| panic!("a full window must still be transferable: {e}"));
    let mut buf = [0u8; 64];
    assert_eq!(c.read(id, &mut buf).unwrap(), 64, "and it all arrives");
}

#[test]
fn a_short_session_window_is_credited_back_for_data_after_a_reset() {
    // draft 02 §10.2, and translator#22 read the other way: a frame for a
    // stream that has already ended is a stream fault, never a connection one.
    // A side may reset a stream while the peer's DATA is still in flight, so
    // the bytes are discarded, the credit they took on arrival returns to the
    // ledger, and nothing answers them — §4.4 forbids a second `RESET` as much
    // for the receiver as for the sender.
    let mut c = Client::new(Config {
        init_stream_window: 64,
        init_session_window: 64,
        ..Config::default()
    });
    c.on_bytes(&server_hello(64, 64, 65_536)).unwrap();
    let a = c.open("example.com", 443, ConnectOpts::default()).unwrap();
    c.on_bytes(&reset_frame(a, code::DEST_REFUSED)).unwrap();
    assert_eq!(c.poll().closed, vec![(a, code::DEST_REFUSED)]);
    c.take_output();

    c.on_bytes(&one(frame::DATA, 0, a, &[0u8; 40]))
        .unwrap_or_else(|e| panic!("data on a reset stream is not a connection fault: {e}"));
    assert_eq!(
        session_grants(&c.take_output()),
        vec![40],
        "the bytes were charged on arrival, so the ledger hands the credit back"
    );
    assert!(c.poll().closed.is_empty(), "the stream already ended once");
    assert!(c.connection_error().is_none(), "and it is still a session");

    // Without the credit back, one 40-byte frame into a dead stream would leave
    // the connection short for good: 64 - 40 is all a later stream would get.
    let b = c.open("example.com", 443, ConnectOpts::default()).unwrap();
    c.on_bytes(&one(frame::DATA, 0, b, &[0u8; 64]))
        .unwrap_or_else(|e| panic!("a full window must still be transferable: {e}"));
    let mut buf = [0u8; 64];
    assert_eq!(c.read(b, &mut buf).unwrap(), 64, "and it all arrives");
}

#[test]
fn a_frame_for_an_id_that_never_existed_is_still_invalid() {
    // The other side of the same rule: §10.2 is about an id that ended. An id
    // this side never opened is a protocol violation, not a stream fault.
    let mut c = ready(4096, 65_536);
    let a = c.open("example.com", 443, ConnectOpts::default()).unwrap();
    c.on_bytes(&reset_frame(a, code::DEST_REFUSED)).unwrap();
    c.take_output();

    c.on_bytes(&one(frame::FIN, 0, a, &[]))
        .unwrap_or_else(|e| panic!("fin on a reset stream is the same stream fault: {e}"));
    assert!(c.take_output().is_empty(), "a closed stream stays silent");

    let err = c
        .on_bytes(&one(frame::DATA, 0, a + 100, &[0u8; 1]))
        .unwrap_err();
    assert_eq!(err.code, code::INVALID_STREAM);
}

#[test]
fn goaway_refunds_credit_for_the_streams_it_resets() {
    // §4.7 makes streams above last_stream implicitly reset, which discards
    // whatever they had buffered: the same refund as an explicit RESET.
    let mut c = Client::new(Config {
        init_stream_window: 64,
        init_session_window: 64,
        ..Config::default()
    });
    c.on_bytes(&server_hello(64, 64, 65_536)).unwrap();
    let first = c.open("example.com", 443, ConnectOpts::default()).unwrap();
    let second = c.open("example.com", 443, ConnectOpts::default()).unwrap();
    let third = c.open("example.com", 443, ConnectOpts::default()).unwrap();
    for id in [first, second, third] {
        c.on_bytes(&one(frame::DATA, 0, id, &[0u8; 16])).unwrap();
    }
    c.take_output();

    let mut payload = Vec::new();
    frame::put_varint(&mut payload, first);
    frame::put_u16(&mut payload, code::THROTTLED);
    payload.push(0);
    c.on_bytes(&one(frame::GOAWAY, 0, 0, &payload)).unwrap();

    assert_eq!(
        session_grants(&c.take_output()).iter().sum::<u32>(),
        32,
        "the two implicit resets release their 32 unread bytes"
    );

    let mut buf = [0u8; 64];
    assert_eq!(
        c.read(first, &mut buf).unwrap(),
        16,
        "first is still served"
    );
    assert_eq!(
        c.read(second, &mut buf).unwrap_err().code,
        code::THROTTLED,
        "the ones above last_stream report the reset"
    );
}

fn roomy() -> Client {
    // Windows big enough that readiness, not credit, is what the test exercises.
    let mut c = Client::new(Config {
        init_stream_window: 1 << 16,
        init_session_window: 1 << 20,
        ..Config::default()
    });
    c.on_bytes(&server_hello(1 << 16, 1 << 20, 65536)).unwrap();
    c.take_output();
    c
}

#[test]
fn readable_holds_one_entry_per_stream_not_per_frame() {
    // The ABI host pattern is read plus take_output, which never polls. One entry
    // per DATA frame made that pattern grow the readiness list with traffic, so
    // readiness is a set: 64 frames on one stream is still one ready stream.
    let mut c = roomy();
    let id = c.open("example.com", 443, ConnectOpts::default()).unwrap();
    c.take_output();

    for _ in 0..64 {
        c.on_bytes(&one(frame::DATA, 0, id, b"x")).unwrap();
    }

    assert_eq!(c.poll().readable, vec![id], "one entry, not sixty-four");
    assert!(
        c.poll().readable.is_empty(),
        "a drained readiness set reports nothing twice"
    );
}

#[test]
fn a_read_that_empties_a_stream_takes_it_off_the_ready_set() {
    let mut c = roomy();
    let id = c.open("example.com", 443, ConnectOpts::default()).unwrap();
    c.take_output();
    c.on_bytes(&one(frame::DATA, 0, id, b"abcd")).unwrap();
    assert_eq!(c.poll().readable, vec![id]);

    let mut buf = [0u8; 2];
    assert_eq!(c.read(id, &mut buf).unwrap(), 2);
    assert_eq!(c.poll().readable, vec![id], "two bytes are still unread");

    assert_eq!(c.read(id, &mut buf).unwrap(), 2);
    assert!(
        c.poll().readable.is_empty(),
        "nothing left to read, nothing ready"
    );
}

#[test]
fn a_half_closed_stream_reports_its_end_when_the_peer_finishes() {
    // translator#31: the host half-closes with `FIN` and then waits on the
    // readiness set for the next thing to read. The peer's `FIN` is the last
    // event, and it completes the stream, so the end of stream is the one thing
    // there is to report. Retiring the stream without it leaves a host that
    // reads only when polled waiting forever on a stream that has already ended.
    let mut c = roomy();
    let id = c.open("example.com", 443, ConnectOpts::default()).unwrap();
    c.take_output();
    c.on_bytes(&one(frame::DATA, 0, id, b"bye")).unwrap();

    let mut buf = [0u8; 8];
    assert_eq!(c.read(id, &mut buf).unwrap(), 3);
    c.fin(id).unwrap();
    c.take_output();
    assert!(
        c.poll().readable.is_empty(),
        "nothing to read until the peer finishes"
    );

    c.on_bytes(&one(frame::FIN, 0, id, &[])).unwrap();

    assert_eq!(
        c.poll().readable,
        vec![id],
        "the end of stream is a readiness event like any other"
    );
    assert_eq!(c.read(id, &mut buf).unwrap(), 0, "end of stream");
    assert!(
        c.poll().readable.is_empty(),
        "and it is reported exactly once"
    );
    assert_eq!(
        c.read(id, &mut buf).unwrap_err().code,
        code::INVALID_STREAM,
        "after the one answer the id is unknown, not ready again"
    );
}

#[test]
fn a_finished_stream_stays_ready_until_its_end_is_read() {
    // A poll-driven host learns about the end of a stream the same way it learns
    // about bytes: the stream is reported ready, and the read says 0.
    let mut c = roomy();
    let id = c.open("example.com", 443, ConnectOpts::default()).unwrap();
    c.take_output();
    c.on_bytes(&one(frame::DATA, frame::FIN_FLAG, id, b"bye"))
        .unwrap();

    let mut buf = [0u8; 8];
    assert_eq!(c.read(id, &mut buf).unwrap(), 3);
    assert_eq!(c.poll().readable, vec![id], "the end is still to be read");

    assert_eq!(c.read(id, &mut buf).unwrap(), 0, "end of stream");
    assert!(c.poll().readable.is_empty(), "the end has been delivered");
}

#[test]
fn events_a_host_never_takes_do_not_grow_without_bound() {
    // Every queue the host drains is something the peer or the host can add to
    // forever. They are capped at the stream limit, keeping the newest.
    let mut c = Client::new(Config {
        max_streams: 2,
        ..Config::default()
    });
    c.on_bytes(&server_hello(4096, 65536, 65536)).unwrap();
    c.take_output();

    for _ in 0..10 {
        let id = c.open("example.com", 443, ConnectOpts::default()).unwrap();
        c.reset(id, code::INTERNAL).unwrap();
    }
    for want in 1..=10 {
        let mut payload = Vec::new();
        frame::put_u32(&mut payload, want);
        payload.push(0); // ok
        payload.push(0); // no addresses
        c.on_bytes(&one(frame::RESOLVED, 0, 0, &payload)).unwrap();
    }

    let out = c.poll();
    assert_eq!(out.closed.len(), 2, "capped at the stream limit");
    assert_eq!(out.closed[1].0, 10, "the newest close is the one kept");
    assert_eq!(out.resolved.len(), 2, "capped at the stream limit");
    assert_eq!(
        out.resolved[1].id, 10,
        "the newest resolution is the one kept"
    );
}

/// The options of a CONNECT payload, parsed the way a relay would: it has to
/// walk exactly the bytes the header accounts for.
fn connect_options(payload: &[u8]) -> Vec<(u8, Vec<u8>)> {
    let mut o = 3; // proto, port
    let host_len = payload[o] as usize;
    o += 1 + host_len;
    let (len, used) = frame::get_varint(&payload[o..]).unwrap();
    o += used;
    let end = o + len as usize;
    let mut out = Vec::new();
    while o < end {
        let kind = payload[o];
        let n = payload[o + 1] as usize;
        out.push((kind, payload[o + 2..o + 2 + n].to_vec()));
        o += 2 + n;
    }
    assert_eq!(o, end, "the option lengths must account for every byte");
    out
}

#[test]
fn connect_options_round_trip_with_their_lengths() {
    let mut c = ready(4096, 65536);
    let opts = ConnectOpts {
        ip: Some(vec![127, 0, 0, 1]),
        weight: Some(255),
        parent: Some(7),
        tag: Some("audit".to_string()),
    };
    c.open("example.com", 443, opts).unwrap();

    let f = frames(&c.take_output());
    assert_eq!(f[0].0, frame::CONNECT);
    assert_eq!(
        connect_options(&f[0].3),
        vec![
            (0x01, vec![127, 0, 0, 1]),
            (0x02, vec![255]),
            // §4.2: the parent is a varint inside the option.
            (0x03, vec![7]),
            (0x04, vec![5, b'a', b'u', b'd', b'i', b't']),
        ]
    );
    assert_eq!(
        parse_connect(&f[0].3).map(|c| c.parent()),
        Ok(Some(7)),
        "a parent survives the wire and reads back as a stream id"
    );
}

#[test]
fn connect_tag_over_64_bytes_is_refused_not_wrapped() {
    // §12 bounds a tag at 64 bytes. 255 was the length that wrapped its option
    // header to 0 and left the tag's bytes behind as further options.
    let mut c = ready(4096, 65536);
    assert!(
        c.open(
            "example.com",
            443,
            ConnectOpts {
                tag: Some("t".repeat(64)),
                ..Default::default()
            }
        )
        .is_ok(),
        "64 bytes is the limit, so it is allowed"
    );

    for len in [65usize, 255] {
        let err = c
            .open(
                "example.com",
                443,
                ConnectOpts {
                    tag: Some("t".repeat(len)),
                    ..Default::default()
                },
            )
            .unwrap_err();
        assert_eq!(err.code, code::PROTOCOL_VIOLATION, "{len}-byte tag");
    }
}

#[test]
fn connect_ip_of_the_wrong_width_is_refused_not_wrapped() {
    // §4.2: an address literal is 4 or 16 bytes. 256 wrapped to a zero-length
    // option whose header then disagreed with the 256 bytes behind it.
    let mut c = ready(4096, 65536);
    for width in [4usize, 16] {
        assert!(
            c.open(
                "example.com",
                443,
                ConnectOpts {
                    ip: Some(vec![0x7f; width]),
                    ..Default::default()
                }
            )
            .is_ok(),
            "{width} bytes is an address"
        );
    }
    for width in [0usize, 5, 15, 256] {
        let err = c
            .open(
                "example.com",
                443,
                ConnectOpts {
                    ip: Some(vec![0; width]),
                    ..Default::default()
                },
            )
            .unwrap_err();
        assert_eq!(err.code, code::PROTOCOL_VIOLATION, "{width}-byte ip");
    }
}

#[test]
fn connect_weight_of_zero_is_refused() {
    let mut c = ready(4096, 65536);
    let err = c
        .open(
            "example.com",
            443,
            ConnectOpts {
                weight: Some(0),
                ..Default::default()
            },
        )
        .unwrap_err();
    assert_eq!(err.code, code::PROTOCOL_VIOLATION);
}

#[test]
fn a_refused_connect_spends_no_stream_id_and_sends_nothing() {
    let mut c = ready(4096, 65536);
    let err = c
        .open(
            "example.com",
            443,
            ConnectOpts {
                tag: Some("t".repeat(65)),
                ..Default::default()
            },
        )
        .unwrap_err();
    assert_eq!(err.code, code::PROTOCOL_VIOLATION);
    assert!(c.take_output().is_empty(), "no frame left for the relay");

    let id = c.open("example.com", 443, ConnectOpts::default()).unwrap();
    assert_eq!(id, 1, "the refused attempt must not consume an id");
}
