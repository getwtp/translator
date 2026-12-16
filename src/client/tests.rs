//! The receive ledger, checked after every operation the client can perform.
//!
//! Credit is conserved in two places, and both are one equation:
//!
//! ```text
//! session_recv_window + session_recv_consumed + buffered == init_session_window
//! stream.recv_window  + stream.recv_consumed  + stream.rx  == init_stream_window
//! ```
//!
//! Every byte that arrives either is still buffered, or has been released, and
//! released bytes are split exactly once between "already granted back" (in the
//! window) and "counted, not yet granted" (`recv_consumed`). A path that drops
//! credit raises the first term, a path that refunds twice raises the last two.
//! Both show up as a broken sum, which is why the walk below asserts the
//! equation rather than any particular sequence of bytes.

use crate::{code, frame, Client, Config, ConnectOpts};

fn hello(
    max_streams: u32,
    init_stream_window: u32,
    session_window: u32,
    max_frame: u32,
) -> Vec<u8> {
    let mut p = Vec::new();
    frame::put_u16(&mut p, 1);
    p.push(0); // session token
    frame::put_u16(&mut p, 0);
    frame::put_u32(&mut p, max_streams);
    frame::put_u32(&mut p, init_stream_window);
    frame::put_u32(&mut p, session_window);
    frame::put_u32(&mut p, max_frame);
    frame::put_u16(&mut p, 0);
    frame::put_varint(&mut p, 0);

    let mut out = frame::PREFACE.to_vec();
    frame::put_frame(&mut out, frame::HELLO, 0, 0, &p);
    out
}

fn client() -> Client {
    let mut c = Client::new(Config {
        max_streams: 3,
        init_stream_window: 16,
        init_session_window: 64,
        max_frame: 32,
        ..Config::default()
    });
    c.on_bytes(&hello(3, 16, 64, 32)).unwrap();
    c.take_output();
    c
}

fn ledger(c: &Client) -> (u32, u32) {
    c.carriers[&c.primary].windows.ledger()
}

fn peer_max_streams(c: &Client) -> u32 {
    c.carriers[&c.primary].max_streams(c.cfg.max_streams)
}

fn check(c: &Client, step: &str) {
    let buffered: u32 = c
        .session
        .streams
        .values()
        .map(|s| s.recv_ledger().2 as u32)
        .sum();
    let (window, consumed) = ledger(c);
    assert_eq!(
        window + consumed + buffered,
        c.cfg.init_session_window,
        "{step}: the carrier ledger must balance"
    );
    for (id, s) in c.session.streams.iter() {
        let (credit, released, held) = s.recv_ledger();
        assert_eq!(
            credit + released + held as u32,
            c.cfg.init_stream_window,
            "{step}: the ledger of stream {id} must balance"
        );
        assert!(
            !s.is_done(),
            "{step}: a closed stream must have left the table"
        );
    }
    assert!(
        c.session.streams.len() as u32 <= peer_max_streams(c),
        "{step}: more streams than the peer allowed"
    );
}

struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }

    fn below(&mut self, n: usize) -> usize {
        (self.next() % n as u64) as usize
    }
}

fn pick(rng: &mut Rng, ids: &[u32]) -> Option<u32> {
    if ids.is_empty() {
        return None;
    }
    Some(ids[rng.below(ids.len())])
}

fn peer_data(id: u32, len: usize, fin: bool) -> Vec<u8> {
    let mut msg = Vec::new();
    let flags = if fin { frame::FIN_FLAG } else { 0 };
    frame::put_frame(&mut msg, frame::DATA, flags, id, &vec![1u8; len]);
    msg
}

fn peer_fin(id: u32) -> Vec<u8> {
    let mut msg = Vec::new();
    frame::put_frame(&mut msg, frame::FIN, 0, id, &[]);
    msg
}

fn peer_ping() -> Vec<u8> {
    let mut msg = Vec::new();
    frame::put_frame(&mut msg, frame::PING, 0, 0, b"still there");
    msg
}

fn peer_reset(id: u32) -> Vec<u8> {
    let mut payload = Vec::new();
    frame::put_u16(&mut payload, code::DEST_REFUSED);
    payload.push(0);
    let mut msg = Vec::new();
    frame::put_frame(&mut msg, frame::RESET, 0, id, &payload);
    msg
}

/// Feeds one frame and keeps a refusal attributable to it. `on_bytes` leaves
/// the frames it did not reach in `inbuf`, so an ignored error here would come
/// back out of a later, unrelated step; the walk is about accounting, so the
/// refused frame is dropped instead.
fn feed(c: &mut Client, msg: &[u8]) -> crate::Result<()> {
    let r = c.on_bytes(msg);
    if r.is_err() {
        let primary = c.primary;
        c.carriers
            .get_mut(&primary)
            .expect("primary carrier")
            .inbuf
            .clear();
    }
    r
}

#[test]
fn the_recv_ledger_balances_through_every_path() {
    // Deterministic: the same seed replays the same walk. Small windows so that
    // every step of the accounting (arrival, read, grant, discard) is reached
    // constantly rather than once in a megabyte.
    let mut rng = Rng(0x2545_f491_4f6c_dd1d);
    let mut c = client();
    let mut buf = [0u8; 64];
    let mut drained = false;

    for step in 0..20_000 {
        let tag = format!("step {step}");
        let live: Vec<u32> = c.session.streams.keys().copied().collect();

        match rng.below(16) {
            0..=1 => {
                let free = (c.session.streams.len() as u32) < peer_max_streams(&c);
                let r = c.open("example.com", 443, ConnectOpts::default());
                if c.connection_error().is_none() && !drained {
                    // A slot that was released must be usable again at once; a
                    // slot still held must still refuse.
                    assert_eq!(
                        r.is_ok(),
                        free,
                        "{tag}: stream slots must match the live count"
                    );
                }
            }
            2..=3 => {
                if let Some(id) = pick(&mut rng, &live) {
                    let n = rng.below(20);
                    let _ = c.write(id, &vec![7u8; n]);
                }
            }
            4..=5 => {
                if let Some(id) = pick(&mut rng, &live) {
                    let _ = c.read(id, &mut buf);
                }
            }
            6..=8 => {
                if let Some(id) = pick(&mut rng, &live) {
                    let n = rng.below(17);
                    let fin = rng.below(4) == 0;
                    let _ = feed(&mut c, &peer_data(id, n, fin));
                }
            }
            9 => {
                if let Some(id) = pick(&mut rng, &live) {
                    let _ = feed(&mut c, &peer_fin(id));
                }
            }
            10..=11 => {
                if let Some(id) = pick(&mut rng, &live) {
                    if rng.below(2) == 0 {
                        let _ = c.reset(id, code::INTERNAL);
                    } else {
                        let _ = feed(&mut c, &peer_reset(id));
                    }
                }
            }
            12..=13 => {
                // §10.2: a frame for a stream that has already ended is a
                // stream fault. It must be discarded with its credit returned —
                // and it must never turn into a connection fault, which is what
                // the old `INVALID_STREAM` from the unknown-stream path was.
                let ended: Vec<u32> = c.session.finished.keys().copied().collect();
                if let Some(id) = pick(&mut rng, &ended) {
                    let msg = if rng.below(3) == 0 {
                        peer_fin(id)
                    } else {
                        peer_data(id, rng.below(17), rng.below(4) == 0)
                    };
                    if let Err(e) = feed(&mut c, &msg) {
                        // The session window itself is the one refusal left, and
                        // only because a live stream's unread bytes can hold all
                        // of it.
                        assert_eq!(
                            e.code,
                            code::FLOW_CONTROL_ERROR,
                            "{tag}: a frame for an ended stream is a stream fault"
                        );
                    }
                }
            }
            _ => {
                if let Some(id) = pick(&mut rng, &live) {
                    let _ = c.fin(id);
                }
            }
        }

        // Drain once, mid-walk, so the rest of the walk runs on a connection
        // that has been told to go away and carries implicit resets.
        if !drained && rng.below(4_000) == 0 {
            drained = true;
            let last = rng.below((c.session.next_stream as usize).max(1));
            let mut payload = Vec::new();
            frame::put_varint(&mut payload, last as u32);
            frame::put_u16(&mut payload, code::THROTTLED);
            payload.push(0);
            let mut msg = Vec::new();
            frame::put_frame(&mut msg, frame::GOAWAY, 0, 0, &payload);
            let _ = feed(&mut c, &msg);
        }

        // The host ships whatever is queued; the ledger is ours to keep either way.
        c.take_output();
        check(&c, &tag);
    }

    assert!(drained, "the walk should reach GOAWAY");
}

/// A connection whose windows are small enough that a second application of one
/// framed message is refused rather than absorbed: 64 bytes per stream, 128 for
/// the session.
fn narrow_client() -> Client {
    let mut c = Client::new(Config {
        max_streams: 3,
        init_stream_window: 64,
        init_session_window: 128,
        max_frame: 64,
        ..Config::default()
    });
    c.on_bytes(&hello(3, 64, 128, 64)).unwrap();
    c.take_output();
    c
}

fn held(c: &Client, id: u32) -> usize {
    c.session.streams[&id].recv_ledger().2
}

#[test]
fn a_refused_carrier_message_does_not_re_apply_the_frames_before_it() {
    // translator#26: 80 bytes delivered in one carrier message into a 64-byte
    // stream window. The 40 bytes for `a` are handled, the byte for `b` is
    // refused as data after fin, and an early return used to leave both frames
    // in `inbuf` — so the next call charged `a`'s 40 bytes a second time and
    // refused the connection for a window overrun the peer never committed.
    let mut c = narrow_client();
    let a = c.open("a.example", 443, ConnectOpts::default()).unwrap();
    let b = c.open("b.example", 443, ConnectOpts::default()).unwrap();
    c.take_output();
    c.on_bytes(&peer_fin(b)).unwrap();
    check(&c, "fin on b");

    let mut msg = peer_data(a, 40, false);
    msg.extend_from_slice(&peer_data(b, 1, false));
    let err = c.on_bytes(&msg).unwrap_err();
    assert_eq!(err.code, code::PROTOCOL_VIOLATION, "data after fin on b");
    check(&c, "refused message");
    assert_eq!(held(&c, a), 40, "the handled frame is applied once");

    // The refused message is behind us: an unrelated frame is answered, and `a`
    // is still holding the 40 bytes it was given once, not 80.
    c.on_bytes(&peer_ping())
        .expect("the refusal must not be sticky");
    check(&c, "after a refused message");
    assert_eq!(
        held(&c, a),
        40,
        "no frame from the refused message ran twice"
    );
}

#[test]
fn a_refused_frame_mid_message_neither_repeats_nor_drops_its_neighbours() {
    // Same fault with a well-formed frame on both sides of it: the one before
    // the refusal must be applied exactly once, and the one after it must be
    // applied exactly once too, on the next call, rather than lost or doubled.
    let mut c = narrow_client();
    let a = c.open("a.example", 443, ConnectOpts::default()).unwrap();
    let b = c.open("b.example", 443, ConnectOpts::default()).unwrap();
    c.take_output();
    c.on_bytes(&peer_fin(b)).unwrap();

    let mut msg = peer_data(a, 8, false);
    msg.extend_from_slice(&peer_data(b, 1, false));
    msg.extend_from_slice(&peer_data(a, 4, false));
    let err = c.on_bytes(&msg).unwrap_err();
    assert_eq!(err.code, code::PROTOCOL_VIOLATION, "data after fin on b");
    check(&c, "refused mid-message");
    assert_eq!(held(&c, a), 8, "the frame before the refusal ran once");

    c.on_bytes(&peer_ping())
        .expect("the refusal must not be sticky");
    check(&c, "after the rest of a refused message");
    assert_eq!(
        held(&c, a),
        12,
        "the frame after the refusal runs once, never twice"
    );
}
