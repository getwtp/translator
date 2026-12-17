//! §7.4: the credit owed for consumed bytes survives a seam, and is issued on
//! the carrier that replaces the one it was due on.
//!
//! The instrument is a scripted relay that keeps the receive-side accounting
//! posthouse#38 gives the reference relay: a stream resumed onto a carrier opens
//! its window at `init_stream_window − retained`, where retained is what this
//! side handed to a carrier and the client has not released with `WINDOW`
//! (`src/session/resume.rs`: `Window::new(limits.send_window - retained)`). It
//! writes what that window allows and nothing more.
//!
//! That is why the assertion is not "a `WINDOW` frame appeared": a client that
//! grants nonsense passes that, and a client that hands its credit to a carrier
//! which then dies of it looks perfectly healthy from the inside. A silent
//! client leaves the relay able to write exactly `window − retained` and no
//! further, so what is asserted here is the *offset the relay reaches* — the
//! headroom the client actually gave it.

mod common;

use common::*;
use wtp::wire::caps::{Encoding, SESSION_RESUME, STREAM_RESUME};
use wtp::wire::{hello, resume, MAX_DATAGRAM_V2, VERSION_V2};
use wtp::{code, frame, CarrierId, Client, Config, ConnectOpts};

/// The stream window under test, in both directions.
const STREAM_WINDOW: u32 = 32 * 1024;
/// Large enough that the carrier's session ledger is never the bind: what these
/// tests measure is the stream window.
const SESSION_WINDOW: u32 = 1 << 20;
const MAX_FRAME: u32 = 4096;

/// A v2 relay's `HELLO` for one carrier, with the resume capabilities and a
/// 32 KiB stream window.
fn relay_hello(token: &[u8], init_stream_window: u32) -> Vec<u8> {
    let caps = vec![
        cap(CARRIER, false, &[1]),
        cap(SESSION_RESUME, false, &[]),
        cap(STREAM_RESUME, false, &[]),
    ];
    let h = hello::Hello {
        version: VERSION_V2,
        session: token.to_vec(),
        token: Vec::new(),
        max_streams: 16,
        init_stream_window,
        init_session_window: SESSION_WINDOW,
        max_frame: MAX_FRAME,
        max_datagram: MAX_DATAGRAM_V2,
        caps,
    };
    let mut out = frame::PREFACE.to_vec();
    frame::put_frame(
        &mut out,
        frame::HELLO,
        0,
        0,
        &hello::encode(&h, Encoding::V2).unwrap(),
    );
    out
}

fn client() -> Client {
    let mut c = Client::new(Config {
        resume: true,
        max_streams: 16,
        init_stream_window: STREAM_WINDOW,
        init_session_window: SESSION_WINDOW,
        max_frame: MAX_FRAME,
        ..Config::default()
    });
    c.take_output();
    c.on_bytes(&relay_hello(b"tok-1", STREAM_WINDOW)).unwrap();
    c.take_output();
    c
}

fn open_stream(c: &mut Client) -> u32 {
    let id = c.open("a.example", 443, ConnectOpts::default()).unwrap();
    c.take_output();
    id
}

/// The relay's half of one stream's flow control, in the shape posthouse#38
/// gives it.
struct Relay {
    stream: u32,
    /// The carrier it is speaking on: the stream is pinned there (§8.3).
    carrier: CarrierId,
    /// §7.2 `sent_offset`: bytes this side has handed to a carrier, in order.
    sent: u32,
    /// §7.4: bytes the client released, which the replay buffer no longer holds.
    consumed: u32,
    /// What it may still write on this carrier (§7.4, §9.3).
    window: u32,
}

impl Relay {
    fn new(stream: u32, carrier: CarrierId, window: u32) -> Self {
        Self {
            stream,
            carrier,
            sent: 0,
            consumed: 0,
            window,
        }
    }

    /// §7.2: what this side still retains — bytes a carrier took that the client
    /// has not released. They are in flight, and §7.4 charges them to the window
    /// the stream resumes into.
    fn retained(&self) -> u32 {
        self.sent - self.consumed
    }

    fn write(&mut self, c: &mut Client, n: u32) {
        assert!(n <= self.window, "the relay may not write past its window");
        let msg = one(frame::DATA, 0, self.stream, &vec![b'x'; n as usize]);
        c.on_carrier_bytes(self.carrier, &msg)
            .expect("the client must accept what it granted");
        self.sent += n;
        self.window -= n;
    }

    /// The client's `WINDOW`s, applied the way the relay's ledger applies them:
    /// the window takes the whole increment, and the buffer gives back no more
    /// than it holds (`Ledger::consumed_credit` clamps to `buffered()`).
    fn grants(&mut self, c: &mut Client) {
        for (kind, _, id, payload) in frames(&c.take_carrier_output(self.carrier)) {
            match kind {
                frame::WINDOW if id == self.stream => {
                    let inc = u32::from_le_bytes(payload[..4].try_into().unwrap());
                    // §7: a grant that would pass 2^31-1 is a fault on the
                    // stream, never on the carrier — so a client that over-grants
                    // into that ceiling would be visible here, not silently
                    // absorbed.
                    assert!(
                        self.window as u64 + inc as u64 <= i32::MAX as u64,
                        "the client pushed the stream window past 2^31-1"
                    );
                    self.window += inc;
                    self.consumed += inc.min(self.retained());
                }
                frame::RESET => panic!("the client reset the stream: {payload:?}"),
                frame::FIN => panic!("the client ended the stream"),
                _ => panic!("unexpected frame {kind} on the carrier under test"),
            }
        }
    }

    /// §7.4, posthouse#38: the stream resumes into this carrier's window with
    /// what it already retains charged to it. More retained than the window is
    /// that stream's `INTERNAL`, and it must not arise here.
    fn rebind(&mut self, carrier: CarrierId, total: u32) {
        let retained = self.retained();
        assert!(
            retained <= total,
            "the stream retains {retained} > the {total} it would resume into: \
             the relay would reset it INTERNAL"
        );
        self.window = total - retained;
        self.carrier = carrier;
    }
}

/// The application reads everything that has arrived, in one call where it can:
/// a read is what turns received bytes into credit owed to the peer.
fn read_all(c: &mut Client, id: u32) -> usize {
    let mut buf = [0u8; 64 * 1024];
    let mut total = 0;
    loop {
        match c.read(id, &mut buf) {
            Ok(0) => break,
            Ok(n) => total += n,
            Err(e) if e.code == 0 => break, // would block: nothing buffered
            Err(e) => panic!("read failed: {e}"),
        }
    }
    total
}

/// Hands `n` bytes to the client, without delivering anything it says back: the
/// carrier these are on is the one about to die.
fn send(relay: &mut Relay, c: &mut Client, n: u32) {
    while relay.sent < n {
        let w = (n - relay.sent).min(relay.window).min(MAX_FRAME);
        assert!(w > 0, "the relay had no window left to send {n} bytes");
        relay.write(c, w);
    }
}

/// What the relay can still write, once the client's credit for the stream has
/// arrived: the usable headroom, which is the thing a silent client withholds.
fn headroom(relay: &mut Relay, c: &mut Client) -> u32 {
    relay.grants(c);
    relay.window
}

/// Writes until the relay has handed `target` bytes to a carrier, letting the
/// application read and the client answer between rounds. Returns the offset it
/// reached: a client that does not re-grant is not reported by one of its own
/// counters but by this number, which stops where its credit stops.
fn drive(relay: &mut Relay, c: &mut Client, target: u32) -> u32 {
    let mut stalled = 0;
    while relay.sent < target {
        let before = relay.sent;
        while relay.window > 0 && relay.sent < target {
            let n = relay.window.min(MAX_FRAME).min(target - relay.sent);
            relay.write(c, n);
        }
        read_all(c, relay.stream);
        relay.grants(c);
        if relay.sent == before {
            stalled += 1;
            if stalled == 2 {
                break;
            }
        } else {
            stalled = 0;
        }
    }
    relay.sent
}

/// The host's transport died and it came back: attach a recovery carrier, answer
/// its `HELLO` as the relay, take the client's `RESUME`, and answer it with the
/// `RESUMED` this relay's own state supports.
fn resume(c: &mut Client, relay: &mut Relay) -> CarrierId {
    let second = c.attach_resume().unwrap();
    c.take_carrier_output(second);
    c.on_carrier_bytes(second, &relay_hello(b"tok-2", STREAM_WINDOW))
        .unwrap();
    let out = frames(&c.take_carrier_output(second));
    assert_eq!(out.len(), 1, "`RESUME` is the first frame after `HELLO`");
    assert_eq!(out[0].0, frame::RESUME);
    let entries = resume::decode(&out[0].3).unwrap();
    assert_eq!(entries.len(), 1, "one stream is owed a resume");
    assert_eq!(entries[0].stream, relay.stream);
    assert_eq!(entries[0].sent_offset, 0, "this side sent nothing");
    assert_eq!(
        entries[0].recv_offset, relay.sent,
        "the client reports what it received"
    );
    c.on_carrier_bytes(
        second,
        &one(
            frame::RESUMED,
            0,
            0,
            &resume::encode(&[resume::StreamState {
                stream: relay.stream,
                recv_offset: 0,
                sent_offset: relay.sent,
                flags: 0,
                code: 0,
            }])
            .unwrap(),
        ),
    )
    .unwrap();
    relay.rebind(second, STREAM_WINDOW);
    second
}

/// The grant the client made for the bytes it consumed is still queued when the
/// carrier dies: the relay never receives it, and the client owes the credit on
/// the carrier that replaces the one it was lost with.
#[test]
fn a_grant_that_dies_with_the_carrier_is_issued_on_the_recovery_carrier() {
    let mut c = client();
    let a = open_stream(&mut c);
    let mut relay = Relay::new(a, c.primary_carrier(), STREAM_WINDOW);

    // 16 KiB arrives and the application reads it. The grant crosses
    // half-of-what-is-left and is queued on the carrier — and stays there,
    // because the transport is gone before the host takes it.
    send(&mut relay, &mut c, STREAM_WINDOW / 2);
    assert_eq!(read_all(&mut c, a), STREAM_WINDOW as usize / 2);
    assert_eq!(relay.consumed, 0, "the relay received no grant");
    c.close_carrier(c.primary_carrier());

    resume(&mut c, &mut relay);
    assert_eq!(
        relay.window,
        STREAM_WINDOW - STREAM_WINDOW / 2,
        "§7.4: the resumed window is the total, less the 16 KiB it still retains"
    );

    // The application holds nothing unread and has consumed all of it, so the
    // headroom the relay should have is the whole window: everything short of
    // that is credit the client burned on a carrier that died.
    assert_eq!(
        headroom(&mut relay, &mut c),
        STREAM_WINDOW,
        "the credit for the 16 KiB consumed before the seam was not issued on \
         the recovery carrier: the relay is left with this much headroom"
    );

    // And it is usable: the relay writes past the window the dead carrier left
    // it, which is only reachable on the credit that came back.
    assert_eq!(
        drive(&mut relay, &mut c, 2 * STREAM_WINDOW),
        2 * STREAM_WINDOW
    );
}

/// The application consumes bytes after the carrier died and before `RESUMED`:
/// neither a grant that crossed its threshold on the dead carrier nor the
/// consumed offset itself may be dropped by the resume.
#[test]
fn credit_for_bytes_consumed_after_the_death_is_issued_on_the_recovery_carrier() {
    let mut c = client();
    let a = open_stream(&mut c);
    let mut relay = Relay::new(a, c.primary_carrier(), STREAM_WINDOW);

    // 16 KiB arrives; the application reads 4 KiB, which is under half of what
    // is left, so the bytes are consumed and no grant is owed yet.
    send(&mut relay, &mut c, STREAM_WINDOW / 2);
    let mut buf = [0u8; 4096];
    assert_eq!(c.read(a, &mut buf).unwrap(), 4096);

    // The transport is gone. The application keeps reading what already
    // arrived, which is exactly when the credit for it has nowhere to go.
    c.close_carrier(c.primary_carrier());
    assert_eq!(read_all(&mut c, a), STREAM_WINDOW as usize / 2 - 4096);
    assert!(c.take_output().is_empty(), "a closed carrier takes nothing");

    resume(&mut c, &mut relay);
    assert_eq!(
        headroom(&mut relay, &mut c),
        STREAM_WINDOW,
        "the credit for the 16 KiB consumed with no live carrier was dropped: \
         the relay is left with this much headroom"
    );
    assert_eq!(
        drive(&mut relay, &mut c, 2 * STREAM_WINDOW),
        2 * STREAM_WINDOW
    );
}

/// The application read nothing before the seam: those bytes are the fresh
/// window's to cover, but once they are consumed the peer is owed the credit for
/// them too, or the stream runs for ever on a window that is short by them.
#[test]
fn credit_for_bytes_still_unread_at_the_seam_is_issued_when_they_are_read() {
    let mut c = client();
    let a = open_stream(&mut c);
    let mut relay = Relay::new(a, c.primary_carrier(), STREAM_WINDOW);

    for _ in 0..(STREAM_WINDOW / MAX_FRAME) {
        let w = relay.window.min(MAX_FRAME);
        relay.write(&mut c, w);
    }
    assert_eq!(relay.sent, STREAM_WINDOW, "one window arrived unread");
    c.close_carrier(c.primary_carrier());

    resume(&mut c, &mut relay);
    assert_eq!(
        relay.window, 0,
        "§7.4: a window's worth retained leaves no headroom on the resumed stream"
    );

    // The application now reads what arrived before the seam, and the relay must
    // get its headroom back: retained bytes stop being charged as they are
    // released, and only a `WINDOW` releases them.
    assert_eq!(read_all(&mut c, a), STREAM_WINDOW as usize);
    assert_eq!(
        headroom(&mut relay, &mut c),
        STREAM_WINDOW,
        "the credit for bytes that predate the seam was never released: the \
         relay is left with this much headroom"
    );
    assert_eq!(
        drive(&mut relay, &mut c, 2 * STREAM_WINDOW),
        2 * STREAM_WINDOW,
        "a stream that resumed on a full window must not stay a window short"
    );
}

/// The control: the same seam, the same numbers, and the grant handed to the
/// transport before the carrier dies. Nothing is owed across it, so this passes
/// on the broken client as well — it is what shows the instrument can complete
/// and that the failures above are the seam, not the harness.
#[test]
fn a_grant_delivered_before_the_drop_leaves_nothing_owed() {
    let mut c = client();
    let a = open_stream(&mut c);
    let mut relay = Relay::new(a, c.primary_carrier(), STREAM_WINDOW);

    send(&mut relay, &mut c, STREAM_WINDOW / 2);
    assert_eq!(read_all(&mut c, a), STREAM_WINDOW as usize / 2);
    relay.grants(&mut c);
    assert_eq!(relay.consumed, STREAM_WINDOW / 2, "the relay received it");
    c.close_carrier(c.primary_carrier());

    resume(&mut c, &mut relay);
    assert_eq!(relay.window, STREAM_WINDOW, "nothing is retained either");
    assert_eq!(headroom(&mut relay, &mut c), STREAM_WINDOW);
    assert_eq!(
        drive(&mut relay, &mut c, 2 * STREAM_WINDOW),
        2 * STREAM_WINDOW
    );
    assert_eq!(c.connection_error(), None);
    assert_eq!(
        c.stream_error(a),
        None,
        "no stream fault on either side of the seam"
    );
    let _ = code::FLOW_CONTROL_ERROR;
}
