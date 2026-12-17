//! The attach-versus-resume discriminator (draft 02 §7.1, §7.5, §8.4).
//!
//! One token names a session, never a carrier. A carrier that presents it and
//! sends nothing else is **capacity**: it joins, the streams on other carriers
//! stay where they are, and nothing is fenced. A carrier that sends `RESUME` is
//! **recovery**: it moves the streams it names off the carrier they were on.
//!
//! These tests assert that on the wire — the frames this client actually writes,
//! and nothing inferred from an absent error.

mod common;

use common::*;
use wtp::wire::caps::{SESSION_RESUME, STREAM_RESUME};
use wtp::wire::resume;
use wtp::{code, frame, Client, Config, ConnectOpts};

/// The caps a relay that serves the handshake advertises (§3.5).
fn resume_caps() -> Vec<wtp::wire::caps::Cap> {
    vec![
        cap(SESSION_RESUME, false, &[]),
        cap(STREAM_RESUME, false, &[]),
    ]
}

/// A v2 client that offers the resume capabilities, with its first carrier
/// settled on `token`.
fn resuming_client(token: &[u8], caps: &[wtp::wire::caps::Cap]) -> Client {
    let mut c = Client::new(Config {
        resume: true,
        ..Config::default()
    });
    c.take_output();
    c.on_bytes(&v2_relay(token, caps, 65_536)).unwrap();
    c
}

/// The single frame a carrier queued, asserting there is exactly one.
fn only_frame(bytes: &[u8]) -> (u8, u8, u32, Vec<u8>) {
    let f = frames(bytes);
    assert_eq!(f.len(), 1, "exactly one frame: {f:?}");
    f.into_iter().next().expect("one")
}

#[test]
fn the_offer_advertises_both_resume_capabilities() {
    // §3.5.2: `stream-resume` is meaningless without `session-resume`, so a host
    // that can resume streams advertises both.
    let mut c = Client::new(Config {
        resume: true,
        ..Config::default()
    });
    let (_, _, caps) = offer(&mut c);
    assert!(caps.iter().any(|c| c.id == SESSION_RESUME), "{caps:?}");
    assert!(caps.iter().any(|c| c.id == STREAM_RESUME), "{caps:?}");

    // And a host that did not ask for it is byte-identical to the pinned offer:
    // `the_offer_is_the_pinned_downgrade_vector` is the other half of this.
    let mut plain = Client::new(Config::default());
    let (_, _, caps) = offer(&mut plain);
    assert!(!caps.iter().any(|c| c.id == SESSION_RESUME), "{caps:?}");
}

/// Direction one: a second carrier joining for capacity. It must put one `HELLO`
/// on the wire and nothing else, and the first carrier's stream must keep
/// working with no `RESET` for it anywhere.
#[test]
fn a_capacity_attach_sends_no_resume_and_leaves_the_first_carrier_alone() {
    let mut c = resuming_client(b"tok-1", &resume_caps());
    let a = c.open("a.example", 443, ConnectOpts::default()).unwrap();
    c.take_output();
    assert_eq!(c.write(a, b"up").unwrap(), 2);
    let sent = frames(&c.take_output());
    assert_eq!(sent.len(), 1);
    assert_eq!((sent[0].0, sent[0].2), (frame::DATA, a));

    // §8.4: the chain presents the token the last HELLO response issued, and
    // §7.1 is why nothing follows it.
    let second = c.attach().unwrap();
    let (_, token, _) = carrier_offer(&mut c, second);
    assert_eq!(token, b"tok-1", "the rotated token, not the one presented");
    c.on_carrier_bytes(second, &v2_relay(b"tok-2", &resume_caps(), 65_536))
        .unwrap();
    assert!(
        c.take_carrier_output(second).is_empty(),
        "a capacity attach sends no RESUME: it would fence the carrier it wanted more of"
    );

    // The first carrier's stream is untouched in both directions, and says so on
    // the wire rather than by the absence of an error.
    assert!(
        frames(&c.take_output()).is_empty(),
        "nothing to explain on it"
    );
    assert!(c.poll().closed.is_empty(), "no stream ended");
    c.on_bytes(&one(frame::DATA, 0, a, b"down")).unwrap();
    let mut buf = [0u8; 8];
    assert_eq!(c.read(a, &mut buf).unwrap(), 4);
    assert_eq!(&buf[..4], b"down");
    assert_eq!(c.write(a, b"more").unwrap(), 4);
    let sent = frames(&c.take_output());
    assert_eq!(sent.len(), 1);
    assert_eq!((sent[0].0, sent[0].2), (frame::DATA, a));
    assert_eq!(c.connection_error(), None);
}

/// Direction two: a carrier died and the client resumes on a new one. `RESUME`
/// is the first frame after the relay's `HELLO`, it names the stream with the
/// offsets this side counted itself (§7.2), and the answer puts it back to work
/// on the new carrier.
#[test]
fn a_recovery_attach_sends_resume_first_and_re_pins_the_stream() {
    let mut c = resuming_client(b"tok-1", &resume_caps());
    let a = c.open("a.example", 443, ConnectOpts::default()).unwrap();
    c.take_output();
    assert_eq!(c.write(a, b"four").unwrap(), 4);
    c.take_output();

    // The host's transport is gone. Nothing else is sent there.
    c.close_carrier(c.primary_carrier());

    let second = c.attach_resume().unwrap();
    // §7.1: the carrier still only says HELLO. It cannot know yet whether
    // `stream-resume` was negotiated on it.
    let (_, token, _) = carrier_offer(&mut c, second);
    assert_eq!(token, b"tok-1");

    c.on_carrier_bytes(second, &v2_relay(b"tok-2", &resume_caps(), 65_536))
        .unwrap();
    let (kind, _, stream, payload) = only_frame(&c.take_carrier_output(second));
    assert_eq!(kind, frame::RESUME);
    assert_eq!(stream, 0, "the frame is carrier-scoped");
    let entries = resume::decode(&payload).unwrap();
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].stream, a);
    assert_eq!(
        entries[0].sent_offset, 4,
        "what this side handed to the carrier it lost"
    );
    assert_eq!(entries[0].recv_offset, 0, "nothing arrived before the loss");
    assert!(c.carrier_awaiting_resumed(second));

    // A relay that took every byte, and asks this side to resume from there.
    c.on_carrier_bytes(
        second,
        &one(
            frame::RESUMED,
            0,
            0,
            &resume::encode(&[resume::StreamState {
                stream: a,
                recv_offset: 4,
                sent_offset: 0,
                flags: 0,
                code: 0,
            }])
            .unwrap(),
        ),
    )
    .unwrap();
    assert!(!c.carrier_awaiting_resumed(second));
    assert!(
        c.take_carrier_output(second).is_empty(),
        "no retransmission is owed when the relay is level with us"
    );

    // The stream now belongs to the new carrier: its data goes there, and its
    // reads come from there.
    assert_eq!(c.write(a, b"after").unwrap(), 5);
    let sent = frames(&c.take_carrier_output(second));
    assert_eq!(sent.len(), 1);
    assert_eq!((sent[0].0, sent[0].2), (frame::DATA, a));
    assert!(
        c.take_output().is_empty(),
        "the old carrier is not written to"
    );
    c.on_carrier_bytes(second, &one(frame::DATA, 0, a, b"back"))
        .unwrap();
    let mut buf = [0u8; 8];
    assert_eq!(c.read(a, &mut buf).unwrap(), 4);
    assert_eq!(&buf[..4], b"back");
    assert_eq!(c.connection_error(), None);
}

#[test]
fn a_stream_the_answer_omits_is_reset_invalid_stream_locally() {
    let mut c = resuming_client(b"tok-1", &resume_caps());
    let a = c.open("a.example", 443, ConnectOpts::default()).unwrap();
    c.take_output();
    c.close_carrier(c.primary_carrier());

    let second = c.attach_resume().unwrap();
    c.take_carrier_output(second);
    c.on_carrier_bytes(second, &v2_relay(b"tok-2", &resume_caps(), 65_536))
        .unwrap();
    c.take_carrier_output(second);

    // §7.4: absent means dead, and it is the relay's only answer for a budget
    // eviction as much as for an id it never had.
    c.on_carrier_bytes(
        second,
        &one(frame::RESUMED, 0, 0, &resume::encode(&[]).unwrap()),
    )
    .unwrap();
    assert_eq!(c.poll().closed, vec![(a, code::INVALID_STREAM)]);
    let mut buf = [0u8; 8];
    assert_eq!(c.read(a, &mut buf).unwrap_err().code, code::INVALID_STREAM);
    assert_eq!(
        c.take_carrier_output(second).len(),
        0,
        "a local reset is not a frame"
    );
    assert_eq!(c.connection_error(), None, "the session survived");
}

#[test]
fn a_resumed_offset_beyond_what_was_sent_is_a_stream_fault() {
    let mut c = resuming_client(b"tok-1", &resume_caps());
    let a = c.open("a.example", 443, ConnectOpts::default()).unwrap();
    c.take_output();
    c.close_carrier(c.primary_carrier());

    let second = c.attach_resume().unwrap();
    c.take_carrier_output(second);
    c.on_carrier_bytes(second, &v2_relay(b"tok-2", &resume_caps(), 65_536))
        .unwrap();
    c.take_carrier_output(second);

    c.on_carrier_bytes(
        second,
        &one(
            frame::RESUMED,
            0,
            0,
            &resume::encode(&[resume::StreamState {
                stream: a,
                recv_offset: 9,
                sent_offset: 0,
                flags: 0,
                code: 0,
            }])
            .unwrap(),
        ),
    )
    .unwrap();
    let sent = frames(&c.take_carrier_output(second));
    assert_eq!(sent.len(), 1);
    assert_eq!((sent[0].0, sent[0].2), (frame::RESET, a));
    let reset = u16::from_le_bytes([sent[0].3[0], sent[0].3[1]]);
    assert_eq!(reset, code::PROTOCOL_VIOLATION);
    assert_eq!(c.connection_error(), None);
}

#[test]
fn a_reported_offset_below_what_was_sent_is_retransmitted_from_this_side_s_count() {
    // §7.4: everything above the offset the relay reports is owed again, and it
    // comes out of the buffer this side kept, not from anything the dead carrier
    // remembered.
    let mut c = resuming_client(b"tok-1", &resume_caps());
    let a = c.open("a.example", 443, ConnectOpts::default()).unwrap();
    c.take_output();
    assert_eq!(c.write(a, b"01234567").unwrap(), 8);
    c.take_output();
    c.close_carrier(c.primary_carrier());

    let second = c.attach_resume().unwrap();
    c.take_carrier_output(second);
    c.on_carrier_bytes(second, &v2_relay(b"tok-2", &resume_caps(), 65_536))
        .unwrap();
    c.take_carrier_output(second);

    c.on_carrier_bytes(
        second,
        &one(
            frame::RESUMED,
            0,
            0,
            &resume::encode(&[resume::StreamState {
                stream: a,
                recv_offset: 3,
                sent_offset: 0,
                flags: 0,
                code: 0,
            }])
            .unwrap(),
        ),
    )
    .unwrap();
    let sent = frames(&c.take_carrier_output(second));
    assert_eq!(sent.len(), 1);
    assert_eq!(
        (sent[0].0, sent[0].2),
        (frame::DATA, a),
        "the missing bytes are replayed, not a reset"
    );
    assert_eq!(sent[0].3, b"34567", "exactly the range the relay is behind");
    assert_eq!(
        c.pending_resume_entries()[0].sent_offset,
        8,
        "a retransmission does not renumber what this side counted"
    );

    // A second loss with nothing owed sends nothing: the offsets are level.
    c.close_carrier(second);
    let third = c.attach_resume().unwrap();
    c.take_carrier_output(third);
    c.on_carrier_bytes(third, &v2_relay(b"tok-3", &resume_caps(), 65_536))
        .unwrap();
    c.take_carrier_output(third);
    c.on_carrier_bytes(
        third,
        &one(
            frame::RESUMED,
            0,
            0,
            &resume::encode(&[resume::StreamState {
                stream: a,
                recv_offset: 8,
                sent_offset: 0,
                flags: 0,
                code: 0,
            }])
            .unwrap(),
        ),
    )
    .unwrap();
    assert!(c.take_carrier_output(third).is_empty(), "nothing to replay");
    assert_eq!(c.write(a, b"more").unwrap(), 4);
    assert_eq!(
        frames(&c.take_carrier_output(third))[0].3,
        b"more",
        "and the stream carries on"
    );
}

#[test]
fn a_reported_offset_below_the_retained_bytes_is_this_side_s_limit() {
    // §7.4: the bytes the relay asks for are gone — a local retention limit, so
    // the code says `INTERNAL` rather than blaming the peer, and the stream ends
    // instead of resuming with a hole.
    let mut c = resuming_client(b"tok-1", &resume_caps());
    let a = c.open("a.example", 443, ConnectOpts::default()).unwrap();
    c.take_output();
    // One window's worth, then the credit back: the grant is what tells this side
    // the peer consumed it, and the buffer drops those bytes.
    assert_eq!(c.write(a, &[7u8; 4096]).unwrap(), 4096);
    c.take_output();
    c.on_bytes(&window(a, 4096)).unwrap();
    assert_eq!(c.retained_bytes(a), Some(0), "confirmed bytes are released");
    assert_eq!(c.write(a, &[8u8; 4096]).unwrap(), 4096);
    c.take_output();
    c.close_carrier(c.primary_carrier());

    let second = c.attach_resume().unwrap();
    c.take_carrier_output(second);
    c.on_carrier_bytes(second, &v2_relay(b"tok-2", &resume_caps(), 65_536))
        .unwrap();
    c.take_carrier_output(second);

    c.on_carrier_bytes(
        second,
        &one(
            frame::RESUMED,
            0,
            0,
            &resume::encode(&[resume::StreamState {
                stream: a,
                recv_offset: 2000,
                sent_offset: 0,
                flags: 0,
                code: 0,
            }])
            .unwrap(),
        ),
    )
    .unwrap();
    let sent = frames(&c.take_carrier_output(second));
    assert_eq!((sent[0].0, sent[0].2), (frame::RESET, a));
    let reset = u16::from_le_bytes([sent[0].3[0], sent[0].3[1]]);
    assert_eq!(reset, code::INTERNAL);
}

#[test]
fn the_replay_buffer_never_holds_more_than_the_stream_window() {
    // §3.5.2, §7.4: the buffer is bounded by flow-control credit. A client that
    // kept every byte it ever sent would fail here, which is the point: the rule
    // is a bound on what exists, and a bound nothing tests is a preference.
    let mut c = resuming_client(b"tok-1", &resume_caps());
    let a = c.open("a.example", 443, ConnectOpts::default()).unwrap();
    c.take_output();
    for _ in 0..4 {
        assert_eq!(c.write(a, &[9u8; 4096]).unwrap(), 4096);
        c.take_output();
        let held = c.retained_bytes(a).unwrap();
        assert!(held <= 4096, "at most one window is held, got {held}");
        c.on_bytes(&window(a, 4096)).unwrap();
        c.take_output();
        assert_eq!(
            c.retained_bytes(a),
            Some(0),
            "a grant releases what it covers"
        );
    }
}

#[test]
fn a_downgrade_attach_sends_no_resume_and_ends_the_retained_streams() {
    // §7.1: a carrier whose HELLO did not negotiate `stream-resume` is a
    // downgrade the retained streams cannot survive, so no frame goes out and
    // every one of them is reset INVALID_STREAM.
    let mut c = resuming_client(b"tok-1", &[]);
    let a = c.open("a.example", 443, ConnectOpts::default()).unwrap();
    c.take_output();
    c.close_carrier(c.primary_carrier());

    let second = c.attach_resume().unwrap();
    c.take_carrier_output(second);
    c.on_carrier_bytes(second, &v2_relay(b"tok-2", &[], 65_536))
        .unwrap();
    assert!(
        c.take_carrier_output(second).is_empty(),
        "a downgrade carries no RESUME"
    );
    assert_eq!(c.poll().closed, vec![(a, code::INVALID_STREAM)]);
    assert_eq!(c.connection_error(), None);
}

#[test]
fn connect_before_resumed_is_refused_here_rather_than_spent_on_the_wire() {
    // §7.4: the relay refuses it and consumes the id, so the client cannot send
    // one while the answer is outstanding.
    let mut c = resuming_client(b"tok-1", &resume_caps());
    c.take_output();
    c.close_carrier(c.primary_carrier());

    let second = c.attach_resume().unwrap();
    c.take_carrier_output(second);
    c.on_carrier_bytes(second, &v2_relay(b"tok-2", &resume_caps(), 65_536))
        .unwrap();
    c.take_carrier_output(second);
    let err = c
        .open_on(second, "b.example", 443, ConnectOpts::default())
        .unwrap_err();
    assert_eq!(err.code, code::PROTOCOL_VIOLATION);
    assert!(
        c.take_carrier_output(second).is_empty(),
        "no CONNECT went out"
    );
}

#[test]
fn a_resume_from_the_relay_is_a_carrier_protocol_violation() {
    // §7.4: only the client sends RESUME. A relay that initiates it has the
    // roles backwards, and the carrier it did so on closes.
    let mut c = resuming_client(b"tok-1", &resume_caps());
    c.on_bytes(&one(frame::RESUME, 0, 0, &resume::encode(&[]).unwrap()))
        .unwrap();
    let sent = frames(&c.take_output());
    assert_eq!(sent.len(), 1);
    assert_eq!(sent[0].0, frame::ERROR);
    let why = u16::from_le_bytes([sent[0].3[0], sent[0].3[1]]);
    assert_eq!(why, code::PROTOCOL_VIOLATION);
    assert!(!c.carrier_alive(c.primary_carrier()));
}

#[test]
fn resume_is_refused_when_the_host_never_offered_it() {
    let mut c = Client::new(Config::default());
    c.take_output();
    c.on_bytes(&v2_relay(b"tok-1", &resume_caps(), 65_536))
        .unwrap();
    assert_eq!(
        c.attach_resume().unwrap_err().code,
        code::BLOCKED_BY_POLICY,
        "a client that never offered the capability cannot send the frame"
    );
}

/// §7.6: what the client keeps is the token from the last `HELLO` **response**,
/// never the one it presented. A client that stored what it sent fails here: its
/// second attach would replay a dead token and be given a fresh session.
#[test]
fn each_attach_presents_the_token_the_last_hello_response_issued() {
    let mut c = resuming_client(b"tok-a", &resume_caps());

    let second = c.attach().unwrap();
    let (_, presented, _) = carrier_offer(&mut c, second);
    assert_eq!(
        presented, b"tok-a",
        "the chain starts with the first response"
    );
    c.on_carrier_bytes(second, &v2_relay(b"tok-b", &resume_caps(), 65_536))
        .unwrap();

    let third = c.attach().unwrap();
    let (_, presented, _) = carrier_offer(&mut c, third);
    assert_eq!(
        presented, b"tok-b",
        "the response rotated the token, and the presented one is already dead"
    );
    assert_ne!(presented, b"tok-a", "replay would start a fresh session");
}

/// `len` bytes of `DATA` in frames the client's window accepts, `FIN` on the
/// last one, with a deterministic pattern so a loss or duplicate across the
/// seam changes what the host reads. Returns the wire bytes and the bytes the
/// host should read.
fn peer_stream(id: u32, len: usize, seed: u8, fin: bool) -> (Vec<u8>, Vec<u8>) {
    const CHUNK: usize = 16 * 1024;
    let expect: Vec<u8> = (0..len).map(|i| (i % 251) as u8 ^ seed).collect();
    let mut msg = Vec::new();
    let mut sent = 0;
    while sent < len {
        let n = (len - sent).min(CHUNK);
        let last = sent + n == len;
        let flags = if fin && last { frame::FIN_FLAG } else { 0 };
        frame::put_frame(&mut msg, frame::DATA, flags, id, &expect[sent..sent + n]);
        sent += n;
    }
    (msg, expect)
}

/// A client whose only carrier dies with `buffered` bytes received and unread,
/// resumed onto a second carrier. Returns the client, the stream, the second
/// carrier, and the bytes buffered at the seam.
fn behind_a_drop(buffered: usize) -> (Client, u32, u32, Vec<u8>) {
    let mut c = resuming_client(b"tok-1", &resume_caps());
    let a = c.open("a.example", 443, ConnectOpts::default()).unwrap();
    c.take_output();
    let (wire, want) = peer_stream(a, buffered, 0x5a, false);
    c.on_bytes(&wire).unwrap();
    c.close_carrier(c.primary_carrier());

    let second = c.attach_resume().unwrap();
    c.take_carrier_output(second);
    c.on_carrier_bytes(second, &v2_relay(b"tok-2", &resume_caps(), 65_536))
        .unwrap();
    c.take_carrier_output(second);
    c.on_carrier_bytes(
        second,
        &one(
            frame::RESUMED,
            0,
            0,
            &resume::encode(&[resume::StreamState {
                stream: a,
                recv_offset: 0,
                sent_offset: buffered as u32,
                flags: 0,
                code: 0,
            }])
            .unwrap(),
        ),
    )
    .unwrap();
    (c, a, second, want)
}

/// translator#45 is timing-dependent: it appears only when the host is behind
/// at the drop, with bytes received and unread when `RESUMED` adopts the
/// relay's fresh window. The other resume tests keep the client drained, so
/// their receive window is whole at the seam and the missing half of `rebind`
/// is invisible. Here the whole first window is still unread.
#[test]
fn a_client_behind_at_the_seam_accepts_the_relays_fresh_window() {
    let window = 262_144usize; // `Config::default().init_stream_window`
    let (mut c, a, second, before) = behind_a_drop(window);

    let (wire, after) = peer_stream(a, window, 0xa5, true);
    c.on_carrier_bytes(second, &wire)
        .expect("the relay's first fresh window must be accepted");

    let mut got = Vec::new();
    let mut buf = [0u8; 65_536];
    loop {
        match c.read(a, &mut buf) {
            Ok(0) => break,
            Ok(n) => got.extend_from_slice(&buf[..n]),
            Err(e) => panic!("read after the seam: {e:?}"),
        }
    }
    let mut want = before;
    want.extend_from_slice(&after);
    assert_eq!(got, want, "the stream is byte-exact across the seam");
    assert_eq!(c.connection_error(), None);
}

/// §7.4: a resumed stream starts on the fresh window and that window is the
/// credit for the buffer it already holds. Reading those bytes must not return
/// any of it again: a client that does hands the peer window beyond what it
/// was given, and the next legitimate burst is no longer the bound.
#[test]
fn bytes_buffered_before_the_seam_do_not_earn_a_second_grant() {
    let window = 262_144usize;
    let (mut c, a, second, _before) = behind_a_drop(window);
    c.take_carrier_output(second);

    let mut buf = [0u8; 65_536];
    let mut read = 0;
    while read < window {
        read += c.read(a, &mut buf).expect("buffered bytes are readable");
    }
    assert_eq!(read, window);

    let sent = frames(&c.take_carrier_output(second));
    assert!(
        sent.iter()
            .all(|(kind, _, stream, _)| *kind != frame::WINDOW || *stream != a),
        "a byte buffered across the seam was granted twice: {sent:?}"
    );
}
