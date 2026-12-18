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

/// §5.2, §7.4, translator#62: an association never fills a replay buffer — a
/// datagram is best effort and nothing sent on one is retransmittable — so a
/// `RESUMED` that reports an offset below what this side sent has no buffer to
/// rewind. It is refused, and the refusal is the peer's to see; the panic a
/// slice past the empty buffer produced is gone.
#[test]
fn a_resume_that_cannot_rewind_an_association_is_refused_rather_than_trapping() {
    let mut c = Client::new(Config {
        resume: true,
        datagrams: true,
        ..Config::default()
    });
    c.take_output();
    c.on_bytes(&v2_relay(b"tok-1", &resume_caps(), 65_536))
        .unwrap();
    let a = c
        .open_udp("udp.example", 443, ConnectOpts::default())
        .unwrap();
    c.take_output();
    // The state the trap was found in: the host wrote bytes on an association,
    // which the ABI accepts, so `sent_offset` is 100 and the buffer is empty.
    assert_eq!(c.write(a, &[b'a'; 100]).unwrap(), 100);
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
                recv_offset: 50,
                sent_offset: 0,
                flags: 0,
                code: 0,
            }])
            .unwrap(),
        ),
    )
    .unwrap();

    // §7.4: a local retention limit, so `INTERNAL` and the stream's rather than
    // the session's fault — and it goes to the peer on the carrier that asked.
    let sent = frames(&c.take_carrier_output(second));
    assert_eq!(sent.len(), 1, "one answer for the association: {sent:?}");
    assert_eq!((sent[0].0, sent[0].2), (frame::RESET, a));
    assert_eq!(
        u16::from_le_bytes([sent[0].3[0], sent[0].3[1]]),
        code::INTERNAL
    );
    assert_eq!(c.poll().closed, vec![(a, code::INTERNAL)]);
    assert_eq!(c.connection_error(), None, "the session survived");
    let again = c
        .open_udp_on(second, "udp.example", 443, ConnectOpts::default())
        .expect("a new association opens on the recovered carrier");
    assert_ne!(again, a, "a stream id is never reused (§8.5)");
}

/// §7.4, §5.2: an association that owes nothing is resumed without a rewind.
/// There is no replay buffer on either side of a datagram, so there is nothing
/// to re-send and no offset to move: it moves to the new carrier whole.
#[test]
fn an_association_that_owes_nothing_resumes_without_a_rewind() {
    let mut c = Client::new(Config {
        resume: true,
        datagrams: true,
        ..Config::default()
    });
    c.take_output();
    c.on_bytes(&v2_relay(b"tok-1", &resume_caps(), 65_536))
        .unwrap();
    let a = c
        .open_udp("udp.example", 443, ConnectOpts::default())
        .unwrap();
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
                recv_offset: 0,
                sent_offset: 0,
                flags: 0,
                code: 0,
            }])
            .unwrap(),
        ),
    )
    .unwrap();

    assert!(
        c.take_carrier_output(second).is_empty(),
        "nothing is owed: no retransmission and no reset"
    );
    assert!(c.poll().closed.is_empty(), "the association survived");
    assert!(!c.carrier_awaiting_resumed(second));
    assert_eq!(
        c.stream_offsets(a),
        Some((0, 0)),
        "an association counts no bytes"
    );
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
/// carrier's window. The other resume tests keep the client drained, so their
/// receive window is whole at the seam.
///
/// §7.4 as the draft owner ratified it for translator#63: the window a resume
/// hands the stream is the stream's **total**, so the whole first window still
/// unread at the seam is already spent against it. A relay that reads the same
/// fresh window as additional credit sends a second window the client cannot
/// hold, and the client says so with `FLOW_CONTROL_ERROR` on that stream — the
/// alternative is a buffer that grows by one window per resume.
#[test]
fn a_client_behind_at_the_seam_has_already_spent_the_window() {
    let window = 262_144usize; // `Config::default().init_stream_window`
    let (mut c, a, second, before) = behind_a_drop(window);

    let (wire, _after) = peer_stream(a, window, 0xa5, true);
    let err = c
        .on_carrier_bytes(second, &wire)
        .expect_err("a second window on top of the buffer is not credit");
    assert_eq!(err.code, code::FLOW_CONTROL_ERROR);
    assert_eq!(
        c.connection_error(),
        None,
        "a stream's window, not the session's"
    );

    let mut got = Vec::new();
    let mut buf = [0u8; 65_536];
    while let Ok(n) = c.read(a, &mut buf) {
        if n == 0 {
            break;
        }
        got.extend_from_slice(&buf[..n]);
    }
    assert_eq!(got, before, "the buffer the client brought is byte-exact");
}

/// §7.4, posthouse#38: the bytes this client was holding when the carrier died
/// are still retained by the relay, and it charges them to the window the stream
/// resumes into. Reading them therefore owes the peer their credit back — once,
/// and no more than the window they were charged to.
///
/// This test asserted the opposite until 2026-12-17 ("bytes buffered across the
/// seam earn no grant"), written when a resumed stream was given a fresh window
/// that was taken to be the credit for the buffer it already held. That reading
/// is what posthouse#38 ended: retained bytes stay charged to the window, so a
/// grant withheld for them is headroom the peer never gets back — a client
/// behind at a full window resumes onto a window of zero and, having nothing
/// left to read, never moves it again. The property that survives, and is
/// checked here, is that the credit is issued once: the window restored, never a
/// second one on top.
#[test]
fn bytes_buffered_before_the_seam_earn_their_credit_back_once_read() {
    let window = 262_144usize;
    let (mut c, a, second, _before) = behind_a_drop(window);
    c.take_carrier_output(second);

    let mut buf = vec![0u8; window];
    assert_eq!(
        c.read(a, &mut buf).expect("buffered bytes are readable"),
        window,
        "the buffer the client brought is all there"
    );

    let granted: u32 = frames(&c.take_carrier_output(second))
        .iter()
        .filter(|(kind, _, stream, _)| *kind == frame::WINDOW && *stream == a)
        .map(|(_, _, _, p)| u32::from_le_bytes(p[..4].try_into().expect("four bytes")))
        .sum();
    assert_eq!(
        granted as usize, window,
        "the buffer was charged to the window it resumed into, so reading it owes \
         the peer exactly its credit back: granted {granted}"
    );

    // What came back is the window, not a second one behind it: one more
    // window is accepted and the frame past it is still the peer's fault.
    let (again, _) = peer_stream(a, window, 0x33, false);
    c.on_carrier_bytes(second, &again)
        .expect("one window of credit is what the grant restored");
    let (over, _) = peer_stream(a, window, 0x44, false);
    assert_eq!(
        c.on_carrier_bytes(second, &over).unwrap_err().code,
        code::FLOW_CONTROL_ERROR,
        "a resumed stream holds one window, never two"
    );
}

/// A relay `HELLO` with a chosen per-stream window, so a stream can be resumed
/// onto a carrier that does not offer the one it lost.
fn relay_with_stream_window(session: &[u8], session_window: u32, stream_window: u32) -> Vec<u8> {
    let h = wtp::wire::hello::Hello {
        version: wtp::wire::VERSION_V2,
        session: session.to_vec(),
        token: Vec::new(),
        max_streams: 256,
        init_stream_window: stream_window,
        init_session_window: session_window,
        max_frame: 65_536,
        max_datagram: wtp::wire::MAX_DATAGRAM_V2,
        caps: {
            let mut caps = vec![cap(CARRIER, false, &[1])];
            caps.extend_from_slice(&resume_caps());
            caps
        },
    };
    let mut out = frame::PREFACE.to_vec();
    frame::put_frame(
        &mut out,
        frame::HELLO,
        0,
        0,
        &wtp::wire::hello::encode(&h, wtp::wire::caps::Encoding::V2).unwrap(),
    );
    out
}

/// A stream with `len` bytes already handed to the carrier it lost, then that
/// carrier gone and a recovery carrier attached and settled on `token` with its
/// own window. Returns the client, the stream, the recovery carrier, and the
/// `RESUME` it wrote.
fn dropped_after(
    len: usize,
    window: u32,
    recovery_window: u32,
    token: &[u8],
) -> (Client, u32, u32, Vec<u8>) {
    let mut c = Client::new(Config {
        resume: true,
        ..Config::default()
    });
    c.take_output();
    c.on_bytes(&relay_with_stream_window(b"tok-1", 65_536, window))
        .unwrap();
    let a = c.open("a.example", 443, ConnectOpts::default()).unwrap();
    c.take_output();
    assert_eq!(c.write(a, &vec![0x11u8; len]).unwrap(), len);
    c.take_output();
    c.close_carrier(c.primary_carrier());

    let second = c.attach_resume().unwrap();
    c.take_carrier_output(second);
    c.on_carrier_bytes(
        second,
        &relay_with_stream_window(token, 65_536, recovery_window),
    )
    .unwrap();
    let (kind, _, _, payload) = only_frame(&c.take_carrier_output(second));
    assert_eq!(kind, frame::RESUME);
    (c, a, second, payload)
}

/// The answer to `RESUME` for one stream, as the relay would write it:
/// `recv_offset` is what the relay received from the client and `sent_offset`
/// what it sent.
fn resumed(id: u32, recv_offset: u32, sent_offset: u32, flags: u8) -> Vec<u8> {
    one(
        frame::RESUMED,
        0,
        0,
        &resume::encode(&[resume::StreamState {
            stream: id,
            recv_offset,
            sent_offset,
            flags,
            code: 0,
        }])
        .unwrap(),
    )
}

#[test]
fn bytes_the_relay_never_received_survive_two_resumes() {
    // §7.4: only what the peer confirms releases a byte, and a resume that
    // reports nothing received releases nothing. Sending a whole window and
    // losing the carrier twice is the ordinary lossy-link case: the second
    // retransmission has to still have the bytes.
    let window = 4096u32;
    let (mut c, a, second, _) = dropped_after(window as usize, window, window, b"tok-2");
    c.on_carrier_bytes(second, &resumed(a, 0, 0, 0)).unwrap();
    let first = frames(&c.take_carrier_output(second));
    assert_eq!(first.len(), 1);
    assert_eq!((first[0].0, first[0].2), (frame::DATA, a));
    assert_eq!(first[0].3.len(), window as usize);
    assert_eq!(
        c.retained_bytes(a),
        Some(window as usize),
        "nothing confirmed, so nothing released"
    );

    // The same carrier dies again with the retransmission unconfirmed.
    c.close_carrier(second);
    let third = c.attach_resume().unwrap();
    c.take_carrier_output(third);
    c.on_carrier_bytes(third, &relay_with_stream_window(b"tok-3", 65_536, window))
        .unwrap();
    c.take_carrier_output(third);
    c.on_carrier_bytes(third, &resumed(a, 0, 0, 0)).unwrap();

    let sent = frames(&c.take_carrier_output(third));
    assert_eq!(
        sent.iter().map(|f| f.0).collect::<Vec<_>>(),
        vec![frame::DATA],
        "the bytes are owed again, not a RESET: {sent:?}"
    );
    assert_eq!(sent[0].3, vec![0x11u8; window as usize]);
    assert_eq!(c.connection_error(), None);
}

#[test]
fn a_recovery_that_would_not_fit_the_reported_window_is_an_internal_stream_fault() {
    // §7.4, ratified: "a recovery that would exceed it is refused rather than
    // accumulated". The stream held one window when it lost its carrier, and the
    // carrier it resumes onto offers half of that: the bytes it owes cannot be
    // carried, so the stream ends instead of resuming with part of its tail. The
    // cause is this side's retention limit, so the code is `INTERNAL`, and the
    // fault is the stream's rather than the session's.
    let window = 4096u32;
    let (mut c, a, second, _) = dropped_after(window as usize, window, window / 2, b"tok-2");
    c.on_carrier_bytes(second, &resumed(a, 0, 0, 0)).unwrap();

    let sent = frames(&c.take_carrier_output(second));
    assert_eq!(
        sent.len(),
        1,
        "one answer, and it is not the stream: {sent:?}"
    );
    assert_eq!((sent[0].0, sent[0].2), (frame::RESET, a));
    assert_eq!(
        u16::from_le_bytes([sent[0].3[0], sent[0].3[1]]),
        code::INTERNAL,
        "this side's retention limit, not the peer's fault"
    );
    assert_eq!(c.poll().closed, vec![(a, code::INTERNAL)]);
    assert_eq!(c.connection_error(), None, "the session survived");
}

#[test]
fn many_resumes_behind_a_slow_reader_do_not_grow_what_is_retained() {
    // translator#63, measured. The application never reads, so every byte the
    // relay sends stays in the client; each resume used to hand the stream a
    // fresh receive window on top of the buffer already held, so the buffer grew
    // by one window per resume — 200 resumes retained 200 windows.
    //
    // The bound is one window: what the client holds is spent against the window
    // it advertises, and a relay that sends more than the rest of it is refused
    // rather than buffered.
    fn retained_after(resumes: usize, window: u32) -> usize {
        let mut c = Client::new(Config {
            resume: true,
            // The window this side advertises, which is the one its held bytes
            // are spent against.
            init_stream_window: window,
            ..Config::default()
        });
        c.take_output();
        c.on_bytes(&relay_with_stream_window(b"tok-1", 8 << 20, window))
            .unwrap();
        let a = c.open("a.example", 443, ConnectOpts::default()).unwrap();
        c.take_output();

        let filler = vec![0x33u8; window as usize];
        let mut carrier = c.primary_carrier();
        for round in 0..resumes {
            let relay_token = format!("tok-{}", round + 2).into_bytes();
            let wire = one(frame::DATA, 0, a, &filler);
            if c.on_carrier_bytes(carrier, &wire).is_err() {
                // The window is full. That is the answer the bound gives, and it
                // is the same answer however many resumes follow.
                break;
            }
            let sent = c.pending_resume_entries()[0].recv_offset;
            c.close_carrier(carrier);
            let next = c.attach_resume().unwrap();
            c.take_carrier_output(next);
            c.on_carrier_bytes(
                next,
                &relay_with_stream_window(&relay_token, 8 << 20, window),
            )
            .unwrap();
            c.take_carrier_output(next);
            c.on_carrier_bytes(next, &resumed(a, 0, sent, 0)).unwrap();
            c.take_carrier_output(next);
            assert_eq!(c.pending_resume_entries()[0].recv_offset, sent);
            carrier = next;
        }

        let mut total = 0usize;
        let mut buf = [0u8; 65_536];
        loop {
            match c.read(a, &mut buf) {
                Ok(0) => break,
                Ok(n) => total += n,
                Err(_) => break,
            }
        }
        assert_eq!(c.connection_error(), None, "the session survived");
        total
    }

    let window = 1024u32;
    let twenty = retained_after(20, window);
    let two_hundred = retained_after(200, window);
    assert_eq!(
        twenty, two_hundred,
        "retention grew with the number of resumes: {twenty} after 20, {two_hundred} after 200"
    );
    assert!(
        two_hundred <= window as usize,
        "the client retained {two_hundred} bytes on a {window}-byte window"
    );
    assert_eq!(
        two_hundred, window as usize,
        "and it retained the window it was given, not less"
    );
}

#[test]
fn a_fin_that_never_left_the_carrier_is_written_after_resumed() {
    // translator#60: queuing a `FIN` is not sending one. The application ended
    // the stream, the frames were still in this side's hands when the transport
    // died, and the relay's answer says it has no end for the stream — so the end
    // comes from what this side knows ended, not from what a dead carrier was
    // asked to write. Without the `FIN` the relay never half-closes the origin
    // and the far end waits for a body that already finished.
    let mut c = resuming_client(b"tok-1", &resume_caps());
    let a = c.open("a.example", 443, ConnectOpts::default()).unwrap();
    c.take_output();
    assert_eq!(c.write(a, b"four").unwrap(), 4);
    c.fin(a).unwrap();
    assert_eq!(
        c.fin_owed(a),
        Some(true),
        "the end is decided and not written"
    );
    // Nothing is drained: the `DATA` and the `FIN` are both still queued when the
    // host's transport dies, so neither ever went out.
    c.close_carrier(c.primary_carrier());

    let second = c.attach_resume().unwrap();
    c.take_carrier_output(second);
    c.on_carrier_bytes(second, &v2_relay(b"tok-2", &resume_caps(), 65_536))
        .unwrap();
    let (_, _, _, payload) = only_frame(&c.take_carrier_output(second));
    let entries = resume::decode(&payload).unwrap();
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].sent_offset, 4, "the bytes it had queued");
    assert_eq!(
        entries[0].flags & resume::FIN_SENT,
        0,
        "a FIN still queued on a dead carrier was never sent"
    );

    c.on_carrier_bytes(second, &resumed(a, 0, 0, 0)).unwrap();
    let sent = frames(&c.take_carrier_output(second));
    assert_eq!(
        sent.iter().map(|f| f.0).collect::<Vec<_>>(),
        vec![frame::DATA, frame::FIN],
        "the bytes first, then the end this stream owes: {sent:?}"
    );
    assert_eq!(sent[0].3, b"four");
    assert_eq!(sent[1].2, a);
    assert_eq!(c.connection_error(), None);
}

#[test]
fn a_fin_the_relay_reports_is_not_written_again() {
    // The control for the case above: the relay's `RESUMED` is the authority on
    // whether the end arrived, in both directions. bit0 is a `FIN` it received —
    // this side's end, already there — and bit1 is its own, which is what ends a
    // read here. Neither may be inferred.
    let mut c = resuming_client(b"tok-1", &resume_caps());
    let a = c.open("a.example", 443, ConnectOpts::default()).unwrap();
    c.take_output();
    assert_eq!(c.write(a, b"four").unwrap(), 4);
    c.fin(a).unwrap();
    assert_eq!(c.fin_owed(a), Some(true));
    // The host drains its transport here, so the `FIN` is written and the stream
    // is retired: both directions were already closed by the time this runs.
    let first = frames(&c.take_output());
    assert_eq!(
        c.fin_owed(a),
        Some(false),
        "the host was handed it, so nothing is owed"
    );
    assert_eq!(
        first.iter().map(|f| f.0).collect::<Vec<_>>(),
        vec![frame::DATA, frame::FIN]
    );
    c.close_carrier(c.primary_carrier());

    let second = c.attach_resume().unwrap();
    c.take_carrier_output(second);
    c.on_carrier_bytes(second, &v2_relay(b"tok-2", &resume_caps(), 65_536))
        .unwrap();
    let (_, _, _, payload) = only_frame(&c.take_carrier_output(second));
    let entries = resume::decode(&payload).unwrap();
    assert_eq!(
        entries[0].flags & resume::FIN_SENT,
        resume::FIN_SENT,
        "a FIN the host was handed is reported as sent"
    );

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
                flags: resume::FIN_RECEIVED,
                code: 0,
            }])
            .unwrap(),
        ),
    )
    .unwrap();
    let sent = frames(&c.take_carrier_output(second));
    assert!(
        sent.iter().all(|f| f.0 != frame::FIN),
        "the relay has the end: writing it again is a second answer: {sent:?}"
    );
}

#[test]
fn a_fin_is_written_behind_the_bytes_it_ends() {
    // §2, §6: a `FIN` says the stream's bytes are over, so it may not overtake
    // them. A recovery that owes more than the new carrier's session window can
    // take at once leaves bytes queued, and the end has to wait for them rather
    // than being written on top of a half-sent stream.
    let mut c = Client::new(Config {
        resume: true,
        ..Config::default()
    });
    c.take_output();
    c.on_bytes(&relay_with_stream_window(b"tok-1", 65_536, 8))
        .unwrap();
    let a = c.open("a.example", 443, ConnectOpts::default()).unwrap();
    c.take_output();
    assert_eq!(c.write(a, b"01234567").unwrap(), 8);
    c.fin(a).unwrap();
    c.take_output();
    c.close_carrier(c.primary_carrier());

    // The recovery carrier carries four bytes of session credit at a time.
    let second = c.attach_resume().unwrap();
    c.take_carrier_output(second);
    c.on_carrier_bytes(second, &relay_with_stream_window(b"tok-2", 4, 8))
        .unwrap();
    c.take_carrier_output(second);
    c.on_carrier_bytes(second, &resumed(a, 0, 0, 0)).unwrap();

    let first = frames(&c.take_carrier_output(second));
    assert_eq!(first.len(), 1, "credit, not the end: {first:?}");
    assert_eq!(first[0].0, frame::DATA);
    assert_eq!(first[0].3, b"0123");

    // §9.3: the session window is what is left; when it arrives, the rest of the
    // stream goes out and the `FIN` follows it.
    c.on_carrier_bytes(second, &window(0, 4)).unwrap();
    let rest = frames(&c.take_carrier_output(second));
    assert_eq!(
        rest.iter().map(|f| f.0).collect::<Vec<_>>(),
        vec![frame::DATA, frame::FIN],
        "the end follows the last byte: {rest:?}"
    );
    assert_eq!(rest[0].3, b"4567");
}
