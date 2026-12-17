//! Length fields the peer chooses, on a target where `usize` is 32 bits.
//!
//! These are the two shapes a relay can send to reach a decoder's arithmetic
//! directly. Both are ordinary errors here; neither may trap, and neither may
//! make this side reserve memory for a count that the payload cannot hold.

use wtp::wire::resume;
use wtp::{code, frame, Client, Config};

/// `o = 28, len = u32::MAX`: on a 32-bit target `o + len` wraps to 27, so the
/// bound check passes and the slice `28..27` panics. The frame is 32 bytes and
/// is the first thing a peer says.
#[test]
fn a_hello_with_a_caps_length_past_the_end_is_an_error() {
    let mut payload = Vec::new();
    frame::put_u16(&mut payload, 1); // version
    payload.push(0); // session token length
    frame::put_u16(&mut payload, 0); // auth token length
    frame::put_u32(&mut payload, 256); // max_streams
    frame::put_u32(&mut payload, 65536); // init_stream_window
    frame::put_u32(&mut payload, 1 << 20); // init_session_window
    frame::put_u32(&mut payload, 65536); // max_frame
    frame::put_u16(&mut payload, 0); // max_datagram
    frame::put_varint(&mut payload, u32::MAX); // caps length
    assert_eq!(payload.len(), 28);

    let mut bytes = frame::PREFACE.to_vec();
    frame::put_frame(&mut bytes, frame::HELLO, 0, 0, &payload);
    assert_eq!(bytes.len() - frame::PREFACE.len(), 32);

    let mut client = Client::new(Config::default());
    let err = client
        .on_bytes(&bytes)
        .expect_err("a caps length past the end of the frame is not a hello");
    assert_eq!(err.code, code::PROTOCOL_VIOLATION);
}

/// Nine bytes claiming `u32::MAX` entries: reserving for the count before the
/// payload has proven it is 4 GiB of entries (30 GB of `StreamState` on a
/// 32-bit target) is a trap, not a parse. The loop below refuses it.
#[test]
fn a_resumed_with_an_absurd_count_is_an_error_without_reserving_for_it() {
    let payload = [0xff, 0xff, 0xff, 0xff, 0x0f, 0, 0, 0, 0];
    assert_eq!(payload.len(), 9);

    let err = resume::decode(&payload).expect_err("nine bytes are not a resume table");
    assert_eq!(err.code, code::PROTOCOL_VIOLATION);
}
/// The helper every decoder goes through, at the edges a 32-bit `usize` makes
/// interesting: one byte past the end, an offset past the buffer, and a length
/// that would wrap if it were added to the offset.
#[test]
fn a_take_past_the_end_is_none_and_never_wraps() {
    let buf = [1u8, 2, 3, 4];

    let mut o = 4;
    assert_eq!(frame::take(&buf, &mut o, 0), Some(&[][..]));
    assert_eq!(frame::take(&buf, &mut o, 1), None);
    assert_eq!(o, 4);

    let mut o = 4;
    assert_eq!(frame::take(&buf, &mut o, usize::MAX), None);
    assert_eq!(o, 4);

    let mut o = 5;
    assert_eq!(frame::take(&buf, &mut o, usize::MAX), None);
    assert_eq!(o, 5);

    let mut o = 2;
    assert_eq!(frame::take(&buf, &mut o, 2), Some(&[3u8, 4][..]));
    assert_eq!(o, 4);
}

/// `max_frame` is configuration, and neither `Config` nor the flags cap it: at
/// `u32::MAX` a length of `0xFFFF_FFF8` makes `8 + len` wrap to 0 on a 32-bit
/// target and the slice `8..0` panics. A buffer that short is not yet a frame.
#[test]
fn a_frame_length_that_would_wrap_is_not_yet_a_frame() {
    let mut buf = vec![frame::PING, 0];
    frame::put_varint(&mut buf, 0); // stream
    frame::put_varint(&mut buf, 0xFFFF_FFF8); // length
    assert_eq!(buf.len(), 8);

    let parsed = frame::parse_frame(&buf, u32::MAX as usize).expect("not an error, just short");
    assert!(parsed.is_none(), "eight bytes are not a frame that size");
}
