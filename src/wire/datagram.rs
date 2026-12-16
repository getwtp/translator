//! `DATAGRAM` (0x07), draft 02 §5.
//!
//! One frame, one datagram, always: the payload is delivered as a single
//! datagram whatever its size, and a zero-length payload is a legal
//! zero-length datagram rather than an empty frame. Nothing here fragments,
//! joins, retransmits or orders anything, and nothing charges it to a window.

use crate::frame;
use crate::{Error, Result};

/// A whole `DATAGRAM` frame, header included.
///
/// Stream `0` is not a legal association id (§11.1), so it is refused here
/// rather than sent. Whether the payload fits the effective datagram size is
/// the caller's check: that limit is negotiated per carrier (§11.1) and a
/// datagram that does not fit is dropped, never split.
pub fn put(out: &mut Vec<u8>, stream: u32, payload: &[u8]) -> Result<()> {
    if stream == 0 {
        return Err(Error::protocol("DATAGRAM needs a UDP association"));
    }
    frame::put_frame(out, frame::DATAGRAM, 0, stream, payload);
    Ok(())
}

/// The datagram a decoded frame carries, boundary intact.
pub fn payload<'a>(frame: &'a frame::Frame<'a>) -> Result<&'a [u8]> {
    if frame.kind != frame::DATAGRAM {
        return Err(Error::protocol("not a DATAGRAM frame"));
    }
    Ok(frame.payload)
}
