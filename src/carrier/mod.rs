//! One carrier: one attached transport connection (draft 02 §8.2).
//!
//! A carrier owns everything that is per connection — its `HELLO` and the
//! version that `HELLO` settled, its flow-control windows, its `PING` state and
//! its lifetime — and nothing that belongs to the session: the stream table, the
//! stream id space and the token chain are the session's (§8.1). It carries
//! frames for the streams pinned to it (§8.3) and knows nothing about the rest.

mod ping;
mod windows;

pub use ping::Ping;
pub use windows::Windows;

use crate::frame;
use crate::wire::caps::Cap;
use crate::{Error, Result};

/// Identifies one carrier of a session. Never reused within a session.
pub type CarrierId = u32;

/// §8.6: a carrier drains with `GOAWAY`, ends with `ERROR`, or is closed when
/// the host says its transport is gone.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Life {
    /// Serving streams, and new streams may be opened on it.
    Open,
    /// A `GOAWAY` arrived: ids at or below `last_stream` continue, ids above it
    /// were implicitly reset, and no new stream may be opened here.
    Draining { last_stream: u32 },
    /// Nothing more is sent or accepted on this carrier.
    Closed,
}

/// What one carrier's `HELLO` gave us: §4.1's limits are per carrier in v2
/// (§11), and so are the capabilities that describe the carrier itself.
#[derive(Debug, Clone)]
pub struct Peer {
    pub max_streams: u32,
    pub max_frame: u32,
    pub init_stream_window: u32,
    pub init_session_window: u32,
    /// Largest `DATAGRAM` payload the peer accepts, `0` for none (§4.1, §11).
    pub max_datagram: u16,
    pub caps: Vec<Cap>,
}

/// A frame lifted out of a carrier's inbound buffer, owned so the session can be
/// mutated while it is handled.
pub struct Inbound {
    pub kind: u8,
    pub flags: u8,
    pub stream: u32,
    pub payload: Vec<u8>,
}

pub struct Carrier {
    /// The preface is one unit of the stream and is per connection (§2.1).
    pub preface_done: bool,
    pub hello_sent: bool,
    pub hello_recv: bool,
    /// §2.2: the version this carrier settled, once the peer's `HELLO` arrived.
    pub version: Option<u16>,
    pub peer: Option<Peer>,
    pub windows: Windows,
    pub ping: Ping,
    pub life: Life,
    /// §3.5.1: this carrier's `HELLO` offered `webtransport-datagram` (value 4),
    /// so a `DATAGRAM` on it is the transport we agreed to. Set when the `HELLO`
    /// is built, because that is when the offer is fixed.
    pub datagrams: bool,
    /// Frames queued for this carrier, which is the only place they may go.
    pub out: Vec<u8>,
    /// Bytes that arrived and are not yet whole frames.
    pub inbuf: Vec<u8>,
    /// §7.1: the host attached this carrier as a *recovery*, so it sends
    /// `RESUME` as the first frame after the relay's `HELLO`. A carrier the host
    /// attached for capacity carries this clear and fences nothing (§7.5).
    pub resume_wanted: bool,
    /// §7.4: one `RESUME` per carrier, and this one has gone out.
    pub resume_sent: bool,
    /// §7.1: the carrier MAY carry nothing but `RESUME` until `RESUMED`
    /// answers it, and until then no new stream may be opened here.
    pub awaiting_resumed: bool,
    /// §7.2, translator#60: a `FIN` queued here with the offset in `out` at
    /// which it ends, so the host handing the bytes over is what marks it
    /// *written*. A frame still here when the transport dies was never sent.
    fin_frames: Vec<(u32, usize)>,
    /// §7.4: `WINDOW` grants queued here with the offset in `out` at which they
    /// end, by the same rule and for the same reason: a grant the host has been
    /// handed is as far as this side can carry it, and one still here when the
    /// transport dies released bytes the peer never heard about. The stream it
    /// was owed for takes that credit back and the carrier that resumes it
    /// issues it again.
    window_frames: Vec<(u32, u32, usize)>,
    /// Bytes of `out` this carrier has handed to the host, counted from its first
    /// byte, which keeps a `FIN`'s recorded offset valid across drains.
    delivered: usize,
}

impl Carrier {
    /// A carrier that has not spoken yet. The caller queues the preface and the
    /// `HELLO` as one unit, because a frame may not span two carrier messages.
    pub fn new(init_session_window: u32) -> Self {
        Self {
            preface_done: false,
            hello_sent: false,
            hello_recv: false,
            version: None,
            peer: None,
            windows: Windows::new(init_session_window),
            ping: Ping::default(),
            life: Life::Open,
            datagrams: false,
            out: Vec::new(),
            inbuf: Vec::new(),
            resume_wanted: false,
            resume_sent: false,
            awaiting_resumed: false,
            fin_frames: Vec::new(),
            window_frames: Vec::new(),
            delivered: 0,
        }
    }

    /// Queues a frame for this carrier's transport. A closed carrier takes
    /// nothing more: §4.8 makes `ERROR` terminal, and a frame queued after the
    /// close that ended it would go out on a connection the peer has retired.
    pub fn queue(&mut self, kind: u8, flags: u8, stream: u32, payload: &[u8]) {
        if self.life == Life::Closed {
            return;
        }
        frame::put_frame(&mut self.out, kind, flags, stream, payload);
    }

    pub fn preface(&mut self) {
        self.out.extend_from_slice(frame::PREFACE);
    }

    /// Queues a stream's `FIN` and records where it ends, so
    /// [`Carrier::fins_written`] can answer whether the host has actually been
    /// handed it. Queuing is not sending: a carrier that dies with the frame
    /// still here sent nothing, and the stream keeps owing the end.
    pub fn queue_fin(&mut self, stream: u32) {
        if self.life == Life::Closed {
            return;
        }
        frame::put_frame(&mut self.out, frame::FIN, 0, stream, &[]);
        self.fin_frames
            .push((stream, self.delivered + self.out.len()));
    }

    /// True while this stream's `FIN` is queued here and still undelivered: the
    /// end is already on its way, and queuing it twice would put two on the wire.
    pub fn fin_queued(&self, stream: u32) -> bool {
        self.fin_frames.iter().any(|(id, _)| *id == stream)
    }

    /// Queues a stream's `WINDOW` and records where it ends, so
    /// [`Carrier::discard_out`] can answer which grants a dead transport took
    /// with it. Queuing is not sending, exactly as it is not for a `FIN`.
    pub fn queue_window(&mut self, stream: u32, delta: u32) {
        if self.life == Life::Closed {
            return;
        }
        frame::put_frame(
            &mut self.out,
            frame::WINDOW,
            0,
            stream,
            &delta.to_le_bytes(),
        );
        self.window_frames
            .push((stream, delta, self.delivered + self.out.len()));
    }

    /// Hands everything queued to the host, in one piece.
    pub fn take_out(&mut self) -> Vec<u8> {
        let out = std::mem::take(&mut self.out);
        self.delivered += out.len();
        self.window_frames
            .retain(|(_, _, end)| *end > self.delivered);
        out
    }

    /// Records `bytes` taken off the front by a drain, so offsets recorded for
    /// a `FIN` or a `WINDOW` still say where in the stream of delivered bytes
    /// they end.
    pub fn drained(&mut self, bytes: usize) {
        self.delivered += bytes;
        self.window_frames
            .retain(|(_, _, end)| *end > self.delivered);
    }

    /// The streams whose `FIN` is now in the bytes the host has been given.
    pub fn fins_written(&mut self) -> Vec<u32> {
        let upto = self.delivered;
        let mut written = Vec::new();
        self.fin_frames.retain(|(id, end)| {
            if *end <= upto {
                written.push(*id);
                false
            } else {
                true
            }
        });
        written
    }

    /// §8.6: the host's transport is gone. Every frame it had not been handed
    /// went with it, `FIN`s and `WINDOW`s included, so nothing more is owed
    /// here — and the grants it returns are credit its streams still owe the
    /// peer, which the carrier that resumes them issues again (§7.4).
    pub fn discard_out(&mut self) -> Vec<(u32, u32)> {
        self.out.clear();
        self.fin_frames.clear();
        std::mem::take(&mut self.window_frames)
            .into_iter()
            .map(|(stream, delta, _)| (stream, delta))
            .collect()
    }

    /// True while this carrier accepts new streams (§4.7, §8.6).
    pub fn can_open(&self) -> bool {
        self.life == Life::Open
    }

    /// The concurrent stream limit on this carrier: the peer's, capped by ours.
    pub fn max_streams(&self, ours: u32) -> u32 {
        self.peer
            .as_ref()
            .map(|p| p.max_streams.min(ours))
            .unwrap_or(ours)
    }

    pub fn peer_init_stream_window(&self) -> u32 {
        self.peer
            .as_ref()
            .map(|p| p.init_stream_window)
            .unwrap_or(0)
    }

    /// Buffers bytes from this carrier's transport and consumes the preface, so
    /// a second carrier of the same session has to say it too.
    pub fn feed(&mut self, bytes: &[u8]) -> Result<()> {
        if self.life == Life::Closed {
            // Nothing is left to say on a closed carrier, in either direction.
            return Ok(());
        }
        self.inbuf.extend_from_slice(bytes);
        if self.preface_done {
            return Ok(());
        }
        if self.inbuf.len() < frame::PREFACE.len() {
            return Ok(());
        }
        if &self.inbuf[..frame::PREFACE.len()] != frame::PREFACE {
            return Err(Error::protocol("bad preface"));
        }
        self.inbuf.drain(..frame::PREFACE.len());
        self.preface_done = true;
        Ok(())
    }

    /// Takes the first whole frame out of the inbound buffer, consuming exactly
    /// its bytes: a frame that was refused must not come back out of a later
    /// call, and the frames before it were already applied.
    pub fn take_frame(&mut self, limit: usize) -> Result<Option<Inbound>> {
        let (kind, flags, stream, payload, used) = match frame::parse_frame(&self.inbuf, limit)? {
            Some((f, used)) => (f.kind, f.flags, f.stream, f.payload.to_vec(), used),
            None => return Ok(None),
        };
        self.inbuf.drain(..used);
        Ok(Some(Inbound {
            kind,
            flags,
            stream,
            payload,
        }))
    }

    /// §8.6: this carrier takes nothing more. Queued frames are kept so a close
    /// that follows an `ERROR` still lets the host send it.
    pub fn close(&mut self) {
        self.life = Life::Closed;
        self.inbuf.clear();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_carrier_that_settles_after_a_goaway_takes_no_more_new_streams() {
        let mut c = Carrier::new(1024);
        assert!(c.can_open());
        c.life = Life::Draining { last_stream: 3 };
        assert!(!c.can_open());
        c.close();
        assert!(!c.can_open());
    }

    #[test]
    fn every_carrier_reads_the_preface_for_itself() {
        let mut c = Carrier::new(1024);
        c.feed(&frame::PREFACE[..4]).unwrap();
        c.feed(&frame::PREFACE[4..]).unwrap();
        assert!(c.preface_done);
        assert!(c.inbuf.is_empty());

        let mut bad = Carrier::new(1024);
        assert_eq!(bad.feed(b"NOTWP\0\0\0").unwrap_err().code, 1);
    }

    #[test]
    fn a_whole_frame_leaves_the_buffer_and_a_partial_one_stays() {
        let mut c = Carrier::new(1024);
        c.preface_done = true;
        let mut msg = Vec::new();
        frame::put_frame(&mut msg, frame::DATA, 0, 7, b"hi");
        let whole = msg.clone();
        msg.extend_from_slice(&whole[..5]);
        c.feed(&msg).unwrap();

        let first = c.take_frame(1 << 16).unwrap().expect("one frame");
        assert_eq!((first.kind, first.stream), (frame::DATA, 7));
        assert_eq!(first.payload, b"hi");
        assert_eq!(
            c.inbuf.len(),
            5,
            "the rest of the split frame is still inbound"
        );
        assert!(c.take_frame(1 << 16).unwrap().is_none());
    }
}
