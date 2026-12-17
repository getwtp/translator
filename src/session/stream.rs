use std::collections::VecDeque;

use crate::carrier::CarrierId;
use crate::{code, Error, Result};

/// Datagrams one association holds unread. A datagram's loss is never an error
/// (§5.2), so the queue is bounded and the oldest is dropped when a host stops
/// reading: an association must not be able to grow the core's memory.
pub const MAX_DATAGRAMS: usize = 64;

/// What a stream carries, fixed at `CONNECT` (§6.5): ordered bytes, or one
/// connected UDP association's datagrams.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Kind {
    Tcp,
    Udp,
}

/// One stream's state: credit in both directions, bytes waiting to go out, bytes
/// that arrived but have not been read yet, and the carrier it is pinned to.
pub struct Stream {
    /// §8.3: a stream is pinned for life to the carrier its `CONNECT` went out
    /// on. Only resumption moves it (§7.5), and that is the one thing
    /// [`Stream::rebind`] is for.
    pub carrier: CarrierId,
    send_window: i64,
    pending: Vec<u8>,
    rx: Vec<u8>,
    /// Credit the peer still has with us. Decreases on receipt, increases on grant.
    recv_window: u32,
    /// Bytes the application has consumed since the last grant.
    recv_consumed: u32,
    /// §7.4: bytes that arrived before a resume and were still unread when the
    /// fresh window was adopted. That window is the credit for them, so reading
    /// one back grants the peer nothing.
    covered: usize,
    pub fin_sent: bool,
    pub fin_recv: bool,
    /// Set once a read has answered `Ok(0)`: the end of the stream has been
    /// handed to the application, so the stream stops being readable.
    pub eof_seen: bool,
    /// §7.2: bytes put on a carrier, in order. What a `RESUME` reports, and the
    /// end of the replay buffer §7.4 retransmits from.
    pub sent_offset: u32,
    /// §3.5.2, §7.4: the peer's initial stream window, which is what bounds the
    /// replay buffer: bytes it has not confirmed consuming can never exceed it.
    peer_init_window: u32,
    /// §7.4: bytes this side handed to a carrier and has not yet confirmation
    /// for, oldest first, beginning at `replay_base`. It is exactly the range a
    /// resume may have to replay, and never grows past `peer_init_window`.
    replay: Vec<u8>,
    replay_base: u32,
    /// §7.4: bytes at the front of `pending` that the current carrier has not
    /// been charged for yet — a retransmission after a resume, or a write whose
    /// carrier went away before it was flushed. They are charged as they go out,
    /// against the carrier that carries them now.
    pub(crate) resent: u32,
    /// §7.2: bytes received in order, which is where the peer must resume from.
    pub recv_offset: u32,
    /// §6.5: `DATA` or `DATAGRAM`, decided by the `CONNECT` that made it.
    pub kind: Kind,
    /// Datagrams that arrived and have not been read, oldest first, with their
    /// boundaries intact (§5.2).
    datagrams: VecDeque<Vec<u8>>,
}

impl Stream {
    pub fn new(
        carrier: CarrierId,
        peer_init_window: u32,
        our_recv_window: u32,
        kind: Kind,
    ) -> Self {
        Self {
            carrier,
            send_window: peer_init_window as i64,
            pending: Vec::new(),
            rx: Vec::new(),
            recv_window: our_recv_window,
            recv_consumed: 0,
            covered: 0,
            fin_sent: false,
            fin_recv: false,
            eof_seen: false,
            sent_offset: 0,
            peer_init_window,
            replay: Vec::new(),
            replay_base: 0,
            resent: 0,
            recv_offset: 0,
            kind,
            datagrams: VecDeque::new(),
        }
    }

    /// §7.1, §7.6: a stream another host began, adopted here so this side's
    /// `RESUME` can name it. Nothing about it is replayed: `replay_base` starts
    /// at the offset this side says it sent, so a relay that asks for bytes
    /// below that is refused rather than answered with a hole (§7.4). The two
    /// offsets are the other host's claim until `RESUMED` confirms them (§7.3).
    pub fn adopt(
        carrier: CarrierId,
        peer_init_window: u32,
        our_recv_window: u32,
        sent_offset: u32,
        recv_offset: u32,
        flags: u8,
    ) -> Self {
        Self {
            sent_offset,
            recv_offset,
            replay_base: sent_offset,
            fin_recv: flags & crate::wire::resume::FIN_RECEIVED != 0,
            fin_sent: flags & crate::wire::resume::FIN_SENT != 0,
            ..Self::new(carrier, peer_init_window, our_recv_window, Kind::Tcp)
        }
    }

    /// One datagram for the application. `false` means the queue was full and
    /// the oldest was dropped: a loss is not an error, and the queue is the
    /// bound on what an unread association costs.
    pub fn push_datagram(&mut self, payload: Vec<u8>) -> bool {
        let kept = self.datagrams.len() < MAX_DATAGRAMS;
        if !kept {
            self.datagrams.pop_front();
        }
        self.datagrams.push_back(payload);
        kept
    }

    pub fn has_datagram(&self) -> bool {
        !self.datagrams.is_empty()
    }

    /// The oldest datagram, without taking it: a host that handed a short buffer
    /// asks again with a bigger one rather than losing the boundary.
    pub fn datagram(&self) -> Option<&[u8]> {
        self.datagrams.front().map(Vec::as_slice)
    }

    pub fn take_datagram(&mut self) -> Option<Vec<u8>> {
        self.datagrams.pop_front()
    }

    /// True once the stream can carry nothing more in either direction: both
    /// `FIN`s have been exchanged and nothing the peer sent is still unread. A
    /// reset stream never waits for this; it leaves the table immediately. A
    /// done stream holds no slot and no credit.
    pub fn is_done(&self) -> bool {
        self.fin_sent && self.fin_recv && self.rx.is_empty()
    }

    /// True when a read would not block: bytes are buffered, or the peer's end
    /// of stream is there to be read. Once the end has been read, nothing is
    /// left to be ready about.
    pub fn is_readable(&self) -> bool {
        !self.rx.is_empty() || (self.fin_recv && !self.eof_seen)
    }

    /// Test-only view of the receive ledger: the credit the peer still has with
    /// us, the bytes released since the last grant, and the bytes held unread.
    #[cfg(test)]
    pub fn recv_ledger(&self) -> (u32, u32, usize) {
        (self.recv_window, self.recv_consumed, self.rx.len())
    }

    /// Throws away received bytes that will never be read, returning how many
    /// still have to go back to the carrier's ledger. Bytes that predate a
    /// resume are already covered by the fresh window, so they are not among
    /// them.
    pub fn discard(&mut self) -> usize {
        let n = self.rx.len();
        let covered = n.min(self.covered);
        self.covered -= covered;
        self.rx.clear();
        n - covered
    }

    pub fn has_pending(&self) -> bool {
        !self.pending.is_empty()
    }

    /// How many bytes we may still hand to the peer, limited by both windows.
    pub fn credit(&self, carrier_window: i64) -> usize {
        self.send_window.min(carrier_window).max(0) as usize
    }

    pub fn charge(&mut self, n: usize) {
        self.send_window -= n as i64;
    }

    /// Credit from a `WINDOW` frame, stream-scoped. Returns `false`, leaving the
    /// window untouched, when the increment would take it past 2^31-1: §7 makes
    /// that a stream error rather than a larger allowance.
    pub fn grant(&mut self, increment: i64) -> bool {
        if self.send_window.saturating_add(increment) > i32::MAX as i64 {
            return false;
        }
        self.send_window += increment;
        self.trim_replay();
        true
    }

    pub fn enqueue(&mut self, data: &[u8]) {
        self.pending.extend_from_slice(data);
    }

    /// §7.5, §9.4: a resumed stream moves to another carrier and takes that
    /// carrier's windows. Its id, its offsets and its buffers stay its own; only
    /// where its bytes go changes, and it starts on fresh credit.
    ///
    /// §7.4 "A stream resumed onto a carrier starts with that carrier's
    /// `init_stream_window` and `init_session_window`" is the half that sets the
    /// receive ledger to the window this side advertised on the new carrier:
    /// the relay's send side starts at exactly that window, so refusing a frame
    /// it is entitled to send is a `FLOW_CONTROL_ERROR` across the seam.
    ///
    /// §7.4 "Retransmission runs on fresh credit" is the half that says the
    /// bytes already buffered earn nothing back: they were credit the old
    /// window accounted for, and the fresh window is the credit for the buffer
    /// they occupy now. Reading them back into `recv_window` would hand the
    /// peer more than the window it was given, and the grant pending from before
    /// the seam is subsumed by that fresh window rather than added to it.
    pub fn rebind(&mut self, carrier: CarrierId, peer_init_window: u32, our_recv_window: u32) {
        self.carrier = carrier;
        self.send_window = peer_init_window as i64;
        self.peer_init_window = peer_init_window;
        // Nothing queued has been charged against this carrier, and the bytes a
        // retransmission adds are charged the same way, so they share one count.
        self.resent = self.pending.len() as u32;

        self.recv_window = our_recv_window;
        self.recv_consumed = 0;
        self.covered = self.rx.len();
    }

    /// Takes at most `max` bytes off the front of the send queue. What leaves
    /// this way is what a carrier now holds, so it joins the replay buffer and
    /// the buffer drops what the peer has confirmed.
    pub fn take_chunk(&mut self, max: usize) -> Option<Vec<u8>> {
        if self.pending.is_empty() || max == 0 {
            return None;
        }
        let take = self.pending.len().min(max);
        let chunk: Vec<u8> = self.pending.drain(..take).collect();
        self.sent_offset += chunk.len() as u32;
        if self.kind == Kind::Tcp {
            self.replay.extend_from_slice(&chunk);
        }
        self.trim_replay();
        Some(chunk)
    }

    /// §7.4: what the peer has confirmed it consumed. Every `WINDOW` grant is
    /// credit it no longer needs because it consumed those bytes, so the byte it
    /// can never ask to replay again is `sent + remaining - initial`; everything
    /// below that leaves the buffer. The consequence is the bound §3.5.2 states:
    /// what is retained is at most `initial - remaining`, never the transfer.
    fn trim_replay(&mut self) {
        let remaining = self.send_window.max(0) as u32;
        let consumed = self
            .sent_offset
            .saturating_add(remaining)
            .saturating_sub(self.peer_init_window);
        if consumed <= self.replay_base {
            return;
        }
        let drop = (consumed - self.replay_base) as usize;
        let drop = drop.min(self.replay.len());
        self.replay.drain(..drop);
        self.replay_base += drop as u32;
    }

    /// How many bytes are held for a retransmission: what a test can assert the
    /// buffer is bounded by.
    pub fn retained(&self) -> usize {
        self.replay.len()
    }

    /// §7.5, §7.4: the relay reports the offset it received in order. Everything
    /// above it is owed again, so it goes back to the front of the send queue with
    /// the offsets rewound — the same bytes, sent once more from where the peer
    /// can still accept them. `None` means the gap is below what this side kept.
    pub fn rewind_for_resume(&mut self, recv_offset: u32) -> Option<()> {
        if recv_offset >= self.sent_offset {
            return Some(());
        }
        if recv_offset < self.replay_base {
            return None;
        }
        let at = (recv_offset - self.replay_base) as usize;
        let owed: Vec<u8> = self.replay.drain(at..).collect();
        debug_assert_eq!(
            recv_offset as usize + owed.len(),
            self.sent_offset as usize,
            "the buffer covers exactly what was sent"
        );
        let mut pending = owed;
        pending.extend_from_slice(&self.pending);
        self.pending = pending;
        self.resent += self.sent_offset - recv_offset;
        self.sent_offset = recv_offset;
        Some(())
    }

    /// Accepts bytes from the peer, enforcing the window we granted.
    pub fn accept(&mut self, payload: &[u8], fin: bool) -> Result<()> {
        if self.fin_recv {
            return Err(Error::protocol("data after fin"));
        }
        if payload.len() as u32 > self.recv_window {
            return Err(Error::new(code::FLOW_CONTROL_ERROR, "peer exceeded window"));
        }
        self.recv_window -= payload.len() as u32;
        self.recv_offset += payload.len() as u32;
        self.rx.extend_from_slice(payload);
        if fin {
            self.fin_recv = true;
        }
        Ok(())
    }

    /// Copies into `out`. `Ok((0, 0))` means end of stream; `would_block` means
    /// wait. The second count is how many of those bytes predate a resume and
    /// are already covered by the fresh window: the caller must not return them
    /// to the carrier's session ledger either (§7.4).
    pub fn read_into(&mut self, out: &mut [u8]) -> Result<(usize, usize)> {
        let n = out.len().min(self.rx.len());
        if n == 0 {
            return if self.fin_recv {
                self.eof_seen = true;
                Ok((0, 0))
            } else {
                Err(Error::would_block())
            };
        }
        out[..n].copy_from_slice(&self.rx[..n]);
        self.rx.drain(..n);
        let covered = n.min(self.covered);
        self.covered -= covered;
        self.recv_consumed += (n - covered) as u32;
        Ok((n, covered))
    }

    /// The receiver's side of flow control: once half of the *remaining* window
    /// has been consumed, hand the peer an increment equal to what was consumed.
    ///
    /// The threshold is half the remaining window, not half of everything ever
    /// granted. A cumulative threshold grows every time credit is handed out and
    /// quickly becomes unreachable, which deadlocks both sides: the sender waits
    /// for credit and the receiver waits for data.
    pub fn window_delta(&mut self) -> Option<u32> {
        let half = (self.recv_window / 2).max(1);
        if self.recv_consumed >= half {
            let delta = self.recv_consumed;
            self.recv_consumed = 0;
            self.recv_window += delta;
            Some(delta)
        } else {
            None
        }
    }
}
