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
    /// fresh window was adopted. They were charged to the session ledger of the
    /// carrier they arrived on, which is where their credit goes back — the
    /// carrier that resumes the stream has a fresh session window of its own, so
    /// releasing them there would hand the peer credit it never spent on it.
    ///
    /// They are *not* free of the stream's accounting: the relay retains them
    /// until a `WINDOW` releases them, so reading one back owes the peer the
    /// credit like any other byte.
    covered: usize,
    /// §6: the application half-closed the stream. This is *the origin ended* —
    /// a fact about this side's own send direction, recorded when [`crate::Client::fin`]
    /// is called and never cleared by a carrier's death.
    ///
    /// It is deliberately not the same bit as [`Stream::fin_written`]: an end
    /// that has been decided is not an end that has gone out, and a `RESUMED`
    /// that follows a lost carrier has to tell the two apart (translator#60).
    pub origin_ended: bool,
    /// §7.2: the `FIN` was handed to a carrier's transport, which is the most
    /// this side can know about it — WTP has no acknowledgement for a `FIN`. A
    /// `RESUME` reports this bit, never [`Stream::origin_ended`], because a
    /// frame still queued on a carrier that died was never sent.
    pub fin_written: bool,
    pub fin_recv: bool,
    /// Set once a read has answered `Ok(0)`: the end of the stream has been
    /// handed to the application, so the stream stops being readable.
    pub eof_seen: bool,
    /// §7.2: bytes put on a carrier, in order. What a `RESUME` reports, and the
    /// end of the replay buffer §7.4 retransmits from.
    pub sent_offset: u32,
    /// §7.4: bytes this side handed to a carrier and has not yet confirmation
    /// for, oldest first, beginning at `replay_base`. It is exactly the range a
    /// resume may have to replay.
    replay: Vec<u8>,
    replay_base: u32,
    /// §7.4: the offset the peer has confirmed it consumed, counted from the
    /// `WINDOW` grants it made and from the offset a `RESUMED` reports. It is the
    /// only thing that releases a byte from [`Stream::replay`] — a fresh window
    /// does not, because a window is credit for what may still be sent and not a
    /// statement about what arrived (translator#63).
    consumed: u32,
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
            origin_ended: false,
            fin_written: false,
            fin_recv: false,
            eof_seen: false,
            sent_offset: 0,
            replay: Vec::new(),
            replay_base: 0,
            consumed: 0,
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
            // The other host ended the stream there and wrote a `FIN` for it. What
            // it cannot say is whether that `FIN` arrived: only a `RESUMED` can.
            origin_ended: flags & crate::wire::resume::FIN_SENT != 0,
            fin_written: flags & crate::wire::resume::FIN_SENT != 0,
            fin_recv: flags & crate::wire::resume::FIN_RECEIVED != 0,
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
        self.fin_written && self.fin_recv && self.rx.is_empty()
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
        // A grant is credit the peer no longer needs because it consumed those
        // bytes: it is both the allowance and the confirmation, and it is the
        // only thing that says which bytes this side may drop.
        if increment > 0 {
            self.consumed = self.consumed.saturating_add(increment as u32);
        }
        self.trim_replay();
        true
    }

    pub fn enqueue(&mut self, data: &[u8]) {
        self.pending.extend_from_slice(data);
    }

    /// §7.5, §9.4: a resumed stream moves to another carrier and takes that
    /// carrier's windows. Its id, its offsets and its buffers stay its own; only
    /// where its bytes go changes.
    ///
    /// §7.4's "a stream resumed onto a carrier starts with that carrier's
    /// `init_stream_window`" is a window *total*, never an allowance added to
    /// what either side already holds — the rule the draft owner ratified for
    /// translator#63 — and both windows answer to it here:
    ///
    /// - send: `owed` bytes above the offset the peer reported still have to go
    ///   out, so a total window that cannot take them cannot be honoured by
    ///   retransmitting part of the stream. `false` is that stream's fault.
    /// - receive: the bytes this side holds unread are already spent against the
    ///   window it advertises, so only the rest of that window is left. Held
    ///   bytes above it cannot be covered at all — the same fault, from the
    ///   other direction.
    ///
    /// Reading either fresh window in without netting what is held out of it is
    /// what let 200 resumes retain 200 windows, one stale window per resume.
    ///
    /// The credit this side owes the peer comes across too. `recv_consumed` is
    /// what the application read whose `WINDOW` the carrier it was on never
    /// carried (§7.4): those bytes were released here and nowhere else, so they
    /// are subtracted from the fresh window like the bytes still held, and
    /// [`Stream::take_grant`] issues them on the carrier that resumes the
    /// stream. Zeroing them here is what left a resumed stream silent with a
    /// window it could not spend.
    pub fn rebind(
        &mut self,
        carrier: CarrierId,
        peer_init_window: u32,
        our_recv_window: u32,
        owed: u32,
    ) -> bool {
        let held = self.rx.len() as u32;
        if owed > peer_init_window || held.saturating_add(self.recv_consumed) > our_recv_window {
            return false;
        }
        self.carrier = carrier;
        // What is owed is charged as it is re-sent, so the retransmission and the
        // bytes after it together never exceed the one window.
        self.send_window = peer_init_window as i64;
        // Nothing queued has been charged against this carrier, and the bytes a
        // retransmission adds are charged the same way, so they share one count.
        self.resent = self.pending.len() as u32;

        self.recv_window = our_recv_window - held - self.recv_consumed;
        self.covered = self.rx.len();
        true
    }

    /// §7.4: the credit this side owes the peer for bytes the application has
    /// consumed, taken as a grant to be issued on the carrier that carries the
    /// stream now — a resume re-issues what the lost carrier took with it. No
    /// threshold: credit that survived a seam is owed whatever its size.
    pub fn take_grant(&mut self) -> u32 {
        let delta = self.recv_consumed;
        if delta > 0 {
            self.recv_consumed = 0;
            self.recv_window = self.recv_window.saturating_add(delta);
        }
        delta
    }

    /// Puts a grant back when the carrier it was made for could not carry it:
    /// the peer never saw the window move, so the credit is still owed and the
    /// carrier that replaces this one issues it (§7.4).
    pub fn un_grant(&mut self, delta: u32) {
        self.recv_consumed = self.recv_consumed.saturating_add(delta);
        self.recv_window = self.recv_window.saturating_sub(delta);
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

    /// §7.4: drops everything the peer has confirmed consuming, and nothing
    /// else. That confirmation is [`Stream::consumed`] — a `WINDOW` grant or the
    /// offset a `RESUMED` reported — never the size of a window: a window is
    /// credit for bytes that may still be sent, and reading it as an
    /// acknowledgement of bytes already sent released a buffer the peer had not
    /// received.
    fn trim_replay(&mut self) {
        let confirmed = self.consumed.min(self.sent_offset);
        if confirmed <= self.replay_base {
            return;
        }
        let drop = ((confirmed - self.replay_base) as usize).min(self.replay.len());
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
    ///
    /// The answer is how many bytes are owed, which is what a recovery has to fit
    /// inside the window it was given (§7.4, translator#63).
    ///
    /// §7.6 lets this side drop everything below the offset the peer reports as
    /// received, so those bytes leave the buffer here rather than waiting for a
    /// `WINDOW` that may never come: they are behind the peer, and keeping them
    /// would charge the fresh window for bytes it does not have to carry again.
    ///
    /// §5.2, translator#62: an association retains nothing to resend — a
    /// datagram's loss is not an error, and [`Stream::replay`] is only ever
    /// filled for a byte stream — so a resume naming it has no buffer to walk.
    /// `Some(0)` is the whole of what this side owes there; a peer that reports
    /// less than was sent is owed bytes that cannot be produced again, which is
    /// `None` for every kind, and `on_resumed` answers that with `RESET
    /// INTERNAL` (§7.4).
    pub fn rewind_for_resume(&mut self, recv_offset: u32) -> Option<u32> {
        if recv_offset < self.replay_base {
            return None;
        }
        self.consumed = self.consumed.max(recv_offset);
        self.trim_replay();
        if recv_offset >= self.sent_offset {
            return Some(0);
        }
        if self.kind != Kind::Tcp {
            // Not a gap the buffer lost: a kind that never fills one has no
            // bytes above `recv_offset` to hand back, and refusing is the only
            // answer that does not resume with a hole.
            return None;
        }
        let at = (recv_offset - self.replay_base) as usize;
        if at >= self.replay.len() {
            // Unreachable while the buffer covers exactly what was sent; total
            // rather than a slice past its end, because this path is driven by
            // an offset a peer chooses.
            return None;
        }
        let owed: Vec<u8> = self.replay.drain(at..).collect();
        debug_assert_eq!(
            recv_offset as usize + owed.len(),
            self.sent_offset as usize,
            "the buffer covers exactly what was sent"
        );
        let mut pending = owed;
        pending.extend_from_slice(&self.pending);
        self.pending = pending;
        let owed = self.sent_offset - recv_offset;
        self.resent += owed;
        self.sent_offset = recv_offset;
        Some(owed)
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
    /// are already charged to the session ledger of a carrier this stream has
    /// left: the caller must not return them to the *new* carrier's session
    /// ledger, which never charged them (§7.4).
    ///
    /// Every one of them is credit owed to the peer on the stream's window,
    /// covered or not. The relay retains a byte until a `WINDOW` releases it,
    /// and a resume charges what it retains against the window it resumes into,
    /// so a byte read across a seam that earns no grant is a byte of headroom
    /// the peer never gets back.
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
        self.recv_consumed += n as u32;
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
