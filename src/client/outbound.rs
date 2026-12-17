//! Everything the host starts: opening a stream, writing, closing, resetting,
//! resolving. All of it is session state; the frames it produces only ever go to
//! the carrier the stream is pinned to (draft 02 §8.3).

use crate::carrier::CarrierId;
use crate::frame;
use crate::session::{Kind, Stream};
use crate::wire::connect;
use crate::{code, Client, ConnectOpts, Error, Result, StreamId};

use super::messages;

impl Client {
    /// Opens a stream on the primary carrier.
    pub fn open(&mut self, host: &str, port: u16, opts: ConnectOpts) -> Result<StreamId> {
        self.open_kind(self.primary, connect::TCP, Kind::Tcp, host, port, opts)
    }

    /// §6.5: opens a UDP association — a stream whose frames are `DATAGRAM`, one
    /// address pair, opened by a `CONNECT` with `proto = 2`.
    ///
    /// Refused before anything goes out when the session did not offer datagrams,
    /// because a relay that cannot carry the association would answer with a
    /// reset the host cannot act on (draft 02 §5.3).
    pub fn open_udp(&mut self, host: &str, port: u16, opts: ConnectOpts) -> Result<StreamId> {
        self.open_udp_on(self.primary, host, port, opts)
    }

    /// Opens a UDP association on a chosen carrier. It belongs there for life,
    /// exactly like a stream (§8.3), and only a carrier that offered the datagram
    /// capability may carry it.
    pub fn open_udp_on(
        &mut self,
        carrier: CarrierId,
        host: &str,
        port: u16,
        opts: ConnectOpts,
    ) -> Result<StreamId> {
        if !self.cfg.datagrams {
            return Err(Error::new(code::BLOCKED_BY_POLICY, "datagrams not enabled"));
        }
        self.open_kind(carrier, connect::UDP, Kind::Udp, host, port, opts)
    }

    /// Opens a stream on a chosen carrier. The `CONNECT` goes out there and the
    /// stream is pinned to it for life (§8.3); `write`, `fin` and every frame for
    /// it follow the same carrier.
    pub fn open_on(
        &mut self,
        carrier: CarrierId,
        host: &str,
        port: u16,
        opts: ConnectOpts,
    ) -> Result<StreamId> {
        self.open_kind(carrier, connect::TCP, Kind::Tcp, host, port, opts)
    }

    fn open_kind(
        &mut self,
        carrier: CarrierId,
        proto: u8,
        kind: Kind,
        host: &str,
        port: u16,
        opts: ConnectOpts,
    ) -> Result<StreamId> {
        if let Some(c) = self.session.error() {
            // After ERROR or GOAWAY the session is going away: the spec says no
            // new streams, so refuse here instead of sending a doomed CONNECT.
            return Err(Error::new(c.code, "connection closed"));
        }
        let (ready, can_open, awaiting, max_streams, peer_window) = {
            let c = self.carrier(carrier)?;
            (
                c.hello_recv,
                c.can_open(),
                c.awaiting_resumed,
                c.max_streams(self.cfg.max_streams),
                c.peer_init_stream_window(),
            )
        };
        if !ready {
            return Err(Error::protocol("CONNECT before HELLO"));
        }
        // §7.4: a `CONNECT` before `RESUMED` is refused by the relay and costs
        // the id, so this side does not send one.
        if awaiting {
            return Err(Error::protocol("CONNECT before RESUMED"));
        }
        // §8.6: a carrier that received GOAWAY takes no new streams.
        if !can_open {
            return Err(Error::new(code::BLOCKED_BY_POLICY, "carrier is draining"));
        }
        // The concurrent count on this carrier, not the lifetime count: a closed
        // stream releases its slot in `finish`.
        if self.session.live_on(carrier) as u32 >= max_streams {
            return Err(Error::new(code::STREAM_LIMIT, "stream limit reached"));
        }

        // Built before the id is handed out: an option the encoder refuses must
        // not leave a stream id spent on a stream that was never opened.
        let payload = messages::connect_payload(proto, host, port, &opts)?;
        let id = self.session.allocate()?;
        let stream = Stream::new(carrier, peer_window, self.cfg.init_stream_window, kind);
        self.session.insert(id, stream);
        self.queue(carrier, frame::CONNECT, 0, id, &payload);
        Ok(id)
    }

    /// Accepts as many bytes as credit allows and returns the count. The caller
    /// retries the remainder; nothing is buffered invisibly.
    pub fn write(&mut self, id: StreamId, data: &[u8]) -> Result<usize> {
        let Some(carrier) = self.session.stream_carrier(id) else {
            return Err(self.session.ended_error(id));
        };
        // The stream and the carrier are two ledgers: credit is what both of them
        // still allow, and the `WINDOW` that moves either arrives on this carrier
        // (§8.3, §9.1).
        let window = self
            .carriers
            .get(&carrier)
            .map(|c| c.windows.send_credit())
            .unwrap_or(0);
        let Some(s) = self.session.stream_mut(id) else {
            return Err(self.session.ended_error(id));
        };
        if s.origin_ended {
            return Err(Error::protocol("write after fin"));
        }
        let n = data.len().min(s.credit(window));
        s.enqueue(&data[..n]);
        s.charge(n);
        if let Some(c) = self.carriers.get_mut(&carrier) {
            c.windows.spend(n);
        }
        self.flush(id);
        Ok(n)
    }

    /// Sends one datagram on an association (§6.5). `Ok(false)` means it was
    /// dropped rather than sent: §5.2 makes a datagram best effort, so one over
    /// the peer's `max_datagram`, or an association on a carrier that agreed no
    /// size, loses the datagram and nothing else.
    pub fn write_datagram(&mut self, id: StreamId, payload: &[u8]) -> Result<bool> {
        // §5.3: a client that never offered the datagram capability refuses every
        // `DATAGRAM` and says so, before it looks at the stream — the same answer
        // `open_udp` gives, so a host that cannot open an association cannot send
        // on one either.
        if !self.cfg.datagrams {
            return Err(Error::new(code::BLOCKED_BY_POLICY, "datagrams not enabled"));
        }
        let Some(carrier) = self.session.stream_carrier(id) else {
            return Err(self.session.ended_error(id));
        };
        let Some(s) = self.session.stream_mut(id) else {
            return Err(self.session.ended_error(id));
        };
        if s.kind != Kind::Udp {
            return Err(Error::protocol("stream is not an association"));
        }
        let Some(c) = self.carriers.get(&carrier) else {
            return Err(self.session.ended_error(id));
        };
        if !c.datagrams {
            // §5.3: a DATAGRAM belongs on a carrier that offered to carry one,
            // and this one did not.
            return Err(Error::new(
                code::BLOCKED_BY_POLICY,
                "carrier cannot carry datagrams",
            ));
        }
        let max = c.peer.as_ref().map(|p| p.max_datagram).unwrap_or(0);
        if max == 0 || payload.len() > usize::from(max) {
            return Ok(false);
        }
        self.queue(carrier, frame::DATAGRAM, 0, id, payload);
        Ok(true)
    }

    /// The oldest datagram on an association, and its length. `Ok(None)` means
    /// none is queued.
    ///
    /// A datagram is consumed only when `out` holds all of it: a boundary the
    /// host cannot see is a datagram it cannot frame, so a short buffer is
    /// answered with the length and the datagram stays queued for the next call.
    pub fn read_datagram(&mut self, id: StreamId, out: &mut [u8]) -> Result<Option<usize>> {
        let Some(kind) = self.session.stream_kind(id) else {
            return Err(self.session.ended_error(id));
        };
        if kind != Kind::Udp {
            return Err(Error::protocol("stream is not an association"));
        }
        let (len, ready) = {
            let Some(s) = self.session.stream_mut(id) else {
                return Err(self.session.ended_error(id));
            };
            let Some(len) = s.datagram().map(<[u8]>::len) else {
                return Ok(None);
            };
            if len > out.len() {
                return Ok(Some(len));
            }
            if let Some(d) = s.take_datagram() {
                out[..d.len()].copy_from_slice(&d);
            }
            (len, s.has_datagram())
        };
        if ready {
            self.session.mark_readable(id);
        } else {
            self.session.unmark_readable(id);
        }
        Ok(Some(len))
    }

    /// The length of the datagram a [`Client::read_datagram`] would return, so a
    /// host can size its buffer for the boundary rather than guess.
    pub fn datagram_len(&self, id: StreamId) -> Option<usize> {
        self.session
            .stream(id)
            .filter(|s| s.kind == Kind::Udp)
            .and_then(|s| s.datagram().map(<[u8]>::len))
    }

    /// True when a datagram is queued on this association.
    pub fn datagram_pending(&self, id: StreamId) -> bool {
        self.session
            .stream(id)
            .map(|s| s.kind == Kind::Udp && s.has_datagram())
            .unwrap_or(false)
    }

    /// Copies up to `out.len()` bytes. `Ok(0)` means end of stream.
    pub fn read(&mut self, id: StreamId, out: &mut [u8]) -> Result<usize> {
        let Some(carrier) = self.session.stream_carrier(id) else {
            return self.read_finished(id);
        };
        let (n, covered, delta, ready, done) = {
            let Some(s) = self.session.stream_mut(id) else {
                return self.read_finished(id);
            };
            let (n, covered) = s.read_into(out)?;
            (n, covered, s.window_delta(), s.is_readable(), s.is_done())
        };
        if let Some(delta) = delta {
            if self.carrier_takes_frames(carrier) {
                self.queue_grant(carrier, id, delta);
            } else if let Some(s) = self.session.stream_mut(id) {
                // §7.4: a carrier that is gone carries no `WINDOW`. The bytes
                // are consumed and the peer has not been told, so the credit
                // stays in the stream's ledger for the carrier that resumes it
                // rather than being spent on the one that died.
                s.un_grant(delta);
            }
        }

        // Carrier-level credit, on the same ledger a discard uses. Without it the
        // peer's session window drains to zero and it stops sending entirely, no
        // matter what the per-stream windows say. It is the deadlock that only
        // appears after ~8 MiB.
        // §7.4: bytes buffered across a resume are already covered by the fresh
        // window, so only the rest was charged against this carrier.
        self.release_credit(carrier, n - covered);
        if done {
            self.finish(id, None);
        }
        // A read is what drains a stream, so it is also what takes the stream off
        // the readiness set. A set that only ever shrank in `poll` grows with
        // traffic under the ABI's read + take_output pattern, which never polls.
        if ready {
            // Still bytes behind: the stream stays ready, and a set makes saying
            // so again free.
            self.session.mark_readable(id);
        } else {
            self.session.unmark_readable(id);
        }
        Ok(n)
    }

    /// Answers a read on a stream that has already left the table: the end once,
    /// then the id is simply unknown. The one answer is what the readiness event
    /// was about, so the stream leaves the ready set with it.
    fn read_finished(&mut self, id: StreamId) -> Result<usize> {
        self.session.unmark_readable(id);
        match self.session.take_finished(id) {
            Some(None) => Ok(0),
            Some(Some(c)) => Err(Error::new(c, "stream reset")),
            None => Err(Error::new(code::INVALID_STREAM, "unknown stream")),
        }
    }

    /// The one place credit is returned to the peer. Bytes reach it because the
    /// application read them or because they were discarded, and never twice: a
    /// discarded buffer is cleared by `Stream::discard` in the same call.
    ///
    /// Invariant, true after every operation: `carrier.recv + carrier.consumed +
    /// buffered == cfg.init_session_window`, where `buffered` is the unread bytes
    /// in the streams pinned to that carrier.
    pub(crate) fn release_credit(&mut self, carrier: CarrierId, n: usize) {
        let Some(c) = self.carriers.get_mut(&carrier) else {
            return;
        };
        if let Some(delta) = c.windows.release(n) {
            c.queue(frame::WINDOW, 0, 0, &delta.to_le_bytes());
        }
    }

    /// Moves queued bytes into the pinned carrier's output buffer. Credit was
    /// charged on write, so this only has to respect the peer's frame size —
    /// except for bytes the current carrier was never charged for. A
    /// retransmission after a resume, and a write whose carrier went away before
    /// it was flushed, are charged here against the carrier that carries them
    /// now (§7.4: retransmission runs on fresh credit).
    pub(crate) fn flush(&mut self, id: StreamId) {
        let Some(carrier) = self.session.stream_carrier(id) else {
            return;
        };
        let max = match self.carriers.get(&carrier) {
            Some(c) => self.cfg.max_frame.min(
                c.peer
                    .as_ref()
                    .map(|p| p.max_frame)
                    .unwrap_or(self.cfg.max_frame),
            ),
            None => return,
        } as usize;
        loop {
            let carrier_credit = self
                .carriers
                .get(&carrier)
                .map(|c| c.windows.send_credit())
                .unwrap_or(0);
            let Some((chunk, charged)) = self.session.stream_mut(id).and_then(|s| {
                let room = if s.resent > 0 {
                    s.credit(carrier_credit).min(s.resent as usize)
                } else {
                    usize::MAX
                };
                let chunk = s.take_chunk(max.min(room))?;
                let charged = chunk.len().min(s.resent as usize) as u32;
                if charged > 0 {
                    s.charge(charged as usize);
                    s.resent -= charged;
                }
                Some((chunk, charged))
            }) else {
                break;
            };
            if charged > 0 {
                if let Some(c) = self.carriers.get_mut(&carrier) {
                    c.windows.spend(charged as usize);
                }
            }
            let Some(out) = self.carriers.get_mut(&carrier).map(|c| &mut c.out) else {
                return;
            };
            frame::put_frame(out, frame::DATA, 0, id, &chunk);
        }
        self.flush_fin(id);
    }

    /// §6, §7.4: writes the `FIN` once nothing is left in front of it, and only
    /// then. Two things follow from that order, and both are the point:
    ///
    /// - a stream whose bytes are still waiting for credit keeps owing the end
    ///   instead of putting a `FIN` ahead of data it has not sent;
    /// - a stream that decided to end and never got the frame out re-derives it
    ///   here after a resume, from `origin_ended`, without anyone re-calling
    ///   `fin` (translator#60).
    fn flush_fin(&mut self, id: StreamId) {
        let Some(carrier) = self.session.stream_carrier(id) else {
            return;
        };
        let wanted = self
            .session
            .stream(id)
            .is_some_and(|s| s.origin_ended && !s.fin_written && !s.has_pending());
        if !wanted {
            return;
        }
        if let Some(c) = self.carriers.get_mut(&carrier) {
            if !c.fin_queued(id) {
                c.queue_fin(id);
            }
        }
    }

    /// §7.2, translator#60: the host has now been handed the queued `FIN`s of one
    /// carrier, which is as far as this side can carry the fact — WTP has no
    /// acknowledgement for one. A stream that was waiting only for its `FIN` to
    /// leave retires here, so an end that was decided but never written keeps its
    /// slot, its state and its `RESUME` entry instead of quietly disappearing.
    pub(crate) fn fins_written(&mut self, carrier: CarrierId) {
        let Some(c) = self.carriers.get_mut(&carrier) else {
            return;
        };
        let ids = c.fins_written();
        for id in ids {
            let done = match self.session.stream_mut(id) {
                Some(s) => {
                    s.fin_written = true;
                    s.is_done()
                }
                None => false,
            };
            if done {
                self.finish(id, None);
            }
        }
    }

    /// Retires a stream: its slot in the table, its receive buffer, and the share
    /// of the carrier window that buffer was holding. `code` is how it ended, for
    /// the one read that still gets an answer.
    ///
    /// A stream whose end of stream has not been read yet leaves that answer
    /// behind as a readiness event, because a host that reads only when polled
    /// learns about the end the same way it learns about bytes. Without it, the
    /// last event on a half-closed stream — the peer's `FIN` — retires the
    /// stream silently and that host waits forever on a stream that has already
    /// ended (translator#31).
    pub(crate) fn finish(&mut self, id: StreamId, code: Option<u16>) {
        let Some(mut s) = self.session.remove(id) else {
            return;
        };
        let discarded = s.discard();
        let end_undelivered = code.is_none() && s.fin_recv && !s.eof_seen;
        self.session.retire(id, code);
        if end_undelivered {
            self.session.mark_readable(id);
        }
        self.release_credit(s.carrier, discarded);
    }

    /// Half-closes the stream. A stream that has already ended — `RESET` from
    /// either side, or a clean close — is refused here rather than answered with
    /// a `FIN` on an id the peer has retired (§4.4, §6).
    pub fn fin(&mut self, id: StreamId) -> Result<()> {
        if self.session.stream_carrier(id).is_none() {
            return Err(self.session.ended_error(id));
        }
        let done = {
            let Some(s) = self.session.stream_mut(id) else {
                return Err(self.session.ended_error(id));
            };
            if s.origin_ended {
                return Ok(());
            }
            // The end is a decision here and a frame later: `flush_fin` writes the
            // `FIN` behind whatever this stream still owes, and until the host has
            // been handed that frame the stream is one a resume may have to finish
            // (translator#60).
            s.origin_ended = true;
            s.is_done()
        };
        self.flush(id);
        if done {
            self.finish(id, None);
        }
        Ok(())
    }

    pub fn reset(&mut self, id: StreamId, code: u16) -> Result<()> {
        if self.session.stream_carrier(id).is_none() {
            return Err(self.session.ended_error(id));
        }
        self.refuse_stream(id, code);
        Ok(())
    }

    /// Ends a stream we will not serve, with the code §2.2 or §7 names for it:
    /// retired locally, `RESET` on the wire, and reported to the host. §4.4
    /// makes that the last frame the id ever carries.
    pub(crate) fn refuse_stream(&mut self, id: StreamId, code: u16) {
        let carrier = self.session.stream_carrier(id).unwrap_or(self.primary);
        self.refuse_on(carrier, id, code);
    }

    /// §8.3: a stream-scoped frame that arrived on a carrier the stream is not
    /// pinned to is not processed; the stream is `RESET` with
    /// `PROTOCOL_VIOLATION` on the carrier it arrived on, and the session
    /// survives. The `RESET` carries the one code the peer can act on, because
    /// the carrier the stream really belongs to has nothing to explain.
    pub(crate) fn refuse_misbound(&mut self, arriving: CarrierId, id: StreamId, code: u16) {
        self.refuse_on(arriving, id, code);
    }

    fn refuse_on(&mut self, carrier: CarrierId, id: StreamId, code: u16) {
        self.finish(id, Some(code));
        self.session
            .record_stream_error(id, super::PeerError::new(code, ""));
        self.queue(carrier, frame::RESET, 0, id, &messages::reset_payload(code));
        self.session.push_closed(id, code);
    }

    /// §8.6's `GOAWAY` scope is one carrier: ids above `last_stream` on *this*
    /// carrier were never processed there, everything else continues.
    pub(crate) fn retire_above(
        &mut self,
        carrier: CarrierId,
        last_stream: u32,
        why: &super::PeerError,
    ) {
        let gone: Vec<StreamId> = self
            .session
            .live_streams_on(carrier)
            .into_iter()
            .filter(|id| *id > last_stream)
            .collect();
        for id in gone {
            // Same discard as a RESET: the bytes in the buffer will never be
            // read, so the carrier window gets them back.
            self.finish(id, Some(why.code));
            self.session.push_closed(id, why.code);
            // The GOAWAY *is* the reset these streams got, reason included.
            self.session.record_stream_error(id, why.clone());
        }
    }

    pub fn resolve(&mut self, host: &str) -> Result<u32> {
        // Same two refusals `open()` makes, for the same reason: §4.1 lets
        // nothing but HELLO go out before the handshake, and a session the peer
        // has ended takes no new requests.
        if let Some(c) = self.session.error() {
            return Err(Error::new(c.code, "connection closed"));
        }
        if !self.is_ready() {
            return Err(Error::protocol("RESOLVE before HELLO"));
        }
        let id = self.session.peek_resolve();
        // Encoded before the id is spent, so a name the encoder refuses does not
        // leave a request id behind for a RESOLVE that was never sent.
        let payload = messages::resolve_payload(id, host)?;
        self.session.spend_resolve();
        self.queue(self.primary, frame::RESOLVE, 0, 0, &payload);
        Ok(id)
    }
}
