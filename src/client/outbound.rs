//! Everything the host starts: opening a stream, writing, closing, resetting,
//! resolving. All of it is session state; the frames it produces only ever go to
//! the carrier the stream is pinned to (draft 02 §8.3).

use crate::carrier::CarrierId;
use crate::frame;
use crate::session::Stream;
use crate::{code, Client, ConnectOpts, Error, Result, StreamId};

use super::messages;

impl Client {
    /// Opens a stream on the primary carrier.
    pub fn open(&mut self, host: &str, port: u16, opts: ConnectOpts) -> Result<StreamId> {
        self.open_on(self.primary, host, port, opts)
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
        if let Some(c) = self.session.error() {
            // After ERROR or GOAWAY the session is going away: the spec says no
            // new streams, so refuse here instead of sending a doomed CONNECT.
            return Err(Error::new(c.code, "connection closed"));
        }
        let (ready, can_open, max_streams, peer_window) = {
            let c = self.carrier(carrier)?;
            (
                c.hello_recv,
                c.can_open(),
                c.max_streams(self.cfg.max_streams),
                c.peer_init_stream_window(),
            )
        };
        if !ready {
            return Err(Error::protocol("CONNECT before HELLO"));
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
        let payload = messages::connect_payload(host, port, &opts)?;
        let id = self.session.allocate()?;
        let stream = Stream::new(carrier, peer_window, self.cfg.init_stream_window);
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
        if s.fin_sent {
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

    /// Copies up to `out.len()` bytes. `Ok(0)` means end of stream.
    pub fn read(&mut self, id: StreamId, out: &mut [u8]) -> Result<usize> {
        let Some(carrier) = self.session.stream_carrier(id) else {
            return self.read_finished(id);
        };
        let (n, delta, ready, done) = {
            let Some(s) = self.session.stream_mut(id) else {
                return self.read_finished(id);
            };
            let n = s.read_into(out)?;
            (n, s.window_delta(), s.is_readable(), s.is_done())
        };
        if let Some(delta) = delta {
            self.queue(carrier, frame::WINDOW, 0, id, &delta.to_le_bytes());
        }

        // Carrier-level credit, on the same ledger a discard uses. Without it the
        // peer's session window drains to zero and it stops sending entirely, no
        // matter what the per-stream windows say. It is the deadlock that only
        // appears after ~8 MiB.
        self.release_credit(carrier, n);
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
    /// charged on write, so this only has to respect the peer's frame size.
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
        let Some(out) = self.carriers.get_mut(&carrier).map(|c| &mut c.out) else {
            return;
        };
        let Some(s) = self.session.stream_mut(id) else {
            return;
        };
        while let Some(chunk) = s.take_chunk(max) {
            frame::put_frame(out, frame::DATA, 0, id, &chunk);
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
        let Some(carrier) = self.session.stream_carrier(id) else {
            return Err(self.session.ended_error(id));
        };
        let done = {
            let Some(s) = self.session.stream_mut(id) else {
                return Err(self.session.ended_error(id));
            };
            if s.fin_sent {
                return Ok(());
            }
            s.fin_sent = true;
            s.is_done()
        };
        self.flush(id);
        self.queue(carrier, frame::FIN, 0, id, &[]);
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
