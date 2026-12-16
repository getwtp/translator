//! The client half of WTP v1.
//!
//! `Client` is a state machine: the host feeds it bytes, it tells the host what
//! to send and which streams are readable. No async runtime, no sockets, no
//! clock. See `docs/guide/using-the-crate.md`.

mod inbound;
mod messages;
mod stream;
#[cfg(test)]
mod tests;

use std::collections::{BTreeMap, BTreeSet};

use crate::frame;
use crate::{code, Error, Result};

use stream::Stream;

pub type StreamId = u32;

#[derive(Debug, Clone)]
pub struct Config {
    /// Streams we will accept at once. Also caps how many we open.
    pub max_streams: u32,
    /// Bytes we let the peer send on one stream before it needs more credit.
    pub init_stream_window: u32,
    /// Same, for the whole connection.
    pub init_session_window: u32,
    /// Largest frame payload we will accept.
    pub max_frame: u32,
    /// Auth token, opaque to the protocol. v1 relays may ignore it.
    pub token: Vec<u8>,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            max_streams: 256,
            init_stream_window: 262_144,
            init_session_window: 8_388_608,
            max_frame: 65_536,
            token: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, Default)]
pub struct ConnectOpts {
    /// IPv4 or IPv6 bytes. When present the relay must not resolve the host.
    pub ip: Option<Vec<u8>>,
    /// Advisory scheduling weight, 1..=255.
    pub weight: Option<u8>,
    /// Opaque label for logs and attribution.
    pub tag: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Resolved {
    pub id: u32,
    pub status: u8,
    /// `(family, bytes)`: 4 bytes for IPv4, 16 for IPv6.
    pub addrs: Vec<(u8, Vec<u8>)>,
}

/// What the peer said when it ended a stream or the connection: the code, the
/// reason that travels with it (§4.4, §4.7, §4.8), and the retry hint §11 puts
/// in that reason as `retry-after=<seconds>`.
///
/// A code on its own cannot tell a host whether "blocked" means "forever" or
/// "in 30 s", which is the difference between backing off and hammering the
/// relay.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PeerError {
    pub code: u16,
    /// At most §12's 128 bytes. Empty when the peer sent none.
    pub reason: String,
    /// Seconds the peer asked us to wait, when its reason carried the hint.
    pub retry_after: Option<u32>,
}

impl PeerError {
    pub fn new(code: u16, reason: &str) -> Self {
        Self {
            code,
            reason: reason.to_string(),
            retry_after: retry_after(reason),
        }
    }

    /// Reads a code's `reason:string` the way §12 bounds it: at most 128 bytes,
    /// cut on a character boundary, and not UTF-8 means lossy rather than an
    /// error — the code is the part a host acts on.
    pub fn parse(code: u16, reason: &[u8]) -> Self {
        let mut text: String = String::from_utf8_lossy(reason).into_owned();
        if text.len() > messages::MAX_REASON {
            let mut end = messages::MAX_REASON;
            while !text.is_char_boundary(end) {
                end -= 1;
            }
            text.truncate(end);
        }
        Self::new(code, &text)
    }
}

/// §11: `THROTTLED` and `QUOTA_EXCEEDED` carry `retry-after=<seconds>` in the
/// reason. A hint that is not a number is not a hint.
fn retry_after(reason: &str) -> Option<u32> {
    let at = reason.find("retry-after=")? + "retry-after=".len();
    let digits: String = reason[at..]
        .chars()
        .take_while(char::is_ascii_digit)
        .collect();
    if digits.is_empty() {
        return None;
    }
    digits.parse().ok()
}

/// What the host must do next. Every field is drained by `poll`.
#[derive(Debug, Default)]
pub struct Output {
    pub to_send: Vec<u8>,
    pub readable: Vec<StreamId>,
    pub closed: Vec<(StreamId, u16)>,
    pub resolved: Vec<Resolved>,
}

impl Output {
    pub fn is_empty(&self) -> bool {
        self.to_send.is_empty()
            && self.readable.is_empty()
            && self.closed.is_empty()
            && self.resolved.is_empty()
    }
}

pub struct Client {
    pub(crate) cfg: Config,
    pub(crate) out: Vec<u8>,
    pub(crate) inbuf: Vec<u8>,
    pub(crate) preface_done: bool,
    pub(crate) hello_sent: bool,
    pub(crate) hello_recv: bool,
    pub(crate) streams: BTreeMap<StreamId, Stream>,
    /// Streams that have ended and are no longer in the table, with how they
    /// ended: `None` for a clean close, `Some(code)` for a reset. A read is
    /// answered from here once, for the end of a stream the host has not seen
    /// yet, and then the entry is dropped. Capped like the event queues in
    /// `event_cap`, because a host that stops reading is free to close streams
    /// forever.
    pub(crate) finished: BTreeMap<StreamId, Option<u16>>,
    pub(crate) next_stream: StreamId,
    pub(crate) next_resolve: u32,
    pub(crate) session_send_window: i64,
    /// Credit the peer still has for the whole connection.
    pub(crate) session_recv_window: u32,
    /// Bytes consumed across all streams since the last connection-level grant.
    pub(crate) session_recv_consumed: u32,
    pub(crate) peer_init_stream_window: u32,
    pub(crate) peer_max_streams: u32,
    pub(crate) peer_max_frame: u32,
    /// Streams a read would not block on: bytes are buffered, or an end of stream
    /// is waiting to be read. A set, so a frame can only ever make a stream
    /// readable once however many times it arrives.
    pub(crate) readable: BTreeSet<StreamId>,
    pub(crate) closed: Vec<(StreamId, u16)>,
    pub(crate) resolved: Vec<Resolved>,
    /// What the peer said when it ended a stream, by id, for the host to read
    /// once it has the close from `poll`. Capped like the other queues a host
    /// may never drain.
    pub(crate) stream_errors: BTreeMap<StreamId, PeerError>,
    /// The `ERROR` or `GOAWAY` that ended the connection, reason included.
    pub(crate) conn_error: Option<PeerError>,
}

impl Client {
    pub fn new(cfg: Config) -> Self {
        let mut c = Self {
            peer_init_stream_window: 0,
            peer_max_streams: 0,
            peer_max_frame: cfg.max_frame,
            session_send_window: 0,
            session_recv_window: cfg.init_session_window,
            session_recv_consumed: 0,
            cfg,
            out: Vec::new(),
            inbuf: Vec::new(),
            preface_done: false,
            hello_sent: false,
            hello_recv: false,
            streams: BTreeMap::new(),
            finished: BTreeMap::new(),
            next_stream: 1,
            next_resolve: 1,
            readable: BTreeSet::new(),
            closed: Vec::new(),
            resolved: Vec::new(),
            stream_errors: BTreeMap::new(),
            conn_error: None,
        };
        c.out.extend_from_slice(frame::PREFACE);
        let hello = messages::hello_payload(&c.cfg);
        frame::put_frame(&mut c.out, frame::HELLO, 0, 0, &hello);
        c.hello_sent = true;
        c
    }

    /// True once both HELLOs have been exchanged; streams may be opened.
    pub fn is_ready(&self) -> bool {
        self.hello_sent && self.hello_recv
    }

    /// Set when the peer sent `GOAWAY` or `ERROR`, or when we failed locally.
    pub fn connection_error(&self) -> Option<u16> {
        self.conn_error.as_ref().map(|e| e.code)
    }

    /// The `ERROR` or `GOAWAY` that ended the connection, with the peer's
    /// reason and retry hint. `None` while the connection is still usable.
    pub fn connection_error_detail(&self) -> Option<&PeerError> {
        self.conn_error.as_ref()
    }

    /// What the peer said when it ended this stream. `None` for a stream that
    /// closed cleanly, and for one the peer never reset.
    pub fn stream_error(&self, id: StreamId) -> Option<&PeerError> {
        self.stream_errors.get(&id)
    }

    /// Keeps the peer's word on a stream it ended, dropping the oldest past the
    /// cap the other queues share.
    pub(crate) fn record_stream_error(&mut self, id: StreamId, error: PeerError) {
        if self.stream_errors.len() >= self.event_cap() {
            self.stream_errors.pop_first();
        }
        self.stream_errors.insert(id, error);
    }

    pub fn take_output(&mut self) -> Vec<u8> {
        std::mem::take(&mut self.out)
    }

    /// Copies queued frames into `dst`, stopping at a frame boundary: §2 says a
    /// frame must not span two carrier messages, so a buffer too small for the
    /// next whole frame copies nothing and that frame stays queued. Size `dst`
    /// from [`Client::pending_output_len`], which the ABI exports as
    /// `waf_pending_output_len`.
    pub fn drain_output(&mut self, dst: &mut [u8]) -> usize {
        let mut from = 0;
        if self.out.starts_with(frame::PREFACE) {
            // The preface is not a frame, but it is one unit: half of it is not
            // a preface either.
            if dst.len() < frame::PREFACE.len() {
                return 0;
            }
            dst[..frame::PREFACE.len()].copy_from_slice(frame::PREFACE);
            from = frame::PREFACE.len();
        }
        let mut written = from;
        while from < self.out.len() {
            let Ok(Some((_, used))) = frame::parse_frame(&self.out[from..], usize::MAX) else {
                break;
            };
            if written + used > dst.len() {
                break;
            }
            dst[written..written + used].copy_from_slice(&self.out[from..from + used]);
            written += used;
            from += used;
        }
        self.out.drain(..from);
        written
    }

    /// Frames waiting to be sent. Lets a host size its buffer.
    pub fn pending_output_len(&self) -> usize {
        self.out.len()
    }

    pub fn poll(&mut self) -> Output {
        Output {
            to_send: self.take_output(),
            readable: self.take_readable(usize::MAX),
            closed: self.take_closed(usize::MAX),
            resolved: self.take_resolved(usize::MAX),
        }
    }

    /// Takes at most `max` ready stream ids, ascending, leaving the rest for the
    /// next poll. A host with a small buffer loses nothing.
    pub fn take_readable(&mut self, max: usize) -> Vec<StreamId> {
        let ids: Vec<StreamId> = self.readable.iter().copied().take(max).collect();
        for id in &ids {
            self.readable.remove(id);
        }
        ids
    }

    /// How many streams are waiting to be reported ready.
    pub fn pending_readable(&self) -> usize {
        self.readable.len()
    }

    /// How many closed streams are waiting to be reported.
    pub fn pending_closed(&self) -> usize {
        self.closed.len()
    }

    /// The resolution results waiting to be reported.
    pub fn pending_resolved(&self) -> &[Resolved] {
        &self.resolved
    }

    /// Takes at most `max` closed streams, oldest first, leaving the rest queued.
    pub fn take_closed(&mut self, max: usize) -> Vec<(StreamId, u16)> {
        let n = self.closed.len().min(max);
        self.closed.drain(..n).collect()
    }

    /// Takes at most `max` resolution results, oldest first, leaving the rest
    /// queued.
    pub fn take_resolved(&mut self, max: usize) -> Vec<Resolved> {
        let n = self.resolved.len().min(max);
        self.resolved.drain(..n).collect()
    }

    /// How many undelivered events may pile up before the oldest is dropped.
    /// Every queue here is something the peer or the host can add to without the
    /// host ever draining it, so none of them may grow with traffic: the
    /// configured stream limit is how many streams this connection may hold at
    /// once, which is how far behind a draining host can be.
    fn event_cap(&self) -> usize {
        self.cfg.max_streams.max(1) as usize
    }

    /// Queues a closed stream for the host, dropping the oldest past the cap.
    pub(crate) fn push_closed(&mut self, id: StreamId, code: u16) {
        let cap = self.event_cap();
        if self.closed.len() >= cap {
            self.closed.remove(0);
        }
        self.closed.push((id, code));
    }

    /// Queues a resolution result for the host, dropping the oldest past the cap.
    pub(crate) fn push_resolved(&mut self, resolved: Resolved) {
        let cap = self.event_cap();
        if self.resolved.len() >= cap {
            self.resolved.remove(0);
        }
        self.resolved.push(resolved);
    }

    pub fn open(&mut self, host: &str, port: u16, opts: ConnectOpts) -> Result<StreamId> {
        if let Some(c) = self.conn_error.as_ref() {
            // After ERROR or GOAWAY the connection is going away: the spec says
            // no new streams, so refuse here instead of sending a doomed CONNECT.
            return Err(Error::new(c.code, "connection closed"));
        }
        if !self.hello_recv {
            return Err(Error::protocol("CONNECT before HELLO"));
        }
        // `streams` holds live streams only; a closed one releases its slot in
        // `finish`, so this is the concurrent count, not the lifetime count.
        if self.streams.len() as u32 >= self.peer_max_streams {
            return Err(Error::new(code::STREAM_LIMIT, "stream limit reached"));
        }

        let id = self.next_stream;
        // Built before the id is handed out: an option the encoder refuses must
        // not leave a stream id spent on a stream that was never opened.
        let payload = messages::connect_payload(host, port, &opts)?;
        self.next_stream += 1;
        frame::put_frame(&mut self.out, frame::CONNECT, 0, id, &payload);

        self.streams.insert(
            id,
            Stream::new(self.peer_init_stream_window, self.cfg.init_stream_window),
        );
        Ok(id)
    }

    /// Accepts as many bytes as credit allows and returns the count. The caller
    /// retries the remainder; nothing is buffered invisibly.
    pub fn write(&mut self, id: StreamId, data: &[u8]) -> Result<usize> {
        let Some(s) = self.streams.get_mut(&id) else {
            return Err(self.ended_error(id));
        };
        if s.fin_sent {
            return Err(Error::protocol("write after fin"));
        }
        let n = data.len().min(s.credit(self.session_send_window));
        s.enqueue(&data[..n]);
        s.charge(n);
        self.session_send_window -= n as i64;
        self.flush(id);
        Ok(n)
    }

    /// Why a stream is no longer writable: the code it was reset with, or a
    /// plain close, or nothing at all if the id was never opened. Every call
    /// that would reference the id goes through here, `fin` included: §4.4
    /// says no frame may reference a stream after `RESET`.
    fn ended_error(&self, id: StreamId) -> Error {
        match self.finished.get(&id) {
            Some(Some(c)) => Error::new(*c, "stream reset"),
            Some(None) => Error::protocol("write after fin"),
            None => Error::new(code::INVALID_STREAM, "unknown stream"),
        }
    }

    /// Moves queued bytes into the output buffer. Credit was charged on write, so
    /// this only has to respect the peer's frame size.
    pub(crate) fn flush(&mut self, id: StreamId) {
        let Some(mut s) = self.streams.remove(&id) else {
            return;
        };
        let max = self.cfg.max_frame.min(self.peer_max_frame) as usize;
        while let Some(chunk) = s.take_chunk(max) {
            frame::put_frame(&mut self.out, frame::DATA, 0, id, &chunk);
        }
        self.streams.insert(id, s);
    }

    /// Copies up to `out.len()` bytes. `Ok(0)` means end of stream.
    pub fn read(&mut self, id: StreamId, out: &mut [u8]) -> Result<usize> {
        let Some(s) = self.streams.get_mut(&id) else {
            return self.read_finished(id);
        };
        let n = s.read_into(out)?;
        let delta = s.window_delta();
        // A read is what drains a stream, so it is also what takes the stream off
        // the readiness set. A set that only ever shrank in `poll` grows with
        // traffic under the ABI's read + take_output pattern, which never polls.
        let ready = s.is_readable();
        let done = s.is_done();
        if let Some(delta) = delta {
            frame::put_frame(&mut self.out, frame::WINDOW, 0, id, &delta.to_le_bytes());
        }

        // Connection-level credit, on the same ledger a discard uses. Without it
        // the peer's session window drains to zero and it stops sending entirely,
        // no matter what the per-stream windows say. It is the deadlock that only
        // appears after ~8 MiB.
        self.release_credit(n);
        if done {
            self.finish(id, None);
        }
        if !ready {
            self.readable.remove(&id);
        } else {
            // Still bytes behind: the stream stays ready, and a set makes saying
            // so again free.
            self.readable.insert(id);
        }
        Ok(n)
    }

    /// Answers a read on a stream that has already left the table: the end once,
    /// then the id is simply unknown.
    fn read_finished(&mut self, id: StreamId) -> Result<usize> {
        match self.finished.remove(&id) {
            Some(None) => Ok(0),
            Some(Some(c)) => Err(Error::new(c, "stream reset")),
            None => Err(Error::new(code::INVALID_STREAM, "unknown stream")),
        }
    }

    /// The one place credit is returned to the peer. Bytes reach it because the
    /// application read them or because they were discarded, and never twice:
    /// a discarded buffer is cleared by `Stream::discard` in the same call.
    ///
    /// Invariant, true after every operation: `session_recv_window +
    /// session_recv_consumed + buffered == cfg.init_session_window`, where
    /// `buffered` is the unread bytes in live streams.
    pub(crate) fn release_credit(&mut self, n: usize) {
        if n == 0 {
            return;
        }
        self.session_recv_consumed += n as u32;
        // Half of what remains, never half of everything ever granted: a
        // cumulative threshold outgrows the sender's budget and both ends
        // end up waiting (the same mistake the stream window had).
        let half = (self.session_recv_window / 2).max(1);
        if self.session_recv_consumed >= half {
            let delta = self.session_recv_consumed;
            self.session_recv_consumed = 0;
            self.session_recv_window += delta;
            frame::put_frame(&mut self.out, frame::WINDOW, 0, 0, &delta.to_le_bytes());
        }
    }

    /// Ends the connection the way draft 01 §4.8 defines it: `ERROR` on the
    /// wire, its code kept for the host, and nothing more sent. Used where the
    /// fault belongs to the connection and there is no stream to reset — the
    /// session ledger's ceiling (draft 02 §9.3) is the only such fault v1 has.
    pub(crate) fn fail_connection(&mut self, code: u16, reason: &str) {
        self.conn_error = Some(PeerError::new(code, reason));
        let payload = messages::error_payload(code, reason);
        frame::put_frame(&mut self.out, frame::ERROR, 0, 0, &payload);
    }

    /// Retires a stream: its slot in the table, its receive buffer, and the share
    /// of the session window that buffer was holding. `code` is how it ended, for
    /// the one read that still gets an answer.
    pub(crate) fn finish(&mut self, id: StreamId, code: Option<u16>) {
        if let Some(mut s) = self.streams.remove(&id) {
            let discarded = s.discard();
            self.release_credit(discarded);
            self.readable.remove(&id);
            if self.finished.len() >= self.event_cap() {
                // Oldest first: the answer a host is about to ask for is the one
                // for the stream that just ended.
                self.finished.pop_first();
            }
            self.finished.insert(id, code);
        }
    }

    /// Half-closes the stream. A stream that has already ended — `RESET` from
    /// either side, or a clean close — is refused here rather than answered
    /// with a `FIN` on an id the peer has retired (§4.4, §6).
    pub fn fin(&mut self, id: StreamId) -> Result<()> {
        let Some(s) = self.streams.get_mut(&id) else {
            return Err(self.ended_error(id));
        };
        if s.fin_sent {
            return Ok(());
        }
        s.fin_sent = true;
        let done = s.is_done();
        self.flush(id);
        frame::put_frame(&mut self.out, frame::FIN, 0, id, &[]);
        if done {
            self.finish(id, None);
        }
        Ok(())
    }

    pub fn reset(&mut self, id: StreamId, code: u16) -> Result<()> {
        if !self.streams.contains_key(&id) {
            return Err(self.ended_error(id));
        }
        self.refuse_stream(id, code);
        Ok(())
    }

    /// Ends a stream we will not serve, with the code §2.2 or §7 names for it:
    /// retired locally, `RESET` on the wire, and reported to the host. §4.4
    /// makes that the last frame the id ever carries.
    pub(crate) fn refuse_stream(&mut self, id: StreamId, code: u16) {
        self.finish(id, Some(code));
        self.record_stream_error(id, PeerError::new(code, ""));
        let payload = messages::reset_payload(code);
        frame::put_frame(&mut self.out, frame::RESET, 0, id, &payload);
        self.push_closed(id, code);
    }

    pub fn resolve(&mut self, host: &str) -> Result<u32> {
        // Same two refusals `open()` makes, for the same reason: §4.1 lets
        // nothing but HELLO go out before the handshake, and a connection the
        // peer has ended takes no new requests. Both are answered at the call,
        // not by a relay that drops the carrier without a word.
        if let Some(c) = self.conn_error.as_ref() {
            return Err(Error::new(c.code, "connection closed"));
        }
        if !self.hello_recv {
            return Err(Error::protocol("RESOLVE before HELLO"));
        }
        let id = self.next_resolve;
        // Encoded before the id is handed out, so a name the encoder refuses
        // does not spend a request id on a RESOLVE that was never sent.
        let payload = messages::resolve_payload(id, host)?;
        self.next_resolve += 1;
        frame::put_frame(&mut self.out, frame::RESOLVE, 0, 0, &payload);
        Ok(id)
    }
}
