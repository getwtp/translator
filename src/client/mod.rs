//! The client half of WTP v1.
//!
//! `Client` is a state machine: the host feeds it bytes, it tells the host what
//! to send and which streams are readable. No async runtime, no sockets, no
//! clock. See `docs/guide/using-the-crate.md`.

mod inbound;
mod messages;
mod stream;

use std::collections::BTreeMap;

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
    pub(crate) readable: Vec<StreamId>,
    pub(crate) closed: Vec<(StreamId, u16)>,
    pub(crate) resolved: Vec<Resolved>,
    pub(crate) conn_error: Option<u16>,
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
            next_stream: 1,
            next_resolve: 1,
            readable: Vec::new(),
            closed: Vec::new(),
            resolved: Vec::new(),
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
        self.conn_error
    }

    pub fn take_output(&mut self) -> Vec<u8> {
        std::mem::take(&mut self.out)
    }

    /// Copies queued frames into `dst`, keeping whatever does not fit. This is
    /// how a C host reads output without the core handing out pointers into its
    /// own buffer.
    pub fn drain_output(&mut self, dst: &mut [u8]) -> usize {
        let n = dst.len().min(self.out.len());
        dst[..n].copy_from_slice(&self.out[..n]);
        self.out.drain(..n);
        n
    }

    /// Frames waiting to be sent. Lets a host size its buffer.
    pub fn pending_output_len(&self) -> usize {
        self.out.len()
    }

    pub fn poll(&mut self) -> Output {
        Output {
            to_send: self.take_output(),
            readable: std::mem::take(&mut self.readable),
            closed: std::mem::take(&mut self.closed),
            resolved: std::mem::take(&mut self.resolved),
        }
    }

    pub fn open(&mut self, host: &str, port: u16, opts: ConnectOpts) -> Result<StreamId> {
        if let Some(c) = self.conn_error {
            // After ERROR or GOAWAY the connection is going away: the spec says
            // no new streams, so refuse here instead of sending a doomed CONNECT.
            return Err(Error::new(c, "connection closed"));
        }
        if !self.hello_recv {
            return Err(Error::protocol("CONNECT before HELLO"));
        }
        if self.streams.len() as u32 >= self.peer_max_streams {
            return Err(Error::new(code::STREAM_LIMIT, "stream limit reached"));
        }

        let id = self.next_stream;
        self.next_stream += 1;
        let payload = messages::connect_payload(host, port, &opts)?;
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
            return Err(Error::new(code::INVALID_STREAM, "unknown stream"));
        };
        if s.fin_sent {
            return Err(Error::protocol("write after fin"));
        }
        if s.is_reset() {
            return Err(Error::protocol("write after reset"));
        }

        let n = data.len().min(s.credit(self.session_send_window));
        s.enqueue(&data[..n]);
        s.charge(n);
        self.session_send_window -= n as i64;
        self.flush(id);
        Ok(n)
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
            return Err(Error::new(code::INVALID_STREAM, "unknown stream"));
        };
        let n = s.read_into(out)?;
        if let Some(delta) = s.window_delta() {
            frame::put_frame(&mut self.out, frame::WINDOW, 0, id, &delta.to_le_bytes());
        }

        // Connection-level credit. Without this the peer's session window drains
        // to zero and it stops sending entirely, no matter what the per-stream
        // windows say. It is the deadlock that only appears after ~8 MiB.
        if n > 0 {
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
        Ok(n)
    }

    pub fn fin(&mut self, id: StreamId) -> Result<()> {
        let Some(s) = self.streams.get_mut(&id) else {
            return Err(Error::new(code::INVALID_STREAM, "unknown stream"));
        };
        if s.fin_sent {
            return Ok(());
        }
        s.fin_sent = true;
        self.flush(id);
        frame::put_frame(&mut self.out, frame::FIN, 0, id, &[]);
        Ok(())
    }

    pub fn reset(&mut self, id: StreamId, code: u16) -> Result<()> {
        if self.streams.remove(&id).is_none() {
            return Err(Error::new(code::INVALID_STREAM, "unknown stream"));
        }
        let payload = messages::reset_payload(code);
        frame::put_frame(&mut self.out, frame::RESET, 0, id, &payload);
        self.closed.push((id, code));
        Ok(())
    }

    pub fn resolve(&mut self, host: &str) -> Result<u32> {
        let id = self.next_resolve;
        self.next_resolve += 1;
        let payload = messages::resolve_payload(id, host)?;
        frame::put_frame(&mut self.out, frame::RESOLVE, 0, 0, &payload);
        Ok(id)
    }
}
