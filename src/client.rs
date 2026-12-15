use std::collections::BTreeMap;

use crate::frame::{self, Frame};
use crate::{code, Error, Result, VERSION};

pub type StreamId = u32;

#[derive(Debug, Clone)]
pub struct Config {
    pub max_streams: u32,
    pub init_stream_window: u32,
    pub init_session_window: u32,
    pub max_frame: u32,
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
    pub weight: Option<u8>,
    pub tag: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Resolved {
    pub id: u32,
    pub status: u8,
    /// (family, bytes) pairs: 4 bytes for IPv4, 16 for IPv6.
    pub addrs: Vec<(u8, Vec<u8>)>,
}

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

struct Stream {
    send_window: i64,
    pending: Vec<u8>,
    rx: Vec<u8>,
    recv_granted: u32,
    recv_consumed: u32,
    fin_sent: bool,
    fin_recv: bool,
    reset: Option<u16>,
}

impl Stream {
    fn new(init_window: u32, recv_window: u32) -> Self {
        Self {
            send_window: init_window as i64,
            pending: Vec::new(),
            rx: Vec::new(),
            recv_granted: recv_window,
            recv_consumed: 0,
            fin_sent: false,
            fin_recv: false,
            reset: None,
        }
    }
}

pub struct Client {
    cfg: Config,
    out: Vec<u8>,
    inbuf: Vec<u8>,
    preface_done: bool,
    hello_sent: bool,
    hello_recv: bool,
    streams: BTreeMap<StreamId, Stream>,
    next_stream: StreamId,
    next_resolve: u32,
    session_send_window: i64,
    session_recv_granted: u32,
    session_recv_consumed: u32,
    peer_init_stream_window: u32,
    peer_max_streams: u32,
    peer_max_frame: u32,
    readable: Vec<StreamId>,
    closed: Vec<(StreamId, u16)>,
    resolved: Vec<Resolved>,
    conn_error: Option<u16>,
}

impl Client {
    pub fn new(cfg: Config) -> Self {
        let mut c = Self {
            session_recv_granted: cfg.init_session_window,
            peer_init_stream_window: 0,
            peer_max_streams: 0,
            peer_max_frame: cfg.max_frame,
            cfg,
            out: Vec::new(),
            inbuf: Vec::new(),
            preface_done: false,
            hello_sent: false,
            hello_recv: false,
            streams: BTreeMap::new(),
            next_stream: 1,
            next_resolve: 1,
            session_send_window: 0,
            session_recv_consumed: 0,
            readable: Vec::new(),
            closed: Vec::new(),
            resolved: Vec::new(),
            conn_error: None,
        };
        c.send_preface_and_hello();
        c
    }

    fn send_preface_and_hello(&mut self) {
        self.out.extend_from_slice(frame::PREFACE);
        let mut payload = Vec::new();
        frame::put_u16(&mut payload, VERSION);
        payload.push(0); // session length
        frame::put_u16(&mut payload, self.cfg.token.len() as u16);
        payload.extend_from_slice(&self.cfg.token);
        frame::put_u32(&mut payload, self.cfg.max_streams);
        frame::put_u32(&mut payload, self.cfg.init_stream_window);
        frame::put_u32(&mut payload, self.cfg.init_session_window);
        frame::put_u32(&mut payload, self.cfg.max_frame);
        frame::put_u16(&mut payload, 0); // max_datagram, reserved in v1
        frame::put_varint(&mut payload, 0); // no capabilities in v1
        frame::put_frame(&mut self.out, frame::HELLO, 0, 0, &payload);
        self.hello_sent = true;
    }

    pub fn is_ready(&self) -> bool {
        self.hello_sent && self.hello_recv
    }

    pub fn connection_error(&self) -> Option<u16> {
        self.conn_error
    }

    pub fn take_output(&mut self) -> Vec<u8> {
        std::mem::take(&mut self.out)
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
        if !self.hello_recv {
            return Err(Error::protocol("CONNECT before HELLO"));
        }
        if self.streams.len() as u32 >= self.peer_max_streams {
            return Err(Error::new(code::STREAM_LIMIT, "stream limit reached"));
        }
        let id = self.next_stream;
        self.next_stream += 1;

        let mut payload = Vec::new();
        payload.push(1); // tcp
        frame::put_u16(&mut payload, port);
        frame::put_string(&mut payload, host)?;
        let mut tlvs = Vec::new();
        if let Some(ip) = &opts.ip {
            tlvs.push(0x01);
            tlvs.push(ip.len() as u8);
            tlvs.extend_from_slice(ip);
        }
        if let Some(w) = opts.weight {
            tlvs.push(0x02);
            tlvs.push(1);
            tlvs.push(w);
        }
        if let Some(tag) = &opts.tag {
            let mut t = Vec::new();
            frame::put_string(&mut t, tag)?;
            tlvs.push(0x04);
            tlvs.push(t.len() as u8);
            tlvs.extend_from_slice(&t);
        }
        frame::put_varint(&mut payload, tlvs.len() as u32);
        payload.extend_from_slice(&tlvs);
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
        let id_ok = self.streams.contains_key(&id);
        if !id_ok {
            return Err(Error::new(code::INVALID_STREAM, "unknown stream"));
        }
        {
            let s = self.streams.get_mut(&id).expect("checked");
            if s.fin_sent {
                return Err(Error::protocol("write after fin"));
            }
            if s.reset.is_some() {
                return Err(Error::protocol("write after reset"));
            }
            let avail = s.send_window.min(self.session_send_window).max(0) as usize;
            let n = data.len().min(avail);
            s.pending.extend_from_slice(&data[..n]);
            s.send_window -= n as i64;
            self.session_send_window -= n as i64;
            self.flush(id);
            Ok(n)
        }
    }

    fn flush(&mut self, id: StreamId) {
        let Some(mut s) = self.streams.remove(&id) else {
            return;
        };
        let max = self.cfg.max_frame.min(self.peer_max_frame) as usize;
        while !s.pending.is_empty() {
            let take = s.pending.len().min(max);
            let chunk: Vec<u8> = s.pending.drain(..take).collect();
            frame::put_frame(&mut self.out, frame::DATA, 0, id, &chunk);
        }
        self.streams.insert(id, s);
    }

    /// Copies up to `out.len()` bytes. Returns 0 at end of stream.
    pub fn read(&mut self, id: StreamId, out: &mut [u8]) -> Result<usize> {
        let Some(s) = self.streams.get_mut(&id) else {
            return Err(Error::new(code::INVALID_STREAM, "unknown stream"));
        };
        if s.reset.is_some() {
            return Err(Error::new(s.reset.unwrap_or(0), "stream reset"));
        }
        let n = out.len().min(s.rx.len());
        if n == 0 {
            if s.fin_recv {
                return Ok(0);
            }
            return Err(Error::would_block());
        }
        out[..n].copy_from_slice(&s.rx[..n]);
        s.rx.drain(..n);
        s.recv_consumed += n as u32;

        let delta = if s.recv_consumed >= s.recv_granted / 2 {
            let d = s.recv_consumed;
            s.recv_consumed = 0;
            s.recv_granted += d;
            Some(d)
        } else {
            None
        };
        if let Some(d) = delta {
            frame::put_frame(&mut self.out, frame::WINDOW, 0, id, &d.to_le_bytes());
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
        let mut payload = Vec::new();
        frame::put_u16(&mut payload, code);
        payload.push(0);
        frame::put_frame(&mut self.out, frame::RESET, 0, id, &payload);
        self.closed.push((id, code));
        Ok(())
    }

    pub fn resolve(&mut self, host: &str) -> Result<u32> {
        let id = self.next_resolve;
        self.next_resolve += 1;
        let mut payload = Vec::new();
        frame::put_u32(&mut payload, id);
        payload.push(3); // want A and AAAA
        frame::put_string(&mut payload, host)?;
        frame::put_frame(&mut self.out, frame::RESOLVE, 0, 0, &payload);
        Ok(id)
    }

    pub fn on_bytes(&mut self, bytes: &[u8]) -> Result<()> {
        self.inbuf.extend_from_slice(bytes);
        if !self.preface_done {
            if self.inbuf.len() < frame::PREFACE.len() {
                return Ok(());
            }
            if &self.inbuf[..frame::PREFACE.len()] != frame::PREFACE {
                return Err(Error::protocol("bad preface"));
            }
            self.inbuf.drain(..frame::PREFACE.len());
            self.preface_done = true;
        }

        // Frame size limits apply after HELLO; before that the peer's HELLO must
        // fit regardless of the tiny limits a test or a constrained client picks.
        let max_frame = if self.hello_recv {
            self.cfg.max_frame as usize
        } else {
            1 << 16
        };
        let mut offset = 0usize;
        loop {
            let parsed = frame::parse_frame(&self.inbuf[offset..], max_frame)?;
            let Some((f, used)) = parsed else { break };
            let (kind, flags, stream, payload) = (f.kind, f.flags, f.stream, f.payload.to_vec());
            self.handle(kind, flags, stream, &payload)?;
            offset += used;
        }
        if offset > 0 {
            self.inbuf.drain(..offset);
        }
        Ok(())
    }

    fn handle(&mut self, kind: u8, flags: u8, stream: StreamId, payload: &[u8]) -> Result<()> {
        match kind {
            frame::HELLO => self.on_hello(payload),
            frame::DATA => self.on_data(stream, flags, payload),
            frame::FIN => self.on_fin(stream),
            frame::WINDOW => self.on_window(stream, payload),
            frame::RESET => self.on_reset(stream, payload),
            frame::PING => {
                frame::put_frame(&mut self.out, frame::PONG, 0, 0, payload);
                Ok(())
            }
            frame::PONG => Ok(()),
            frame::GOAWAY => {
                let mut o = 0usize;
                let _last = frame::get_varint(payload).map(|(v, u)| {
                    o = u;
                    v
                })?;
                let c = frame::get_u16(payload, &mut o)?;
                self.conn_error = Some(c);
                Ok(())
            }
            frame::ERROR => {
                let mut o = 0usize;
                let c = frame::get_u16(payload, &mut o)?;
                self.conn_error = Some(c);
                Ok(())
            }
            frame::RESOLVED => self.on_resolved(payload),
            frame::DATAGRAM => {
                // reserved in v1
                self.closed.push((stream, code::BLOCKED_BY_POLICY));
                Ok(())
            }
            frame::CONNECT => Err(Error::protocol("server may not open streams")),
            _ => Ok(()),
        }
    }

    fn on_hello(&mut self, payload: &[u8]) -> Result<()> {
        let mut o = 0usize;
        let version = frame::get_u16(payload, &mut o)?;
        if version < VERSION {
            self.conn_error = Some(code::UNSUPPORTED_VERSION);
            return Err(Error::new(
                code::UNSUPPORTED_VERSION,
                "server speaks an older version",
            ));
        }
        let session_len = *payload.get(o).ok_or_else(|| Error::protocol("short hello"))? as usize;
        o += 1 + session_len;
        let token_len = frame::get_u16(payload, &mut o)? as usize;
        o += token_len;
        let _max_streams = frame::get_u32(payload, &mut o)?;
        self.peer_init_stream_window = frame::get_u32(payload, &mut o)?;
        self.session_send_window = frame::get_u32(payload, &mut o)? as i64;
        self.peer_max_frame = frame::get_u32(payload, &mut o)?;
        let _max_datagram = frame::get_u16(payload, &mut o)?;
        self.peer_max_streams = self.cfg.max_streams;
        self.hello_recv = true;
        Ok(())
    }

    fn on_data(&mut self, id: StreamId, flags: u8, payload: &[u8]) -> Result<()> {
        let Some(s) = self.streams.get_mut(&id) else {
            return Err(Error::new(code::INVALID_STREAM, "data on unknown stream"));
        };
        if s.fin_recv {
            return Err(Error::protocol("data after fin"));
        }
        if s.rx.len() as u32 + payload.len() as u32 > s.recv_granted {
            return Err(Error::new(code::FLOW_CONTROL_ERROR, "peer exceeded window"));
        }
        s.rx.extend_from_slice(payload);
        if flags & frame::FIN_FLAG != 0 {
            s.fin_recv = true;
        }
        if !payload.is_empty() || s.fin_recv {
            self.readable.push(id);
        }
        Ok(())
    }

    fn on_fin(&mut self, id: StreamId) -> Result<()> {
        let Some(s) = self.streams.get_mut(&id) else {
            return Err(Error::new(code::INVALID_STREAM, "fin on unknown stream"));
        };
        s.fin_recv = true;
        self.readable.push(id);
        Ok(())
    }

    fn on_window(&mut self, id: StreamId, payload: &[u8]) -> Result<()> {
        let mut o = 0usize;
        let inc = frame::get_u32(payload, &mut o)? as i64;
        if id == 0 {
            self.session_send_window += inc;
            let ids: Vec<StreamId> = self.streams.keys().copied().collect();
            for sid in ids {
                if let Some(s) = self.streams.get(&sid) {
                    if !s.pending.is_empty() {
                        self.flush(sid);
                    }
                }
            }
            return Ok(());
        }
        let Some(s) = self.streams.get_mut(&id) else {
            return Ok(()); // window on a closed stream is ignored by design
        };
        s.send_window += inc;
        self.flush(id);
        Ok(())
    }

    fn on_reset(&mut self, id: StreamId, payload: &[u8]) -> Result<()> {
        let mut o = 0usize;
        let c = frame::get_u16(payload, &mut o)?;
        if let Some(s) = self.streams.get_mut(&id) {
            s.reset = Some(c);
            s.pending.clear();
        }
        self.closed.push((id, c));
        Ok(())
    }

    fn on_resolved(&mut self, payload: &[u8]) -> Result<()> {
        let mut o = 0usize;
        let id = frame::get_u32(payload, &mut o)?;
        let status = *payload.get(o).ok_or_else(|| Error::protocol("short resolved"))?;
        o += 1;
        let count = *payload.get(o).ok_or_else(|| Error::protocol("short resolved"))? as usize;
        o += 1;
        let mut addrs = Vec::with_capacity(count);
        for _ in 0..count {
            let family = *payload.get(o).ok_or_else(|| Error::protocol("short entry"))?;
            o += 1;
            let _ttl = frame::get_u32(payload, &mut o)?;
            let len = if family == 6 { 16 } else { 4 };
            if o + len > payload.len() {
                return Err(Error::protocol("short address"));
            }
            addrs.push((family, payload[o..o + len].to_vec()));
            o += len;
        }
        self.resolved.push(Resolved { id, status, addrs });
        Ok(())
    }
}
