use crate::{code, Error, Result};

/// One stream's state: credit in both directions, bytes waiting to go out, and
/// bytes that arrived but have not been read yet.
pub struct Stream {
    send_window: i64,
    pending: Vec<u8>,
    rx: Vec<u8>,
    recv_granted: u32,
    recv_consumed: u32,
    pub fin_sent: bool,
    pub fin_recv: bool,
    pub reset: Option<u16>,
}

impl Stream {
    pub fn new(peer_init_window: u32, our_recv_window: u32) -> Self {
        Self {
            send_window: peer_init_window as i64,
            pending: Vec::new(),
            rx: Vec::new(),
            recv_granted: our_recv_window,
            recv_consumed: 0,
            fin_sent: false,
            fin_recv: false,
            reset: None,
        }
    }

    pub fn is_reset(&self) -> bool {
        self.reset.is_some()
    }

    pub fn has_pending(&self) -> bool {
        !self.pending.is_empty()
    }

    /// How many bytes we may still hand to the peer, limited by both windows.
    pub fn credit(&self, session_window: i64) -> usize {
        self.send_window.min(session_window).max(0) as usize
    }

    pub fn charge(&mut self, n: usize) {
        self.send_window -= n as i64;
    }

    /// Credit from a `WINDOW` frame, stream-scoped.
    pub fn grant(&mut self, increment: i64) {
        self.send_window += increment;
    }

    pub fn enqueue(&mut self, data: &[u8]) {
        self.pending.extend_from_slice(data);
    }

    /// Takes at most `max` bytes off the front of the send queue.
    pub fn take_chunk(&mut self, max: usize) -> Option<Vec<u8>> {
        if self.pending.is_empty() {
            return None;
        }
        let take = self.pending.len().min(max);
        Some(self.pending.drain(..take).collect())
    }

    /// Accepts bytes from the peer, enforcing the window we granted.
    pub fn accept(&mut self, payload: &[u8], fin: bool) -> Result<()> {
        if self.fin_recv {
            return Err(Error::protocol("data after fin"));
        }
        if self.rx.len() as u32 + payload.len() as u32 > self.recv_granted {
            return Err(Error::new(code::FLOW_CONTROL_ERROR, "peer exceeded window"));
        }
        self.rx.extend_from_slice(payload);
        if fin {
            self.fin_recv = true;
        }
        Ok(())
    }

    /// Copies into `out`. `Ok(0)` means end of stream; `would_block` means wait.
    pub fn read_into(&mut self, out: &mut [u8]) -> Result<usize> {
        if let Some(c) = self.reset {
            return Err(Error::new(c, "stream reset"));
        }
        let n = out.len().min(self.rx.len());
        if n == 0 {
            return if self.fin_recv {
                Ok(0)
            } else {
                Err(Error::would_block())
            };
        }
        out[..n].copy_from_slice(&self.rx[..n]);
        self.rx.drain(..n);
        self.recv_consumed += n as u32;
        Ok(n)
    }

    /// The receiver's side of flow control: once half the granted window has been
    /// consumed, hand the peer an increment equal to what was consumed.
    pub fn window_delta(&mut self) -> Option<u32> {
        if self.recv_consumed >= self.recv_granted / 2 {
            let delta = self.recv_consumed;
            self.recv_consumed = 0;
            self.recv_granted += delta;
            Some(delta)
        } else {
            None
        }
    }
}
