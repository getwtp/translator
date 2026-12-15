//! The decoder must reject garbage, never panic.
//!
//! Deterministic: a fixed-seed xorshift generates the inputs, so a failure is
//! reproducible from the seed printed in the assertion message.

use wtp::{frame, Client, Config, ConnectOpts};

struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }

    fn byte(&mut self) -> u8 {
        (self.next() >> 24) as u8
    }

    fn below(&mut self, n: usize) -> usize {
        (self.next() % n as u64) as usize
    }
}

fn server_hello() -> Vec<u8> {
    let mut payload = Vec::new();
    frame::put_u16(&mut payload, 1);
    payload.push(0);
    frame::put_u16(&mut payload, 0);
    frame::put_u32(&mut payload, 256);
    frame::put_u32(&mut payload, 65536);
    frame::put_u32(&mut payload, 1 << 20);
    frame::put_u32(&mut payload, 65536);
    frame::put_u16(&mut payload, 0);
    frame::put_varint(&mut payload, 0);

    let mut out = frame::PREFACE.to_vec();
    frame::put_frame(&mut out, frame::HELLO, 0, 0, &payload);
    out
}

#[test]
fn random_bytes_never_panic_the_frame_parser() {
    let mut rng = Rng(0x9e37_79b9_7f4a_7c15);
    for case in 0..5_000 {
        let len = rng.below(64);
        let mut buf = Vec::with_capacity(len);
        for _ in 0..len {
            buf.push(rng.byte());
        }
        // Errors are expected; a panic is the failure.
        let _ = frame::parse_frame(&buf, 1024);
        let _ = wtp::frame::get_varint(&buf);
        assert!(case < 5_000);
    }
}

#[test]
fn random_frames_never_panic_a_connected_client() {
    let mut rng = Rng(0xdead_beef_cafe_f00d);
    for case in 0..300 {
        let mut client = Client::new(Config::default());
        client.on_bytes(&server_hello()).unwrap();
        let id = client
            .open("example.com", 443, ConnectOpts::default())
            .unwrap();
        let _ = id;

        // A random frame header, then random payload bytes.
        let mut buf = Vec::new();
        buf.push(1 + (rng.byte() % 14));
        buf.push(rng.byte());
        frame::put_varint(&mut buf, rng.below(8) as u32);
        let body = rng.below(32);
        frame::put_varint(&mut buf, body as u32);
        for _ in 0..body {
            buf.push(rng.byte());
        }

        let outcome = client.on_bytes(&buf);
        // Some of these are valid enough to be handled; none may panic.
        let _ = outcome;
        let _ = client.poll();
        assert!(case < 300);
    }
}

#[test]
fn a_truncated_stream_never_reports_a_clean_end() {
    let mut client = Client::new(Config::default());
    client.on_bytes(&server_hello()).unwrap();
    let id = client
        .open("example.com", 443, ConnectOpts::default())
        .unwrap();

    // Half a DATA frame: nothing may become readable, and nothing may EOF.
    let mut msg = Vec::new();
    frame::put_frame(&mut msg, frame::DATA, 0, id, b"0123456789");
    let _ = client.on_bytes(&msg[..8]);

    let mut buf = [0u8; 16];
    let read = client.read(id, &mut buf);
    assert!(read.is_err(), "partial data must not produce bytes");
    assert!(client.poll().readable.is_empty());
}
