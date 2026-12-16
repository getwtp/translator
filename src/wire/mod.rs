//! The wire codec for both versions: draft 01's encoding and the version-2
//! additions of [draft 02][d].
//!
//! Encoders and decoders only. Nothing here holds state, schedules anything,
//! opens a socket or decides policy: what a decoded frame means belongs to the
//! layer above.
//!
//! [d]: https://github.com/getwtp/wayfarer/blob/main/docs/protocol/draft-02.md

pub mod caps;
pub mod connect;
pub mod datagram;
pub mod hello;
pub mod resume;

/// The version draft 02 negotiates, keyed on `HELLO` (§2.2).
pub const VERSION_V2: u16 = 2;

/// §11: the v2 default largest `DATAGRAM` payload, in bytes.
pub const MAX_DATAGRAM_V2: u16 = 1200;
