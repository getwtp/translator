# wtp

The core of the Wayfarer Transport Protocol, compiled to WASM: frames, flow
control, streams and the `waf_*` C ABI. One implementation of the wire in Rust.

```sh
cargo test                       # core, fuzz and the vendored golden vectors
cargo clippy --all-targets       # must be clean; clippy::all is denied
cargo fmt --check
cargo build --release --target wasm32-unknown-unknown   # wtp.wasm
```

## The contract is elsewhere

The protocol is specified and recorded in [getwtp/wayfarer](https://github.com/getwtp/wayfarer):
[docs/protocol/draft-01.md](https://github.com/getwtp/wayfarer/blob/main/docs/protocol/draft-01.md)
and `spec/vectors.json`. This crate **vendors** that file as `tests/vectors.json` and
reads it with `include_str!`, because a published crate cannot reach outside its
own directory.

The vendored copy is not a second source of truth: the contract repository runs a
parity check on every push, comparing this crate's copy at the pinned tag with
`spec/vectors.json` byte for byte, and the test
`the_vendored_vectors_are_the_contract` enforces the same thing whenever both
copies are present. If they ever disagree, the vectors are right and this copy is
stale.

## The ABI

`waf_*` is the whole interface: no sockets, no clock, no memory of its own beyond
the buffers it is handed. A host in any language supplies the carrier; this crate
produces the frames. `docs/design/002-translator-api.md` in the contract
repository is the reference, and `c/host.mjs` there shows the smallest host there
is.

## Consuming it

The wasm artifact is attached to every `v*` tag as `wtp.wasm`; pin the tag and
download the file. From Rust, `wtp` is a crate, and the HTTP client in
[getwtp/http](https://github.com/getwtp/http) is the reference consumer.
