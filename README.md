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

The vendored copy is not a second source of truth. `tests/vectors.rs` records
the SHA-256 of `spec/vectors.json` at the commit this copy was taken from, as
`VENDORED_SHA256`, and `the_vendored_vectors_are_the_pinned_contract` fails when
the file no longer matches it — so drift is a red test here, in this repository
alone. Where both copies are present, as in the contract repository,
`the_vendored_vectors_are_the_contract` also compares them directly. If they ever
disagree, the vectors are right and this copy is stale.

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

Each `v*` tag also publishes `wtp.names.json` beside `wtp.wasm`. Take both if you
want a trap named: the runtime reports `wasm-function[1701]` and nothing else,
and the map is the build's own answer for that index. It holds only for the
`sha256` it records, because indices move with the compiler.

```sh
node tools/wasm-names.mjs resolve wtp.names.json 1701
```

`wtp`'s name section is kept in the binary (28.7 KiB of a 215.7 KiB module) and
published as a map as well: the section is a convenience for a module you have,
the file survives being copied into another repository.

## Rebuilding a release

The compiler is pinned in [rust-toolchain.toml](rust-toolchain.toml): rustup
installs that version, `clippy`, `rustfmt` and `wasm32-unknown-unknown` on the
first `cargo` command, and CI refuses to build on any other. So a published
asset can be rebuilt from its tag instead of only on the runner that happened
to make it. `v1.11.2` is **220,845 bytes**, sha256
`3ecfb33e09db1b942ba771a783c8556bd13928fe380de38e3d73128b51f3893d`. Three
commands at the tag rebuild it, and the last must print that digest:

```sh
git checkout v1.11.2 && git checkout main -- tools/wasm-names.mjs   # this tag predates the map tool
cargo build --release --target wasm32-unknown-unknown
node tools/wasm-names.mjs emit target/wasm32-unknown-unknown/release/wtp.wasm dist/wtp.wasm dist/wtp.names.json --keep-name && sha256sum dist/wtp.wasm
```

What the bytes depend on is the compiler, the target, the flags and the host:
`rustc 1.100.1`, `wasm32-unknown-unknown`, the default release profile, no
`RUSTFLAGS` — and `x86_64-unknown-linux-gnu`, which is what CI runs. The same
rustc on Windows embeds `\`-separated source paths where this module has `/`,
which is 220,844 bytes and a different digest, so rebuild on Linux. A tag needs
no toolchain installation of its own: the pin travels with the checkout.
