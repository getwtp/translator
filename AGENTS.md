# AGENTS.md

Instructions for anyone working in this repository.

## What this is

`wtp` is the Wayfarer Transport Protocol's core: frames, coalescing, flow
control, streams and the `waf_*` C ABI. It is the only Rust implementation of
the wire, and it is compiled to WASM for hosts that have a socket and nothing
else.

The spec and the golden vectors live in the contract repository,
[getwtp/wayfarer](https://github.com/getwtp/wayfarer). This crate vendors
`spec/vectors.json` as `tests/vectors.json` and reads it with `include_str!`:
a published crate cannot reach outside its own directory.

## The rule that keeps the vendored copy honest

The vectors come before code, always: a frame or a field arrives in
`spec/vectors.json` first, an implementation second. The vendored copy is
therefore a snapshot, and the contract repository runs a parity check against it
on every push.

- **Never edit `tests/vectors.json` by hand.** Copy it from `spec/vectors.json` in
  the contract repository, in a commit that names the contract change.
- `the_vendored_vectors_are_the_pinned_contract` fails when the vendored file no
  longer matches `VENDORED_SHA256` in `tests/vectors.rs`, which is that file's
  SHA-256 in the contract repository at the commit the copy was taken from. Bump
  it in the same commit that re-vendors, never to make a red test green.
- `the_vendored_vectors_are_the_contract` fails when both copies exist and
  disagree. Do not weaken it; if it is failing, one of the two files is stale.

## Commands

```sh
cargo test                     # core, fuzz, vectors
cargo clippy --all-targets     # must be clean; clippy::all is denied
cargo fmt --check
cargo build --release --target wasm32-unknown-unknown
node tools/wasm-names.mjs emit target/wasm32-unknown-unknown/release/wtp.wasm dist/wtp.wasm dist/wtp.names.json --keep-name   # the function index -> symbol map
node tools/wasm-names.mjs probe dist/wtp.wasm dist/wtp.names.json --call waf_dealloc --args 268435440,16   # a trap, resolved
node tools/wasm-resume-association.mjs --wasm dist/wtp.wasm   # a resume of an association, driven through the ABI a host loads; `--expect-trap` is the control
```

## Rules

1. **The core never touches sockets or time.** The host owns I/O; a new
   dependency that wants a socket is a design change, not a convenience.
2. **No `unwrap()` in library code.** Tests may.
3. **Errors carry a WTP code** from `wtp::code` when they would go on the wire,
   and `0` when they are local.
4. **The ABI is a contract.** `waf_*` is consumed by hosts in other languages;
   adding a function is fine, changing or removing one is breaking.
5. **Every behaviour gets a test** in the same commit, named for the behaviour.
6. **Commits**: imperative subject under ~70 characters, body explains why,
   always pushed. Tags `v*` publish `wtp.wasm` as a release asset, which is what
   consumers pin.
7. **A release names its functions and its compiler.** `wtp.names.json` ships
   beside `wtp.wasm`, and the release body carries the `rustc -Vv`, the
   toolchain in force, the flags and every asset's sha256. A trap names an index
   the binary cannot resolve, and a binary whose compiler is unrecorded cannot
   be rebuilt; both make a release unanswerable. The compiler is
   `rust-toolchain.toml`'s pin, never the runner's default: moving it is a
   commit that says which release was built with the new one, and README.md
   carries the commands that rebuild the published asset.
