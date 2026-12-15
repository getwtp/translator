# Changelog

## 1.1.0 — 2026-12-15

The crate's first release as its own repository, extracted from
[wayfarer](https://github.com/getwtp/wayfarer) with its history. The wire did not
change in this release: it is WTP v1, exactly the frames the vectors describe.

- Frames, coalescing, `HELLO`/ready handshake, streams with `FIN`/`RESET`/`GOAWAY`,
  window accounting enforced in both directions, and a decoder that survives the
  fuzz corpus.
- The `waf_*` C ABI, and `wtp.wasm` as the release artifact.
- The golden vectors are vendored as `tests/vectors.json` and read with
  `include_str!`; the contract repository checks the vendored copy against
  `spec/vectors.json` on every push.
