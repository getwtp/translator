#!/usr/bin/env node

// Drives a `wtp.wasm` instance through its own `waf_*` exports: a `RESUMED`
// that names a UDP association (translator#62).
//
// A crate test can show the resume path is total in Rust. It cannot show that
// the module a host downloads does not trap, because a panic in a module built
// `panic = "abort"` is a bare `unreachable` with no code and no stack — and the
// defect was found in the released artifact, not in the Rust API. So this
// script speaks only to the ABI: create a client, answer its `HELLO`, open an
// association, hand the carrier a resume answer, and check the instance is
// still alive afterwards.
//
// Two modes, so the harness can report a failure as well as a pass:
//
//   node tools/wasm-resume-association.mjs --wasm dist/wtp.wasm
//     asserts the fixed behaviour: the `RESUMED` returns, the association is
//     refused with `RESET INTERNAL`, and the session keeps working.
//
//   node tools/wasm-resume-association.mjs --wasm v1.11.2.wasm --expect-trap
//     asserts the defect instead: the same eleven bytes trap the instance and
//     the next call on the handle traps too. This is the gate's control — a
//     run that cannot fail proves nothing.

import { readFileSync } from "node:fs";

const PRELUDE = Buffer.from("WFAR/1\r\n", "latin1");
const HELLO = 0x01;
const RESET = 0x06;
const CONNECT = 0x02;
const RESUMED = 0x10;
const DATA = 0x03;

const PROTOCOL_VIOLATION = 0x0001;
const INTERNAL = 0x0007;

const FLAG_DATAGRAMS = 0x1;
const FLAG_RESUME = 0x4;
const ATTACH_RESUME = 0x1;

const CLOSED_RECORD = 6;

function arg(name, fallback = null) {
  const at = process.argv.indexOf(`--${name}`);
  if (at === -1) return fallback;
  const next = process.argv[at + 1];
  if (next === undefined || next.startsWith("--")) return true;
  return next;
}

function varint(value) {
  const out = [];
  let v = value;
  while (v >= 0x80) {
    out.push((v & 0x7f) | 0x80);
    v >>>= 7;
  }
  out.push(v);
  return Buffer.from(out);
}

function frame(kind, flags, stream, payload) {
  return Buffer.concat([
    Buffer.from([kind, flags]),
    varint(stream),
    varint(payload.length),
    payload,
  ]);
}

// §4.1 hello, v2 caps encoding (§3.4): the relay serves resumption and one `ws`
// carrier, which is the smallest answer that lets the client send `RESUME`.
function relayHello(token) {
  const capBytes = Buffer.concat([
    Buffer.from([0x01, 0x00, 0x01, 0x01]), // carrier = ws
    Buffer.from([0x06, 0x00, 0x00]), // session-resume
    Buffer.from([0x07, 0x00, 0x00]), // stream-resume
  ]);
  const fixed = Buffer.alloc(20);
  fixed.writeUInt16LE(0, 0); // token length
  fixed.writeUInt32LE(256, 2); // max_streams
  fixed.writeUInt32LE(262144, 6); // init_stream_window
  fixed.writeUInt32LE(8388608, 10); // init_session_window
  fixed.writeUInt32LE(65536, 14); // max_frame
  fixed.writeUInt16LE(1200, 18); // max_datagram
  const payload = Buffer.concat([
    Buffer.from([0x02, 0x00, token.length]), // version 2, session length
    Buffer.from(token),
    fixed,
    varint(capBytes.length),
    capBytes,
  ]);
  return Buffer.concat([PRELUDE, frame(HELLO, 0, 0, payload)]);
}

function parseFrames(bytes) {
  const out = [];
  let at = bytes.length >= PRELUDE.length && bytes.subarray(0, PRELUDE.length).equals(PRELUDE)
    ? PRELUDE.length
    : 0;
  while (at < bytes.length) {
    const kind = bytes[at];
    const flags = bytes[at + 1];
    let p = at + 2;
    const readVarint = () => {
      let value = 0;
      let shift = 0;
      for (;;) {
        const byte = bytes[p++];
        value |= (byte & 0x7f) << shift;
        if ((byte & 0x80) === 0) return value >>> 0;
        shift += 7;
      }
    };
    const stream = readVarint();
    const len = readVarint();
    out.push({ kind, flags, stream, payload: bytes.subarray(p, p + len) });
    at = p + len;
  }
  return out;
}

function load(wasmPath) {
  const module = new WebAssembly.Module(readFileSync(wasmPath));
  const instance = new WebAssembly.Instance(module, {});
  return instance.exports;
}

class Host {
  constructor(exports) {
    this.x = exports;
    this.handle = 0;
  }

  put(bytes) {
    const ptr = this.x.waf_alloc(bytes.length);
    new Uint8Array(this.x.memory.buffer, ptr, bytes.length).set(bytes);
    return { ptr, len: bytes.length };
  }

  // Every call goes through here so a trap in any one export is reported with
  // the step that caused it.
  call(name, ...args) {
    try {
      return this.x[name](...args);
    } catch (error) {
      throw new Error(`TRAP in ${name}(${args.join(",")}): ${error.message}`);
    }
  }

  take(exportName, pendingName, ...rest) {
    const pending = this.call(pendingName, this.handle, ...rest);
    if (pending <= 0) return Buffer.alloc(0);
    const ptr = this.x.waf_alloc(pending);
    const n = this.call(exportName, this.handle, ...rest, ptr, pending);
    if (n < 0) throw new Error(`${exportName} -> ${n}`);
    const out = Buffer.from(new Uint8Array(this.x.memory.buffer, ptr, n));
    this.x.waf_dealloc(ptr, pending);
    return out;
  }

  output() {
    return this.take("waf_take_output", "waf_pending_output_len");
  }

  carrierOutput(carrier) {
    return this.take("waf_take_carrier_output", "waf_carrier_pending_len", carrier);
  }

  closed() {
    const pending = this.call("waf_closed_pending", this.handle);
    if (pending <= 0) return [];
    const size = pending * CLOSED_RECORD;
    const ptr = this.x.waf_alloc(size);
    const n = this.call("waf_take_closed", this.handle, ptr, size);
    const view = Buffer.from(new Uint8Array(this.x.memory.buffer, ptr, n * CLOSED_RECORD));
    this.x.waf_dealloc(ptr, size);
    const out = [];
    for (let i = 0; i < n; i += 1) {
      const at = i * CLOSED_RECORD;
      out.push({ stream: view.readUInt32LE(at), code: view.readUInt16LE(at + 4) });
    }
    return out;
  }

  feed(bytes) {
    const { ptr, len } = this.put(bytes);
    const rc = this.call("waf_on_bytes", this.handle, ptr, len);
    this.x.waf_dealloc(ptr, len);
    return rc;
  }

  feedCarrier(carrier, bytes) {
    const { ptr, len } = this.put(bytes);
    const rc = this.call("waf_on_carrier_bytes", this.handle, carrier, ptr, len);
    this.x.waf_dealloc(ptr, len);
    return rc;
  }

  openUdp(host, port) {
    const name = Buffer.from(host, "latin1");
    const { ptr, len } = this.put(name);
    const id = this.call("waf_open_udp", this.handle, ptr, len, port);
    this.x.waf_dealloc(ptr, len);
    return id;
  }

  write(stream, bytes) {
    const { ptr, len } = this.put(bytes);
    const n = this.call("waf_write", this.handle, stream, ptr, len);
    this.x.waf_dealloc(ptr, len);
    return n;
  }
}

// The eleven bytes from translator#62: stream 1, recv_offset 50, sent_offset 0.
const OFFSET_50 = Buffer.from("1000000701013200000000", "hex");
// The same association's answer when this side owes it nothing.
const OFFSET_0 = Buffer.from("1000000701010000000000", "hex");

// Everything up to the peer's answer: a settled v2 session, one association,
// a recovery carrier whose `RESUME` has gone out. The returned host is what the
// next call — the `RESUMED` itself — is made on.
function setupAssociation(wasmPath, writeBytes) {
  const x = load(wasmPath);
  const host = new Host(x);
  const handle = host.call(
    "waf_client_new_flags",
    256,
    262144,
    8388608,
    65536,
    0,
    0,
    FLAG_DATAGRAMS | FLAG_RESUME,
  );
  if (handle === 0) throw new Error("waf_client_new_flags -> 0");
  host.handle = handle;

  const helloReply = host.feed(relayHello("tok-1"));
  if (helloReply !== 0) throw new Error(`primary HELLO -> ${helloReply}`);
  const offered = parseFrames(host.output());
  if (offered.length !== 1 || offered[0].kind !== HELLO) {
    throw new Error(`expected one HELLO, got ${JSON.stringify(offered.map((f) => f.kind))}`);
  }

  const association = host.openUdp("udp.example", 443);
  if (association <= 0) throw new Error(`waf_open_udp -> ${association}`);
  const opened = parseFrames(host.output());
  if (opened.length !== 1 || opened[0].kind !== CONNECT) {
    throw new Error(`expected one CONNECT, got ${JSON.stringify(opened.map((f) => f.kind))}`);
  }

  // The host's own mistake, and the ABI accepts it: bytes written on an
  // association make `sent_offset` outrun the (empty) replay buffer.
  let written = 0;
  if (writeBytes > 0) {
    written = host.write(association, Buffer.alloc(writeBytes, 0x61));
    if (written < 0) throw new Error(`waf_write -> ${written}`);
  }

  const recovery = host.call("waf_attach", handle, ATTACH_RESUME);
  if (recovery <= 0) throw new Error(`waf_attach -> ${recovery}`);
  host.carrierOutput(recovery);
  const answer = host.feedCarrier(recovery, relayHello("tok-2"));
  if (answer !== 0) throw new Error(`recovery HELLO -> ${answer}`);
  const resumed = host.carrierOutput(recovery);
  const resumeFrame = parseFrames(resumed).find((f) => f.kind !== HELLO);
  if (resumeFrame === undefined) throw new Error("the recovery carrier sent no RESUME");
  return { host, association, recovery, written, resumeFrame };
}

// The peer's answer: stream 1, recv_offset 50, sent_offset 0 — the reduced
// eleven bytes from translator#62.
function resumeOfAnAssociation(wasmPath, writeBytes, answer) {
  const setup = setupAssociation(wasmPath, writeBytes);
  const rc = setup.host.feedCarrier(setup.recovery, answer);
  return { ...setup, rc };
}

function expectSafe(wasmPath) {
  let run;
  try {
    run = resumeOfAnAssociation(wasmPath, 100, OFFSET_50);
  } catch (error) {
    console.error(`FAIL ${wasmPath}: the RESUMED never returned — ${error.message}`);
    process.exit(1);
  }
  const { host, association, recovery, written, rc } = run;
  const problems = [];
  if (rc !== 0) problems.push(`RESUMED -> ${rc}, expected 0`);

  // §7.4: an offset this side cannot produce is that stream's fault, and the
  // peer sees it as `RESET INTERNAL`.
  const out = parseFrames(host.carrierOutput(recovery));
  const reset = out.find((f) => f.kind === RESET);
  if (reset === undefined) {
    problems.push(`no RESET on the recovery carrier: ${JSON.stringify(out.map((f) => f.kind))}`);
  } else {
    if (reset.stream !== association) problems.push(`RESET names stream ${reset.stream}`);
    const why = reset.payload.readUInt16LE(0);
    if (why !== INTERNAL) problems.push(`RESET code ${why}, expected ${INTERNAL}`);
  }
  const closed = host.closed();
  if (closed.length !== 1 || closed[0].stream !== association || closed[0].code !== INTERNAL) {
    problems.push(`closed records ${JSON.stringify(closed)}`);
  }

  // The session outlives the association: the handle still answers, and a new
  // stream opens on the carrier that is left. (`waf_open_udp` names the
  // primary, which the fence closed, so this opens on the recovery carrier.)
  const name = Buffer.from("tcp.example", "latin1");
  const { ptr, len } = host.put(name);
  const again = host.call("waf_open_on", host.handle, recovery, ptr, len, 443);
  host.x.waf_dealloc(ptr, len);
  if (again <= 0) problems.push(`the session did not survive: waf_open_on -> ${again}`);
  const lastError = host.call("waf_last_error", host.handle);
  if (lastError !== 0) problems.push(`waf_last_error -> ${lastError}`);
  if (host.call("waf_carrier_awaiting_resumed", host.handle, recovery) !== 0) {
    problems.push("the recovery carrier is still waiting for RESUMED");
  }

  // §7.4, §5.2: an association that owes nothing is resumed without a rewind —
  // there is no replay buffer to walk, and datagrams are never retransmitted.
  let plain;
  try {
    plain = resumeOfAnAssociation(wasmPath, 0, OFFSET_0);
  } catch (error) {
    console.error(`FAIL ${wasmPath}: the unwritten association trapped — ${error.message}`);
    process.exit(1);
  }
  if (plain.rc !== 0) problems.push(`unwritten association: RESUMED -> ${plain.rc}`);
  const plainClosed = plain.host.closed();
  if (plainClosed.length !== 0) {
    problems.push(`an association that owes nothing was ended: ${JSON.stringify(plainClosed)}`);
  }
  const plainOut = parseFrames(plain.host.carrierOutput(plain.recovery));
  if (plainOut.some((f) => f.kind === RESET)) problems.push("an association that owes nothing got a RESET");
  if (plain.host.call("waf_carrier_awaiting_resumed", plain.host.handle, plain.recovery) !== 0) {
    problems.push("the unwritten association's carrier is still waiting for RESUMED");
  }

  if (problems.length > 0) {
    console.error(`FAIL ${wasmPath}`);
    for (const p of problems) console.error(`  - ${p}`);
    process.exit(1);
  }
  console.log(
    `ok ${wasmPath}: an association resume with ${written} bytes written and recv_offset 50 ` +
      "did not trap; RESET INTERNAL to the peer, the association retired, the session alive; " +
      "an association that owes nothing resumed without a rewind",
  );
}

function expectTrap(wasmPath) {
  const { host, recovery } = setupAssociation(wasmPath, 100);

  let first;
  try {
    host.feedCarrier(recovery, OFFSET_50);
  } catch (error) {
    first = error;
  }
  if (first === undefined) {
    console.error(`FAIL ${wasmPath}: expected the RESUMED to trap, and it did not`);
    process.exit(1);
  }
  if (!/TRAP in waf_on_carrier_bytes/.test(first.message)) {
    console.error(`FAIL ${wasmPath}: trapped somewhere else: ${first.message}`);
    process.exit(1);
  }

  // The handle is dead afterwards, which is the part a host cannot report: the
  // page has no code to close the session with.
  let followUp;
  try {
    host.call("waf_closed_pending", host.handle);
  } catch (error) {
    followUp = error;
  }
  if (followUp === undefined) {
    console.error(`FAIL ${wasmPath}: the handle answered after the trap, so nothing was poisoned`);
    process.exit(1);
  }
  console.log(
    `ok ${wasmPath}: traps, as the defect says — ${first.message}; follow-up also trapped: ${followUp.message}`,
  );
}

const wasmPath = arg("wasm", "target/wasm32-unknown-unknown/release/wtp.wasm");
if (typeof wasmPath !== "string") {
  console.error("usage: node tools/wasm-resume-association.mjs --wasm <path> [--expect-trap]");
  process.exit(2);
}
if (arg("expect-trap", false) === true) {
  expectTrap(wasmPath);
} else {
  expectSafe(wasmPath);
}
