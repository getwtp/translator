// Name a trap: turn a release wasm into a map of function index -> function name.
//
// A wasm trap says `wasm-function[1701]` and stops there, because a release
// module is stripped of its name section — and for `wtls` that section is 40% of
// the module, so it cannot simply be shipped inside it. This tool reads the
// names out of the build that produced the binary and writes them beside it as
// `<module>.names.json`, so the index a trap reports can be answered by whoever
// holds both files, even somewhere this repository's link section never goes.
//
//   node tools/wasm-names.mjs emit <built.wasm> <out.wasm> <out.names.json> [--keep-name]
//   node tools/wasm-names.mjs resolve <map.json> <index>
//   node tools/wasm-names.mjs probe <module.wasm> <map.json> --call <export> [--args a,b,c]
//
// `--keep-name` publishes the module with the section still in it, for a module
// small enough that it is cheap; without it only that section is removed and the
// published bytes are the linker's bytes with nothing else touched. Either way
// the map describes the published module, and says which of the two it is.
//
// `probe` is the acceptance check: it traps the module on purpose, takes the
// index out of the trap, and resolves it through the map. It also resolves an
// index past the end of the module and fails if that resolves to anything.

import { createHash } from "node:crypto";
import { readFileSync, writeFileSync } from "node:fs";

const die = (msg) => {
  console.error(`wasm-names: ${msg}`);
  process.exit(1);
};

const leb = (bytes, at) => {
  let result = 0;
  let shift = 0;
  for (;;) {
    if (at.i >= bytes.length) die("truncated LEB128");
    const byte = bytes[at.i++];
    result |= (byte & 0x7f) << shift;
    shift += 7;
    if (!(byte & 0x80)) return result >>> 0;
  }
};

const string = (bytes, at) => {
  const length = leb(bytes, at);
  const value = bytes.subarray(at.i, at.i + length).toString("utf8");
  at.i += length;
  return value;
};

const sha256 = (bytes) => createHash("sha256").update(bytes).digest("hex");

// The sections of a module, with the byte range each one occupies.
const sections = (bytes) => {
  if (bytes.readUInt32LE(0) !== 0x6d736100) die("not a wasm module");
  const at = { i: 8 };
  const found = [];
  while (at.i < bytes.length) {
    const start = at.i;
    const id = bytes[at.i++];
    const size = leb(bytes, at);
    const body = at.i;
    if (body + size > bytes.length) die(`section ${id} runs past the module`);
    let name = "";
    if (id === 0) {
      name = string(bytes, { i: body });
    }
    found.push({ id, name, start, end: body + size, body });
    at.i = body + size;
  }
  return found;
};

// How many functions the module imports, and how many it defines.
const functionSpace = (bytes, found) => {
  const imports = found.find((s) => s.id === 2);
  let imported = 0;
  if (imports) {
    const at = { i: imports.body };
    const count = leb(bytes, at);
    for (let i = 0; i < count; i++) {
      string(bytes, at);
      string(bytes, at);
      const kind = bytes[at.i++];
      if (kind === 0x00) {
        imported++;
        leb(bytes, at);
      } else if (kind === 0x01) {
        at.i++;
        const limits = bytes[at.i++];
        leb(bytes, at);
        if (limits & 1) leb(bytes, at);
      } else if (kind === 0x02) {
        at.i++;
        const limits = bytes[at.i++];
        leb(bytes, at);
        if (limits & 1) leb(bytes, at);
      } else if (kind === 0x03) {
        at.i++;
        at.i++;
      } else {
        die(`unknown import kind ${kind}`);
      }
    }
  }
  const defined = found.find((s) => s.id === 3);
  const count = defined ? leb(bytes, { i: defined.body }) : 0;
  return { imported, defined: count, total: imported + count };
};

// Exported functions by name: `{ wts_alloc: 462, ... }`.
const exportedFunctions = (bytes, found) => {
  const exports = found.find((s) => s.id === 7);
  const map = {};
  if (!exports) return map;
  const at = { i: exports.body };
  const count = leb(bytes, at);
  for (let i = 0; i < count; i++) {
    const name = string(bytes, at);
    const kind = bytes[at.i++];
    const index = leb(bytes, at);
    if (kind === 0x00) map[name] = index;
  }
  return map;
};

// Function names out of the `name` custom section (subsection 1).
const functionNames = (bytes, found) => {
  const names = new Map();
  for (const section of found) {
    if (section.id !== 0 || section.name !== "name") continue;
    const at = { i: section.body };
    string(bytes, at);
    while (at.i < section.end) {
      const id = bytes[at.i++];
      const size = leb(bytes, at);
      const end = at.i + size;
      if (id === 1) {
        const count = leb(bytes, at);
        for (let i = 0; i < count; i++) {
          const index = leb(bytes, at);
          names.set(index, string(bytes, at));
        }
      }
      at.i = end;
    }
  }
  return names;
};

const emit = (input, outWasm, outMap, keepName) => {
  const bytes = readFileSync(input);
  const found = sections(bytes);
  const space = functionSpace(bytes, found);
  const names = functionNames(bytes, found);
  if (names.size === 0) {
    die(`${input} has no name section: build it with the name section kept at link time`);
  }

  // Publish the build with only the name section removed, which leaves every
  // other byte, and so every function index, exactly where the linker put it.
  const dropped = found.filter((s) => s.id === 0 && s.name === "name");
  const published = keepName
    ? bytes
    : (() => {
        const kept = found.filter((s) => !dropped.includes(s));
        const out = Buffer.alloc(bytes.length - dropped.reduce((n, s) => n + (s.end - s.start), 0));
        out.set(bytes.subarray(0, 8));
        let at = 8;
        for (const section of kept) {
          out.set(bytes.subarray(section.start, section.end), at);
          at += section.end - section.start;
        }
        return out;
      })();

  const map = {
    module: outWasm.split(/[\\/]/).pop(),
    sha256: sha256(published),
    source_sha256: sha256(bytes),
    name_section_in_module: keepName,
    imports: space.imported,
    functions: space.total,
    named: names.size,
    names: Object.fromEntries([...names.entries()].sort((a, b) => a[0] - b[0])),
  };

  // The published module must still be a module, and must still have the function
  // index space the map was built from.
  if (!WebAssembly.validate(published)) die("the published module does not validate");
  const after = functionSpace(published, sections(published));
  if (after.total !== space.total || after.imported !== space.imported) {
    die(`the published module's function space changed (${space.total} -> ${after.total})`);
  }

  writeFileSync(outWasm, published);
  writeFileSync(outMap, `${JSON.stringify(map)}\n`);
  const nameBytes = dropped.reduce((n, s) => n + (s.end - s.start), 0);
  console.log(
    `${map.module} ${(published.length / 1024).toFixed(1)} KiB, ${space.total} functions (${space.imported} imported), ${names.size} named`,
  );
  console.log(
    `  name section ${(nameBytes / 1024).toFixed(1)} KiB, ${keepName ? "kept in the module" : "removed from the module"}; map ${(readFileSync(outMap).length / 1024).toFixed(1)} KiB`,
  );
  console.log(`  wasm  sha256 ${map.sha256}`);
  console.log(`  build sha256 ${map.source_sha256} (the linker's output, before extraction)`);
  return map;
};

// Resolution never guesses: an index the build named resolves, and anything else
// is reported as what it is, so a reader can tell "we do not know" from a name.
const resolve = (map, index) => {
  if (!Number.isInteger(index) || index < 0) {
    return { found: false, name: null, message: `index ${index} is not a function index` };
  }
  const name = map.names[index];
  if (name !== undefined) return { found: true, name, message: `${index} -> ${name}` };
  if (index >= map.functions) {
    return {
      found: false,
      name: null,
      message: `index ${index} is outside ${map.module}, which has ${map.functions} functions`,
    };
  }
  return { found: false, name: null, message: `function ${index} of ${map.module} is unnamed` };
};

// A stand-in for every import, so a module can be instantiated without its host:
// a JS function satisfies any function signature, and a memory covers the rest.
const importsFor = (bytes, found) => {
  const object = {};
  const section = found.find((s) => s.id === 2);
  if (!section) return object;
  const at = { i: section.body };
  const count = leb(bytes, at);
  for (let i = 0; i < count; i++) {
    const module = string(bytes, at);
    const name = string(bytes, at);
    const kind = bytes[at.i++];
    object[module] ??= {};
    if (kind === 0x00) {
      leb(bytes, at);
      object[module][name] = () => 0;
    } else if (kind === 0x01) {
      at.i++;
      const limits = bytes[at.i++];
      const initial = leb(bytes, at);
      if (limits & 1) leb(bytes, at);
      object[module][name] = new WebAssembly.Table({ initial, element: "anyfunc" });
    } else if (kind === 0x02) {
      at.i++;
      const limits = bytes[at.i++];
      const initial = leb(bytes, at);
      if (limits & 1) leb(bytes, at);
      object[module][name] = new WebAssembly.Memory({ initial });
    } else if (kind === 0x03) {
      at.i++;
      at.i++;
      object[module][name] = { value: 0 };
    } else {
      die(`unknown import kind ${kind}`);
    }
  }
  return object;
};

const probe = async (wasmPath, mapPath, callName, args) => {
  const map = JSON.parse(readFileSync(mapPath, "utf8"));
  const bytes = readFileSync(wasmPath);
  if (sha256(bytes) !== map.sha256) {
    die(`${wasmPath} is not the module ${mapPath} describes (sha256 differs)`);
  }
  const module = new WebAssembly.Module(bytes);
  const instance = new WebAssembly.Instance(module, importsFor(bytes, sections(bytes)));

  // The map has to agree with the module it sits beside: an ABI export's symbol
  // is its own name, so the index the linker gave it must resolve back to it.
  const exported = exportedFunctions(bytes, sections(bytes));
  if (exported[callName] === undefined) die(`${callName} is not an exported function of ${wasmPath}`);
  const exportedName = resolve(map, exported[callName]);
  if (!exportedName.found || !exportedName.name.includes(callName)) {
    die(`export ${callName} at index ${exported[callName]} resolves to ${exportedName.name}, which is not that symbol`);
  }
  console.log(`identity: export ${callName} at index ${exported[callName]} -> ${exportedName.name}`);

  // Trap it on purpose, then read the frames out of the trap the way a consumer
  // of the release would: the trap names indices and nothing else.
  let trapped = null;
  try {
    instance.exports[callName](...args);
  } catch (error) {
    const text = `${error && error.stack ? error.stack : error}`;
    const frames = [...text.matchAll(/wasm-function\[(\d+)\]/g)].map((m) => Number(m[1]));
    if (frames.length === 0) die(`trapped, but the trap names no function index:\n${text}`);
    trapped = { frames, message: text.split("\n")[0].trim() };
  }
  if (trapped === null) {
    die(`${callName}(${args.join(", ")}) returned instead of trapping, so there is no trap to resolve`);
  }

  console.log(`trap: ${trapped.message}`);
  for (const index of trapped.frames) {
    const frame = resolve(map, index);
    if (!frame.found) die(`the trap's index ${index} does not resolve: ${frame.message}`);
    console.log(`trap: wasm-function[${index}] -> ${frame.name}`);
  }

  // The instrument must be able to say no: an index past the module cannot resolve.
  const past = map.functions + 1;
  const refused = resolve(map, past);
  const unnamed = resolve(map, -1);
  if (refused.found || unnamed.found) die(`the map named an index the module does not have`);
  console.log(`out of range: ${refused.message}`);
  console.log(`out of range: ${unnamed.message}`);
};

const [command, ...rest] = process.argv.slice(2);
const value = (name) => {
  const at = rest.indexOf(name);
  return at === -1 ? undefined : rest[at + 1];
};
const args = rest.filter((a, i) => !a.startsWith("--") && (i === 0 || !rest[i - 1].startsWith("--")));
if (command === "emit" && args.length === 3) emit(args[0], args[1], args[2], rest.includes("--keep-name"));
else if (command === "resolve" && args.length === 2) {
  const answer = resolve(JSON.parse(readFileSync(args[0], "utf8")), Number(args[1]));
  console.log(answer.message);
  if (!answer.found) process.exit(1);
} else if (command === "probe" && args.length === 2 && value("--call") !== undefined) {
  const callArgs = (value("--args") ?? "").split(",").filter((a) => a !== "").map(Number);
  await probe(args[0], args[1], value("--call"), callArgs);
} else {
  die(
    "usage: emit <built.wasm> <out.wasm> <out.names.json> [--keep-name] | resolve <map.json> <index> | probe <module.wasm> <map.json> --call <export> [--args a,b,c]",
  );
}
