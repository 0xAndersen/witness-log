// ES-module wrapper giving the Go build the same surface as the
// wasm-bindgen output: default() loads, then the four functions return
// parsed objects and throw on {"error": ...}.
let ready = null;

export default async function init() {
  if (ready) return ready;
  ready = (async () => {
    await import("./wasm_exec.js");
    const go = new globalThis.Go();
    const url = new URL("./witness_log_go.wasm", import.meta.url);
    const { instance } = await WebAssembly.instantiateStreaming(fetch(url), go.importObject);
    go.run(instance); // main() parks in select {}; the API is on globalThis.__witnesslog
    for (let i = 0; i < 200 && !globalThis.__witnesslog; i++) {
      await new Promise((r) => setTimeout(r, 5));
    }
    if (!globalThis.__witnesslog) throw new Error("Go verifier did not start");
  })();
  return ready;
}

const isDigit = (c) => c >= 0x30 && c <= 0x39;

/** JSON.parse, except that an integer a JavaScript number cannot hold
 * exactly (beyond ±(2^53 - 1)) becomes its decimal string, as the Rust
 * build returns it (`js_safe` in crates/witness-log-wasm). A dossier's u64
 * fields are whatever the file says; parsed as numbers they would be
 * shown rounded. Only number tokens outside strings are touched. */
export function parseExact(text) {
  if (!/\d{16}/.test(text)) return JSON.parse(text); // no integer that long
  let out = "";
  let from = 0;
  for (let i = 0; i < text.length; i++) {
    const c = text.charCodeAt(i);
    if (c === 0x22) {
      // a string: skip to its closing quote
      for (i++; i < text.length && text.charCodeAt(i) !== 0x22; i++) if (text.charCodeAt(i) === 0x5c) i++;
    } else if (c === 0x2d || isDigit(c)) {
      let j = i + 1;
      let integer = true;
      for (; j < text.length; j++) {
        const d = text.charCodeAt(j);
        if (isDigit(d)) continue;
        if (d === 0x2e || d === 0x65 || d === 0x45 || d === 0x2b || d === 0x2d) { integer = false; continue; }
        break;
      }
      const token = text.slice(i, j);
      if (integer && token !== "-" && !Number.isSafeInteger(Number(token))) {
        out += `${text.slice(from, i)}"${token}"`;
        from = j;
      }
      i = j - 1;
    }
  }
  return JSON.parse(out + text.slice(from));
}

function unwrap(raw) {
  const v = parseExact(raw);
  if (v && typeof v === "object" && "error" in v && Object.keys(v).length === 1) {
    throw new Error(v.error);
  }
  return v;
}

const api = () => globalThis.__witnesslog;
export const verify_dossier = (json, directory) => unwrap(api().verify_dossier(json, directory ?? null));
export const verify_dossier_with_options = (json, directory, options) =>
  unwrap(api().verify_dossier_with_options(json, directory ?? null, options));
export const verify_disclosure = (leaf, payload, saltHex) => unwrap(api().verify_disclosure(leaf, payload, saltHex));
export const bind = (a, b) => unwrap(api().bind(a, b));
export const version = () => api().version();
