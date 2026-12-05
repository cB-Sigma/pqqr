// pqqr: post-quantum signed QR codes, in WebAssembly. The checking and the
// issuing are pqqr's Go code, compiled; this file loads it and does the
// fetching. See README.md.
import "./wasm_exec.js";

/** An error from pqqr. notVerified is true when a code is well-formed but
 * fails to verify: forged, altered, or not from the issuer given. */
export class PqqrError extends Error {
  constructor(message, notVerified = false) {
    super(message.replace(/^pqqr: /, ""));
    this.name = "PqqrError";
    this.notVerified = notVerified;
  }
}

let loading;

/** Loads the WebAssembly module. Every other function calls it; call it
 * yourself to load early, or to pass the module (a URL, a Response, bytes or
 * a WebAssembly.Module) where bundling hides pqqr.wasm. */
export function init(source) {
  if (!loading) loading = start(source).catch((e) => { loading = undefined; throw e; });
  return loading;
}

async function start(source) {
  if (!globalThis.crypto?.getRandomValues) {
    globalThis.crypto = (await import("node:crypto")).webcrypto;
  }
  const go = new globalThis.Go();
  source ??= new URL("./pqqr.wasm", import.meta.url);
  let instance;
  if (source instanceof WebAssembly.Module) {
    instance = await WebAssembly.instantiate(source, go.importObject);
  } else if (source instanceof ArrayBuffer || ArrayBuffer.isView(source)) {
    ({ instance } = await WebAssembly.instantiate(source, go.importObject));
  } else {
    const url = typeof source === "string" ? new URL(source, import.meta.url) : source;
    if (url instanceof URL && url.protocol === "file:") {
      const { readFile } = await import("node:fs/promises");
      ({ instance } = await WebAssembly.instantiate(await readFile(url), go.importObject));
    } else {
      const res = url instanceof Response ? url : await fetch(url);
      if (!res.ok) throw new PqqrError(`loading pqqr.wasm: ${res.status}`);
      ({ instance } = await WebAssembly.instantiate(await res.arrayBuffer(), go.importObject));
    }
  }
  delete globalThis.__pqqr;
  go.run(instance); // returns once main has set __pqqr and is waiting for calls
  const api = globalThis.__pqqr;
  delete globalThis.__pqqr;
  if (!api) throw new PqqrError("pqqr.wasm did not start");
  return api;
}

function unwrap(r) {
  if (r && typeof r.error === "string") throw new PqqrError(r.error, r.notVerified);
  return r;
}

const call = async (name, ...args) => unwrap((await init())[name](...args));

/** Reads a code's header without checking it: who claims to have issued it,
 * and which signed subtree of their log it needs (subtreePath, relative to
 * the log's URL). */
export async function parse(text) {
  const r = await call("parse", String(text));
  return { origin: r.origin, index: r.index, start: r.start, end: r.end, subtreePath: r.path };
}

/** The name in a verifier key (the log's origin, or a witness's name). */
export async function keyName(vkey) {
  return (await call("parseKey", String(vkey))).name;
}

function result(r) {
  return { payload: r.payloadBytes, text: r.text ? r.payload : null, origin: r.origin, index: r.index };
}

/** Verifies a code against its signed subtree note, which you fetched
 * yourself from the issuer's log at parse(text).subtreePath. Throws a
 * PqqrError unless the code is genuine. */
export async function verify(text, { issuer, witnesses = [], quorum = 0, subtree }) {
  if (subtree == null) throw new PqqrError("verify needs the code's signed subtree note");
  return result(await call("verify", String(text), issuer, witnesses, quorum, subtree));
}

/** Verifies a code, fetching its subtree note from its issuer's log.
 *
 * issuers: the issuers you trust, [{vkey, url?, witnesses?, quorum?}]; url
 * defaults to https:// and the key's name.
 * cache: optional, a Map or anything with get(key) and set(key, value)
 * (sync or async), to keep subtree notes; a cached note that does not check
 * out is fetched again.
 * fetch: optional, a fetch function. */
export async function verifyOnline(text, { issuers, cache, fetch: fetchFn = globalThis.fetch }) {
  const info = await parse(text);
  let issuer;
  for (const i of issuers) {
    if ((await keyName(i.vkey)) === info.origin) issuer = i;
  }
  if (!issuer) throw new PqqrError(`issued by ${info.origin}, which is not a trusted issuer`, true);
  const policy = [String(text), issuer.vkey, issuer.witnesses ?? [], issuer.quorum ?? 0];
  const key = `${info.origin} ${info.subtreePath}`;
  const cached = cache ? await cache.get(key) : undefined;
  if (cached != null) {
    const r = (await init()).verify(...policy, cached);
    if (!r.error) return result(r);
  }
  const base = (issuer.url || "https://" + info.origin).replace(/\/+$/, "");
  const res = await fetchFn(base + "/" + info.subtreePath, { redirect: "error", credentials: "omit", cache: "no-cache" });
  if (res.status === 404) {
    throw new PqqrError(`${info.origin}'s log has no subtree ${info.subtreePath.slice(8)}: it did not issue this code`, true);
  }
  if (!res.ok) throw new PqqrError(`fetching ${base}/${info.subtreePath}: ${res.status}`);
  const note = await res.text();
  const r = result(await call("verify", ...policy, note));
  if (cache) await cache.set(key, note);
  return r;
}

/** Makes a new ML-DSA-44 key named name, the log's origin: where the log
 * will be served, without the scheme. Returns {privateKey, vkey}: keep
 * privateKey (PEM) secret; give vkey to verifiers. */
export async function generateKey(name) {
  return call("generateKey", String(name));
}

/** The name and verifier key of a private key. */
export async function publicKey(privateKey) {
  return call("publicKey", privateKey);
}

/** Starts an empty log: returns its files, {path: Uint8Array}. */
export async function createLog(privateKey) {
  return (await call("createLog", privateKey)).files;
}

/** Issues one code per payload (a string or Uint8Array), as one batch with
 * one or two ML-DSA-44 signatures. files is the log, as createLog or the last
 * issue returned it; it is not changed. Returns {codes: [{text, link?,
 * index}], files, changes}: files is the new log; changes holds only the
 * files written (removed ones are null), to save incrementally. With link,
 * a verifier page's URL, each code also comes as a link to that page. Every
 * payload is checked to fit in a QR code before anything is signed. */
export async function issue(privateKey, files, payloads, { link } = {}) {
  const r = await call("issue", privateKey, files, Array.from(payloads), link ?? null);
  const next = { ...files };
  for (const [k, v] of Object.entries(r.changes)) {
    if (v === null) delete next[k];
    else next[k] = v;
  }
  return { codes: r.codes, files: next, changes: r.changes };
}

/** Draws text as a QR code, at error correction level M: {size, version,
 * modules (Uint8Array, size×size, row by row, 1 for dark), svg}. The SVG
 * includes the four-module quiet zone. */
export async function qr(text) {
  return call("qr", String(text));
}

/** Packs a log's files into a zip archive, to unpack on any static web
 * server at the log's URL. */
export async function zip(files) {
  return unwrap((await init()).zip(files));
}
