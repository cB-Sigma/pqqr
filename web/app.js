// pqqr verifier page. The checking is pqqr's own Go code, compiled to
// WebAssembly (pqqr.wasm); this script scans, fetches and keeps subtrees,
// and shows results. Text from codes and logs is only ever set with
// textContent.
"use strict";

const $ = (id) => document.getElementById(id);
const store = window.localStorage;
const USER_ISSUERS = "pqqr:issuers";
let siteIssuers = []; // from issuers.json beside this page, if the site has one
let P; // pqqr's functions, from pqqr.wasm

// --- issuers -------------------------------------------------------------

function userIssuers() {
  try { return JSON.parse(store.getItem(USER_ISSUERS) || "[]"); } catch { return []; }
}

function allIssuers() {
  const own = issuing();
  const mine = own ? [{ vkey: own.vkey, witnesses: [], quorum: 0, local: true }] : [];
  return mine.concat(siteIssuers.map((i) => ({ ...i, site: true })), userIssuers());
}

function issuerFor(origin) {
  return allIssuers().find((i) => pqqrParseKey(i.vkey).name === origin);
}

function logURL(issuer) {
  const name = pqqrParseKey(issuer.vkey).name;
  return (issuer.url || "https://" + name).replace(/\/+$/, "");
}

function renderIssuers() {
  const list = $("issuerList");
  list.replaceChildren();
  const all = allIssuers();
  if (all.length === 0) {
    const li = document.createElement("li");
    li.textContent = "None yet. Add an issuer's key below.";
    list.append(li);
  }
  for (const i of all) {
    const li = document.createElement("li");
    const div = document.createElement("div");
    const name = document.createElement("strong");
    name.textContent = pqqrParseKey(i.vkey).name;
    const small = document.createElement("small");
    small.textContent = (i.local ? "issued in this browser" : logURL(i)) + (i.quorum ? ` · ${i.quorum} of ${i.witnesses.length} witnesses` : "") + (i.site ? " · trusted by this site" : "");
    div.append(name, small);
    li.append(div);
    const sync = document.createElement("button");
    sync.className = "small";
    sync.textContent = "Sync";
    sync.title = "Fetch every batch now, to verify offline later";
    sync.onclick = () => syncIssuer(i, sync);
    if (!i.local) li.append(sync);
    if (!i.site && !i.local) {
      const rm = document.createElement("button");
      rm.className = "small";
      rm.textContent = "Remove";
      rm.onclick = () => {
        store.setItem(USER_ISSUERS, JSON.stringify(userIssuers().filter((u) => u.vkey !== i.vkey)));
        renderIssuers();
      };
      li.append(rm);
    }
    list.append(li);
  }
}

function addIssuer() {
  const err = $("addError");
  err.hidden = true;
  const vkey = $("newKey").value.trim();
  const witnesses = $("newWitnesses").value.split("\n").map((s) => s.trim()).filter(Boolean);
  const quorum = parseInt($("newQuorum").value || "0", 10);
  const url = $("newURL").value.trim();
  for (const k of [vkey, ...witnesses]) {
    const r = pqqrParseKey(k);
    if (r.error) { err.textContent = r.error; err.hidden = false; return; }
  }
  if (!(quorum >= 0 && quorum <= witnesses.length)) {
    err.textContent = "Witnesses required must be between 0 and the number of witness keys.";
    err.hidden = false;
    return;
  }
  if (url && !/^https:\/\//.test(url)) {
    err.textContent = "The log URL must start with https://";
    err.hidden = false;
    return;
  }
  const users = userIssuers().filter((u) => pqqrParseKey(u.vkey).name !== pqqrParseKey(vkey).name);
  users.push({ vkey, url, witnesses, quorum });
  store.setItem(USER_ISSUERS, JSON.stringify(users));
  for (const id of ["newKey", "newURL", "newWitnesses"]) $(id).value = "";
  $("newQuorum").value = "0";
  renderIssuers();
}

// --- subtrees --------------------------------------------------------------

const noteKey = (origin, path) => `pqqr:note:${origin}:${path}`;

async function fetchText(url) {
  const r = await fetch(url, { redirect: "error", credentials: "omit", cache: "no-cache" });
  if (!r.ok) throw Object.assign(new Error(`${url}: ${r.status}`), { status: r.status });
  return r.text();
}

async function syncIssuer(issuer, button) {
  const origin = pqqrParseKey(issuer.vkey).name;
  button.disabled = true;
  try {
    const list = await fetchText(logURL(issuer) + "/subtrees");
    let added = 0;
    for (const line of list.split("\n")) {
      const m = /^(\d+) (\d+)$/.exec(line);
      if (!m) continue;
      const path = `subtree/${m[1]}-${m[2]}`;
      if (store.getItem(noteKey(origin, path))) continue;
      store.setItem(noteKey(origin, path), await fetchText(logURL(issuer) + "/" + path));
      added++;
    }
    button.textContent = `Synced (${added} new)`;
  } catch (e) {
    button.textContent = "Sync failed";
    button.title = String(e.message || e);
  } finally {
    button.disabled = false;
  }
}

// --- verifying ---------------------------------------------------------------

function show(kind, badge, detail, payload) {
  const r = $("result");
  r.className = "result " + kind;
  $("badge").textContent = badge;
  $("detail").textContent = (detail || "").replace(/^pqqr: /, "");
  const p = $("payload");
  p.hidden = payload === undefined;
  p.textContent = payload || "";
}

async function verify(text) {
  const info = pqqrParse(text);
  if (info.error) return show("bad", "Not a pqqr code", info.error);
  const issuer = issuerFor(info.origin);
  if (!issuer) {
    return show("warn", "Unknown issuer", `This code says it is from ${info.origin}, which is not among your trusted issuers. Add its key, from a source you trust, to check it.`);
  }
  show("idle", "Checking…", `${info.origin}, record ${info.index}`);
  const key = noteKey(info.origin, info.path);
  let note = store.getItem(key);
  if (issuer.local) {
    const f = issuing().files[info.path];
    if (!f) return show("bad", "NOT VERIFIED", `The log in this browser has no batch ${info.path.slice(8)}: it did not issue this code.`);
    note = new TextDecoder().decode(b64dec(f));
  }
  let fetched = false;
  const check = (n) => pqqrVerify(text, issuer.vkey, issuer.witnesses || [], issuer.quorum || 0, n);
  let res = note ? check(note) : null;
  if ((!res || res.error) && !issuer.local) {
    try {
      note = await fetchText(logURL(issuer) + "/" + info.path);
      fetched = true;
    } catch (e) {
      if (e.status === 404) {
        return show("bad", "NOT VERIFIED", `${info.origin}'s log has no batch ${info.path.slice(8)}: it did not issue this code.`);
      }
      if (!res) {
        return show("warn", "Cannot check yet", `This batch of ${info.origin} has not been fetched, and fetching it failed (${e.message || e}). Go online once, or Sync the issuer.`);
      }
    }
    if (fetched) res = check(note);
  }
  if (!res) return show("bad", "NOT VERIFIED", "No signed batch for this code.");
  if (res.error) return show("bad", "NOT VERIFIED", res.error);
  if (fetched && !issuer.local) store.setItem(key, note);
  const payload = res.text ? res.payload : "(binary payload, base64) " + res.payloadBase64;
  show("ok", "VERIFIED", `Issued by ${res.origin}, record ${res.index}. Signed with ML-DSA-44.`, payload);
}

// --- scanning --------------------------------------------------------------

let stream = null;

function stopCamera() {
  if (stream) stream.getTracks().forEach((t) => t.stop());
  stream = null;
  $("video").hidden = true;
  $("scan").textContent = "Scan with camera";
}

async function detector() {
  if ("BarcodeDetector" in window) {
    try {
      const formats = await BarcodeDetector.getSupportedFormats();
      if (formats.includes("qr_code")) {
        const d = new BarcodeDetector({ formats: ["qr_code"] });
        return async (source) => (await d.detect(source))[0]?.rawValue;
      }
    } catch {}
  }
  const canvas = $("canvas");
  const ctx = canvas.getContext("2d", { willReadFrequently: true });
  return async (source) => {
    const w = source.videoWidth || source.naturalWidth || source.width;
    const h = source.videoHeight || source.naturalHeight || source.height;
    if (!w || !h) return undefined;
    const scale = Math.min(1, 1280 / Math.max(w, h));
    canvas.width = Math.round(w * scale);
    canvas.height = Math.round(h * scale);
    ctx.drawImage(source, 0, 0, canvas.width, canvas.height);
    const img = ctx.getImageData(0, 0, canvas.width, canvas.height);
    return jsQR(img.data, img.width, img.height, { inversionAttempts: "attemptBoth" })?.data;
  };
}

async function scan() {
  if (stream) return stopCamera();
  try {
    stream = await navigator.mediaDevices.getUserMedia({ video: { facingMode: "environment" } });
  } catch (e) {
    return show("warn", "No camera", "The camera is not available here: " + (e.message || e) + ". Read a photo, or paste the code.");
  }
  const video = $("video");
  video.srcObject = stream;
  video.hidden = false;
  await video.play();
  $("scan").textContent = "Stop";
  const detect = await detector();
  const tick = async () => {
    if (!stream) return;
    let text;
    try { text = await detect(video); } catch {}
    if (text) {
      stopCamera();
      return verify(text);
    }
    requestAnimationFrame(tick);
  };
  tick();
}

async function readPhoto(file) {
  const img = new Image();
  img.src = URL.createObjectURL(file);
  await img.decode();
  const text = await (await detector())(img);
  URL.revokeObjectURL(img.src);
  if (!text) return show("bad", "No QR code found", "Try a sharper photo, closer to the code.");
  verify(text);
}


// --- issuing -----------------------------------------------------------------

const ISSUING = "pqqr:issuing"; // {privateKey, vkey, files: {path: base64}}

function b64enc(u8) {
  let s = "";
  for (let i = 0; i < u8.length; i += 0x8000) s += String.fromCharCode.apply(null, u8.subarray(i, i + 0x8000));
  return btoa(s);
}

function b64dec(s) {
  return Uint8Array.from(atob(s), (c) => c.charCodeAt(0));
}

function issuing() {
  try { return JSON.parse(store.getItem(ISSUING) || "null"); } catch { return null; }
}

function logFiles(own) {
  const out = {};
  for (const [k, v] of Object.entries(own.files)) out[k] = b64dec(v);
  return out;
}

function download(name, bytes, type) {
  const a = document.createElement("a");
  a.href = URL.createObjectURL(new Blob([bytes], { type }));
  a.download = name;
  a.click();
  setTimeout(() => URL.revokeObjectURL(a.href), 1000);
}

function issueError(msg) {
  $("issueError").textContent = (msg || "").replace(/^pqqr: /, "");
  $("issueError").hidden = !msg;
}

function renderIssuing() {
  const own = issuing();
  $("issueSetup").hidden = !!own;
  $("issueReady").hidden = !own;
  if (own) {
    $("issueOrigin").textContent = P.parseKey(own.vkey).name;
    $("issueVkey").textContent = own.vkey;
    const cp = new TextDecoder().decode(b64dec(own.files.checkpoint)).split("\n");
    $("issueCount").textContent = `${cp[1]} codes so far`;
  }
  renderIssuers();
}

function createIssuer() {
  issueError("");
  let name = $("issueName").value.trim().replace(/^https?:\/\//, "").replace(/\/+$/, "");
  if (!name) {
    const r = crypto.getRandomValues(new Uint8Array(4));
    name = "pqqr.local/" + Array.from(r, (b) => b.toString(16).padStart(2, "0")).join("");
  }
  const k = P.generateKey(name);
  if (k.error) { issueError(k.error); return false; }
  const log = P.createLog(k.privateKey);
  if (log.error) { issueError(log.error); return false; }
  const files = {};
  for (const [p, b] of Object.entries(log.files)) files[p] = b64enc(b);
  store.setItem(ISSUING, JSON.stringify({ privateKey: k.privateKey, vkey: k.vkey, files }));
  renderIssuing();
  return true;
}

function issueCodes() {
  issueError("");
  if (!issuing() && !createIssuer()) return;
  const own = issuing();
  const payloads = $("payloads").value.split("\n").map((s) => s.trim()).filter(Boolean);
  if (payloads.length === 0) return issueError("Write what the code should say.");
  if (payloads.length > 1000) return issueError("At most 1,000 codes at a time here.");
  const link = $("asLink").checked ? location.origin + location.pathname : null;
  const r = P.issue(own.privateKey, logFiles(own), payloads, link);
  if (r.error) return issueError(r.error);
  for (const [p, b] of Object.entries(r.changes)) {
    if (b === null) delete own.files[p];
    else own.files[p] = b64enc(b);
  }
  try {
    store.setItem(ISSUING, JSON.stringify(own));
  } catch (e) {
    return issueError("This browser's storage is full; these codes were not kept. Download the log and use the pqqr command.");
  }
  const out = $("issued");
  out.replaceChildren();
  r.codes.forEach((c, i) => {
    const text = c.link || c.text;
    const q = P.qr(text);
    const fig = document.createElement("figure");
    if (!q.error) {
      const img = document.createElement("img");
      img.src = URL.createObjectURL(new Blob([q.svg], { type: "image/svg+xml" }));
      img.alt = "QR code for: " + payloads[i];
      fig.append(img);
    }
    const cap = document.createElement("figcaption");
    cap.textContent = payloads[i];
    const code = document.createElement("code");
    code.textContent = text;
    const dl = document.createElement("button");
    dl.className = "small";
    dl.textContent = "SVG";
    dl.onclick = () => download(`pqqr-${c.index}.svg`, q.svg, "image/svg+xml");
    fig.append(cap, code, dl);
    out.append(fig);
  });
  $("payloads").value = "";
  renderIssuing();
}

function forgetIssuer() {
  if (!confirm("Forget this key and its log? Download them first if you want to keep issuing as this name.")) return;
  store.removeItem(ISSUING);
  $("issued").replaceChildren();
  renderIssuing();
}

// --- start -----------------------------------------------------------------

async function start() {
  const go = new Go();
  const wasm = await WebAssembly.instantiateStreaming(fetch("pqqr.wasm"), go.importObject);
  go.run(wasm.instance);
  P = globalThis.__pqqr;
  window.pqqrParse = P.parse;
  window.pqqrVerify = P.verify;
  window.pqqrParseKey = P.parseKey;
  try {
    const r = await fetch("issuers.json", { cache: "no-cache" });
    if (r.ok) {
      const list = await r.json();
      siteIssuers = list.filter((i) => typeof i.vkey === "string" && !pqqrParseKey(i.vkey).error)
        .map((i) => ({ vkey: i.vkey, url: i.url || "", witnesses: i.witnesses || [], quorum: i.quorum || 0 }));
    }
  } catch {}
  renderIssuing();
  $("createIssuer").onclick = createIssuer;
  $("issueBtn").onclick = issueCodes;
  $("forgetIssuer").onclick = forgetIssuer;
  $("copyVkey").onclick = async (e) => {
    try { await navigator.clipboard.writeText(issuing().vkey); e.target.textContent = "Copied"; } catch { e.target.textContent = "Select the key to copy it"; }
  };
  $("downloadLog").onclick = () => {
    const own = issuing();
    download(P.parseKey(own.vkey).name.replace(/[^A-Za-z0-9.-]+/g, "_") + "-log.zip", P.zip(logFiles(own)), "application/zip");
  };
  $("downloadKey").onclick = () => download("issuer.key", issuing().privateKey, "application/x-pem-file");
  $("status").textContent = "ready";
  $("scan").onclick = scan;
  $("check").onclick = () => verify($("text").value);
  $("add").onclick = addIssuer;
  $("photo").onchange = (e) => e.target.files[0] && readPhoto(e.target.files[0]);
  const fromLink = () => {
    if (location.hash.startsWith("#pq1.")) verify(location.href);
  };
  window.addEventListener("hashchange", fromLink);
  fromLink();
  if ("serviceWorker" in navigator) navigator.serviceWorker.register("sw.js").catch(() => {});
}

start().catch((e) => {
  $("status").textContent = "failed to load: " + (e.message || e);
});
