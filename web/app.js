// pqqr verifier page. The checking is pqqr's own Go code, compiled to
// WebAssembly (pqqr.wasm); this script scans, fetches and keeps subtrees,
// and shows results. Text from codes and logs is only ever set with
// textContent.
"use strict";

const $ = (id) => document.getElementById(id);
const store = window.localStorage;
const USER_ISSUERS = "pqqr:issuers";
let siteIssuers = []; // from issuers.json beside this page, if the site has one

// --- issuers -------------------------------------------------------------

function userIssuers() {
  try { return JSON.parse(store.getItem(USER_ISSUERS) || "[]"); } catch { return []; }
}

function allIssuers() {
  return siteIssuers.map((i) => ({ ...i, site: true })).concat(userIssuers());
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
    small.textContent = logURL(i) + (i.quorum ? ` · ${i.quorum} of ${i.witnesses.length} witnesses` : "") + (i.site ? " · trusted by this site" : "");
    div.append(name, small);
    li.append(div);
    const sync = document.createElement("button");
    sync.className = "small";
    sync.textContent = "Sync";
    sync.title = "Fetch every batch now, to verify offline later";
    sync.onclick = () => syncIssuer(i, sync);
    li.append(sync);
    if (!i.site) {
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
  let fetched = false;
  const check = (n) => pqqrVerify(text, issuer.vkey, issuer.witnesses || [], issuer.quorum || 0, n);
  let res = note ? check(note) : null;
  if (!res || res.error) {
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
  if (res.error) return show("bad", "NOT VERIFIED", res.error);
  if (fetched) store.setItem(key, note);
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

// --- start -----------------------------------------------------------------

async function start() {
  const go = new Go();
  const wasm = await WebAssembly.instantiateStreaming(fetch("pqqr.wasm"), go.importObject);
  go.run(wasm.instance);
  try {
    const r = await fetch("issuers.json", { cache: "no-cache" });
    if (r.ok) {
      const list = await r.json();
      siteIssuers = list.filter((i) => typeof i.vkey === "string" && !pqqrParseKey(i.vkey).error)
        .map((i) => ({ vkey: i.vkey, url: i.url || "", witnesses: i.witnesses || [], quorum: i.quorum || 0 }));
    }
  } catch {}
  renderIssuers();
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
