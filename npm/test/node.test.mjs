import test from "node:test";
import assert from "node:assert/strict";
import * as pqqr from "../index.js";

const dec = new TextDecoder();

async function setup(n = 5) {
  const { privateKey, vkey } = await pqqr.generateKey("tickets.example.com/2026");
  let files = await pqqr.createLog(privateKey);
  const payloads = Array.from({ length: n }, (_, i) => `Admit one. Seat ${i}`);
  const r = await pqqr.issue(privateKey, files, payloads);
  return { privateKey, vkey, files: r.files, codes: r.codes, payloads };
}

// Serves a log's files like a static web server.
function server(files) {
  return async (url) => {
    const path = new URL(url).pathname.replace(/^\//, "");
    const b = files[path];
    return b ? new Response(b) : new Response("not found", { status: 404 });
  };
}

test("issue and verify", async () => {
  const { vkey, files, codes, payloads } = await setup();
  assert.equal(codes.length, 5);
  for (const [i, c] of codes.entries()) {
    assert.match(c.text, /^PQ1:[0-9A-Z $%*+\-./:]+$/);
    const info = await pqqr.parse(c.text);
    assert.equal(info.origin, "tickets.example.com/2026");
    const v = await pqqr.verify(c.text, { issuer: vkey, subtree: files[info.subtreePath] });
    assert.equal(v.text, payloads[i]);
    assert.equal(dec.decode(v.payload), payloads[i]);
  }
});

test("a second batch extends the log", async () => {
  const s = await setup(3);
  const r = await pqqr.issue(s.privateKey, s.files, ["late"]);
  assert.equal(r.codes[0].index, 3);
  assert.ok(Object.keys(r.changes).includes("checkpoint"));
  const v = await pqqr.verifyOnline(r.codes[0].text, { issuers: [{ vkey: s.vkey, url: "https://log.test" }], fetch: server(r.files) });
  assert.equal(v.text, "late");
});

test("forged, altered and untrusted codes fail", async () => {
  const { vkey, files, codes } = await setup();
  const other = await pqqr.generateKey("tickets.example.com/2026");
  const forged = await pqqr.issue(other.privateKey, await pqqr.createLog(other.privateKey), ["Admit one. Seat 0"]);
  const info = await pqqr.parse(forged.codes[0].text);
  // signed by another key under the same name
  await assert.rejects(pqqr.verify(forged.codes[0].text, { issuer: vkey, subtree: forged.files[info.subtreePath] }), { notVerified: true });
  await assert.rejects(pqqr.verifyOnline(forged.codes[0].text, { issuers: [{ vkey, url: "https://l" }], fetch: server(files) }), { notVerified: true });

  const text = codes[1].text;
  const altered = text.slice(0, 60) + (text[60] === "A" ? "B" : "A") + text.slice(61);
  await assert.rejects(pqqr.verifyOnline(altered, { issuers: [{ vkey, url: "https://l" }], fetch: server(files) }), pqqr.PqqrError);

  await assert.rejects(pqqr.verifyOnline(text, { issuers: [{ vkey: other.vkey.replace("tickets", "other"), url: "https://l" }] }).catch((e) => { throw e; }), pqqr.PqqrError);
  await assert.rejects(pqqr.parse("PQ1:NOTACODE"), pqqr.PqqrError);
});

test("the cache is used, and a bad cached note is refetched", async () => {
  const { vkey, files, codes } = await setup();
  const cache = new Map();
  let fetches = 0;
  const fetchFn = (u) => { fetches++; return server(files)(u); };
  const opts = { issuers: [{ vkey, url: "https://l/" }], cache, fetch: fetchFn };
  await pqqr.verifyOnline(codes[0].text, opts);
  await pqqr.verifyOnline(codes[1].text, opts);
  assert.equal(fetches, 1);
  for (const k of cache.keys()) cache.set(k, "garbage");
  await pqqr.verifyOnline(codes[2].text, opts);
  assert.equal(fetches, 2);
});

test("links, QR codes and zips", async () => {
  const { privateKey, vkey } = await pqqr.generateKey("t.example");
  const files = await pqqr.createLog(privateKey);
  const r = await pqqr.issue(privateKey, files, [new Uint8Array([0, 1, 2, 255])], { link: "https://verify.example/" });
  assert.match(r.codes[0].link, /^https:\/\/verify\.example\/#pq1\.[A-Za-z0-9_-]+$/);
  const info = await pqqr.parse(r.codes[0].link);
  const v = await pqqr.verify(r.codes[0].link, { issuer: vkey, subtree: r.files[info.subtreePath] });
  assert.deepEqual([...v.payload], [0, 1, 2, 255]);
  assert.equal(v.text, null);

  const q = await pqqr.qr(r.codes[0].text);
  assert.equal(q.modules.length, q.size * q.size);
  assert.equal(q.size, 17 + 4 * q.version);
  assert.match(q.svg, /^<svg /);

  const z = await pqqr.zip(r.files);
  assert.deepEqual([...z.slice(0, 4)], [0x50, 0x4b, 0x03, 0x04]);
  assert.equal((await pqqr.publicKey(privateKey)).vkey, vkey);
});

test("a payload too long for a QR code is refused before signing", async () => {
  const { privateKey } = await pqqr.generateKey("t.example");
  const files = await pqqr.createLog(privateKey);
  await assert.rejects(pqqr.issue(privateKey, files, ["ok", "x".repeat(2048)], { link: "https://v.example/" }), /payload 2/);
  await assert.rejects(pqqr.generateKey(".."), pqqr.PqqrError);
});

// With PQQR_EXPORT=DIR, writes a log and its codes for the pqqr command to
// check (see the CI workflow): the package and the command must agree.
test("export for the command line", { skip: !process.env.PQQR_EXPORT }, async () => {
  const { mkdir, writeFile } = await import("node:fs/promises");
  const { dirname, join } = await import("node:path");
  const dir = process.env.PQQR_EXPORT;
  const { vkey, files, codes } = await setup(300);
  for (const [p, b] of Object.entries(files)) {
    await mkdir(dirname(join(dir, "log", p)), { recursive: true });
    await writeFile(join(dir, "log", p), b);
  }
  await writeFile(join(dir, "vkey"), vkey);
  await writeFile(join(dir, "codes"), codes.map((c) => c.text).join("\n") + "\n");
});
