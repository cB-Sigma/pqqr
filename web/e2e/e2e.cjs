// Drives the verifier page; reads the cases from standard input (see
// e2e_test.go). Exits non-zero on the first failure.
const { chromium } = require("playwright");
const { readFileSync } = require("node:fs");

(async () => {

const c = JSON.parse(readFileSync(0, "utf8"));
const browser = await chromium.launch();
const context = await browser.newContext();
const page = await context.newPage();
const errors = [];
page.on("pageerror", (e) => errors.push(String(e)));
page.on("dialog", (d) => { errors.push("dialog: " + d.message()); d.dismiss(); });

async function result() {
  await page.waitForFunction(() => !["Checking…", "Scan a code"].includes(document.getElementById("badge").textContent), null, { timeout: 15000 });
  return {
    badge: await page.textContent("#badge"),
    detail: await page.textContent("#detail"),
    payload: await page.textContent("#payload"),
  };
}

async function check(name, text, badge, payload) {
  await page.evaluate(() => { document.getElementById("badge").textContent = "Scan a code"; });
  await page.evaluate(() => { document.getElementById("text").closest("details").open = true; });
  await page.fill("#text", text);
  await page.click("#check");
  const r = await result();
  if (r.badge !== badge || (payload !== undefined && r.payload !== payload)) {
    throw new Error(`${name}: got ${JSON.stringify(r)}, want ${badge} ${payload ?? ""}`);
  }
  console.log(`ok  ${name}: ${r.badge}${r.payload ? " — " + r.payload : ""}`);
}

await page.goto(c.page);
await page.waitForFunction(() => document.getElementById("status").textContent === "ready");

await check("a code", c.code, "VERIFIED", "Admit one. Hall 2, row C, seat 14");
await check("another issuer's key under the same name", c.forged, "NOT VERIFIED");
await check("an altered payload", c.altered, "NOT VERIFIED");
await check("an issuer not trusted", c.unknown, "Unknown issuer");
await check("garbage", "PQ1:NOTACODE", "Not a pqqr code");

// A code as a link, opened directly: the camera-app path.
await page.goto(c.link);
let r = await result();
if (r.badge !== "VERIFIED" || r.payload !== "<img src=x onerror=alert(1)>") throw new Error("link: " + JSON.stringify(r));
console.log("ok  a link, with HTML in its payload shown as text");
if (process.env.PQQR_SHOT) {
  const phone = await browser.newContext({ viewport: { width: 390, height: 844 }, deviceScaleFactor: 2, colorScheme: process.env.PQQR_SHOT_SCHEME || "light" });
  const p = await phone.newPage();
  await p.goto(c.page);
  await p.waitForFunction(() => document.getElementById("status").textContent === "ready");
  await p.evaluate(() => { document.getElementById("text").closest("details").open = true; });
  await p.fill("#text", c.code);
  await p.click("#check");
  await p.waitForFunction(() => document.getElementById("badge").textContent === "VERIFIED");
  await p.evaluate(() => { document.getElementById("text").closest("details").open = false; });
  await p.screenshot({ path: process.env.PQQR_SHOT + "/verified.png", fullPage: true });
  await p.evaluate(() => { document.getElementById("text").closest("details").open = true; });
  await p.fill("#text", c.altered);
  await p.click("#check");
  await p.waitForFunction(() => document.getElementById("badge").textContent === "NOT VERIFIED");
  await p.evaluate(() => { document.getElementById("text").closest("details").open = false; });
  await p.screenshot({ path: process.env.PQQR_SHOT + "/forged.png" });
  await phone.close();
}

// A photo of a QR code, read with jsQR (headless Chromium has no BarcodeDetector).
await page.goto(c.page);
await page.waitForFunction(() => document.getElementById("status").textContent === "ready");
await page.setInputFiles("#photo", c.photo);
r = await result();
if (r.badge !== "VERIFIED" || !r.payload.includes("seat 15")) throw new Error("photo: " + JSON.stringify(r));
console.log("ok  a photo of the QR code");

// Offline: the log is unreachable, the batch was fetched before.
await context.route(c.logURL + "/**", (route) => route.abort());
await check("offline, batch fetched before", c.offline1, "VERIFIED");

if (errors.length) throw new Error("page errors: " + errors.join("; "));
await browser.close();
console.log("all ok");
})().catch((e) => {
  console.error(String(e.stack || e));
  process.exit(1);
});
