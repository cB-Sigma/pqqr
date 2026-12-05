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


// Issuing in the page: make a key, sign two codes, verify one here at once.
await page.goto(c.page);
await page.waitForFunction(() => document.getElementById("status").textContent === "ready");
// The simple way: data in, QR code out, the key made behind the scenes.
await page.fill("#payloads", "Just data");
await page.click("#issueBtn");
await page.waitForSelector(".issued figure img");
const simple = await page.textContent(".issued code");
await check("a code made with no setup", simple, "VERIFIED", "Just data");
await page.evaluate(() => { localStorage.removeItem("pqqr:issuing"); document.getElementById("advanced").open = true; });
await page.goto(c.page);
await page.waitForFunction(() => document.getElementById("status").textContent === "ready");
await page.evaluate(() => { document.getElementById("advanced").open = true; });
await page.fill("#issueName", "..");
await page.click("#createIssuer");
if (await page.isHidden("#issueError")) throw new Error("issue: an origin of .. was accepted");
await page.fill("#issueName", "https://demo.example/2026/");
await page.click("#createIssuer");
await page.fill("#payloads", "Hello from the page\nSecond code");
await page.click("#issueBtn");
await page.waitForSelector(".issued figure img");
const issued = await page.$$eval(".issued code", (els) => els.map((e) => e.textContent));
if (issued.length !== 2 || !issued[0].startsWith("PQ1:")) throw new Error("issue: " + JSON.stringify(issued));
if ((await page.textContent("#issueCount")) !== "2 codes so far") throw new Error("issue count: " + await page.textContent("#issueCount"));
await check("a code issued in this page", issued[1], "VERIFIED", "Second code");
await page.evaluate(() => { document.getElementById("advanced").open = true; });
await page.check("#asLink");
await page.fill("#payloads", "A link");
await page.click("#issueBtn");
await page.waitForFunction(() => document.querySelector(".issued code")?.textContent.includes("#pq1."));
const link = await page.textContent(".issued code");
await page.goto(link);
r = await result();
if (r.badge !== "VERIFIED" || r.payload !== "A link") throw new Error("issued link: " + JSON.stringify(r));
console.log("ok  a link issued in this page");
await page.evaluate(() => { document.getElementById("advanced").open = true; });
const [dl] = await Promise.all([page.waitForEvent("download"), page.click("#downloadLog")]);
if (!dl.suggestedFilename().endsWith("-log.zip")) throw new Error("download: " + dl.suggestedFilename());
await dl.saveAs(c.zip);
console.log("ok  the log downloads as " + dl.suggestedFilename());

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
