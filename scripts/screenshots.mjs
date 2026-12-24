// Takes the README screenshots from a local copy of the site. Needs Node 22+ and Google Chrome.
// Usage: node scripts/screenshots.mjs   (serves docs/ itself on a free port, writes docs/assets/screenshots/*.jpg)
import { spawn } from "node:child_process";
import { mkdirSync, writeFileSync, mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, dirname } from "node:path";
import { fileURLToPath } from "node:url";
import { createServer } from "node:net";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const OUT = join(ROOT, "docs", "assets", "screenshots");
const CHROME = process.env.CHROME || "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome";
const free = () => new Promise((res) => { const s = createServer(); s.listen(0, "127.0.0.1", () => { const p = s.address().port; s.close(() => res(p)); }); });
const PORT = await free(), SITE = await free();
mkdirSync(OUT, { recursive: true });
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

const server = spawn("python3", ["-m", "http.server", String(SITE), "--directory", join(ROOT, "docs")], { stdio: "ignore" });
const chrome = spawn(CHROME, ["--headless=new", `--remote-debugging-port=${PORT}`, `--user-data-dir=${mkdtempSync(join(tmpdir(), "kshots-"))}`, "--hide-scrollbars", "--no-first-run", "--disable-gpu", "about:blank"], { stdio: "ignore" });
const done = () => { try { chrome.kill(); } catch {} try { server.kill(); } catch {} };
process.on("exit", done);

let target;
for (let i = 0; i < 50 && !target; i++) { try { target = await (await fetch(`http://127.0.0.1:${PORT}/json/new?about:blank`, { method: "PUT" })).json(); } catch { await sleep(300); } }
if (!target) { done(); throw new Error("Chrome did not start"); }
const ws = new WebSocket(target.webSocketDebuggerUrl); await new Promise((r) => (ws.onopen = r));
let id = 0; const pend = new Map();
ws.onmessage = (m) => { const d = JSON.parse(m.data); if (d.id && pend.has(d.id)) { pend.get(d.id)(d); pend.delete(d.id); } };
const cdp = (method, params = {}) => new Promise((res) => { const i = ++id; pend.set(i, res); ws.send(JSON.stringify({ id: i, method, params })); });
const js = async (expression) => (await cdp("Runtime.evaluate", { expression, awaitPromise: true, returnByValue: true })).result?.result?.value;

await cdp("Page.enable");
await cdp("Page.addScriptToEvaluateOnNewDocument", { source: `localStorage.setItem("kryptik_user", JSON.stringify({name:"Guest",provider:"guest"})); localStorage.setItem("kryptik_welcomed","1");` });
const view = (w, h, mobile = false) => cdp("Emulation.setDeviceMetricsOverride", { width: w, height: h, deviceScaleFactor: 1, mobile });
const shot = async (name, full = false) => {
  const r = await cdp("Page.captureScreenshot", { format: "jpeg", quality: 82, captureBeyondViewport: full });
  writeFileSync(join(OUT, name + ".jpg"), Buffer.from(r.result.data, "base64")); console.log("wrote", name);
};
const go = async (hash, wait = 2500, run = "") => { await js(`location.hash=${JSON.stringify(hash)}`); await sleep(wait); if (run) { await js(run); await sleep(900); } };

await view(1440, 900);
await cdp("Page.navigate", { url: `http://127.0.0.1:${SITE}/index.html` }); await sleep(6000);
if (!/KRYPTIK/.test(await js("document.title"))) { done(); throw new Error("The page that loaded is not KRYPTIK"); }
await js(`document.querySelector('.collapse') && document.body.classList.contains('mini') && document.querySelector('.collapse').click()`);

const open1 = `(()=>{var b=document.querySelector('.rl-tl'); b&&b.click();})()`;
const plan = [
  ["overview", "#/overview", 3500], ["threat-feed", "#/feed", 2500], ["threat-actors", "#/actors", 2500], ["actor-profile", "#/actors/G1057", 3000],
  ["breaches", "#/breaches", 3000, `document.querySelectorAll('.rl-tl')[1].click()`], ["vulnerabilities", "#/vulns", 2500], ["indicators", "#/iocs", 3000],
  ["attack-matrix", "#/matrix", 3000], ["forecast-risk", "#/risk", 3500], ["hunt-library", "#/hunts", 2500], ["detection-rules", "#/rules", 4000, open1],
  ["my-coverage", "#/coverage", 2500], ["integrations", "#/integrate", 2500], ["my-feed", "#/myfeed", 3000],
];
for (const [name, hash, wait, run] of plan) { await go(hash, wait, run || ""); await shot(name); }

// Go dark: the OSINT toolkit
await js(`document.querySelector('#godark').click()`); await sleep(4500);
await go("#/osint/netcheck", 1500, `(()=>{var t=document.querySelector('#view textarea'); t.value='185.220.101.1\\n52.95.110.1\\n1.1.1.1'; document.querySelector('#view [data-go]').click();})()`); await sleep(1800); await shot("osint-toolkit");
await go("#/osint/payload", 1500, `(()=>{var b=[...document.querySelectorAll('#view .btn')].find(x=>/example/i.test(x.textContent)); b&&b.click(); var c=[...document.querySelectorAll('#view .btn')].find(x=>/Check payload/i.test(x.textContent)); c&&c.click();})()`); await sleep(1500); await shot("payload-checker");
await js(`document.querySelector('#leavedark').click()`); await sleep(1500);

// Phone width
await view(390, 844, true); await go("#/overview", 3000); await shot("mobile-overview");
await go("#/breaches", 3000); await shot("mobile-breaches");
done(); process.exit(0);
