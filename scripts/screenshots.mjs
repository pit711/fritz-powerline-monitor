// Captures the README screenshots from a running dashboard via headless
// Chrome/Edge (DevTools protocol, no npm dependencies; Node ≥ 22).
//
// Usage: node scripts/screenshots.mjs <dashboard-url> <browser-exe> [week-date YYYY-MM-DD]
// Writes docs/screenshot-*.png. MAC addresses in the page are masked so the
// images can be published; private IPv4 addresses become 192.0.2.10
// (RFC 5737 documentation range).
import { spawn } from "node:child_process";
import { mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

const [url, exe, weekDate = ""] = process.argv.slice(2);
if (!url || !exe) {
  console.error("usage: node scripts/screenshots.mjs <dashboard-url> <browser-exe> [YYYY-MM-DD]");
  process.exit(2);
}
const port = 9333;
const profile = mkdtempSync(join(tmpdir(), "plc-shot-"));
const browser = spawn(exe, [
  "--headless=new", `--remote-debugging-port=${port}`, `--user-data-dir=${profile}`,
  "--hide-scrollbars", "--window-size=1440,1000", "about:blank",
], { stdio: "ignore" });

const sleep = ms => new Promise(r => setTimeout(r, ms));
async function target() {
  for (let i = 0; i < 50; i++) {
    try {
      const list = await (await fetch(`http://127.0.0.1:${port}/json`)).json();
      const page = list.find(t => t.type === "page");
      if (page) return page.webSocketDebuggerUrl;
    } catch { /* browser still starting */ }
    await sleep(200);
  }
  throw new Error("browser did not expose a DevTools page — is the path correct?");
}

const ws = new WebSocket(await target());
await new Promise(r => ws.addEventListener("open", r, { once: true }));
let seq = 0;
const pending = new Map();
ws.addEventListener("message", ev => {
  const m = JSON.parse(ev.data);
  if (m.id && pending.has(m.id)) { pending.get(m.id)(m); pending.delete(m.id); }
});
const send = (method, params = {}) => new Promise((resolve, reject) => {
  const id = ++seq;
  pending.set(id, m => (m.error ? reject(new Error(`${method}: ${m.error.message}`)) : resolve(m.result)));
  ws.send(JSON.stringify({ id, method, params }));
});
const run = async expr => {
  const r = await send("Runtime.evaluate", { expression: expr, awaitPromise: true, returnByValue: true });
  if (r.exceptionDetails) throw new Error(r.exceptionDetails.text + " " + (r.exceptionDetails.exception?.description || ""));
  return r.result.value;
};
const MASK = String.raw`document.querySelectorAll("body *").forEach(el => {
  for (const n of el.childNodes) if (n.nodeType === 3)
    n.textContent = n.textContent
      .replace(/([0-9A-F]{2}:){5}[0-9A-F]{2}/gi, "xx:xx:xx:xx:xx:xx")
      .replace(/\b(10|192\.168|172\.(1[6-9]|2\d|3[01]))(\.\d{1,3}){1,3}\b/g, "192.0.2.10");
});`;
async function shot(name, selector) {
  await run(MASK);
  const clip = await run(`(() => { const r = document.querySelector(${JSON.stringify(selector)}).getBoundingClientRect();
    return { x: r.left + scrollX, y: r.top + scrollY, width: r.width, height: r.height, scale: 1 }; })()`);
  const { data } = await send("Page.captureScreenshot", { format: "png", clip, captureBeyondViewport: true });
  writeFileSync(join("docs", `screenshot-${name}.png`), Buffer.from(data, "base64"));
  console.log(`docs/screenshot-${name}.png  ${Math.round(clip.width)}×${Math.round(clip.height)}`);
}

try {
  await send("Page.enable");
  await send("Emulation.setDeviceMetricsOverride", { width: 1440, height: 1000, deviceScaleFactor: 1, mobile: false });
  await send("Page.navigate", { url });
  await sleep(15000);  // 24 h prefill + a few SSE samples
  await shot("live", "main");

  await run(`(async () => {
    document.querySelector('button[data-tab="week"]').click();
    await new Promise(r => setTimeout(r, 1500));
    ${weekDate ? `archSelectedDate = new Date(${JSON.stringify(weekDate + "T12:00:00")}); $("archDate").value = _isoDate(archSelectedDate);` : ""}
    await loadArchive("week");
    document.querySelector('#devDetectToggle button[data-on="1"]').click();
    await new Promise(r => setTimeout(r, 2500));
  })()`);
  await shot("week-v3", "#archHeat");
  await shot("device-cards", "#devResults");
} finally {
  ws.close();
  browser.kill();
}
