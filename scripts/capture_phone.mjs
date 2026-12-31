// Capture the console's findings panel at phone width, for <picture>.
//
//   node scripts/capture_phone.mjs out.png [width]
//
// The desktop capture in this repository is 1200px wide. Served to a 390px phone
// it renders at 341px, a 0.28 scale, so its 12px terminal text arrives at about
// 3.4px: the reader gets a grey rectangle where the evidence is. This captures
// the same panel at 390 so the text is at its native size on a phone.
import fs from "node:fs";
import net from "node:net";
import path from "node:path";
import { spawn } from "node:child_process";
import { marker, browserProcess, reap } from "./browser_session.mjs";

const OUT = process.argv[2] || "docs/img/om-console-390.png";
const WIDTH = Number(process.argv[3] || 390);
const CHROME = ["/usr/bin/google-chrome", "/usr/bin/google-chrome-stable"].find((p) => fs.existsSync(p));
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const freePort = () => new Promise((res) => {
  const s = net.createServer();
  s.listen(0, "127.0.0.1", () => { const { port } = s.address(); s.close(() => res(port)); });
});

const root = path.dirname(path.dirname(new URL(import.meta.url).pathname));
const dp = await freePort();
const server = spawn("python3", ["-m", "http.server", "0", "--bind", "127.0.0.1"], { cwd: root, stdio: "ignore" });
// python's http.server prints the port on stdout, which is ignored here; pick our own instead
server.kill();
const httpPort = await freePort();
const srv = spawn("python3", ["-m", "http.server", String(httpPort), "--bind", "127.0.0.1"], { cwd: root, stdio: "ignore", detached: true });
await sleep(900);

// The browser carries a marker, and the close below kills whatever still carries it.
const tag = marker();
const chrome = browserProcess(CHROME, ["--headless=new", "--remote-debugging-port=" + dp,
  "--no-sandbox", "--disable-gpu", "--disable-dev-shm-usage", "about:blank"], tag,
  { stdio: "ignore", detached: true });
try {
let wsUrl = null;
for (let i = 0; i < 80; i++) {
  try {
    const t = await (await fetch("http://127.0.0.1:" + dp + "/json/list")).json();
    const p = t.find((x) => x.type === "page");
    if (p) { wsUrl = p.webSocketDebuggerUrl; break; }
  } catch (e) {}
  await sleep(250);
}
const ws = new WebSocket(wsUrl);
let id = 1;
const pend = new Map();
ws.addEventListener("message", (e) => {
  const m = JSON.parse(e.data);
  if (m.id && pend.has(m.id)) { const { resolve } = pend.get(m.id); pend.delete(m.id); resolve(m.result); }
});
await new Promise((r) => ws.addEventListener("open", r, { once: true }));
const send = (method, params = {}) => {
  const i = id++;
  ws.send(JSON.stringify({ id: i, method, params }));
  return new Promise((resolve) => pend.set(i, { resolve }));
};
await send("Page.enable");
await send("Emulation.setDeviceMetricsOverride", { width: WIDTH, height: 900, deviceScaleFactor: 1, mobile: false });
await send("Page.navigate", { url: "http://127.0.0.1:" + httpPort + "/console.html?run=1&example=strong" });
await sleep(3500);
const box = await send("Runtime.evaluate", {
  expression: `(() => { const el = document.querySelector(process.env.SEL || '#f-findings'); if (!el) return null;
    const r = el.getBoundingClientRect();
    return JSON.stringify({ x: r.x + window.scrollX, y: r.y + window.scrollY, w: r.width, h: r.height,
                            text: (el.innerText || '').slice(0, 60) }); })()`,
  returnByValue: true,
});
if (!box.result.value) {
  console.error("capture_phone: #f-findings not found on the console page");
  process.exit(1);
}
const rect = JSON.parse(box.result.value);
const shot = await send("Page.captureScreenshot", {
  format: "png", captureBeyondViewport: true,
  clip: { x: rect.x, y: rect.y, width: Math.ceil(rect.w), height: Math.ceil(rect.h), scale: 1 },
});
fs.writeFileSync(OUT, Buffer.from(shot.data, "base64"));
console.log("captured", OUT, Math.ceil(rect.w) + "x" + Math.ceil(rect.h), "at viewport " + WIDTH);
ws.close();
} finally {
  const byTag = reap(tag);
  for (const proc of [chrome, srv]) {
    try { process.kill(-proc.pid, "SIGKILL"); } catch (e) { /* already gone */ }
  }
  console.log("reaped " + byTag + " browser process(es) by tag, and both groups");
}
