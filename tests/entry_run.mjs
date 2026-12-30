// The landing page's "use now" must land on a run, and the entry point must be
// the linter rather than a printed number.
//
// This drives a cold headless Chrome against the pages as a stranger gets them:
//
//   1. index.html, zero clicks: the box on the page has already scored its
//      bundled example, so a reader lands on a computed result;
//   2. a click on the landing page's "use now": the console opens with the weak
//      example linted on arrival, and it says so;
//   3. console.html?run=1&example=strong: the same entry point with a different
//      input gives a different score, so an arrival that printed a canned score
//      could not pass this;
//   4. console.html with no parameter: the same page, still linted, and the
//      status line says the example was loaded rather than arriving from a link.
//
//   node tests/entry_run.mjs
//
// Skips (exit 0, SKIP printed) without Chrome. The static half of this proof is
// scripts/check_entry_points.py.
//
// This used to say "CI has no browser", and that sentence kept the file out of every
// gate: GitHub's ubuntu runners ship Google Chrome, and the sibling project's identical
// harness passes there on three legs. Nothing referenced this file at all - not
// check_all.py, not the workflow - and the workflow's node 20 would have made it skip
// anyway, because it needs node 22's global WebSocket. Both are fixed: check_all.py
// runs it, the workflow runs it on node 22, and both print the chrome version.

import fs from "node:fs";
import net from "node:net";
import path from "node:path";
import { spawn } from "node:child_process";
import { fileURLToPath } from "node:url";
import { CHROME, chromeVersion, ciChromeNote, launchChrome, waitForPageTarget, cleanupChrome, stopProcessGroup, reapedSummary } from "./chrome.mjs";

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
if (!CHROME) {
  console.log("SKIP: no Chrome on this machine, so the entry point is unproven here");
  process.exit(0);
}
if (typeof WebSocket === "undefined") {
  console.log("SKIP: this node has no global WebSocket (needs 22+), so the entry point is unproven here");
  process.exit(0);
}

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const freePort = () => new Promise((resolve) => {
  const server = net.createServer();
  server.listen(0, "127.0.0.1", () => {
    const { port } = server.address();
    server.close(() => resolve(port));
  });
});

let failures = 0;
function check(condition, message) {
  if (condition) console.log("ok    " + message);
  else { console.log("FAIL  " + message); failures += 1; }
}

const httpPort = await freePort();
const http = spawn("python3", ["-m", "http.server", String(httpPort), "--bind", "127.0.0.1"], {
  cwd: ROOT, stdio: "ignore", detached: true,
});

const debugPort = await freePort();
const launched = launchChrome(debugPort, [
  "--no-sandbox",
  "--disable-gpu",
  "--disable-dev-shm-usage",
  "--window-size=1280,900",
]);
console.log("chrome: " + chromeVersion());

async function open() {
  const wsUrl = await waitForPageTarget(debugPort, launched, { sleep });
  const ws = new WebSocket(wsUrl);
  let nextId = 1;
  const pending = new Map();
  ws.addEventListener("message", (event) => {
    const msg = JSON.parse(event.data);
    if (msg.id && pending.has(msg.id)) {
      const { resolve, reject } = pending.get(msg.id);
      pending.delete(msg.id);
      msg.error ? reject(new Error(JSON.stringify(msg.error))) : resolve(msg.result);
    }
  });
  await new Promise((r) => ws.addEventListener("open", r, { once: true }));
  const send = (method, params = {}) => {
    const id = nextId++;
    ws.send(JSON.stringify({ id, method, params }));
    return new Promise((resolve, reject) => pending.set(id, { resolve, reject }));
  };
  const evaluate = async (expression) => {
    const result = await send("Runtime.evaluate", { expression, awaitPromise: true, returnByValue: true });
    if (result.exceptionDetails) throw new Error(JSON.stringify(result.exceptionDetails));
    return result.result.value;
  };
  const navigate = async (url) => {
    await send("Page.navigate", { url });
    // Wait for the document to be the one we asked for and its scripts to have run.
    for (let i = 0; i < 120; i++) {
      const ready = await evaluate("document.readyState").catch(() => "loading");
      if (ready === "complete") break;
      await sleep(200);
    }
    await sleep(400);
  };
  await send("Page.enable");
  return { ws, evaluate, navigate };
}

const base = "http://127.0.0.1:" + httpPort + "/";

try {
  const { ws, evaluate, navigate } = await open();

  // 1. the landing page computes its own box on arrival
  await navigate(base + "index.html");
  const landing = JSON.parse(await evaluate(
    "JSON.stringify({" +
    " score: (document.getElementById('score')||{}).textContent || ''," +
    " band: (document.getElementById('band')||{}).textContent || ''," +
    " findings: document.querySelectorAll('#findings .finding .id').length })"
  ));
  check(/^\d+\/100$/.test(landing.score), "index.html shows a computed score with no click: " + landing.score);
  check(landing.findings > 0, "index.html shows the findings behind it: " + landing.findings + " finding(s)");
  check(/severe|high|moderate|low/i.test(landing.band), "index.html names the band: " + landing.band);

  // 2. a click on the landing page's own "use now" control
  const href = await evaluate(
    "(() => { const a = [...document.querySelectorAll('a')].find(x => /^\\s*use now\\s*$/i.test(x.textContent));" +
    " return a ? a.getAttribute('href') : null; })()"
  );
  check(href === "./console.html?run=1", "the landing page's use-now control carries the run flag: " + href);
  await evaluate(
    "(() => { const a = [...document.querySelectorAll('a')].find(x => /^\\s*use now\\s*$/i.test(x.textContent)); a.click(); return true; })()"
  );
  await sleep(1200);
  for (let i = 0; i < 60; i++) {
    const status = await evaluate("(document.getElementById('status')||{}).textContent || ''");
    if (/linted on arrival/.test(status)) break;
    await sleep(200);
  }
  const arrivalStatus = await evaluate("(document.getElementById('status')||{}).textContent || ''");
  const arrivalUrl = await evaluate("location.pathname + location.search");
  const arrivalCards = await evaluate("document.querySelectorAll('#results .rulecard').length");
  const arrivalScore = await evaluate("(document.querySelector('#results .rscore')||{}).textContent || ''");
  check(/console\.html\?run=1$/.test(arrivalUrl), "the click lands on the console with the flag: " + arrivalUrl);
  check(/linted on arrival from the link/.test(arrivalStatus), "the console says the result came from the link, not a press: " + arrivalStatus);
  check(arrivalCards > 0, "the console arrived with a linted rule: " + arrivalCards + " card(s), " + arrivalScore.trim());
  check(arrivalScore.indexOf(landing.score.split("/")[0]) === 0,
    "the same example scores the same in both places: landing " + landing.score + ", console " + arrivalScore.trim());

  // 3. the same entry point, a different input, a different result
  await navigate(base + "console.html?run=1&example=strong");
  for (let i = 0; i < 40; i++) {
    const status = await evaluate("(document.getElementById('status')||{}).textContent || ''");
    if (/linted on arrival/.test(status)) break;
    await sleep(200);
  }
  const strongScore = await evaluate("(document.querySelector('#results .rscore')||{}).textContent || ''");
  const strongStatus = await evaluate("(document.getElementById('status')||{}).textContent || ''");
  check(/strong/.test(strongStatus), "the second example is named on arrival: " + strongStatus);
  check(strongScore.trim() !== "" && strongScore.trim() !== arrivalScore.trim(),
    "a different input through the same entry point gives a different score: weak " + arrivalScore.trim() + ", strong " + strongScore.trim());

  // 4. no parameter: still a run, but the page does not claim a link brought it
  await navigate(base + "console.html");
  const plainStatus = await evaluate("(document.getElementById('status')||{}).textContent || ''");
  const plainCards = await evaluate("document.querySelectorAll('#results .rulecard').length");
  check(plainCards > 0, "the console lints without the flag too: " + plainCards + " card(s)");
  check(!/linted on arrival/.test(plainStatus), "and it does not claim a link when there is none: " + plainStatus);

  ws.close();
} catch (error) {
  console.log("FAIL  " + error.message);
  failures += 1;
} finally {
  await cleanupChrome(launched);
  await stopProcessGroup(http, "http server");
}

console.log(failures ? "\n" + failures + " entry-point checks failed" : "\nentry-point checks passed on " + chromeVersion() + " (" + ciChromeNote() + "); " + reapedSummary() + ")");
process.exit(failures ? 1 : 0);
