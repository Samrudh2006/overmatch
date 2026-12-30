// One place that starts headless Chrome for a test, and that says what went wrong
// when it does not come up.
//
// This exists because of a CI run where the harness printed "TypeError: Invalid URL"
// and nothing else: the page target was never found, so the WebSocket was constructed
// from null. The message named neither Chrome nor the port, and a run that cannot say
// what failed sends the reader guessing.
//
// Each launch gets its own profile directory. Chrome refuses to hand out a debugging
// port when the default profile is already in use, and two harnesses in one gate run
// would otherwise share it.

import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { spawn, execFileSync } from "node:child_process";

export const CHROME = ["/usr/bin/google-chrome", "/usr/bin/google-chrome-stable",
  "/usr/bin/chromium"].find((p) => fs.existsSync(p));

export function chromeVersion() {
  if (!CHROME) return "no chrome binary";
  try {
    return execFileSync(CHROME, ["--version"], { encoding: "utf8" }).trim();
  } catch (e) {
    return "chrome --version failed: " + e.message;
  }
}

export function launchChrome(debugPort, extraArgs = []) {
  // KAPALA_CHROME_PROFILE is the probe hook: point it at a path that cannot be
  // created and Chrome dies on launch, which is how the failure message below was
  // read rather than imagined.
  const profileDir = process.env.KAPALA_CHROME_PROFILE
    || fs.mkdtempSync(path.join(os.tmpdir(), "kapala-chrome-"));
  const stderrPath = path.join(os.tmpdir(), "kapala-chrome-" + debugPort + ".log");
  const fd = fs.openSync(stderrPath, "w");
  const proc = spawn(CHROME, [
    "--headless=new",
    "--remote-debugging-port=" + debugPort,
    "--user-data-dir=" + profileDir,
    "--no-first-run",
    "--no-default-browser-check",
    ...extraArgs,
    "about:blank",
  ], { stdio: ["ignore", "ignore", fd] });
  fs.closeSync(fd);
  return { proc, profileDir, stderrPath };
}

export function cleanupChrome({ proc, profileDir }) {
  try { proc.kill(); } catch (e) { /* already gone */ }
  if (!process.env.KAPALA_CHROME_PROFILE && profileDir) {
    try { fs.rmSync(profileDir, { recursive: true, force: true }); } catch (e) { /* best effort */ }
  }
}

function stderrTail(stderrPath, lines = 8) {
  try {
    const text = fs.readFileSync(stderrPath, "utf8").trim();
    if (!text) return "(chrome wrote nothing to stderr)";
    return text.split("\n").slice(-lines).join("\n");
  } catch (e) {
    return "(chrome stderr not readable: " + e.message + ")";
  }
}

// Waits for Chrome to publish a page target and returns its WebSocket URL, or throws
// an error that names every fact needed to diagnose it: the chrome version, whether
// the process is still alive or what it exited with, the last fetch error, and the
// tail of chrome's stderr.
export async function waitForPageTarget(debugPort, launched, { tries = 80, sleep } = {}) {
  const pause = sleep || ((ms) => new Promise((r) => setTimeout(r, ms)));
  let lastError = "no attempt made";
  for (let i = 0; i < tries; i++) {
    if (launched.proc.exitCode !== null || launched.proc.signalCode !== null) {
      throw new Error(
        "chrome exited before it published a debugging target (" + chromeVersion() + ")\n"
        + "  exit code: " + launched.proc.exitCode + ", signal: " + launched.proc.signalCode + "\n"
        + "  debug port: " + debugPort + "\n"
        + "  profile dir: " + launched.profileDir + "\n"
        + "  chrome stderr (" + launched.stderrPath + "):\n" + stderrTail(launched.stderrPath));
    }
    try {
      const res = await fetch("http://127.0.0.1:" + debugPort + "/json/list");
      const targets = await res.json();
      const page = targets.find((t) => t.type === "page");
      if (page && page.webSocketDebuggerUrl) return page.webSocketDebuggerUrl;
      lastError = "the endpoint answered but listed no page target with a WebSocket URL";
    } catch (e) {
      lastError = e.message;
    }
    await pause(250);
  }
  throw new Error(
    "chrome never published a debugging target after " + tries + " tries (" + chromeVersion() + ")\n"
    + "  debug port: " + debugPort + "\n"
    + "  last fetch error: " + lastError + "\n"
    + "  process still running: " + (launched.proc.exitCode === null) + "\n"
    + "  chrome stderr:\n" + stderrTail(launched.stderrPath));
}

// The browser CI runs, recorded from a workflow log rather than guessed. A local pass
// on a different major is still a pass, but it is not evidence for CI, and the pass
// line says which it is instead of leaving the reader to assume.
const CI_RECORD = new URL("../scripts/ci-chrome.json", import.meta.url);

export function ciChromeNote() {
  let record;
  try {
    record = JSON.parse(fs.readFileSync(CI_RECORD, "utf8"));
  } catch (e) {
    return "CI's browser is not recorded in scripts/ci-chrome.json (" + e.message
      + "), so this pass is not evidence for CI";
  }
  const local = chromeVersion();
  const match = local.match(/Chrome\s+(\d+)/);
  const age = Math.round((Date.now() - Date.parse(record.observed_at)) / 86400000);
  const provenance = "CI observed " + record.version + " on run " + record.run_id
    + ", " + (Number.isFinite(age) ? age + " day(s) ago" : "at an unreadable date");
  if (!match) {
    return provenance + "; this machine's chrome version could not be read";
  }
  if (match[1] === String(record.major)) {
    return provenance + "; same major, so this pass covers that leg";
  }
  return provenance + "; this machine ran Chrome " + match[1]
    + ", a different major, so this pass is not evidence for CI";
}
