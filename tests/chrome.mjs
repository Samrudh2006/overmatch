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
//
// Teardown is scripts/browser_session.mjs, the reference the other clones use: the
// browser carries a unique --socsuite-reaper=<tag> switch, and the close kills whatever
// still carries that tag, children first. A marker survives what a process group does
// not - a child that calls setsid, or one reparented to PID 1 when its parent is killed -
// and the whole-argument match in /proc cannot kill the shell that merely mentions it.

import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { execFileSync } from "node:child_process";
import { marker, browserProcess, reap } from "../scripts/browser_session.mjs";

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

const live = new Set();
const tally = { groups: 0, processes: 0, forced: 0, left: 0, by_tag: 0 };

// The gate prints only a harness's last line when it passes, so the teardown's own log
// never reached a reader. The tally goes into the pass line instead.
export function reapedSummary() {
  return "reaped " + tally.groups + " process group(s), " + tally.processes + " process(es)"
    + (tally.by_tag ? ", " + tally.by_tag + " more by their reaper tag" : "")
    + (tally.forced ? ", " + tally.forced + " of them after SIGTERM was not enough" : "")
    + (tally.left ? ", " + tally.left + " STILL RUNNING" : ", none left running");
}

function reapAll() {
  for (const launched of live) {
    try { process.kill(-launched.proc.pid, "SIGKILL"); } catch (e) { /* already gone */ }
  }
  live.clear();
}

process.on("exit", reapAll);
for (const signal of ["SIGINT", "SIGTERM", "SIGHUP"]) {
  process.on(signal, () => { reapAll(); process.exit(1); });
}

export function launchChrome(debugPort, extraArgs = []) {
  // INSTINCT_CHROME_PROFILE is the probe hook: point it at a path that cannot be
  // created and Chrome dies on launch, which is how the failure message was read
  // rather than imagined.
  const profileDir = process.env.INSTINCT_CHROME_PROFILE
    || fs.mkdtempSync(path.join(os.tmpdir(), "instinct-chrome-"));
  const stderrPath = path.join(os.tmpdir(), "instinct-chrome-" + debugPort + ".log");
  const fd = fs.openSync(stderrPath, "w");
  const tag = marker();
  const proc = browserProcess(CHROME, [
    "--headless=new",
    "--remote-debugging-port=" + debugPort,
    "--user-data-dir=" + profileDir,
    "--no-first-run",
    "--no-default-browser-check",
    ...extraArgs,
    "about:blank",
  ], tag, {
    stdio: ["ignore", "ignore", fd],
    // detached as well: the marker covers a reparented orphan, the group covers a child
    // that has not left it, and neither alone covers both.
    detached: true,
  });
  fs.closeSync(fd);
  const launched = { proc, profileDir, stderrPath, tag };
  live.add(launched);
  return launched;
}

function groupMembers(pid) {
  // ps lists zombies as members of the group, and a killed child of a killed child is
  // re-parented to pid 1, which on this box does not reap. Counting those as "still
  // running" would make every teardown look like it failed, so they are counted apart.
  try {
    const rows = execFileSync("ps", ["-eo", "pgid=,stat="], { encoding: "utf8" })
      .split("\n")
      .map((line) => line.trim().split(/\s+/))
      .filter((cols) => cols[0] === String(pid));
    return {
      live: rows.filter((cols) => !/^Z/.test(cols[1] || "")).length,
      zombies: rows.filter((cols) => /^Z/.test(cols[1] || "")).length,
    };
  } catch (e) {
    return { live: -1, zombies: -1 };
  }
}

// Kill the whole process group, not the one child. SIGTERM first so Chrome can close its
// profile, then SIGKILL whatever is left. Says what it reaped, so a run that clears a
// tree says so instead of looking fast for no reason.
export async function stopProcessGroup(proc, label = "process", { graceMs = 1500 } = {}) {
  if (!proc || !proc.pid) return 0;
  const before = groupMembers(proc.pid);
  const signal = (sig) => {
    try { process.kill(-proc.pid, sig); } catch (e) { try { proc.kill(sig); } catch (e2) { /* gone */ } }
  };
  signal("SIGTERM");
  const deadline = Date.now() + graceMs;
  let left = groupMembers(proc.pid).live;
  while (left > 0 && Date.now() < deadline) {
    await new Promise((resolve) => setTimeout(resolve, 100));
    left = groupMembers(proc.pid).live;
  }
  if (left > 0) signal("SIGKILL");
  const after = groupMembers(proc.pid);
  tally.groups += 1;
  tally.processes += Math.max(before.live, 0);
  if (left > 0) tally.forced += 1;
  tally.left += Math.max(after.live, 0);
  console.log("reaped " + label + " group " + proc.pid + ": " + before.live + " live process(es) in it"
    + (left > 0 ? ", " + left + " still up after SIGTERM, killed" : ", all exited on SIGTERM")
    + (after.zombies ? "; " + after.zombies + " zombie(s) left for init to reap" : ""));
  return before.live;
}

export async function cleanupChrome(launched) {
  const { proc, profileDir, tag } = launched;
  live.delete(launched);
  const byTag = reap(tag);
  tally.by_tag += byTag;
  await stopProcessGroup(proc, "chrome");
  if (!process.env.INSTINCT_CHROME_PROFILE && profileDir) {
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
