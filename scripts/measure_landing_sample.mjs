#!/usr/bin/env node
// Write, or check, the score of the example the landing page opens with.
//
// The box on index.html lints a bundled weak rule as the page loads, so the
// 87/100 a reader sees is computed in their tab rather than published. That is
// the right way for it to work, and it leaves one gap: nothing on disk says what
// that number is, so a change to the linter or to the example moves the headline
// figure silently.
//
// This closes the gap. It lints the bundled example with the same lint.mjs the
// pages load, records the result in results/landing-sample.json, and refuses to
// pass if the two copies of the example - app.js SAMPLE and console.html WEAK -
// have drifted apart, which would mean the landing page and the console were
// showing two different rules under one description.
//
//   node scripts/measure_landing_sample.mjs           # write the file
//   node scripts/measure_landing_sample.mjs --check    # exit non-zero on drift
//
// scripts/check_landing_sample.py runs the --check form in CI.

import fs from "node:fs";
import path from "node:path";
import crypto from "node:crypto";
import { fileURLToPath } from "node:url";
import { lintText, VERSION } from "../lint.mjs";

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const OUT = path.join(ROOT, "results", "landing-sample.json");

/* The examples are JavaScript array literals of strings, joined with a newline.
   Reading them as text keeps this script independent of how app.js and
   console.html are structured, and the bracket scan below fails loudly rather
   than returning half a rule. */
function exampleFrom(file, name) {
  const source = fs.readFileSync(path.join(ROOT, file), "utf8");
  const anchor = new RegExp("(?:var|const|let)\\s+" + name + "\\s*=\\s*\\[");
  const match = anchor.exec(source);
  if (!match) throw new Error(file + " has no " + name + " array");
  const start = match.index + match[0].length - 1;
  let depth = 0;
  let quote = null;
  let escaped = false;
  let end = -1;
  for (let i = start; i < source.length; i += 1) {
    const c = source[i];
    if (quote) {
      if (escaped) escaped = false;
      else if (c === "\\") escaped = true;
      else if (c === quote) quote = null;
      continue;
    }
    if (c === '"' || c === "'" || c === "`") { quote = c; continue; }
    if (c === "[") depth += 1;
    else if (c === "]") {
      depth -= 1;
      if (depth === 0) { end = i; break; }
    }
  }
  if (end < 0) throw new Error(file + " has an unterminated " + name + " array");
  const body = source.slice(start, end + 1);
  const parts = new Function("return " + body)();
  if (!Array.isArray(parts) || !parts.every((p) => typeof p === "string")) {
    throw new Error(file + " " + name + " is not an array of strings");
  }
  return parts.join("\n");
}

function measure() {
  const weakApp = exampleFrom("app.js", "SAMPLE");
  const weakConsole = exampleFrom("console.html", "WEAK");
  const strongApp = exampleFrom("app.js", "SAMPLE_GOOD");
  const strongConsole = exampleFrom("console.html", "STRONG");
  if (weakApp !== weakConsole) {
    throw new Error("app.js SAMPLE and console.html WEAK are different rules; the landing page and the console would show two examples under one description");
  }
  if (strongApp !== strongConsole) {
    throw new Error("app.js SAMPLE_GOOD and console.html STRONG are different rules");
  }
  const results = lintText(weakApp);
  if (results.length !== 1) throw new Error("the bundled example should lint as one rule, not " + results.length);
  const rule = results[0];
  return {
    generated: new Date().toISOString().slice(0, 10),
    tool_version: VERSION,
    source: "the weak example the landing page and the console open with (app.js SAMPLE, console.html WEAK - identical, and this run fails if they drift)",
    sha256: crypto.createHash("sha256").update(weakApp, "utf8").digest("hex"),
    characters: weakApp.length,
    rules: results.length,
    score: rule.score,
    band: rule.band,
    findings: rule.findings.length,
    finding_ids: rule.findings.map((f) => f.id),
    how: "node scripts/measure_landing_sample.mjs - lints the bundled example with lint.mjs, the same module both pages load",
  };
}

let measured;
try {
  measured = measure();
} catch (error) {
  console.error("FAIL  " + error.message);
  process.exit(1);
}

if (process.argv.includes("--check")) {
  if (!fs.existsSync(OUT)) {
    console.error("FAIL  results/landing-sample.json is missing (run node scripts/measure_landing_sample.mjs)");
    process.exit(1);
  }
  const recorded = JSON.parse(fs.readFileSync(OUT, "utf8"));
  const drift = Object.keys(measured).filter((k) => k !== "generated" && JSON.stringify(measured[k]) !== JSON.stringify(recorded[k]));
  if (drift.length) {
    console.error("FAIL  results/landing-sample.json does not match the linter: " + drift.join(", ") +
      " (run node scripts/measure_landing_sample.mjs)");
    process.exit(1);
  }
  console.log("the landing example scores " + recorded.score + "/100 " + recorded.band + " with " +
    recorded.findings + " findings, as recorded in results/landing-sample.json");
  process.exit(0);
}

fs.writeFileSync(OUT, JSON.stringify(measured, null, 2) + "\n");
console.log("wrote results/landing-sample.json: " + measured.score + "/100 " + measured.band + ", " +
  measured.findings + " findings, " + measured.characters + " characters");
