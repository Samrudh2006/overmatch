/* Checks that the browser build reports the same findings as overmatch.py.
 * Both are pinned to tests/expected.json, which the Python tests also use.
 *
 *   node tests/parity.mjs
 */
import fs from "node:fs";
import path from "node:path";
import vm from "node:vm";
import { fileURLToPath } from "node:url";

const here = path.dirname(fileURLToPath(import.meta.url));
const src = fs.readFileSync(path.join(here, "..", "app.js"), "utf8");

const ctx = {
  window: null,
  document: { readyState: "loading", addEventListener() {}, getElementById() { return null; } },
  TextEncoder,
  console,
};
ctx.window = ctx;
vm.createContext(ctx);
vm.runInContext(src, ctx, { filename: "app.js" });

const lint = ctx.window.overmatch.lintText;

/* A caller that passes nothing should get a clear TypeError, not a crash from
 * inside the comment scanner - the console exposes the linter as a hook. */
let guardFailures = 0;
try {
  lint(undefined);
  guardFailures++;
  console.log("GUARD MISSING app.js lintText(undefined) returned instead of throwing");
} catch (err) {
  if (err.name !== "TypeError" || !/rule source/.test(err.message)) {
    guardFailures++;
    console.log(`GUARD WRONG app.js lintText(undefined) threw ${err.name}: ${err.message}`);
  }
}
const expected = JSON.parse(fs.readFileSync(path.join(here, "expected.json"), "utf8"));

let rules = 0;
let mismatches = 0;
for (const name of Object.keys(expected).sort()) {
  const text = fs.readFileSync(path.join(here, "fixtures", name), "utf8");
  const got = lint(text).map((r) => [r.rule, r.score, r.band, r.findings.map((f) => f.id)]);
  rules += got.length;
  const want = expected[name];
  if (JSON.stringify(got) !== JSON.stringify(want)) {
    mismatches++;
    console.log(`MISMATCH ${name}\n  want ${JSON.stringify(want)}\n  got  ${JSON.stringify(got)}`);
  }
}
/* The summary the page puts in an exported report has to be the summary the CLI
 * prints, and expected.json already holds the per-rule score, band and finding
 * ids that Python produced. So the summary is rebuilt here from those rows and
 * compared with summarise() over the same text: if the two disagree, a report
 * from the page and a report from the CLI would carry different numbers for the
 * same rules. */
const summarise = ctx.window.overmatch.summarise;
let summaryMismatches = 0;
for (const name of Object.keys(expected).sort()) {
  const text = fs.readFileSync(path.join(here, "fixtures", name), "utf8");
  const rows = expected[name];
  const bands = { low: 0, moderate: 0, high: 0, severe: 0 };
  const byFinding = {};
  let total = 0;
  for (const [, score, band, ids] of rows) {
    bands[band] += 1;
    total += score;
    for (const id of ids) byFinding[id] = (byFinding[id] || 0) + 1;
  }
  const flagged = rows.length - bands.low;
  const want = {
    rules: rows.length,
    flagged,
    flagged_pct: rows.length ? Math.round(1000 * flagged / rows.length) / 10 : 0,
    bands,
    by_finding: byFinding,
    mean_score: rows.length ? Math.round(10 * total / rows.length) / 10 : 0,
  };
  const got = summarise(lint(text));
  const trim = (o) => ({ ...o, by_finding: Object.fromEntries(Object.entries(o.by_finding).filter(([, n]) => n > 0).sort(([a], [b]) => a.localeCompare(b))) });
  if (JSON.stringify(trim(want)) !== JSON.stringify(trim(got))) {
    summaryMismatches++;
    console.log(`SUMMARY MISMATCH ${name}\n  want ${JSON.stringify(trim(want))}\n  got  ${JSON.stringify(trim(got))}`);
  }
}
/* The structure checks ("would not compile") are a subset of what libyara
 * rejects, and both builds have to report the same subset. expected-structure.json
 * is produced by the Python build over the same fixtures. */
const structureExpected = JSON.parse(fs.readFileSync(path.join(here, "expected-structure.json"), "utf8"));
let structureMismatches = 0;
for (const name of Object.keys(structureExpected).sort()) {
  const text = fs.readFileSync(path.join(here, "fixtures", name), "utf8");
  const got = lint(text).map((r) => [r.rule, r.structure.map((i) => i.code)]);
  if (JSON.stringify(got) !== JSON.stringify(structureExpected[name])) {
    structureMismatches++;
    console.log(`STRUCTURE MISMATCH ${name}\n  want ${JSON.stringify(structureExpected[name])}\n  got  ${JSON.stringify(got)}`);
  }
}
/* console.html loads lint.mjs, a third copy of the same checks, and nothing
 * compared it with the other two: this file read app.js only, so a fix applied
 * to two builds left the console scoring rules differently. Same fixtures,
 * same answers. */
let lintModuleMismatches = 0;
try {
  const mod = await import(new URL("../lint.mjs", import.meta.url));
  for (const name of Object.keys(expected).sort()) {
    const text = fs.readFileSync(path.join(here, "fixtures", name), "utf8");
    const got = mod.lintText(text).map((r) => [r.rule, r.score, r.band, r.findings.map((f) => f.id)]);
    const want = expected[name];
    if (JSON.stringify(got) !== JSON.stringify(want)) {
      lintModuleMismatches++;
      console.log(`LINT.MJS MISMATCH ${name}\n  want ${JSON.stringify(want)}\n  got  ${JSON.stringify(got)}`);
    }
    const gotStructure = mod.lintText(text).map((r) => [r.rule, r.structure.map((i) => i.code)]);
    if (JSON.stringify(gotStructure) !== JSON.stringify(structureExpected[name])) {
      lintModuleMismatches++;
      console.log(`LINT.MJS STRUCTURE MISMATCH ${name}\n  want ${JSON.stringify(structureExpected[name])}\n  got  ${JSON.stringify(gotStructure)}`);
    }
  }
} catch (err) {
  lintModuleMismatches++;
  console.log(`LINT.MJS UNREADABLE ${err.name}: ${err.message}`);
}
console.log(`${Object.keys(expected).length} fixtures, ${rules} rules, ${mismatches} mismatches, ${summaryMismatches} summary mismatches, ${structureMismatches} structure mismatches, ${lintModuleMismatches} lint.mjs mismatches, ${guardFailures} guard failures`);
process.exit(mismatches || summaryMismatches || structureMismatches || lintModuleMismatches || guardFailures ? 1 : 0);
