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
console.log(`${Object.keys(expected).length} fixtures, ${rules} rules, ${mismatches} mismatches`);
process.exit(mismatches ? 1 : 0);
