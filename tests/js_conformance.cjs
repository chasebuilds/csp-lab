// Runs the shared conformance cases through the JS port. Used by tests/test_js_parity.py when node exists.
const fs = require("fs");
const path = require("path");
const E = require(path.join(__dirname, "..", "src", "csp_lab", "report", "evaluator.js"));
const data = JSON.parse(fs.readFileSync(path.join(__dirname, "..", "src", "csp_lab", "data", "conformance.json"), "utf8"));
const out = data.cases.map((c) => {
  let pols = E.parseList(c.policy, "enforce");
  if (c.report_only) pols = pols.concat(E.parseList(c.report_only, "report"));
  const d = E.evaluate(pols, c.request, c.self);
  return { id: c.id, got: d.allowed ? "allowed" : "blocked", expect: c.expect };
});
process.stdout.write(JSON.stringify({ sha: E.sha256b64("alert(1)"), results: out }));
