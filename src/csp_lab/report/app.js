/* csp-lab HTML report UI. Reads the JSON data block, renders views, runs the evaluator panel. */
(function () {
  "use strict";
  var D = JSON.parse(document.getElementById("report-data").textContent);
  var stage = document.getElementById("stage"), tip = document.getElementById("tip");
  var SEV = ["high", "medium", "low", "info"];
  function esc(s) { return String(s == null ? "" : s).replace(/[&<>"']/g, function (c) { return {"&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;"}[c]; }); }
  function pill(sev) { var k = sev === "high" ? "bad" : sev === "medium" ? "warn" : sev === "low" ? "flat" : "info"; return '<span class="pill ' + k + '">' + esc(sev) + "</span>"; }
  function info(key) { return '<span class="i" data-tip="' + esc(key) + '" tabindex="0" aria-label="What does this mean?">?</span>'; }
  var TIPS = {
    sev: "<b>Severity</b><br>high: likely exploitable gap. medium: weakens a defence. low: hygiene. info: worth knowing.",
    eff: "<b>Effective directive</b><br>The directive CSP3 consults for this request, after walking the fetch directive fallback list.",
    parity: "<b>Parity check</b><br>The panel runs a JavaScript port of the Python evaluator. On load it replays the hand-written conformance cases and compares each verdict with the Python result baked into this page.",
    synth: "<b>Inputs</b><br>Saved files only. csp-lab never fetches a site.",
    pi: "<b>Parser-inserted</b><br>A script element created by the HTML parser. With 'strict-dynamic', only scripts added by already-trusted script (not parser-inserted) load without a nonce or hash."
  };
  D.findings.forEach(function (f) { TIPS["f" + f._i] = "<b>" + esc(f.title) + "</b><br>" + esc(f.explanation) + "<hr><b>Fix:</b> " + esc(f.fix); });

  function counts() { var c = {}; SEV.forEach(function (s) { c[s] = 0; }); D.findings.forEach(function (f) { c[f.severity]++; }); return c; }

  function overview() {
    var c = counts(), byRule = {};
    D.findings.forEach(function (f) { byRule[f.rule_id] = byRule[f.rule_id] || {n: 0, sev: f.severity, title: f.title}; byRule[f.rule_id].n++; });
    var rules = Object.keys(byRule).sort(function (a, b) { return SEV.indexOf(byRule[a].sev) - SEV.indexOf(byRule[b].sev) || byRule[b].n - byRule[a].n; });
    var max = Math.max.apply(null, rules.map(function (r) { return byRule[r].n; }).concat([1]));
    return '<div class="head"><div><h1>Security headers and CSP</h1><p class="sub">' + esc(D.exchanges) + " saved responses from " +
      esc(D.sources.join(", ") || "input") + ". " + esc(D.documents) + " HTML documents, " + esc(D.policies.length) +
      ' policies parsed. Nothing was fetched.</p></div><span class="tag num">csp-lab ' + esc(D.version) + "</span></div>" +
      '<div class="tiles">' + SEV.map(function (s, i) {
        return '<div class="card lift tile' + (i === 0 ? " solid" : "") + '"><span class="lbl">' + esc(s) + " " + (i === 0 ? info("sev") : "") +
          '</span><span class="big num">' + c[s] + '</span><span class="note">findings</span></div>';
      }).join("") + "</div>" +
      '<section class="card panel-card"><div class="row-head"><h2>Findings by rule</h2><span class="note">bar length = count</span></div>' +
      (rules.length ? '<div class="fc">' + rules.map(function (r) {
        return '<div class="row" tabindex="0"><div class="name">' + esc(r) + "<small>" + esc(byRule[r].title) + '</small></div><div class="ftrack"><i class="fill sev-' +
          esc(byRule[r].sev) + '" data-w="' + (100 * byRule[r].n / max).toFixed(1) + '"></i></div><div class="val num">' + byRule[r].n + "</div></div>";
      }).join("") + "</div>" : "<p>No findings.</p>") + "</section>";
  }

  function findings() {
    if (!D.findings.length) return '<div class="head"><h1>Findings</h1></div><p>No findings.</p>';
    return '<div class="head"><div><h1>Findings</h1><p class="sub">Hover or focus a row for the explanation and fix. ' + info("sev") + '</p></div></div>' +
      '<section class="card panel-card solid-read"><div class="scroll"><table><thead><tr><th>Severity</th><th>Rule</th><th>URL</th><th>Evidence</th></tr></thead><tbody>' +
      D.findings.map(function (f) {
        return '<tr data-tip="f' + f._i + '" tabindex="0"><td>' + pill(f.severity) + '</td><td class="mono">' + esc(f.rule_id) + "</td><td class=\"url\">" + esc(f.url) +
          '</td><td>' + esc(f.evidence) + "</td></tr>";
      }).join("") + "</tbody></table></div></section>";
  }

  function policies() {
    if (!D.policies.length) return '<div class="head"><h1>Policies</h1></div><p>No Content-Security-Policy headers in the input.</p>';
    return '<div class="head"><div><h1>Parsed policies</h1><p class="sub">Each comma-separated value of each CSP header is its own policy (CSP3 2.2.2). Duplicate directives are dropped; the first wins.</p></div></div>' +
      '<div class="grid2">' + D.policies.map(function (p, i) {
        return '<section class="card panel-card solid-read"><h2>' + (p.disposition === "enforce" ? pill("enforced") : pill("report-only")) + " " + esc(p.url) +
          '</h2><div class="scroll"><table><tbody>' + p.directives.map(function (d) {
            return '<tr><td class="mono">' + esc(d.name) + '</td><td class="mono">' + esc(d.value.join(" ") || "(empty)") + "</td></tr>";
          }).join("") + "</tbody></table></div>" + (p.duplicates.length ? '<p class="note">Ignored duplicates: ' + esc(p.duplicates.join(", ")) + "</p>" : "") +
          '<button type="button" class="btn" data-load="' + i + '">Open in evaluator</button></section>';
      }).join("") + "</div>";
  }

  var KINDS = ["script", "style", "image", "font", "fetch", "iframe", "object", "worker", "serviceworker", "manifest", "video",
    "inline-script", "script-attr", "navigation", "inline-style", "style-attr", "eval", "prefetch", "frame-ancestor", "form", "base"];
  var state = {policy: D.default_policy || "script-src 'self'", ro: "", self: D.default_self || "https://site.example.com", kind: "script",
    url: "https://cdn.example.net/app.js", nonce: "", integrity: "", source: "", hash: "", pi: true, redirect: false};

  function evaluator() {
    return '<div class="head"><div><h1>Would this load?</h1><p class="sub">A JavaScript port of the Python evaluator, running locally in this page. ' + info("parity") +
      '</p></div><span class="tag" id="parity">checking parity</span></div><div class="grid2">' +
      '<section class="card panel-card solid-read"><h2>Policy and request</h2><form id="ev" class="form" autocomplete="off">' +
      '<label>Enforced policy (commas separate policies)<textarea id="f-policy" rows="4" spellcheck="false">' + esc(state.policy) + "</textarea></label>" +
      '<label>Report-only policy (optional)<textarea id="f-ro" rows="2" spellcheck="false">' + esc(state.ro) + "</textarea></label>" +
      '<label>Page URL (\'self\' origin)<input id="f-self" value="' + esc(state.self) + '"></label>' +
      '<div class="two"><label>Request kind<select id="f-kind">' + KINDS.map(function (k) { return '<option' + (k === state.kind ? " selected" : "") + ">" + k + "</option>"; }).join("") + "</select></label>" +
      '<label>URL<input id="f-url" value="' + esc(state.url) + '"></label></div>' +
      '<div class="two"><label>Nonce on the element<input id="f-nonce" value="' + esc(state.nonce) + '"></label><label>integrity attribute<input id="f-integrity" value="' + esc(state.integrity) + '"></label></div>' +
      '<div class="two"><label>Inline source (hashed with sha256)<input id="f-source" value="' + esc(state.source) + '"></label><label>or precomputed hash<input id="f-hash" value="' + esc(state.hash) + '"></label></div>' +
      '<div class="checks"><label class="chk"><input type="checkbox" id="f-pi"' + (state.pi ? " checked" : "") + "> parser-inserted " + info("pi") + '</label><label class="chk"><input type="checkbox" id="f-redirect"' + (state.redirect ? " checked" : "") + "> after a redirect</label></div>" +
      "</form></section>" +
      '<section class="card panel-card" aria-live="polite"><h2>Decision ' + info("eff") + '</h2><div id="ev-out"></div></section></div>' +
      '<section class="card panel-card"><h2>Examples from the conformance set</h2><div class="chips" id="examples">' +
      D.conformance.slice(0, 18).map(function (c, i) { return '<button type="button" class="btn" data-ex="' + i + '">' + esc(c.id) + "</button>"; }).join("") + "</div></section>";
  }

  function runEval() {
    var out = document.getElementById("ev-out");
    if (!out) return;
    function v(id) { return document.getElementById(id).value; }
    state = {policy: v("f-policy"), ro: v("f-ro"), self: v("f-self"), kind: v("f-kind"), url: v("f-url"), nonce: v("f-nonce"),
      integrity: v("f-integrity"), source: v("f-source"), hash: v("f-hash"), pi: document.getElementById("f-pi").checked,
      redirect: document.getElementById("f-redirect").checked};
    try {
      var pols = CSPEval.parseList(state.policy, "enforce").concat(state.ro.trim() ? CSPEval.parseList(state.ro, "report") : []);
      var req = {kind: state.kind, url: state.url, nonce: state.nonce, integrity: state.integrity, parser_inserted: state.pi,
        redirect_count: state.redirect ? 1 : 0, source: state.source === "" ? null : state.source, hash: state.hash || null};
      var d = CSPEval.evaluate(pols, req, state.self);
      var verdict = !d.allowed ? "blocked" : d.reported ? "allowed, report-only violation" : "allowed";
      out.innerHTML = '<p class="verdict ' + (d.allowed ? "ok" : "no") + '">' + esc(verdict) + '</p><p class="note">Effective directive: <span class="mono">' + esc(d.effective) + "</span></p>" +
        (d.per.length ? d.per.map(function (p, i) {
          return '<div class="step"><b>Policy #' + (i + 1) + " (" + (p.disposition === "enforce" ? "enforced" : "report-only") + ") " + (p.allowed ? "allows" : "blocks") +
            " via " + esc(p.directive || "no directive") + '</b><ol class="steps">' + p.steps.map(function (s) { return "<li>" + esc(s) + "</li>"; }).join("") + "</ol></div>";
        }).join("") : "<p>No policies, so everything is allowed.</p>");
    } catch (e) { out.innerHTML = '<p class="verdict no">Input error</p><p>' + esc(e.message) + "</p>"; }
  }

  function parity() {
    var ok = 0;
    D.conformance.forEach(function (c) {
      var pols = CSPEval.parseList(c.policy, "enforce");
      if (c.report_only) pols = pols.concat(CSPEval.parseList(c.report_only, "report"));
      var got = CSPEval.evaluate(pols, c.request, c.self).allowed ? "allowed" : "blocked";
      if (got === c.python) ok++;
    });
    return ok;
  }

  function rulesView() {
    return '<div class="head"><div><h1>Rules</h1><p class="sub">Every check csp-lab runs. The risky-host list is a small heuristic data file.</p></div></div>' +
      '<section class="card panel-card solid-read"><div class="scroll"><table><thead><tr><th>Rule</th><th>Severity</th><th>What it means</th><th>Fix</th></tr></thead><tbody>' +
      D.rules.map(function (r) { return '<tr><td class="mono">' + esc(r.id) + "</td><td>" + pill(r.severity) + "</td><td>" + esc(r.explanation) + "</td><td>" + esc(r.fix) + "</td></tr>"; }).join("") +
      "</tbody></table></div></section>";
  }

  function extrasView() {
    var x = D.extras || {}, html = '<div class="head"><div><h1>Diff and suggestion</h1></div></div>';
    if (x.suggestion) {
      html += '<section class="card panel-card solid-read"><h2>Suggested strict policy</h2><pre class="code">' + esc(x.suggestion.policy.split("; ").join(";\n")) + "</pre>" +
        '<ol class="steps">' + x.suggestion.notes.map(function (n) { return "<li>" + esc(n) + "</li>"; }).join("") + "</ol></section>";
    }
    if (x.diff) {
      html += '<section class="card panel-card solid-read"><h2>Policy diff</h2><div class="scroll"><table><thead><tr><th>Directive</th><th>Added</th><th>Removed</th></tr></thead><tbody>' +
        x.diff.directives.map(function (d) { return '<tr><td class="mono">' + esc(d.directive) + '</td><td class="mono">' + esc(d.added.join(" ")) + '</td><td class="mono">' + esc(d.removed.join(" ")) + "</td></tr>"; }).join("") +
        "</tbody></table></div><h2>Probe requests that changed (" + x.diff.looser.length + " looser, " + x.diff.stricter.length + " stricter of " + x.diff.probes_run + ")</h2>" +
        '<div class="scroll"><table><thead><tr><th>Direction</th><th>Probe</th><th>Old</th><th>New</th></tr></thead><tbody>' +
        x.diff.looser.concat(x.diff.stricter).map(function (p) { return '<tr><td><span class="pill ' + (p.direction === "looser" ? "bad" : "good") + '">' + esc(p.direction) + "</span></td><td>" + esc(p.label) + "</td><td>" + esc(p.old) + "</td><td>" + esc(p.new) + "</td></tr>"; }).join("") +
        "</tbody></table></div></section>";
    }
    return html;
  }

  var VIEWS = {overview: overview, findings: findings, policies: policies, evaluator: evaluator, rules: rulesView};
  if (D.extras && (D.extras.diff || D.extras.suggestion)) VIEWS.extras = extrasView;
  else { var xb = document.querySelector('[data-view="extras"]'); if (xb) xb.remove(); }

  function show(name, keep) {
    hideTip();
    var cur = VIEWS[name] ? name : "overview";
    stage.innerHTML = '<div class="view">' + VIEWS[cur]() + "</div>";
    stage.querySelectorAll("[data-w]").forEach(function (el) { el.style.width = el.getAttribute("data-w") + "%"; });
    document.querySelectorAll(".dock button").forEach(function (b) { if (b.dataset.view === cur) b.setAttribute("aria-current", "page"); else b.removeAttribute("aria-current"); });
    if (cur === "evaluator") {
      document.getElementById("ev").addEventListener("input", runEval);
      document.getElementById("ev").addEventListener("change", runEval);
      runEval();
      var ok = parity(), tag = document.getElementById("parity");
      tag.textContent = "JS = Python on " + ok + "/" + D.conformance.length + " cases";
      tag.classList.add(ok === D.conformance.length ? "good" : "bad");
    }
    if (!keep) { try { history.replaceState(null, "", location.search + "#" + cur); } catch (e) { /* file: URLs may refuse */ } scrollTo(0, 0); }
  }

  stage.addEventListener("click", function (e) {
    var ld = e.target.closest("[data-load]"), ex = e.target.closest("[data-ex]");
    if (ld) {
      var p = D.policies[+ld.dataset.load];
      state.policy = p.directives.map(function (d) { return [d.name].concat(d.value).join(" "); }).join("; ");
      state.self = p.url; show("evaluator");
    } else if (ex) {
      var c = D.conformance[+ex.dataset.ex], r = c.request;
      state = {policy: c.policy, ro: c.report_only || "", self: c.self, kind: r.kind, url: r.url || "", nonce: r.nonce || "",
        integrity: r.integrity || "", source: r.source == null ? "" : r.source, hash: r.hash || "", pi: r.parser_inserted !== false, redirect: !!r.redirect_count};
      show("evaluator");
    }
  });

  /* Tooltips: hover, keyboard focus, tap */
  var tipFor = null;
  function showTip(el) {
    var html = TIPS[el.dataset.tip];
    if (!html) return hideTip();
    tipFor = el; tip.innerHTML = html; tip.classList.add("on");
    var r = el.getBoundingClientRect(), t = tip.getBoundingClientRect(), pad = 12;
    var left = Math.max(pad, Math.min(r.left + r.width / 2 - t.width / 2, innerWidth - t.width - pad));
    var top = r.top - t.height - 10;
    if (top < pad) top = Math.min(r.bottom + 10, innerHeight - t.height - pad);
    tip.style.left = left + "px"; tip.style.top = Math.max(pad, top) + "px";
  }
  function hideTip() { tipFor = null; tip.classList.remove("on"); }
  document.addEventListener("pointerover", function (e) {
    if (e.pointerType !== "mouse") return;
    var el = e.target.closest("[data-tip]");
    if (el && el !== tipFor) showTip(el); else if (!el && tipFor) hideTip();
  });
  document.addEventListener("click", function (e) { var el = e.target.closest("[data-tip]"); if (el) showTip(el); else hideTip(); });
  document.addEventListener("focusin", function (e) { var el = e.target.closest("[data-tip]"); if (el && e.target === el) showTip(el); });
  document.addEventListener("focusout", hideTip);
  document.addEventListener("keydown", function (e) { if (e.key === "Escape") hideTip(); });
  addEventListener("scroll", hideTip, {passive: true});

  /* Theme: system by default; ?theme=dark|light or the toggle overrides */
  var root = document.documentElement, q = /[?&]theme=(dark|light)/.exec(location.search);
  if (q) root.setAttribute("data-theme", q[1]);
  document.getElementById("theme").addEventListener("click", function () {
    var dark = root.getAttribute("data-theme") ? root.getAttribute("data-theme") === "dark" : matchMedia("(prefers-color-scheme: dark)").matches;
    root.setAttribute("data-theme", dark ? "light" : "dark");
  });

  document.querySelectorAll(".dock button").forEach(function (b) { b.addEventListener("click", function () { show(b.dataset.view); }); });
  addEventListener("hashchange", function () { show(location.hash.slice(1), true); });
  show(location.hash.slice(1), true);
})();
