/* csp-lab evaluator, a direct port of csp_lab/evaluate.py for the HTML report.
   Same algorithms (W3C CSP3 Editor's Draft, cited by name): parse a serialized CSP, effective
   directive, fetch directive fallback list, URL / source-expression matching, nonce and
   integrity matching, inline checks, 'strict-dynamic', 'unsafe-hashes', eval.
   Inline hashing supports sha256 only (sha384/512 hashes can be pasted as a precomputed hash). */
var CSPEval = (function () {
  "use strict";
  var DEFAULT_PORTS = {http: 80, https: 443, ws: 80, wss: 443, ftp: 21};
  var SPECIAL = {http: 1, https: 1, ws: 1, wss: 1, ftp: 1, file: 1};
  var KEYWORDS = ["'self'", "'unsafe-inline'", "'unsafe-eval'", "'strict-dynamic'", "'unsafe-hashes'",
    "'report-sample'", "'unsafe-allow-redirects'", "'wasm-unsafe-eval'", "'trusted-types-eval'",
    "'report-sha256'", "'report-sha384'", "'report-sha512'", "'unsafe-webtransport-hashes'"];
  var DEST = {"": "connect-src", fetch: "connect-src", xhr: "connect-src", connect: "connect-src",
    manifest: "manifest-src", object: "object-src", embed: "object-src", frame: "frame-src", iframe: "frame-src",
    audio: "media-src", track: "media-src", video: "media-src", font: "font-src", image: "img-src",
    img: "img-src", style: "style-src-elem", script: "script-src-elem", xslt: "script-src-elem",
    audioworklet: "script-src-elem", paintworklet: "script-src-elem", serviceworker: "worker-src",
    sharedworker: "worker-src", worker: "worker-src", json: "connect-src", text: "connect-src",
    webidentity: "connect-src"};
  var ALIASES = {xhr: "", fetch: "", connect: "", img: "image"};
  var SCRIPT_LIKE = {script: 1, audioworklet: 1, paintworklet: 1, serviceworker: 1, sharedworker: 1, worker: 1};
  var INLINE = {"inline-script": ["script", "script-src-elem"], "script-attr": ["script attribute", "script-src-attr"],
    navigation: ["navigation", "script-src-elem"], "inline-style": ["style", "style-src-elem"],
    "style-attr": ["style attribute", "style-src-attr"]};
  var NOFB = {"frame-ancestor": "frame-ancestors", form: "form-action", base: "base-uri"};
  var FALLBACK = {
    "script-src-elem": ["script-src-elem", "script-src", "default-src"],
    "script-src-attr": ["script-src-attr", "script-src", "default-src"],
    "style-src-elem": ["style-src-elem", "style-src", "default-src"],
    "style-src-attr": ["style-src-attr", "style-src", "default-src"],
    "worker-src": ["worker-src", "child-src", "script-src", "default-src"],
    "connect-src": ["connect-src", "default-src"], "manifest-src": ["manifest-src", "default-src"],
    "object-src": ["object-src", "default-src"], "frame-src": ["frame-src", "child-src", "default-src"],
    "media-src": ["media-src", "default-src"], "font-src": ["font-src", "default-src"],
    "img-src": ["img-src", "default-src"]};
  var B64 = "[A-Za-z0-9+/\\-_]+={0,2}", SCHEME = "[A-Za-z][A-Za-z0-9+.\\-]*";
  var HOST = "\\*|(?:\\*\\.)?[A-Za-z0-9\\-]+(?:\\.[A-Za-z0-9\\-]+)*\\.?";
  var RE_NONCE = new RegExp("^'nonce-(" + B64 + ")'$", "i");
  var RE_HASH = new RegExp("^'(sha256|sha384|sha512)-(" + B64 + ")'$", "i");
  var RE_SCHEME = new RegExp("^(" + SCHEME + "):$");
  var RE_HOSTSRC = new RegExp("^(?:(" + SCHEME + ")://)?(" + HOST + ")(?::([0-9]+|\\*))?(/[^;,]*)?$");
  var WS = /[ \t\n\f\r]+/;

  function classify(raw) {
    var low = raw.toLowerCase(), m;
    if (raw === "*") return {raw: raw, kind: "star"};
    if (low === "'none'") return {raw: raw, kind: "none", value: low};
    if (KEYWORDS.indexOf(low) >= 0) return {raw: raw, kind: "keyword", value: low};
    if ((m = RE_NONCE.exec(raw))) return {raw: raw, kind: "nonce", value: m[1]};
    if ((m = RE_HASH.exec(raw))) return {raw: raw, kind: "hash", algorithm: m[1].toLowerCase(), value: m[2]};
    if ((m = RE_SCHEME.exec(raw))) return {raw: raw, kind: "scheme", scheme: m[1].toLowerCase()};
    if ((m = RE_HOSTSRC.exec(raw))) return {raw: raw, kind: "host", scheme: m[1] ? m[1].toLowerCase() : null,
      host: m[2].toLowerCase(), port: m[3] || null, path: m[4] || ""};
    return {raw: raw, kind: "invalid"};
  }

  function trimWS(s) { return s.replace(/^[ \t\n\f\r]+|[ \t\n\f\r]+$/g, ""); }

  function parseSerialized(serialized, disposition) {
    var policy = {directives: {}, order: [], disposition: disposition || "enforce", duplicates: []};
    serialized.split(";").forEach(function (token) {
      token = trimWS(token);
      if (!token || /[^\x00-\x7f]/.test(token)) return;
      var i = 0;
      while (i < token.length && " \t\n\f\r".indexOf(token[i]) < 0) i++;
      var name = token.slice(0, i).toLowerCase();
      if (Object.prototype.hasOwnProperty.call(policy.directives, name)) { policy.duplicates.push(name); return; }
      policy.directives[name] = token.slice(i).split(WS).filter(Boolean);
      policy.order.push(name);
    });
    return policy;
  }

  function splitList(value) {
    var out = [], cur = "", q = false;
    for (var i = 0; i < value.length; i++) {
      var ch = value[i];
      if (ch === '"') q = !q;
      if (ch === "," && !q) { out.push(cur); cur = ""; } else cur += ch;
    }
    out.push(cur);
    return out.map(trimWS);
  }

  function parseList(value, disposition) {
    return splitList(value).map(function (t) { return parseSerialized(t, disposition); })
      .filter(function (p) { return p.order.length > 0; });
  }

  function parseUrl(raw) {
    raw = trimWS(raw || "");
    var m = /^([A-Za-z][A-Za-z0-9+.\-]*):(.*)$/.exec(raw);
    if (!m) throw new Error("not an absolute URL: " + raw);
    var scheme = m[1].toLowerCase(), rest = m[2], host = null, port = null, path = rest;
    if (rest.slice(0, 2) === "//") {
      var auth = rest.slice(2), cut = auth.search(/[\/?#]/);
      var hostport = cut < 0 ? auth : auth.slice(0, cut);
      path = cut < 0 ? "" : auth.slice(cut);
      path = path.split("#")[0].split("?")[0];
      hostport = hostport.slice(hostport.lastIndexOf("@") + 1);
      var pm = /^(\[[^\]]*\]|[^:]*)(?::(\d*))?$/.exec(hostport);
      host = pm ? pm[1].toLowerCase().replace(/\.$/, "") : hostport.toLowerCase();
      if (host.charAt(0) === "[") host = host.slice(1, -1);
      port = pm && pm[2] ? parseInt(pm[2], 10) : null;
      if (port !== null && port === DEFAULT_PORTS[scheme]) port = null;
      if (SPECIAL[scheme] && !path) path = "/";
    }
    return {scheme: scheme, host: host || null, port: port, path: path, raw: raw,
      effPort: port !== null ? port : (DEFAULT_PORTS[scheme] === undefined ? null : DEFAULT_PORTS[scheme])};
  }

  function originOf(u) {
    if (["http", "https", "ws", "wss", "ftp"].indexOf(u.scheme) >= 0 && u.host)
      return {scheme: u.scheme, host: u.host, port: u.effPort};
    return null;
  }
  function serializeOrigin(o) {
    var d = DEFAULT_PORTS[o.scheme];
    return o.scheme + "://" + o.host + (o.port === null || o.port === d ? "" : ":" + o.port);
  }
  function isDomain(h) {
    if (!h || h.charAt(0) === "[" || h.indexOf(":") >= 0) return false;
    return !h.split(".").filter(Boolean).every(function (l) { return /^\d+$/.test(l); });
  }
  function pdec(s) { try { return decodeURIComponent(s); } catch (e) { return s; } }

  function schemeMatch(a, b) {
    a = a.toLowerCase(); b = b.toLowerCase();
    return a === b || (a === "http" && b === "https") || (a === "ws" && (b === "wss" || b === "http" || b === "https")) ||
      (a === "wss" && b === "https");
  }
  function hostMatch(p, h) {
    if (!isDomain(h)) return false;
    if (p === "*") return true;
    if (p.slice(0, 2) === "*.") return h.toLowerCase().slice(-(p.length - 1)) === p.slice(1).toLowerCase();
    return p.toLowerCase().replace(/\.$/, "") === h.toLowerCase();
  }
  function portMatch(port, u) {
    if (port === "*") return true;
    var n = port === null ? null : parseInt(port, 10);
    if (n === u.port) return true;
    return u.port === null && n === DEFAULT_PORTS[u.scheme];
  }
  function pathMatch(a, b) {
    if (a === "") return true;
    if (a === "/" && b === "") return true;
    var exact = a.charAt(a.length - 1) !== "/", la = a.split("/"), lb = b.split("/");
    if (la.length > lb.length) return false;
    if (exact && la.length !== lb.length) return false;
    if (!exact) la = la.slice(0, -1);
    for (var i = 0; i < la.length; i++) if (pdec(la[i]) !== pdec(lb[i])) return false;
    return true;
  }

  function urlMatchesExpr(u, e, origin, rc) {
    if (e.kind === "star") {
      if (u.scheme === "http" || u.scheme === "https") return [true, "'*' matches any HTTP(S) URL"];
      if (u.scheme === origin.scheme) return [true, "'*' matches the protected resource's own scheme " + u.scheme + ":"];
      return [false, "'*' does not cover the " + u.scheme + ": scheme; it must be listed explicitly"];
    }
    if (e.kind === "scheme" || e.kind === "host") {
      if (e.scheme && !schemeMatch(e.scheme, u.scheme)) return [false, "scheme " + e.scheme + " does not match " + u.scheme];
      if (e.kind === "scheme") return [true, "scheme-source " + e.raw + " matches " + u.scheme + ":"];
    }
    if (e.kind === "host") {
      if (u.host === null) return [false, "URL has no host"];
      if (!e.scheme && !schemeMatch(origin.scheme, u.scheme))
        return [false, "schemeless host-source needs the page scheme " + origin.scheme + " to match " + u.scheme];
      if (!hostMatch(e.host, u.host)) {
        if (!isDomain(u.host)) return [false, u.host + " is an IP address, which host-sources never match"];
        return [false, "host " + e.host + " does not match " + u.host];
      }
      if (!portMatch(e.port, u)) return [false, "port " + (e.port || "default") + " does not match " + u.effPort];
      if (e.path && rc === 0 && !pathMatch(e.path, u.path))
        return [false, "path " + e.path + " does not match " + u.path +
          (e.path.charAt(e.path.length - 1) === "/" ? "" : " (no trailing '/', so it must match exactly)")];
      return [true, "host-source " + e.raw + " matches" + (e.path && rc ? " (path ignored after a redirect)" : "")];
    }
    if (e.kind === "keyword" && e.value === "'self'") {
      if (u.scheme === "blob") return [false, "'self' never matches blob: URLs"];
      var uo = originOf(u);
      if (uo && uo.scheme === origin.scheme && uo.host === origin.host && uo.port === origin.port)
        return [true, "'self' matches: same origin " + serializeOrigin(origin)];
      if (uo && origin.host === u.host &&
          (origin.port === u.effPort || (origin.port === DEFAULT_PORTS[origin.scheme] && u.port === null)) &&
          (u.scheme === "https" || u.scheme === "wss" || (origin.scheme === "http" && (u.scheme === "http" || u.scheme === "ws"))))
        return [true, "'self' matches via secure scheme upgrade " + origin.scheme + " -> " + u.scheme];
      return [false, "'self' (" + serializeOrigin(origin) + ") does not match " + u.scheme + "://" + u.host];
    }
    return [false, e.raw + " is not a URL-matching expression"];
  }

  function urlMatchesList(u, values, origin, rc) {
    if (!values.length) return [false, ["empty source list matches nothing (same as 'none')"]];
    if (values.length === 1 && values[0].toLowerCase() === "'none'") return [false, ["'none' matches nothing"]];
    var reasons = [];
    for (var i = 0; i < values.length; i++) {
      var e = classify(values[i]);
      if (e.kind === "nonce" || e.kind === "hash" || (e.kind === "keyword" && e.value !== "'self'")) continue;
      var r = urlMatchesExpr(u, e, origin, rc);
      if (r[0]) return [true, [r[1]]];
      reasons.push(r[1]);
    }
    return [false, reasons.length ? reasons : ["no URL-matching expression in the list"]];
  }

  function nonceMatches(nonce, values) {
    if (!nonce) return false;
    return values.some(function (v) { var e = classify(v); return e.kind === "nonce" && e.value === nonce; });
  }
  function integrityMatches(integrity, values) {
    var ex = values.map(classify).filter(function (e) { return e.kind === "hash"; });
    if (!ex.length) return false;
    var src = [];
    integrity.split(/\s+/).filter(Boolean).forEach(function (item) {
      var i = item.indexOf("-"); if (i < 0) return;
      var alg = item.slice(0, i).toLowerCase(), val = item.slice(i + 1).split("?")[0];
      if (["sha256", "sha384", "sha512"].indexOf(alg) >= 0 && val) src.push([alg, val]);
    });
    if (!src.length) return false;
    return src.every(function (s) { return ex.some(function (e) { return e.algorithm === s[0] && e.value === s[1]; }); });
  }

  /* SHA-256 over UTF-8, returns base64. Small and synchronous so it works from file:// too. */
  function sha256b64(str) {
    var bytes = Array.prototype.slice.call(new TextEncoder().encode(str));
    var K = [], H = [], p = 2, n = 0;
    function frac(x) { return ((x - Math.floor(x)) * 4294967296) | 0; }
    while (n < 64) {
      var prime = true;
      for (var f = 2; f * f <= p; f++) if (p % f === 0) { prime = false; break; }
      if (prime) { if (n < 8) H[n] = frac(Math.pow(p, 1 / 2)); K[n] = frac(Math.pow(p, 1 / 3)); n++; }
      p++;
    }
    var l = bytes.length * 8;
    bytes.push(0x80);
    while (bytes.length % 64 !== 56) bytes.push(0);
    for (var s = 56; s >= 0; s -= 8) bytes.push(s >= 32 ? Math.floor(l / Math.pow(2, s)) & 0xff : (l >>> s) & 0xff);
    for (var o = 0; o < bytes.length; o += 64) {
      var w = [], a = H.slice();
      for (var i = 0; i < 64; i++) {
        if (i < 16) w[i] = (bytes[o + 4 * i] << 24) | (bytes[o + 4 * i + 1] << 16) | (bytes[o + 4 * i + 2] << 8) | bytes[o + 4 * i + 3];
        else {
          var x = w[i - 15], y = w[i - 2];
          var s0 = ((x >>> 7) | (x << 25)) ^ ((x >>> 18) | (x << 14)) ^ (x >>> 3);
          var s1 = ((y >>> 17) | (y << 15)) ^ ((y >>> 19) | (y << 13)) ^ (y >>> 10);
          w[i] = (w[i - 16] + s0 + w[i - 7] + s1) | 0;
        }
        var e = a[4], S1 = ((e >>> 6) | (e << 26)) ^ ((e >>> 11) | (e << 21)) ^ ((e >>> 25) | (e << 7));
        var t1 = (a[7] + S1 + ((e & a[5]) ^ (~e & a[6])) + K[i] + w[i]) | 0;
        var b = a[0], S0 = ((b >>> 2) | (b << 30)) ^ ((b >>> 13) | (b << 19)) ^ ((b >>> 22) | (b << 10));
        var t2 = (S0 + ((b & a[1]) ^ (b & a[2]) ^ (a[1] & a[2]))) | 0;
        a = [(t1 + t2) | 0, a[0], a[1], a[2], (a[3] + t1) | 0, a[4], a[5], a[6]];
      }
      for (var j = 0; j < 8; j++) H[j] = (H[j] + a[j]) | 0;
    }
    var bin = "";
    H.forEach(function (v) { for (var k = 24; k >= 0; k -= 8) bin += String.fromCharCode((v >>> k) & 0xff); });
    return btoa(bin);
  }

  function allowsAllInline(values, type) {
    var allow = false;
    for (var i = 0; i < values.length; i++) {
      var e = classify(values[i]);
      if (e.kind === "nonce" || e.kind === "hash") return [false, e.raw + " is present, so 'unsafe-inline' is ignored"];
      if ((type === "script" || type === "script attribute" || type === "navigation") && e.value === "'strict-dynamic'")
        return [false, "'strict-dynamic' is present, so 'unsafe-inline' is ignored for scripts"];
      if (e.value === "'unsafe-inline'") allow = true;
    }
    return allow ? [true, "'unsafe-inline' allows all inline behavior"] : [false, "no 'unsafe-inline'"];
  }

  function normHash(h) {
    h = h.trim().replace(/^'|'$/g, "");
    var i = h.indexOf("-");
    return h.slice(0, i).toLowerCase() + "-" + h.slice(i + 1).replace(/-/g, "+").replace(/_/g, "/");
  }

  function elementMatches(values, type, req) {
    var steps = [], r = allowsAllInline(values, type);
    steps.push(r[1]);
    if (r[0]) return [true, steps];
    if ((type === "script" || type === "style") && req.nonce) {
      if (nonceMatches(req.nonce, values)) { steps.push("nonce '" + req.nonce + "' matches a nonce-source"); return [true, steps]; }
      steps.push("nonce '" + req.nonce + "' matches no nonce-source");
    } else if (req.nonce) steps.push("nonces apply only to <script> and <style> elements, not attributes or javascript: URLs");
    var uh = values.some(function (v) { return v.toLowerCase() === "'unsafe-hashes'"; });
    if (type === "script" || type === "style" || uh) {
      if (type === "script" && req.parser_inserted === false && values.some(function (v) { return v.toLowerCase() === "'strict-dynamic'"; })) {
        steps.push("'strict-dynamic' allows a script element that is not parser-inserted");
        return [true, steps];
      }
      var cands = [];
      if (req.hash) cands.push(normHash(req.hash));
      if (req.source !== undefined && req.source !== null) cands.push("sha256-" + sha256b64(req.source));
      for (var i = 0; i < values.length; i++) {
        var e = classify(values[i]);
        if (e.kind === "hash" && cands.indexOf(e.algorithm + "-" + e.value.replace(/-/g, "+").replace(/_/g, "/")) >= 0) {
          steps.push("hash " + e.raw + " matches the inline content"); return [true, steps];
        }
      }
      steps.push(cands.length ? "no hash-source matches the inline content" : "no inline source or hash given to compare against hash-sources");
    } else steps.push("hashes apply to attributes and javascript: URLs only with 'unsafe-hashes'");
    return [false, steps];
  }

  function effective(kind) {
    if (kind === "prefetch") return "default-src";
    if (INLINE[kind]) return INLINE[kind][1];
    if (NOFB[kind]) return NOFB[kind];
    if (kind === "eval") return "script-src";
    if (Object.prototype.hasOwnProperty.call(DEST, kind)) return DEST[kind];
    throw new Error("unknown request kind " + kind);
  }

  function has(p, n) { return Object.prototype.hasOwnProperty.call(p.directives, n); }

  function checkPolicy(policy, req, origin) {
    var kind = req.kind.toLowerCase(), name = effective(kind), steps = [];
    function done(ok, d) { return {allowed: ok, directive: d, steps: steps, disposition: policy.disposition}; }
    var rc = req.redirect_count || 0, vals, d, r;
    if (kind === "eval") {
      d = has(policy, "script-src") ? "script-src" : has(policy, "default-src") ? "default-src" : null;
      if (!d) { steps.push("no script-src or default-src: eval is not restricted"); return done(true, null); }
      steps.push("eval checks " + d + " (string compilation uses script-src, then default-src)");
      if (policy.directives[d].some(function (v) { return v.toLowerCase() === "'unsafe-eval'"; })) {
        steps.push("'unsafe-eval' is present"); return done(true, d);
      }
      steps.push("'unsafe-eval' is absent"); return done(false, d);
    }
    if (NOFB[kind] || kind === "prefetch") {
      if (!has(policy, name)) {
        steps.push(kind === "prefetch" ? "prefetch uses default-src only, which is absent" : "no " + name + " directive and it has no fallback: allowed");
        return done(true, null);
      }
      r = urlMatchesList(parseUrl(req.url), policy.directives[name], origin, rc);
      steps.push.apply(steps, r[1]); return done(r[0], name);
    }
    var chain = FALLBACK[name] || [], found = null;
    for (var i = 0; i < chain.length; i++) if (has(policy, chain[i])) { found = chain[i]; break; }
    steps.push("fallback list " + chain.join(" -> "));
    if (!found) { steps.push("none of them is present: allowed"); return done(true, null); }
    steps.push("first present: " + found);
    vals = policy.directives[found];
    var algo = found === "default-src" ? name : found;
    if (INLINE[kind]) { r = elementMatches(vals, INLINE[kind][0], req); steps.push.apply(steps, r[1]); return done(r[0], found); }
    var u = parseUrl(req.url), dest = Object.prototype.hasOwnProperty.call(ALIASES, kind) ? ALIASES[kind] : kind;
    if (algo === "script-src" || algo === "script-src-elem") {
      if (!SCRIPT_LIKE[dest]) { steps.push("destination '" + dest + "' is not script-like, so the script checks pass it"); return done(true, found); }
      if (nonceMatches(req.nonce, vals)) { steps.push("nonce '" + req.nonce + "' matches a nonce-source"); return done(true, found); }
      if (req.nonce) steps.push("nonce '" + req.nonce + "' matches no nonce-source");
      if (req.integrity && integrityMatches(req.integrity, vals)) { steps.push("integrity metadata is a subset of the listed hash-sources"); return done(true, found); }
      if (vals.some(function (v) { return v.toLowerCase() === "'strict-dynamic'"; })) {
        if (req.parser_inserted !== false) {
          steps.push("'strict-dynamic': parser-inserted script without a matching nonce or hash is blocked; host, scheme, 'self' and 'unsafe-inline' are ignored");
          return done(false, found);
        }
        steps.push("'strict-dynamic': script inserted by trusted script (not parser-inserted) is allowed");
        return done(true, found);
      }
    } else if ((algo === "style-src" || algo === "style-src-elem") && nonceMatches(req.nonce, vals)) {
      steps.push("nonce '" + req.nonce + "' matches a nonce-source"); return done(true, found);
    }
    r = urlMatchesList(u, vals, origin, rc);
    steps.push.apply(steps, r[1]);
    return done(r[0], found);
  }

  function evaluate(policies, req, self) {
    var o = originOf(parseUrl(self));
    if (!o) throw new Error("self URL has no origin");
    var per = policies.map(function (p) { return checkPolicy(p, req, o); });
    var allowed = per.every(function (d) { return d.disposition !== "enforce" || d.allowed; });
    var reported = per.some(function (d) { return d.disposition === "report" && !d.allowed; });
    return {allowed: allowed, reported: reported, effective: effective(req.kind.toLowerCase()), per: per};
  }

  return {parseList: parseList, evaluate: evaluate, classify: classify, sha256b64: sha256b64};
})();
if (typeof module !== "undefined") module.exports = CSPEval;
