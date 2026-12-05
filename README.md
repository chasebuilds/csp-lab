# csp-lab

An offline analyzer for Content-Security-Policy and other HTTP security headers. It reads
**saved** traffic (HAR files or raw header dumps) or a policy string you type, parses CSP the
way the W3C CSP Level 3 draft describes, explains whether a given request would load, and flags
weak configurations with a severity, an explanation and a fix.

- **Never fetches anything.** There is no network code in the package. You bring the HAR or the
  headers; csp-lab only reads files.
- Python standard library only at runtime. Python 3.11 or newer.
- Outputs: text, JSON, SARIF 2.1.0, and a self-contained HTML report (no fonts, scripts or styles
  from the web; the page sends its own strict CSP in a meta tag, built from hashes of its own
  inline script and style).

![Overview](docs/report-overview.png)

| "Would this load?" panel | Same panel, dark theme |
|---|---|
| ![Evaluator](docs/report-evaluator.png) | ![Evaluator, dark](docs/report-evaluator-dark.png) |

The screenshots show reports on **synthetic** HAR files from `csp-lab generate`. Every host is
on `example.com`, `example.net` or `.test`, and every value is made up.

## Install

```sh
pip install -e .          # runtime: no dependencies
pip install -e ".[dev]"   # pytest and ruff
```

## Usage

```sh
# Analyze saved traffic (HAR or header dumps), any output format
csp-lab analyze capture.har
csp-lab analyze capture.har --format html -o out/report.html --suggest
csp-lab analyze capture.har --format sarif -o out/csp.sarif --fail-on high
csp-lab analyze examples/headers.txt

# Analyze a policy string as if a page at --url served it
csp-lab analyze --policy "default-src 'self'; script-src 'self' 'unsafe-inline'" --url https://site.example.com/

# Would this request load? Prints every step of the decision.
csp-lab check --policy "script-src 'nonce-abc' 'strict-dynamic'" --self https://site.example.com/ \
  --kind script --url https://cdn.example.net/app.js
csp-lab check --policy "script-src 'unsafe-inline' 'nonce-abc'" --kind inline-script
csp-lab check --policy "script-src 'unsafe-hashes' 'sha256-...'" --kind script-attr --source "doThing()"

# What got looser or stricter between two policies (by directive and by probe requests)
csp-lab diff --old "script-src 'self'" --new "script-src 'self' https:"

# Suggest a strict nonce-based policy from the resources a HAR shows
csp-lab suggest capture.har

# Synthetic data, scoring, and the hand-written evaluator cases
csp-lab generate --seed 1 --sites 40 --out out/gen
csp-lab eval --seeds 1 2 3
csp-lab conformance
```

`check` exits 0 when the request is allowed and 1 when it is blocked. `analyze --fail-on LEVEL`
exits 1 when a finding at that severity or above exists, for CI use.

Request kinds for `check`: fetch destinations (`script`, `style`, `image`, `font`, `fetch`,
`iframe`, `object`, `worker`, `serviceworker`, `manifest`, `video`, ...), inline checks
(`inline-script`, `script-attr`, `navigation` for `javascript:` URLs, `inline-style`,
`style-attr`), `eval`, `prefetch`, and the no-fallback directives (`frame-ancestor`, `form`,
`base`).

### Header dump format

Blocks separated by blank lines. `@url` sets the URL, an optional status line sets the
status, `Name: value` lines are response headers, and lines starting with `>` are request
headers (needed for the CORS and cache checks). See `examples/headers.txt`.

## What it implements

### CSP parsing (CSP3 2.2.1 and 2.2.2)

- Split on `;`, trim ASCII whitespace, skip empty and non-ASCII tokens, take the directive name
  up to the first whitespace, ASCII-lowercase it, ignore a duplicate directive (the first one
  wins), split the value on ASCII whitespace.
- Each comma-separated value of each `Content-Security-Policy` header is its own enforced policy;
  `Content-Security-Policy-Report-Only` values are report-only policies. Policies with no
  directives are dropped.
- Source expressions are classified with the CSP3 grammar (scheme-source, host-source,
  keyword-source, nonce-source, hash-source). One consequence: `example.com:` is a
  scheme-source, because `scheme-part` allows dots.

### Evaluator

Algorithms from the CSP3 Editor's Draft, cited by name:

- *Get the effective directive for request* and *for inline checks*, then *Get fetch directive
  fallback list* (for example `script-src-elem -> script-src -> default-src`,
  `worker-src -> child-src -> script-src -> default-src`, `frame-src -> child-src -> default-src`).
  `default-src` runs the effective directive's own check with its value, so a worker that falls
  back to `script-src` gets the nonce and `'strict-dynamic'` logic, and one that falls back to
  `default-src` gets plain URL matching.
- *Does url match expression*: `*` covers HTTP(S) and the page's own scheme only; scheme-part
  matching allows `http -> https`, `ws -> wss/http/https`, `wss -> https`; schemeless host
  sources follow the page scheme; `*.example.com` matches subdomains but not the apex; IP
  addresses never match a host-source; port matching with defaults and `*`; path matching where a
  trailing `/` means prefix and no trailing slash means exact, with percent-decoding, and paths
  ignored after a redirect.
- `'self'`: same origin, or same host with the secure upgrade (`http -> https`, `-> wss`) on the
  same or default port; never `blob:`.
- *Script directives pre-request check*: nonce first, then SRI integrity metadata (must be a
  subset of the listed hashes), then `'strict-dynamic'` (parser-inserted script is blocked;
  script inserted by trusted script is allowed; host, scheme, `'self'` and `'unsafe-inline'` are
  ignored), then URL matching.
- *Does a source list allow all inline behavior*: `'unsafe-inline'` is ignored when a nonce or
  hash is present, and for scripts when `'strict-dynamic'` is present.
- *Does element match source list*: nonces only for `<script>` and `<style>` elements; hashes
  for attributes and `javascript:` URLs only with `'unsafe-hashes'`; base64url hashes are
  normalized.
- Eval checks `script-src`, then `default-src` (not `script-src-elem`).
- Multiple policies: every enforced policy must allow (intersection); report-only policies only
  report.

### Weakness rules

Run `csp-lab analyze --format json` or open the Rules view of the HTML report for the full
catalog. CSP rules: `CSP-MISSING`, `CSP-OBJECT-SRC`, `CSP-BASE-URI`, `CSP-UNSAFE-INLINE`,
`CSP-UNSAFE-EVAL`, `CSP-WILDCARD-SCRIPT`, `CSP-BROAD-HOST`, `CSP-RISKY-HOST` (heuristic),
`CSP-FRAMING`, `CSP-XFO-ONLY`, `CSP-REPORT-ONLY`, `CSP-NONCE-REUSE`, `CSP-NONCE-WEAK`,
`CSP-DEPRECATED`, `CSP-UNKNOWN-DIRECTIVE`, `CSP-DUPLICATE`, `CSP-INVALID-SOURCE`. Other
headers: `HSTS-*`, `XCTO-MISSING`, `REFERRER-*`, `PP-*` (Permissions-Policy is parsed as a
structured-field dictionary), `COOP-*`, `COEP-INVALID`, `CORP-INVALID`, `CORS-*`, `COOKIE-*`,
`CACHE-AUTH`.

When a response carries several enforced policies, the "how permissive is it" rules
(`CSP-OBJECT-SRC`, `CSP-BASE-URI`, `CSP-UNSAFE-INLINE`, `CSP-UNSAFE-EVAL`, wildcard and host
rules) fire only when every policy has the weakness, since the browser enforces all of them.

`CSP-RISKY-HOST` uses a small data file (`src/csp_lab/data/risky_script_hosts.json`) of public
package CDNs, shared storage hosts and two synthetic fixtures. It is a **heuristic**: being on
the list means other people can publish content there, not that a bypass is proven.

## Evaluation on synthetic data

`csp-lab generate` writes HAR files for fake sites with seeded faults and a `labels.json` that
lists the faults and the rule ids each should trigger. About a quarter of the sites are
hardened (no faults). `csp-lab eval` scores each rule at site level over three seeds.

**Read these numbers with care.** The data is synthetic, and one author wrote both the
generator and the analyzer. A perfect score only shows that each check fires on the specific
faults it was written to catch, and stays quiet on the hardened template. It says nothing about
accuracy on real traffic.

Seeds 1, 2, 3: 120 synthetic sites, 31 hardened. Findings on hardened sites (false positives): 0.

| Rule | TP | FP | FN | Precision | Recall |
|---|---:|---:|---:|---:|---:|
| CACHE-AUTH | 7 | 0 | 0 | 1.00 | 1.00 |
| COOKIE-HTTPONLY | 6 | 0 | 0 | 1.00 | 1.00 |
| COOKIE-PREFIX | 6 | 0 | 0 | 1.00 | 1.00 |
| COOKIE-SAMESITE-MISSING | 8 | 0 | 0 | 1.00 | 1.00 |
| COOKIE-SAMESITE-NONE | 5 | 0 | 0 | 1.00 | 1.00 |
| COOKIE-SECURE | 5 | 0 | 0 | 1.00 | 1.00 |
| COOP-MISSING | 8 | 0 | 0 | 1.00 | 1.00 |
| CORS-NULL | 6 | 0 | 0 | 1.00 | 1.00 |
| CORS-REFLECT | 11 | 0 | 0 | 1.00 | 1.00 |
| CSP-BASE-URI | 13 | 0 | 0 | 1.00 | 1.00 |
| CSP-BROAD-HOST | 10 | 0 | 0 | 1.00 | 1.00 |
| CSP-DEPRECATED | 6 | 0 | 0 | 1.00 | 1.00 |
| CSP-DUPLICATE | 8 | 0 | 0 | 1.00 | 1.00 |
| CSP-FRAMING | 9 | 0 | 0 | 1.00 | 1.00 |
| CSP-INVALID-SOURCE | 5 | 0 | 0 | 1.00 | 1.00 |
| CSP-MISSING | 2 | 0 | 0 | 1.00 | 1.00 |
| CSP-NONCE-REUSE | 7 | 0 | 0 | 1.00 | 1.00 |
| CSP-NONCE-WEAK | 4 | 0 | 0 | 1.00 | 1.00 |
| CSP-OBJECT-SRC | 6 | 0 | 0 | 1.00 | 1.00 |
| CSP-REPORT-ONLY | 2 | 0 | 0 | 1.00 | 1.00 |
| CSP-RISKY-HOST | 5 | 0 | 0 | 1.00 | 1.00 |
| CSP-UNKNOWN-DIRECTIVE | 7 | 0 | 0 | 1.00 | 1.00 |
| CSP-UNSAFE-EVAL | 4 | 0 | 0 | 1.00 | 1.00 |
| CSP-UNSAFE-INLINE | 4 | 0 | 0 | 1.00 | 1.00 |
| CSP-WILDCARD-SCRIPT | 11 | 0 | 0 | 1.00 | 1.00 |
| CSP-XFO-ONLY | 4 | 0 | 0 | 1.00 | 1.00 |
| HSTS-INVALID | 6 | 0 | 0 | 1.00 | 1.00 |
| HSTS-MISSING | 6 | 0 | 0 | 1.00 | 1.00 |
| HSTS-PRELOAD | 8 | 0 | 0 | 1.00 | 1.00 |
| HSTS-SHORT | 6 | 0 | 0 | 1.00 | 1.00 |
| PP-INVALID | 10 | 0 | 0 | 1.00 | 1.00 |
| PP-WILDCARD | 8 | 0 | 0 | 1.00 | 1.00 |
| REFERRER-UNSAFE | 11 | 0 | 0 | 1.00 | 1.00 |
| XCTO-MISSING | 7 | 0 | 0 | 1.00 | 1.00 |

Rules that the generator never seeds (`CORS-WILDCARD-CREDS`, `COEP-INVALID`, `CORP-INVALID`,
`COOP-INVALID`, `REFERRER-INVALID`) are covered by unit tests only.

The first eval run found one real disagreement: `CORS-REFLECT` missed 2 of 11 sites. The
generator's "attacker" origin was on `example.net`, which is the same site as the fake sites on
`example.net`, so the analyzer was right not to call it cross-site. The generator now uses a
`.test` attacker origin.

## Conformance cases

`src/csp_lab/data/conformance.json` holds 68 hand-written evaluator cases. Each names the CSP3
algorithm or spec example it comes from (the multiple-policies example, the
"allow all inline behavior" examples, path-part and host-part matching notes, `'self'`
upgrades, fallback lists, `'strict-dynamic'`, `'unsafe-hashes'`, integrity metadata, eval).
Example hosts from the spec are swapped for `example.com` / `example.net` / `example.org`
stand-ins. `csp-lab conformance` runs them; the test suite runs them through both the Python
evaluator and, when Node.js is installed, the JavaScript port used by the HTML report. The
report itself replays the cases on load and shows whether the JavaScript port agrees with the
Python verdicts baked into the page.

### A spec note

The informative "Changes from Level 2" section says `http://example.com:80` matches
`https://example.com:443`. The normative *port-part matching* algorithm in the draft read for
this project does not allow that (port `80` against a URL whose port is the https default
`443` is "Does Not Match"). csp-lab follows the algorithm; the conformance case
`port-80-upgrade-443` records the choice.

## Limits

- Offline only: csp-lab judges the headers you give it. It cannot see `<meta>` policies inside
  HTML bodies, the real response for a URL, or what a browser actually does.
- Browsers differ from the spec in places, and the spec is a moving Editor's Draft. Verdicts
  follow the algorithms as read, not any one browser.
- Inline checks assume the element is nonceable; the HTML-level nonce hijacking checks are out
  of scope. Trusted Types, `sandbox`, `webrtc`, `wasm-unsafe-eval` and navigation checks
  (`form-action` redirects) are parsed but not evaluated in depth.
- The intersection logic for multiple policies is per rule, not a full set-intersection of
  source lists.
- "Same site" for CORS uses the last two host labels; there is no public-suffix list (stdlib
  only), so hosts under multi-label suffixes can be misjudged.
- `COOKIE-HTTPONLY` and the cache check decide what counts as a session cookie by name.
- The risky-host list is short and hand-picked from general knowledge; entries were not each
  verified.
- The JavaScript port hashes inline content with SHA-256 only. Paste a precomputed hash for
  sha384 or sha512.
- The `CSP-DEPRECATED` list of obsolete directive names (beyond `report-uri`, which CSP3 marks
  deprecated) is from general knowledge of older drafts, not from the CSP3 text.

## Sources read for this project

- W3C, Content Security Policy Level 3, Editor's Draft: https://w3c.github.io/webappsec-csp/
  (read from its source file in the w3c/webappsec-csp repository). Section numbers 2.2.1,
  2.2.2 and 2.3.1 were checked against the published TR copy at https://www.w3.org/TR/CSP3/;
  other algorithms are cited by name.
- HSTS preload submission requirements: https://hstspreload.org/
- Cookie prefixes and `SameSite=None` handling, RFC 6265bis draft:
  https://httpwg.org/http-extensions/draft-ietf-httpbis-rfc6265bis.txt
- Structured Field Values (dictionary parsing for Permissions-Policy), RFC 9651:
  https://www.rfc-editor.org/rfc/rfc9651.txt
- SARIF 2.1.0 JSON schema: https://www.schemastore.org/sarif-2.1.0.json

Value sets for Referrer-Policy, COOP, COEP and CORP, and the list of powerful
Permissions-Policy features, come from general knowledge and were not re-read for this build.

## Development

```sh
pip install -e ".[dev]"
python -m ruff check .
python -m pytest -q
```

Tests write only to pytest's `tmp_path`. CI runs ruff and pytest on Ubuntu and Windows with
Python 3.11 and 3.14.

## Related projects

- [nginx-lint](https://github.com/chasebuilds/nginx-lint): offline nginx config auditor with SARIF output

## License

MIT, see `LICENSE`.
