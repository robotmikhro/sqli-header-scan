# sqli-header-scan

Bug-bounty grade **header-based SQL injection** scanner. Multi-path, multi-DBMS,
time-based + error-based + simple boolean-based detection, full raw evidence capture,
Burp-ready request export, proxy/randomize/timestamp/resume.

Built for authorized security testing (bug bounty / pentest). Only run against
systems you are authorized to test.

---

## What it does

- Injects SQLi payloads into HTTP headers: `User-Agent`, `X-Forwarded-For`,
  `X-Client-IP`, `X-Real-IP`, `X-Forwarded-Host`, `X-Original-URL`, `Referer`,
  `Forwarded` (configurable).
- Tests multiple methods: `GET`, `POST`, `PUT`, `OPTIONS`, `HEAD`, `PATCH`.
- Tests 10 default paths: `/`, `/admin`, `/v1`, `/v2`, `/api`, `/login`,
  `/auth`, `/administrator`, `/api/auth/login`, `/api/config` (override with
  `--paths`/`--paths-file`), or any full URL list from a crawler/wayback.
- **Time-based detection** with strict verification: baseline vs `SLEEP(6)` vs
  false-condition (`if(1=2)`) vs `SLEEP(3)` vs `SLEEP(0)`, medians and
  proportionality. `confirmed` requires status/body equality for static pages;
  body-reflected/dynamic pages skip body-hash and require a second template
  (default) or >=2 independent templates (`--all-time-templates`). An initial
  attack with a status change (e.g. 200→500) is `unverified-status` even without
  a timing candidate; baseline 500 is marked `baseline_500` and needs >=2
  confirmed templates in all-time mode.
- **Error-based detection**: SQL-error regex on response body + headers.
  Default tests 3 payloads (`'`, `"`, `')`) even if the first misses;
  `--all-error-payloads` tests all standard payloads (plus IP-prefixed variants for IP headers). One hit with a clean control is
  `error-possible` (lead); >=2 hits is `error-probable`.
- **Simple boolean-based blind**: true/false payload pairs (including the
  `-5127 OR 2687=2687` / `...2688` shape from HackerOne #2597543), repeated
  rounds, stable-baseline comparison. Body-reflected/dynamic pages are
  `unverified-reflected`/`unverified-dynamic` (not clean). A match caused by a
  status change is labeled `status_changed=true` / `match_basis=status` (or
  `status+body`) in `verification`; still a lead, verify manually. Verdict is
  `boolean-probable` (lead), not auto-confirmed.
- DBMS payload sets: MySQL, PostgreSQL, MSSQL, Oracle.
- Encoders: `raw`, `url`, `double` (WAF/normalization bypass).
- Full evidence: `--capture-all` saves a raw request+response for every probe
  (files `0600`, dir `0700`), with a **Burp Repeater-ready** request line.
- Per-host sequential requests so time-based timing is not skewed by parallel
  traffic; threads only across hosts.

---

## Install

Requirements: Python 3.8+.

```bash
git clone https://github.com/robotmikhro/sqli-header-scan.git
cd sqli-header-scan
pip install -r requirements.txt
```

Or without pip:

```bash
pip install requests urllib3
```

Verify:

```bash
python3 scanner.py --help
```

---

## Quick start

```bash
# one host, 10 default paths (/, /admin, /v1, /v2, /api, /login, /auth, /administrator, /api/auth/login, /api/config), GET, User-Agent, MySQL
python3 scanner.py -f targets.txt

# multi-path + multi-header + multi-DBMS
python3 scanner.py -f targets.txt \
  --paths /,/api,/v1,/v2,/api/v1,/api/v2 \
  --methods GET,POST \
  --headers User-Agent,X-Forwarded-For,X-Real-IP \
  --dbms mysql,postgres \
  --time-based --error-based

# full evidence capture + Burp export + timestamped output
python3 scanner.py -f targets.txt \
  --paths /,/api,/v1,/v2 \
  --capture-all --full-jsonl --timestamp \
  --evidence-dir evidence/raw \
  --out results.jsonl --vuln confirmed.txt --leads leads.txt
```

`targets.txt` = one host or base URL per line (comments with `#` ignored):

```
api.example.com
https://console.example.com
# staging.example.com
```

---

## Modes

### 1) Time-based (default)

Detects blind SQLi by response delay.

```bash
python3 scanner.py -f targets.txt --time-based
```

Options:

| Flag | Default | Meaning |
|---|---|---|
| `--time-based` / `--no-time` | on | enable/disable time-based |
| `--verify-rounds` | 5 | verification rounds per candidate |
| `--candidate-samples` | 2 | extra attack samples before full verification (gate) |
| `--candidate-baseline-samples` | 1 | extra baseline samples before full verification (gate) |
| `--candidate-delta` | 3.5 | attack must exceed baseline by this many seconds |
| `--candidate-min` | 4.5 | minimum attack elapsed seconds |
| `--confirm-delta` | 3.5 | SLEEP6 median must exceed baseline by this |
| `--confirm-ratio` | 1.2 | SLEEP3 must be >= baseline + this many seconds (absolute, legacy name) |
| `--negative-tolerance` | 1.5 | SLEEP0 / false-condition tolerance |
| `--all-time-templates` / `--all-payloads` | off | all time templates per DBMS (standard + IP-prefixed for IP headers) |
| `--allow-status-change` | off | skip status equality (500/200 etc.); otherwise unverified-status |
| `--allow-dynamic-body` | off | use body-length tolerance instead of hash |
| `--body-len-tolerance` | 0.1 | allowed length delta with `--allow-dynamic-body` |
| `--no-second-template` | off | disable second/cross-template confirmation |

> If `--timeout` is below 9s while time-based testing is enabled, the tool raises it to 9s.
> A `SLEEP(6)` attack must be allowed to finish; a 5–6s timeout turns a real
> vulnerability into a false negative.

The initial candidate is gated by `--candidate-samples` (default 2 attack) +
`--candidate-baseline-samples` (default 1) before full verification, avoiding a
verification storm on a one-off network spike. A failed gate is
`candidate-false-positive`, not 25 probes.

`confirmed` requires delay proportionality plus status/body checks:
- Static/stable baseline: status equality + body-hash equality.
- Dynamic baseline or body reflection: body-hash is skipped; a second template
  is required (default mode), or >=2 independent templates in
  `--all-time-templates` mode. If the second template is itself unverified
  (e.g. 429/network), the record is `unverified-second`, not
  `candidate-false-positive`.
- IP headers (`X-Forwarded-For`, `X-Client-IP`, `X-Real-IP`) use IP-prefixed
  payloads first; `--all-time-templates`/`--all-error-payloads` test both
  IP-prefixed and standard variants.
- Status change (including 500) and body mismatch are `unverified-status` /
  `unverified-body`, not `clean` or `confirmed`. `--allow-status-change` /
  `--allow-dynamic-body` are explicit overrides. An initial time attack with a
  status change (even with no delay/candidate) is `unverified-status`
  (`reason=attack-status`); verification checks status before timing, so a
  status change is `unverified-status` even if delay is not confirmed.
- `500` stays reachable (`state=ok`), not `untested`; error-based still runs.
  Records carry `baseline_status` and `baseline_500`; a baseline-500 endpoint
  remains testable, but in `--all-time-templates` mode a single confirmed
  template is downgraded to `unverified-status`
  (`single-template-baseline-500`) unless another template also confirms.

### 2) Error-based

Detects visible SQL errors in the response (body or headers).

```bash
python3 scanner.py -f targets.txt --error-based
```

Runs once per combination (primary DBMS). Default sends the first 3 payloads
(`'`, `"`, `')`); `--all-error-payloads` sends all standard payloads (plus IP variants for IP headers). For IP headers
(`X-Forwarded-For`, `X-Client-IP`, `X-Real-IP`) the first variants and the control
are IP-prefixed (`1.2.3.4...`), so permissive IP validators do not drop them.
A control payload is sent after the first hit:
- `>=2` hits → `error-probable`
- `1` hit with clean control → **`error-possible`**
Both are leads written to `--leads`, never `--vuln`; review the samples.
`500` responses are still tested; a 500 without matching SQL-error text is not
an error-based hit. If any payload changes status from baseline, the record is
`unverified-status` (`status_changed=true`, `baseline_status`) unless
`--allow-status-change`; with SQL-error text it remains
`error-possible`/`error-probable`.

### 2b) Boolean-based (simple)

```bash
python3 scanner.py -f targets.txt --boolean-based --headers User-Agent
```

Sends true/false pairs per configured header and repeats `--boolean-rounds`
(default 3). By default it stops at the first matching pair; use
`--all-boolean-pairs` to test all pairs (5 standard; 8 for IP headers). A pair is reported as
`boolean-probable` only when the baseline is stable, true/false differ
consistently, and one side matches the baseline. Body reflection returns
`unverified-reflected`; dynamic baselines return `unverified-dynamic`; neither
is reported as `clean`. If the matching difference comes from a status change,
`verification` records `status_changed=true` and `match_basis=status` (or
`status+body`); it remains a lead and must be verified manually. With
`--boolean-rounds 1` the tool still takes one extra baseline sample to test
stability. This is a simple heuristic, not a sqlmap replacement; verify
manually.

### 3) Combined (recommended)

```bash
python3 scanner.py -f targets.txt --time-based --error-based
```

### 4) Full-evidence mode

Captures **every** probe's raw request+response, not just findings.

```bash
python3 scanner.py -f targets.txt --capture-all \
  --evidence-dir evidence/raw --max-body 200000
```

Each file contains:

```
BURP_REQUEST
POST /api/auth/login?x=1 HTTP/1.1
Host: api.example.com
User-Agent: ...
Cookie: ...

test=test

RESPONSE
ok=True status=200 elapsed=0.03 len=1234 hash=...
...response headers...

body=<response body>
```

### 5) Slim / full JSONL

- Default JSONL (`--out`) stores only `ok/status/elapsed/len/hash`.
- `--full-jsonl` adds `text` (body), `headers`, `req_headers`, `req_body` to the
  JSONL. Use when you need bodies inline (file can get large and may contain
  sensitive data).

---

## Comprehensive scan (all techniques)

For **small scopes only**: all techniques, all time templates, all error payloads,
all DBMS/encoders/headers/methods.

```bash
# uses the 10 default paths; add --paths/--paths-file/--urls-file to override
HEADERS='User-Agent,X-Forwarded-For,X-Client-IP,X-Real-IP,X-Forwarded-Host,X-Original-URL,Referer,Forwarded'
python3 scanner.py -f targets.txt \
  --methods 'GET,POST,PUT,OPTIONS,HEAD,PATCH' \
  --headers "$HEADERS" \
  --dbms 'mysql,postgres,mssql,oracle' \
  --encoders 'raw,url,double' \
  --time-based --error-based --boolean-based \
  --all-time-templates --all-error-payloads --all-boolean-pairs \
  --verify-rounds 5 --boolean-rounds 3 \
  --timeout 12 --delay 0.1 --jitter 0.1 --threads 8 \
  --out all.jsonl --vuln confirmed.txt --leads leads.txt \
  --unverified unverified.txt \
  --evidence-dir evidence/all
```

> Do not put `--headers` on a line by itself: the value must follow on the same
> line (or after a trailing `\`), otherwise argparse sees a missing argument.

Scale: 1 URL x 1 path = **576 jobs / 12,024 base requests** (IP headers add
IP-prefixed variants); the 10 default paths = **5,760 jobs / 120,240 base** per
target. The command above uses the 10 default paths and the **200,000** default
guard: 120,240 < 200,000, so it runs **without `--max-jobs`**. For multiple
targets the base multiplies; split or use `--max-jobs 0`. Run `--dry-run` first.
`--force` is only for a deliberate unlimited run. Add `--capture-all`/
`--full-jsonl` only for small scopes, and `--json-body`/`--header-file`/
`--cookie-file` for body/auth.

Current-default behavior in a comprehensive run:

- **3xx** responses are `untested`/`redirect` (one precheck, no payload modes).
  Use final URLs or `--follow-redirects`.
- **429/502/503/504** stops that host by default; remaining host jobs are
  skipped. Use `--no-stop-on-blocked` for the full matrix, or wait and `--resume`
  (resume retries the untested blocked job; if still blocked it stops again).
- **`--all-time-templates`** disables per-candidate second-template; static
  pages can confirm on one template **except baseline 500**; dynamic/body-reflected
  pages and baseline 500 need >=2 confirmed templates or become
  `unverified-dynamic`/`unverified-status` (`single-template-baseline-500`).
  `unverified-second` belongs to the non-all-time default path.
- **500** stays reachable (`state=ok`); an initial attack status change is
  `unverified-status` (`attack-status`); records carry `baseline_status` and
  `baseline_500`. Error-based still runs; a 500 without SQL-error text is not an
  error hit, but a status change makes the error record `unverified-status`
  (`status_changed=true`) unless `--allow-status-change`.
- **Boolean** body reflection returns `unverified-reflected` before pair
  testing; dynamic baselines return `unverified-dynamic`; `--all-boolean-pairs`
  tests all pairs only on stable, non-body-reflected pages. Status-only matches
  are labeled `status_changed=true`/`match_basis=status`.
- **Error-based** single hit + clean control is `error-possible` (lead); >=2 is
  `error-probable`; IP headers test IP-prefixed + standard variants under
  `--all-error-payloads`.
- **Candidate gate + verification + reflection marker** are extra requests on
  top of the 120,240 base. Hosts run sequentially; `--threads` only parallelizes
  different hosts, so one host with this matrix is slow.
- **Two targets** = 240,480 base, above the 200,000 default guard: split or pass
  `--max-jobs 0`.

### What a comprehensive run actually covers

| Technique | DBMS | Notes |
|---|---|---|
| Time-based | **all selected** | DBMS-specific; 9 standard + 9 IP-prefixed for IP headers; dynamic/body-reflected uses cross-template >=2 in all-time mode |
| Error-based | **primary only** | DBMS-agnostic; 8 standard + 8 IP-prefixed for IP headers; control; 1 hit = error-possible, >=2 = error-probable |
| Boolean-based | **primary only** | DBMS-agnostic; 5 pairs + 3 IP quote-pairs for IP headers; default stops at first match; `--all-boolean-pairs` tests all on stable/non-body-reflected pages; body-reflected -> `unverified-reflected`, dynamic -> `unverified-dynamic` |
| Encoders | all selected | raw/url/double; each multiplies the job matrix |
| Headers | 8 | one at a time; Host/Cookie/Authorization are not payload-injected |
| Methods | 6 | HEAD/OPTIONS have no body; error/boolean are weak there |

Time templates are DBMS-specific, so they run for every selected DBMS. Error and
boolean payloads are generic HTTP requests; running them once is intentional.
Duplicating them per DBMS sends identical requests and adds no accuracy.

### Recommended phased workflow

Set the header list once in the shell:

```bash
HEADERS='User-Agent,X-Forwarded-For,X-Client-IP,X-Real-IP,X-Forwarded-Host,X-Original-URL,Referer,Forwarded'
```

1. **Broad pass** (fast, all hosts/URLs):

```bash
python3 scanner.py -f targets.txt --paths-file paths.txt \
  --methods GET \
  --headers 'User-Agent,X-Forwarded-For,X-Client-IP' \
  --dbms mysql --time-based --error-based \
  --timeout 10 --threads 8 --out broad.jsonl --leads broad_leads.txt
```

2. **Deep pass** on candidates/high-value hosts:

```bash
python3 scanner.py --urls-file candidates.txt \
  --methods GET,POST \
  --headers "$HEADERS" \
  --dbms mysql,postgres --encoders raw,url \
  --time-based --error-based --boolean-based \
  --all-time-templates --all-error-payloads --all-boolean-pairs \
  --verify-rounds 5 --boolean-rounds 3 \
  --timeout 12 --threads 8 --out deep.jsonl \
  --vuln deep_vuln.txt --leads deep_leads.txt \
  --unverified deep_unverified.txt
```

3. **All-DBMS time** (only time is DBMS-specific):

```bash
python3 scanner.py --urls-file time_candidates.txt \
  --methods GET --headers "$HEADERS" \
  --dbms mysql,postgres,mssql,oracle --encoders raw,url \
  --time-based --all-time-templates \
  --timeout 12 --threads 8 --out time_all.jsonl
```

4. **Body/auth-specific endpoints** (separate runs; one body per run):

```bash
python3 scanner.py --urls-file json_endpoints.txt \
  --methods POST --headers "$HEADERS" \
  --json-body '{"user":"test","password":"test"}' \
  --header-file auth_headers.txt \
  --time-based --error-based --timeout 12
```

5. **Out of scope here** (UNION, OAST, parameter/body SQLi): sqlmap with
   `--headers="User-Agent: *" --technique=BEUST`.

### Body, auth, redirects, evidence

- POST/PUT/PATCH use a form body by default; use `--json-body`/`--data` for a
  JSON/raw body. One body per run; different endpoint schemas need separate runs.
- `--header-file`/`--cookie-file` for authenticated endpoints.
- All 3xx responses are `untested`/`redirect` by default (not `clean`, no
  payload modes); `--follow-redirects` follows them when the canonical app is
  known and in-scope.
- `--capture-all` saves every probe (huge); `--full-jsonl` puts bodies into JSONL.
- `--resume` continues a long run; records are written per combination.
- `--vuln` = time confirmed only; `--leads` = error-probable/error-possible/boolean leads.

### What is not covered

- Parameter/body SQLi, UNION-based, stacked (beyond some time templates),
  out-of-band/OAST, second-order.
- Host/Cookie/Authorization header injection (static via `--header-file` /
  `--cookie-file`, not payload-injected).
- Per-path body schemas (one body per run).
- WAF/origin bypass. A 403-dominant host is **not tested**, not clean; find the
  origin IP or bypass the WAF first.

### Safety / scale checklist

- `--dry-run` first; it prints base requests and verification cost per candidate.
- 1 URL x 1 path with the full matrix = **576 jobs / 12,024 base requests**
  (IP headers add variants). The 10 default paths = **5,760 jobs / 120,240 base**
  per target. Multiply by targets; verification is extra.
- Candidate gate adds `--candidate-samples` attack + `--candidate-baseline-samples`
  baseline requests per candidate before the full verification.
- Keep `--max-jobs` finite; `0` disables the guard; `--force` is redundant with 0.
- Use `--unverified` to separate blocked/not-found/redirect/rate-limited records
  from `clean`; do not aggregate them as tested.
- On 429/502/503/504 the host is stopped by default (remaining host jobs are
  skipped); wait and `--resume`, or pass `--no-stop-on-blocked` to continue.
- Split by host/path; add `--resume`; use `--delay`/`--jitter` and `--proxy`.
- `--timeout` must exceed SLEEP(6); the tool raises <9s to 9s.
- Output parent directories are created automatically; `--out`/`--vuln`/`--leads`/`--unverified`
  must be distinct and not directories; `--evidence-dir` must not be a file or
  conflict with them.

---

## Payload coverage

| Category | Defined | Default | Full |
|---|---|---|---|
| Time templates | 9 standard + 9 IP-prefixed for IP headers | first template per selected DBMS (IP-prefixed first for IP headers) | `--all-time-templates` (both variants) |
| Error payloads | 8 standard + 8 IP-prefixed for IP headers | first 3 (IP-prefixed first for IP headers) | `--all-error-payloads` (both) |
| Boolean pairs | 5 standard + 3 IP quote-pairs for IP headers | first matching pair (IP quote-pairs first for IP headers) | `--all-boolean-pairs` (both) |
| Encoders | 3 (raw/url/double) | `--encoders` selected | same |
| Injectable headers | 8 default | `--headers` selected | same |

`--all-time-templates` does **not** enable error/boolean or add encoders/DBMS.
Error-based and boolean-based run only on the primary DBMS.

---

## Options reference

| Option | Default | Purpose |
|---|---|---|
| `-f, --file` | — | target hosts/URLs file |
| `--urls-file` | — | full URLs (crawl/wayback), tested as-is |
| `--paths` | 10 default paths | comma-separated paths |
| `--paths-file` | — | file with one path per line (overrides `--paths`; `#` comments ignored, leading `/` normalized) |
| `--methods` | GET,POST,PUT,OPTIONS,HEAD,PATCH | methods |
| `--headers` | 8 common headers | headers to inject |
| `--dbms` | mysql | mysql,postgres,mssql,oracle |
| `--time-based` / `--no-time` | on | enable/disable time-based detection |
| `--error-based` | off | error-based detection |
| `--all-time-templates` / `--all-payloads` | off | all time templates per DBMS (standard + IP-prefixed for IP headers) |
| `--all-error-payloads` | off | all error payloads (standard + IP-prefixed for IP headers) |
| `--header "K: V"` | — | static header (auth/cookie), repeatable |
| `--header-file` | — | file of static `K: V` headers |
| `--cookie VALUE` / `--cookie-file` | — | Cookie value (file preferred) |
| `--data BODY` | — | raw body for POST/PUT/PATCH |
| `--json-body JSON` | — | JSON body (sets `Content-Type: application/json`) |
| `--boolean-based` | off | simple boolean-based blind pairs |
| `--boolean-rounds N` | 3 | rounds per boolean pair |
| `--all-boolean-pairs` | off | all boolean pairs (standard + IP quote-pairs for IP headers) |
| `--proxy URL` | — | HTTP(S) proxy, e.g. `http://127.0.0.1:8080` |
| `--threads N` | 4 | parallel hosts (each host sequential) |
| `--delay S` | 0.2 | delay between requests |
| `--jitter S` | 0.1 | random jitter |
| `--timeout S` | 10 | request timeout |
| `--verify-rounds N` | 5 | verification rounds per time candidate |
| `--candidate-samples N` | 2 | extra attack samples before full verification |
| `--candidate-baseline-samples N` | 1 | extra baseline samples before full verification |
| `--candidate-delta S` | 3.5 | attack-baseline delay delta to consider a candidate |
| `--candidate-min S` | 4.5 | minimum attack elapsed seconds |
| `--confirm-delta S` | 3.5 | SLEEP6 median must exceed baseline by this |
| `--confirm-ratio S` | 1.2 | SLEEP3 must exceed baseline by this many seconds (absolute, legacy name) |
| `--negative-tolerance S` | 1.5 | SLEEP0/false-condition tolerance |
| `--follow-redirects` | off | follow redirects |
| `--no-stop-on-blocked` | off | continue host after 429/502/503/504 (default: stop host, resume later) |
| `--randomize` | off | shuffle host/job order |
| `--seed N` | — | seed for `--randomize` |
| `--timestamp` | off | append `YYYYmmdd-HHMMSS` to out/vuln/leads/unverified names |
| `--out FILE` | header_sqli_results.jsonl | JSONL output |
| `--vuln FILE` | header_sqli_confirmed.txt | confirmed findings only |
| `--leads FILE` | header_sqli_leads.txt | error-probable / error-possible / boolean-probable leads |
| `--unverified FILE` | header_sqli_unverified.txt | untested/unverified records (blocked/404/redirect/network/probe errors, unverified-body/status/dynamic/reflected/second) |
| `--allow-status-change` | off | skip status equality; time/error status change becomes unverified-status otherwise |
| `--allow-dynamic-body` | off | use body-length tolerance instead of hash (otherwise dynamic/reflection auto-skips) |
| `--body-len-tolerance` | 0.1 | allowed body length delta with `--allow-dynamic-body` |
| `--no-second-template` | off | disable second/cross-template confirmation |
| `--evidence-dir DIR` | header_sqli_evidence | raw evidence dir (0700/0600) |
| `--capture-all` | off | raw evidence for every probe |
| `--max-body N` | 200000 | max response chars stored per body |
| `--max-jobs N` | 200000 | refuse larger base-request scans unless `--force` (verification/gate extra) |
| `--force` | off | ignore `--max-jobs` |
| `--resume` | off | skip covered tested combinations; retry untested/unverified (per mode) |
| `--dry-run` | off | print plan, no requests |

---

## Examples

**Authenticated endpoint via Burp:**

```bash
python3 scanner.py -f targets.txt \
  --paths /gateway/root/iam/getProfile --methods POST \
  --headers X-Forwarded-For,User-Agent \
  --header-file auth_headers.txt \
  --proxy http://127.0.0.1:8080 \
  --dbms mysql --time-based --error-based
```

**Crawler output (full URLs with query):**

```bash
python3 scanner.py --urls-file gau_nebius.txt \
  --methods GET,POST \
  --headers User-Agent,X-Forwarded-For,X-Real-IP,X-Forwarded-Host,Referer \
  --dbms mysql,postgres --encoders raw,url \
  --capture-all --out results.jsonl --vuln confirmed.txt --leads leads.txt
```

**JSON API endpoint (needs a valid body):**

```bash
python3 scanner.py -f targets.txt \
  --paths /api/auth/login --methods POST \
  --headers X-Forwarded-For,User-Agent \
  --json-body '{"user":"test","password":"test"}' \
  --time-based --error-based --timeout 10
```

**Boolean-based blind (User-Agent, report-style):**

```bash
python3 scanner.py -f targets.txt \
  --paths / --methods GET --headers User-Agent \
  --boolean-based --boolean-rounds 3 --timeout 10
```

**Randomized, rate-limited, evidence-safe:**

```bash
python3 scanner.py -f targets.txt \
  --randomize --seed 1337 --delay 0.5 --jitter 0.3 \
  --capture-all --evidence-dir evidence/raw --timestamp
```

---

## Output

- `--out` JSONL: one record per attempt with `state` (reachability),
  `verdict` (detection), `reason`, `coverage`, and `config`; verdicts include
  `clean`, `confirmed`, `error-probable`, `error-possible`,
  `boolean-probable`, `candidate-false-positive`, `unverified-*`, `untested`.
- `--vuln`: **confirmed** findings only.
- `--leads`: **error-probable**, **error-possible**, and **boolean-probable** leads only (manual review; not confirmed).
- `--unverified`: **untested**/`unverified-*` records (blocked, 404, redirect,
  auth-required, method-not-allowed, rate-limited, unavailable, network error,
  `unverified-status`, `unverified-body`, `unverified-dynamic`,
  `unverified-reflected`, `unverified-second`).
- `--evidence-dir`: raw request/response files (`--capture-all`), plus a
  consolidated `finding_<hash>.txt` per finding.
- Parent directories for `--out`, `--vuln`, `--leads`, and `--unverified` are
  created automatically. Those paths must be distinct and must not be
  directories; `--evidence-dir` must not be a file or conflict with them.
- JSONL records include `coverage` and `config`; evidence files include `config`.
- Time/error/boolean records include `baseline_status` and `baseline_500`;
  time/error/boolean `verification` may include `status_changed`, and boolean
  includes `match_basis`; the final `Done` summary includes `baseline500=N`
  (records with baseline 500).

Evidence files can contain credentials/PII — keep them in a protected directory
and handle them according to your engagement rules.

---

## Safety / responsible use

- Authorized testing only. Obtain written permission before scanning.
- `--delay`/`--jitter`/`--max-jobs` limit load; time payloads issue multiple
  requests per candidate.
- Evidence may contain secrets. Store under `0700/0600`, do not commit, and
  redact when submitting reports.
- Verify `error-probable` manually before reporting.

---

## Notes / limits

- Header-based SQLi only. For parameter/body SQLi, use sqlmap.
- Cloudflare/WAF 403 responses are recorded, but the payload may never reach the backend.
  A 403-dominant run is **not tested**, not `clean`; find the origin IP or bypass the WAF first.
- POST/PUT/PATCH use a form body by default; for JSON APIs pass `--json-body '{"k":"v"}'`.
- `clean` means a **valid reachable response** and no signal. `blocked` (403),
  `rate-limited` (429), `unavailable` (502/503/504), `redirect` (3xx without
  `--follow-redirects`), `not-found` (404/410), `auth-required` (401/407),
  `method-not-allowed` (405/501), and `network-error` are recorded as
  `untested` with a `state`; they go to `--unverified`, never `clean`.
- `500` is reachable (`state=ok`), not `untested`; it is tested for SQL errors
  and delays. Records carry `baseline_status`/`baseline_500`; a time status
  change (including initial attack 200→500) is `unverified-status`; baseline
  500 requires >=2 confirmed templates in all-time mode.
- Resume covers only `state=ok` tested records; `untested`/`unverified-*` are
  retried (per mode). Records from older versions without `state` are re-tested.
- Resume and evidence include a short `config` hash (auth headers/cookies, body,
  proxy, redirects, timeout, verification rounds, candidate gate samples,
  thresholds, allow flags).
  Changing any of them forces re-test; changing only
  `--all-time-templates`/`--all-error-payloads`/`--all-boolean-pairs` is handled
  by coverage.
- Time-based false/zero controls are checked for delay; status/body checks cover
  static true6/true3. Dynamic/body-reflected pages skip body-hash and need the
  second/cross-template confirmation; status changes (initial attack and
  verification, including 500) are `unverified-status`, not `clean`/`confirmed`
  unless overridden. `baseline_500` is recorded; baseline-500 confirmation
  requires >=2 templates in all-time mode.
- HTTP connections are reused per worker thread via `requests.Session`; cookies
  are cleared before/after every probe so requests stay stateless.
- A 429/502/503/504 response stops that host by default (remaining host jobs are
  skipped); wait and `--resume`, or pass `--no-stop-on-blocked`.
- Boolean body-reflected/dynamic pages return `unverified-reflected` /
  `unverified-dynamic` (not `clean`); a second-template failure that is itself
  unverified returns `unverified-second`.
- Header-only echo (e.g. CDN `x-amzn-remapped-x-forwarded-for`) is **not**
  treated as reflection for body-hash/boolean; only marker in the response body
  triggers `unverified-reflected`.
- 429/503 responses are recorded as-is; there is no automatic backoff.
- Boolean-based mode is a simple true/false heuristic (stable baseline + consistent
  difference + one side matching baseline). Dynamic pages can produce false
  negatives/positives; verify manually. It is not a sqlmap replacement.
- Second-template confirmation is mode-aware: default uses one alternate
  template; `--all-time-templates` uses the already-tested templates and requires
  >=2 confirming templates when body-hash is skipped (dynamic/body-reflected)
  or baseline status is 500. Use
  `--no-second-template` only when the target/DBMS supports a single syntax; a
  dynamic single-template result is then confirmed by your explicit choice.
- Timing-based verdicts depend on network stability; run on a stable connection.
- A `--max-jobs` guard prevents accidental huge scans (base requests; candidate
  verification is extra; `--dry-run` prints both); pass `--force` if intended.

## License

MIT
