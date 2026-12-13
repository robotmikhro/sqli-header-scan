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
- Tests multiple paths: `/`, `/api`, `/v1`, `/v2`, `/api/v1`, `/api/v2`, plus a
  common API path list, or any full URL list from a crawler/wayback.
- **Time-based detection** with strict verification: baseline vs `SLEEP(6)` vs
  false-condition (`if(1=2)`) vs `SLEEP(3)` vs `SLEEP(0)`, medians and
  proportionality. `confirmed` also requires **same status**, **same body hash**,
  and a **second independent template** confirming the same delay.
- **Error-based detection**: SQL-error regex on response body + headers.
  Default tests 3 payloads (`'`, `"`, `')`) even if the first misses;
  `--all-error-payloads` tests all 8. Requires a clean control and >=2 hits.
- **Simple boolean-based blind**: true/false payload pairs (including the
  `-5127 OR 2687=2687` / `...2688` shape from HackerOne #2597543), repeated
  rounds, stable-baseline comparison. Verdict is `boolean-probable` (lead), not
  auto-confirmed.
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
# one host, default paths (/, /api, ...), GET, User-Agent, MySQL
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
| `--candidate-delta` | 3.5 | attack must exceed baseline by this many seconds |
| `--candidate-min` | 4.5 | minimum attack elapsed seconds |
| `--confirm-delta` | 3.5 | SLEEP6 median must exceed baseline by this |
| `--confirm-ratio` | 1.2 | SLEEP3 must be >= baseline + this many seconds (absolute, legacy name) |
| `--negative-tolerance` | 1.5 | SLEEP0 / false-condition tolerance |
| `--all-time-templates` / `--all-payloads` | off | test all time templates per DBMS |
| `--allow-status-change` | off | skip status equality (dynamic 200/302/500) |
| `--allow-dynamic-body` | off | use body-length tolerance instead of hash |
| `--body-len-tolerance` | 0.1 | allowed length delta with `--allow-dynamic-body` |
| `--no-second-template` | off | disable second independent template |

> If `--timeout` is below 9s while time-based testing is enabled, the tool raises it to 9s.
> A `SLEEP(6)` attack must be allowed to finish; a 5–6s timeout turns a real
> vulnerability into a false negative.

`confirmed` also requires baseline/attack **status equality**, **body-hash equality**, and a
**second independent template** that confirms the same delay. Use `--allow-status-change`,
`--allow-dynamic-body`, or `--no-second-template` only when the target legitimately changes
status/body between requests or when the second template is unsupported.

### 2) Error-based

Detects visible SQL errors in the response (body or headers).

```bash
python3 scanner.py -f targets.txt --error-based
```

Runs once per combination (primary DBMS). Default sends the first 3 payloads
(`'`, `"`, `')`); `--all-error-payloads` sends all 8. A control payload is sent
after the first hit; >=2 hits are required. Verdict is `error-probable` (not
auto-`confirmed`) — review the samples before reporting. It is written to
`--leads`, never `--vuln`.

### 2b) Boolean-based (simple)

```bash
python3 scanner.py -f targets.txt --boolean-based --headers User-Agent
```

Sends true/false pairs per configured header and repeats `--boolean-rounds`
(default 3). A pair is reported as `boolean-probable` only when the baseline is
stable, true/false differ consistently, and one side matches the baseline.
This is a simple heuristic, not a sqlmap replacement; verify manually.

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
HEADERS='User-Agent,X-Forwarded-For,X-Client-IP,X-Real-IP,X-Forwarded-Host,X-Original-URL,Referer,Forwarded'
python3 scanner.py -f targets.txt \
  --paths-file paths.txt \
  --methods 'GET,POST,PUT,OPTIONS,HEAD,PATCH' \
  --headers "$HEADERS" \
  --dbms 'mysql,postgres,mssql,oracle' \
  --encoders 'raw,url,double' \
  --time-based --error-based --boolean-based \
  --all-time-templates --all-error-payloads \
  --verify-rounds 5 --boolean-rounds 3 \
  --timeout 12 --delay 0.1 --jitter 0.1 --threads 8 \
  --max-jobs 50000 \
  --out all.jsonl --vuln confirmed.txt --leads leads.txt \
  --evidence-dir evidence/all
```

> Do not put `--headers` on a line by itself: the value must follow on the same
> line (or after a trailing `\`), otherwise argparse sees a missing argument.

Scale: 1 URL x 1 path = **576 jobs / 9,648 base requests**; multiply by paths and
targets. Run `--dry-run` first. `--max-jobs 0` disables the guard; `--force` is
only for a deliberate unlimited run. Add `--capture-all`/`--full-jsonl` only for
small scopes, and `--json-body`/`--header-file`/`--cookie-file` for body/auth.
For UNION/OAST/parameter/body SQLi, use sqlmap.

---

## Payload coverage

| Category | Defined | Default | Full |
|---|---|---|---|
| Time templates | 9 (mysql 3, postgres 2, mssql 2, oracle 2) | first template per selected DBMS | `--all-time-templates` (alias `--all-payloads`) |
| Error payloads | 8 | first 3 (`'`, `"`, `')`) | `--all-error-payloads` |
| Boolean pairs | 5 pairs / 10 strings | `--boolean-based` tests pairs until first match | same |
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
| `--paths` | common list | comma-separated paths |
| `--paths-file` | — | file with one path per line (overrides `--paths`) |
| `--methods` | GET,POST,PUT,OPTIONS,HEAD,PATCH | methods |
| `--headers` | 8 common headers | headers to inject |
| `--dbms` | mysql | mysql,postgres,mssql,oracle |
| `--all-time-templates` / `--all-payloads` | off | all time templates per DBMS |
| `--all-error-payloads` | off | all 8 error payloads (default first 3) |
| `--header "K: V"` | — | static header (auth/cookie), repeatable |
| `--header-file` | — | file of static `K: V` headers |
| `--cookie VALUE` / `--cookie-file` | — | Cookie value (file preferred) |
| `--data BODY` | — | raw body for POST/PUT/PATCH |
| `--json-body JSON` | — | JSON body (sets `Content-Type: application/json`) |
| `--boolean-based` | off | simple boolean-based blind pairs |
| `--boolean-rounds N` | 3 | rounds per boolean pair |
| `--proxy URL` | — | HTTP(S) proxy, e.g. `http://127.0.0.1:8080` |
| `--threads N` | 4 | parallel hosts (each host sequential) |
| `--delay S` | 0.2 | delay between requests |
| `--jitter S` | 0.1 | random jitter |
| `--timeout S` | 10 | request timeout |
| `--follow-redirects` | off | follow redirects |
| `--randomize` | off | shuffle host/job order |
| `--seed N` | — | seed for `--randomize` |
| `--timestamp` | off | append `YYYYmmdd-HHMMSS` to out/vuln/leads names |
| `--out FILE` | header_sqli_results.jsonl | JSONL output |
| `--vuln FILE` | header_sqli_confirmed.txt | confirmed findings only |
| `--leads FILE` | header_sqli_leads.txt | error-probable / boolean-probable leads |
| `--allow-status-change` | off | skip baseline/attack status equality for time/boolean comparisons |
| `--allow-dynamic-body` | off | allow body changes; use length tolerance instead of body hash |
| `--body-len-tolerance` | 0.1 | allowed body length delta with `--allow-dynamic-body` |
| `--no-second-template` | off | disable second independent time-template confirmation |
| `--evidence-dir DIR` | header_sqli_evidence | raw evidence dir (0700/0600) |
| `--capture-all` | off | raw evidence for every probe |
| `--max-body N` | 200000 | max response chars stored per body |
| `--max-jobs N` | 20000 | refuse larger base-request scans unless `--force` (verification extra) |
| `--force` | off | ignore `--max-jobs` |
| `--resume` | off | skip combinations already covered (coverage-aware) |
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

- `--out` JSONL: one record per attempt with verdict (`clean`,
  `confirmed`, `error-probable`, `boolean-probable`,
  `candidate-false-positive`, `unverified-error`).
- `--vuln`: **confirmed** findings only.
- `--leads`: **error-probable** and **boolean-probable** leads only (manual review; not confirmed).
- `--evidence-dir`: raw request/response files (`--capture-all`), plus a
  consolidated `finding_<hash>.txt` per finding.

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
- JSONL/confirmed/leads records are written per combination (immediately);
  a kill no longer loses completed combinations. Use `--resume` for the rest.
- Time-based false/zero controls are checked for delay; status/body checks cover
  true6/true3. A payload-specific tarpit could still produce a false positive;
  the second template and status/body checks reduce it.
- 429/503 responses are recorded as-is; there is no automatic backoff.
- Boolean-based mode is a simple true/false heuristic (stable baseline + consistent
  difference + one side matching baseline). Dynamic pages can produce false
  negatives/positives; verify manually. It is not a sqlmap replacement.
- Second-template confirmation is strict; disable it with `--no-second-template`
  when the alternate syntax is unsupported (e.g. Postgres stacked queries), or use
  `--all-time-templates` (alias `--all-payloads`) to test each time template independently,
  or `--all-error-payloads` for all 8 error payloads.
- Timing-based verdicts depend on network stability; run on a stable connection.
- A `--max-jobs` guard prevents accidental huge scans (base requests; candidate
  verification is extra; `--dry-run` prints both); pass `--force` if intended.

## License

MIT
