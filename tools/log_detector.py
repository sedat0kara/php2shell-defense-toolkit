#!/usr/bin/env python3
"""
log_detector.py - Offline log detector for PHP2Shell (CVE-2026-109618 & CVE-2026-109619).
Scans PHP error logs, Apache access logs, and optional strace logs using built-in regex rules.
Zero external dependencies.
"""
import argparse
import re
import sys
from collections import Counter

RULES = [
    {
        "id": "SIGMA-PHP-STARTUP",
        "severity": "MEDIUM",
        "source": "php_error",
        "desc": "PHP Request Startup / upload_progress warning",
        "pattern": re.compile(
            r"(PHP Request Startup:.*in Unknown on line 0|upload_progress_)",
            re.IGNORECASE,
        ),
    },
    {
        "id": "PHP-SESSION-DECODE",
        "severity": "HIGH",
        "source": "php_error",
        "desc": "Session decode failure caused by serialize_handler mismatch or corruption",
        "pattern": re.compile(
            r"(Failed to decode session object|Skipping numeric key|session_start\(\): Failed to decode)",
            re.IGNORECASE,
        ),
    },
    {
        "id": "PHP-OOM-BAILOUT",
        "severity": "HIGH",
        "source": "php_error",
        "desc": "Allowed memory size exhausted (CVE-2026-109618 OOM trigger)",
        "pattern": re.compile(
            r"Allowed memory size of \d+ bytes exhausted",
            re.IGNORECASE,
        ),
    },
    {
        "id": "APACHE-SUSPICIOUS-POST",
        "severity": "MEDIUM",
        "source": "apache",
        "desc": "Suspicious automated POST activity targeting upload/session endpoints",
        "pattern": re.compile(
            r'\"POST\s+/(index\.php|app/upload\.php|api/endpoint\.php)\b.*\"(?:canary-probe|curl/|python-urllib|python-requests)',
            re.IGNORECASE,
        ),
    },
    {
        "id": "SIGMA-SHELL-SPAWN",
        "severity": "CRITICAL",
        "source": "strace",
        "desc": "Web or script process spawning shell or network utility",
        "pattern": re.compile(
            r'execve\("(?:/usr)?/bin/(?:sh|bash|dash|nc|ncat|socat)"',
            re.IGNORECASE,
        ),
    },
]


def scan_lines(lines, source_type):
    hits = []
    active = [r for r in RULES if r["source"] == source_type]
    for lineno, line in enumerate(lines, 1):
        text = line.rstrip("\r\n")
        for rule in active:
            if rule["pattern"].search(text):
                hits.append((rule["id"], rule["severity"], lineno, text))
    return hits


def run_selftest():
    cases = [
        ("SIGMA-PHP-STARTUP matches startup warning", "php_error",
         "[02-Dec-2026] PHP Warning: PHP Request Startup: Failed in Unknown on line 0", True),
        ("SIGMA-PHP-STARTUP ignores benign PHP notice", "php_error",
         "[02-Dec-2026] PHP Notice: Undefined variable $user in /var/www/html/page.php on line 12", False),
        ("PHP-SESSION-DECODE matches handler mismatch", "php_error",
         "[23-Nov-2026] PHP Warning: session_start(): Failed to decode session object. Session has been destroyed", True),
        ("PHP-OOM-BAILOUT matches memory exhaustion", "php_error",
         "[02-Dec-2026] PHP Fatal error: Allowed memory size of 134217728 bytes exhausted (tried to allocate 4096 bytes)", True),
        ("APACHE-SUSPICIOUS-POST matches automated probe", "apache",
         '10.0.0.15 - - [02/Dec/2026] "POST /index.php HTTP/1.1" 200 17534 "-" "canary-probe/1.0"', True),
        ("APACHE-SUSPICIOUS-POST ignores benign browser GET", "apache",
         '192.168.1.50 - - [02/Dec/2026] "GET /about.php HTTP/1.1" 200 4120 "-" "Mozilla/5.0"', False),
        ("SIGMA-SHELL-SPAWN matches /bin/sh execve", "strace",
         '42 execve("/bin/sh", ["sh", "-c", "id"], 0x7fff) = 0', True),
        ("SIGMA-SHELL-SPAWN ignores python3 execve", "strace",
         '36 execve("/usr/local/bin/python3", ["python3", "-I", "/opt/check.py"], 0x7fff) = 0', False),
    ]
    failed = 0
    print("log_detector.py - Self-Test")
    print("-" * 60)
    for label, src, sample, expected in cases:
        got = len(scan_lines([sample], src)) > 0
        ok = (got == expected)
        if not ok:
            failed += 1
        print(f"  [{'PASS' if ok else 'FAIL'}] {label} (got={got}, want={expected})")
    print("-" * 60)
    print(f"RESULT: {len(cases) - failed}/{len(cases)} cases passed")
    return 0 if failed == 0 else 1


def load_file(path):
    with open(path, "r", encoding="utf-8", errors="replace") as f:
        return f.readlines()


def main():
    ap = argparse.ArgumentParser(description="PHP2Shell offline log detector")
    ap.add_argument("--selftest", action="store_true", help="Run built-in unit tests")
    ap.add_argument("--php-error", help="Path to php_error.log")
    ap.add_argument("--apache-log", help="Path to Apache access log")
    ap.add_argument("--strace-log", help="Path to strace process log")
    args = ap.parse_args()

    if args.selftest:
        sys.exit(run_selftest())

    if not any([args.php_error, args.apache_log, args.strace_log]):
        ap.print_help()
        sys.exit(1)

    all_hits = []
    scanned = []
    for flag, src, path in [
        ("php_error", "php_error", args.php_error),
        ("apache", "apache", args.apache_log),
        ("strace", "strace", args.strace_log),
    ]:
        if path:
            lines = load_file(path)
            hits = scan_lines(lines, src)
            scanned.append((flag, path, len(lines), len(hits)))
            for h in hits:
                all_hits.append((flag, *h))

    print("PHP2Shell Log Analysis Report (CVE-2026-109618 / CVE-2026-109619)")
    print("-" * 72)
    for flag, path, total_l, hit_c in scanned:
        print(f"[FILE] {flag:<10} | lines={total_l:<5} | matches={hit_c:<3} | {path}")
    print("-" * 72)
    if not all_hits:
        print("No matching PHP2Shell indicators found.")
    else:
        for src, rid, sev, lineno, line in all_hits:
            snippet = line if len(line) <= 120 else line[:117] + "..."
            print(f"[{sev:8s}] {rid:<22} ({src} line {lineno}): {snippet}")
    print("-" * 72)
    by_rule = Counter(h[1] for h in all_hits)
    summary = ", ".join(f"{k}={v}" for k, v in sorted(by_rule.items())) or "none"
    print(f"TOTAL MATCHES: {len(all_hits)} ({summary})")


if __name__ == "__main__":
    main()
