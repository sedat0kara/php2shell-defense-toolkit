#!/usr/bin/env python3
"""PHP2Shell version threshold and passive HTTP header checker."""

import argparse
import re
import urllib.error
import urllib.request

FIXED_BRANCHES = {
    "8.5": "8.5.12",
    "8.4": "8.4.27",
    "8.3": "8.3.36",
    "8.2": "8.2.35",
}


def parse_ver(v_str):
    parts = [int(x) for x in re.findall(r"\d+", v_str)[:3]]
    while len(parts) < 3:
        parts.append(0)
    return tuple(parts)


def check_php_version(version_str):
    m = re.search(r"(\d+\.\d+\.\d+)", version_str or "")
    if not m:
        return "UNKNOWN", "Valid PHP version string not found"
    ver = m.group(1)
    branch = ".".join(ver.split(".")[:2])
    if branch in FIXED_BRANCHES:
        fix = FIXED_BRANCHES[branch]
        if parse_ver(ver) >= parse_ver(fix):
            return "PATCHED", f"PHP {ver} >= {fix}"
        return "VULNERABLE", f"PHP {ver} < {fix} (CVE-2026-109618/109619)"
    if parse_ver(branch) < (8, 2, 0):
        return "VULNERABLE", f"PHP {ver} (EOL branch; no official patch)"
    return "UNKNOWN", f"PHP {ver} (verify branch status)"


def extract_php_from_headers(headers_dict):
    for k, v in headers_dict.items():
        if k.lower() == "x-powered-by" and "php/" in v.lower():
            m = re.search(r"PHP/(\d+\.\d+\.\d+)", v, re.I)
            if m:
                return m.group(1)
    return None


def run_selftest():
    print("version_checker.py - Self-Test")
    print("-" * 60)
    cases = [
        ("8.4.26", "VULNERABLE"),
        ("8.4.27", "PATCHED"),
        ("8.3.35", "VULNERABLE"),
        ("8.3.36", "PATCHED"),
        ("8.2.34", "VULNERABLE"),
        ("8.5.12", "PATCHED"),
    ]
    passed = 0
    for ver, want in cases:
        got, detail = check_php_version(ver)
        ok = (got == want)
        if ok:
            passed += 1
        print(f"  [{'PASS' if ok else 'FAIL'}] PHP {ver:<6} -> {got:<10} ({detail})")

    hdr_ver = extract_php_from_headers({"Server": "Apache", "X-Powered-By": "PHP/8.4.26"})
    hdr_status, _ = check_php_version(hdr_ver)
    hdr_ok = (hdr_ver == "8.4.26" and hdr_status == "VULNERABLE")
    print(f"  [{'PASS' if hdr_ok else 'FAIL'}] Header parse (X-Powered-By: PHP/8.4.26 -> {hdr_ver}, {hdr_status})")
    if not hdr_ok or passed != len(cases):
        raise SystemExit(1)
    print("-" * 60)
    print(f"RESULT: {passed}/{len(cases)} version checks passed + header parse PASS")


def inspect_target(url):
    req = urllib.request.Request(url, method="HEAD", headers={"User-Agent": "php-version-checker/1.0"})
    try:
        with urllib.request.urlopen(req, timeout=8) as resp:
            hdrs = dict(resp.headers.items())
            status_code = resp.status
    except urllib.error.HTTPError as e:
        hdrs = dict(e.headers.items()) if e.headers else {}
        status_code = e.code
    php_ver = extract_php_from_headers(hdrs)
    print(f"[TARGET] {url} -> HTTP {status_code}")
    print(f"  Server       : {hdrs.get('Server', '-')}")
    print(f"  X-Powered-By : {hdrs.get('X-Powered-By', '-')}")
    if php_ver:
        st, msg = check_php_version(php_ver)
        print(f"  Status       : {st} ({msg})")
    else:
        print("  Status       : X-Powered-By hidden; run 'php -v' locally on the host.")


def main():
    parser = argparse.ArgumentParser(description="PHP2Shell version threshold and header checker")
    parser.add_argument("--selftest", action="store_true", help="Run offline version threshold unit tests")
    parser.add_argument("--version", help="Check a specific PHP version string (e.g. 8.3.35)")
    parser.add_argument("--target", help="Authorized HTTP URL for passive HEAD check")
    args = parser.parse_args()

    if not (args.selftest or args.version or args.target):
        parser.print_help()
        return
    if args.selftest:
        run_selftest()
    if args.version:
        st, msg = check_php_version(args.version)
        print(f"PHP {args.version} -> {st} ({msg})")
    if args.target:
        inspect_target(args.target)


if __name__ == "__main__":
    main()
