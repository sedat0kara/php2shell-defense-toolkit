#!/usr/bin/env python3
"""Incident severity classifier for PHP2Shell first-30-minute triage."""

import argparse
import re

FIXED_BRANCHES = {"8.5": "8.5.12", "8.4": "8.4.27", "8.3": "8.3.36", "8.2": "8.2.35"}


def is_patched(ver):
    branch = ".".join(ver.split(".")[:2])
    if branch not in FIXED_BRANCHES:
        return False
    cur = tuple(int(x) for x in re.findall(r"\d+", ver)[:3])
    fix = tuple(int(x) for x in re.findall(r"\d+", FIXED_BRANCHES[branch])[:3])
    return cur >= fix


def classify_incident(shell_or_rev, yara_hit, waf_block_only, php_ver, restarted, audit_clean):
    if shell_or_rev:
        return "P0 EMERGENCY ISOLATION"
    if yara_hit:
        return "P1 COLLECT EVIDENCE + PATCH/INI"
    if waf_block_only:
        return "P2 MONITOR + VERIFY VERSION"
    if not is_patched(php_ver):
        return "P1 PATCH / EMERGENCY INI"
    if not restarted:
        return "P1 RESTART WORKERS"
    if audit_clean:
        return "P3 NORMAL OPERATION"
    return "P2 COMPLETE HARDENING"


def run_selftest():
    cases = [
        ("1", True, True, False, "8.3.35", False, False, "P0 EMERGENCY ISOLATION", "Active /bin/sh or reverse connection"),
        ("2", False, True, False, "8.3.35", False, False, "P1 COLLECT EVIDENCE + PATCH/INI", "YARA session match on disk, no shell"),
        ("3", False, False, True, "8.3.36", True, True, "P2 MONITOR + VERIFY VERSION", "WAF 403 block only, disk clean"),
        ("4", False, False, False, "8.3.35", False, False, "P1 PATCH / EMERGENCY INI", "Unpatched PHP 8.3.35, no IOC"),
        ("5", False, False, False, "8.3.36", False, False, "P1 RESTART WORKERS", "Patched PHP 8.3.36, workers not restarted"),
        ("6", False, False, False, "8.3.36", True, True, "P3 NORMAL OPERATION", "Patched + restarted + audit clean"),
    ]
    print("incident_triage.py - Self-Test")
    print("-" * 72)
    passed = 0
    for idx, sh, yara, waf, ver, rst, aud, want, desc in cases:
        got = classify_incident(sh, yara, waf, ver, rst, aud)
        ok = (got == want)
        if ok:
            passed += 1
        print(f"  [{'PASS' if ok else 'FAIL'}] [{idx}] {desc:<42} -> {got}")
    assert passed == len(cases)
    print("-" * 72)
    print(f"RESULT: {passed}/{len(cases)} triage scenarios passed")


def main():
    ap = argparse.ArgumentParser(description="PHP2Shell incident triage priority classifier")
    ap.add_argument("--selftest", action="store_true", help="Run built-in 6-scenario test")
    ap.add_argument("--shell", action="store_true", help="Observed shell spawn or reverse connection")
    ap.add_argument("--yara-hit", action="store_true", help="YARA matched session files on disk")
    ap.add_argument("--waf-only", action="store_true", help="Only WAF 403/413 blocks observed")
    ap.add_argument("--php-version", default="8.3.36", help="Detected PHP version (e.g. 8.3.35)")
    ap.add_argument("--restarted", action="store_true", help="Workers restarted after patching")
    ap.add_argument("--audit-clean", action="store_true", help="php_audit.php reported clean")
    args = ap.parse_args()

    if args.selftest:
        run_selftest()
        return

    decision = classify_incident(
        args.shell, args.yara_hit, args.waf_only, args.php_version, args.restarted, args.audit_clean
    )
    print(f"TRIAGE DECISION: {decision}")


if __name__ == "__main__":
    main()
