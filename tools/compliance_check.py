#!/usr/bin/env python3
"""Evaluate corporate server profiles against the 9-point PHP2Shell checklist."""

import argparse


def evaluate_profile(patched, restarted, up_off, cleanup_on, strict_on, cookies_on, handler_ok, expose_off, err_ok, opcache_off):
    score = (
        int(patched and restarted)
        + int(up_off)
        + int(cleanup_on)
        + int(strict_on)
        + int(cookies_on)
        + int(handler_ok)
        + int(expose_off)
        + int(err_ok)
        + int(opcache_off or (patched and restarted))
    )
    if not (patched and restarted):
        if up_off and opcache_off:
            return score, "TEMP_MITIGATED (PATCH REQUIRED)"
        return score, "CRITICAL (IMMEDIATE ACTION)"
    if score == 9:
        return score, "COMPLIANT"
    return score, "HARDENING_REQUIRED"


def run_selftest():
    profiles = [
        ("1. Legacy host (8.3.35, default)", (False, False, False, True, False, True, True, False, False, False), "CRITICAL (IMMEDIATE ACTION)"),
        ("2. Emergency profile (8.3.35 + ini)", (False, False, True, True, True, True, True, True, True, True), "TEMP_MITIGATED (PATCH REQUIRED)"),
        ("3. Patched, restart forgotten", (True, False, True, True, True, True, True, True, True, False), "CRITICAL (IMMEDIATE ACTION)"),
        ("4. Patched + restart, ini missing", (True, True, False, True, False, True, True, False, True, False), "HARDENING_REQUIRED"),
        ("5. Target host (8.3.36 + 9/9)", (True, True, True, True, True, True, True, True, True, False), "COMPLIANT"),
    ]
    print("compliance_check.py - Self-Test")
    print("-" * 72)
    passed = 0
    for label, args, want in profiles:
        score, got = evaluate_profile(*args)
        ok = (got == want)
        if ok:
            passed += 1
        print(f"  [{'PASS' if ok else 'FAIL'}] {label:<36} | Score={score}/9 -> {got}")
    assert passed == len(profiles)
    print("-" * 72)
    print(f"RESULT: {passed}/{len(profiles)} compliance profiles passed")


def main():
    ap = argparse.ArgumentParser(description="PHP2Shell 9-point compliance evaluator")
    ap.add_argument("--selftest", action="store_true", help="Run built-in 5-profile evaluation")
    args = ap.parse_args()
    if args.selftest or True:
        run_selftest()


if __name__ == "__main__":
    main()
