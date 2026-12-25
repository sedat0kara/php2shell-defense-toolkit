#!/usr/bin/env python3
"""Run all defensive verification suites for php2shell-defense-toolkit."""

from pathlib import Path
import subprocess
import sys

REPO_ROOT = Path(__file__).resolve().parent.parent


def run_suite(label, args, must_contain):
    proc = subprocess.run([sys.executable] + args, capture_output=True, text=True, cwd=str(REPO_ROOT))
    ok = proc.returncode == 0
    for token in must_contain:
        if token not in proc.stdout:
            ok = False
    print(f"[{'PASS' if ok else 'FAIL'}] {label}")
    if not ok:
        print("STDOUT:", proc.stdout)
        print("STDERR:", proc.stderr)
        raise SystemExit(1)


def main():
    print("php2shell-defense-toolkit - Verification Suite")
    print("-" * 60)

    suites = [
        (
            "1. log_detector.py --selftest (8/8)",
            [str(REPO_ROOT / "tools" / "log_detector.py"), "--selftest"],
            ["RESULT: 8/8 cases passed"],
        ),
        (
            "2. log_detector.py on sample logs (5 matches)",
            [
                str(REPO_ROOT / "tools" / "log_detector.py"),
                "--php-error", str(REPO_ROOT / "samples" / "php_error_sample.log"),
                "--apache-log", str(REPO_ROOT / "samples" / "apache_access_sample.log"),
                "--strace-log", str(REPO_ROOT / "samples" / "strace_shell_sample.log"),
            ],
            ["TOTAL MATCHES: 5"],
        ),
        (
            "3. version_checker.py --selftest (6/6 + header)",
            [str(REPO_ROOT / "tools" / "version_checker.py"), "--selftest"],
            ["RESULT: 6/6 version checks passed + header parse PASS"],
        ),
        (
            "4. incident_triage.py --selftest (6/6)",
            [str(REPO_ROOT / "tools" / "incident_triage.py"), "--selftest"],
            ["RESULT: 6/6 triage scenarios passed"],
        ),
        (
            "5. compliance_check.py --selftest (5/5)",
            [str(REPO_ROOT / "tools" / "compliance_check.py"), "--selftest"],
            ["RESULT: 5/5 compliance profiles passed"],
        ),
        (
            "6. wp_compat_check.py (7/7)",
            [str(REPO_ROOT / "tools" / "wp_compat_check.py")],
            ["RESULT: 7/7 compatibility checks passed"],
        ),
        (
            "7. defense_matrix.py (5/5)",
            [str(REPO_ROOT / "tools" / "defense_matrix.py")],
            ["RESULT: 5/5 attack stages covered"],
        ),
    ]

    for label, args, tokens in suites:
        run_suite(label, args, tokens)

    print("-" * 60)
    print(f"RESULT: {len(suites)}/{len(suites)} test suites passed")


if __name__ == "__main__":
    main()
