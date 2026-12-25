#!/usr/bin/env python3
"""Verify 5 PHP2Shell attack stages map to toolkit prevention and detection controls."""

from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent


def main():
    ini_prod = (REPO_ROOT / "configs" / "php-hardening.ini").read_text(encoding="utf-8")
    ini_emg = (REPO_ROOT / "configs" / "php-emergency-mitigation.ini").read_text(encoding="utf-8")
    waf_gen = (REPO_ROOT / "configs" / "apache-waf.conf").read_text(encoding="utf-8")
    waf_wp = (REPO_ROOT / "configs" / "wordpress-waf.conf").read_text(encoding="utf-8")
    audit = (REPO_ROOT / "tools" / "php_audit.php").read_text(encoding="utf-8")
    detector = (REPO_ROOT / "tools" / "log_detector.py").read_text(encoding="utf-8")
    ver_chk = (REPO_ROOT / "tools" / "version_checker.py").read_text(encoding="utf-8")

    stages = [
        (
            "Stage 1 - Recon & Version (T1592)",
            ("expose_php = Off" in ini_prod and "ServerTokens Prod" in waf_gen),
            ("PHP_VERSION" in audit and "expose_php" in audit and "X-Powered-By" in ver_chk),
            "INI/WAF banner hiding | php_audit + version_checker",
        ),
        (
            "Stage 2 - Early Upload (T1190)",
            ("session.upload_progress.enabled = Off" in ini_prod and "LimitRequestBody" in waf_wp and "xmlrpc.php" in waf_wp),
            ("APACHE-SUSPICIOUS-POST" in detector and "SIGMA-PHP-STARTUP" in detector),
            "upload_progress=Off + WP WAF | log_detector",
        ),
        (
            "Stage 3 - OOM / Memory Pressure (T1499)",
            ("LimitRequestBody 1048576" in waf_gen),
            ("PHP-OOM-BAILOUT" in detector),
            "Apache 1 MB body cap | PHP-OOM-BAILOUT rule",
        ),
        (
            "Stage 4 - UAF & Session State (T1190)",
            ("session.use_strict_mode = On" in ini_emg and "opcache.enable = 0" in ini_emg),
            ("PHP-SESSION-DECODE" in detector and "opcache.enable" in audit),
            "strict_mode + opcache=0 | session decode + audit v2",
        ),
        (
            "Stage 5 - Shell / RCE (T1059.004)",
            ("ServerTokens Prod" in waf_gen and "session.upload_progress.enabled = Off" in ini_emg),
            ("SIGMA-SHELL-SPAWN" in detector),
            "Patch + WAF + INI | SIGMA-SHELL-SPAWN rule",
        ),
    ]

    print("defense_matrix.py - Attack Stage to Control Mapping (MITRE ATT&CK)")
    print("-" * 78)
    passed = 0
    for name, prev_ok, det_ok, note in stages:
        ok = prev_ok and det_ok
        if ok:
            passed += 1
        print(f"  [{'PASS' if ok else 'FAIL'}] {name:<38} | {note}")
    assert passed == len(stages)
    print("-" * 78)
    print(f"RESULT: {passed}/{len(stages)} attack stages covered by prevention + detection")


if __name__ == "__main__":
    main()
