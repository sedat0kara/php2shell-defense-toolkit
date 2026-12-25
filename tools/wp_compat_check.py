#!/usr/bin/env python3
"""WordPress compatibility and risk check comparing general vs WordPress WAF configs."""

from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
INI_HARDENING = REPO_ROOT / "configs" / "php-hardening.ini"
WAF_GENERAL = REPO_ROOT / "configs" / "apache-waf.conf"
WAF_WP = REPO_ROOT / "configs" / "wordpress-waf.conf"


def main():
    ini_txt = INI_HARDENING.read_text(encoding="utf-8")
    waf_g = WAF_GENERAL.read_text(encoding="utf-8")
    waf_w = WAF_WP.read_text(encoding="utf-8")

    checks = [
        ("php-hardening disables upload_progress", "session.upload_progress.enabled = Off" in ini_txt),
        ("php-hardening enables strict_mode", "session.use_strict_mode = On" in ini_txt),
        ("general WAF uses AllowOverride None", "AllowOverride None" in waf_g),
        ("WordPress WAF preserves FileInfo permalinks", "AllowOverride FileInfo" in waf_w),
        ("WordPress WAF allows 16 MB admin uploads", "16777216" in waf_w and "/wp-admin/" in waf_w),
        ("WordPress WAF sets SAMEORIGIN for editor previews", "SAMEORIGIN" in waf_w),
        ("WordPress WAF blocks xmlrpc.php", "xmlrpc.php" in waf_w and "Require all denied" in waf_w),
    ]

    print("wp_compat_check.py - WordPress Compatibility Matrix")
    print("-" * 68)
    passed = 0
    for label, ok in checks:
        if ok:
            passed += 1
        print(f"  [{'PASS' if ok else 'FAIL'}] {label}")
    assert passed == len(checks)

    print("-" * 68)
    print("WordPress Risk Scenarios:")
    print("  [S1] Standard WP + unpatched PHP <= 8.3.35              -> CRITICAL")
    print("  [S2] WP + unpatched PHP + vulnerable plugin (LFI/unser) -> CRITICAL+")
    print("  [S3] Standard WP + patched PHP >= 8.3.36 (unhardened)   -> MEDIUM")
    print("  [S4] WP + patched PHP >= 8.3.36 + hardening + WP WAF    -> HARDENED")
    print("-" * 68)
    print(f"RESULT: {passed}/{len(checks)} compatibility checks passed")


if __name__ == "__main__":
    main()
