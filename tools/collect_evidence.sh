#!/usr/bin/env bash
# PHP2Shell Incident Response Read-Only Evidence Collector
# Copies session files and recent logs without deleting or altering live artifacts.
set -euo pipefail

STAMP="$(date -u +%Y%m%dT%H%M%SZ)"
OUT_DIR="${1:-/tmp/php2shell_ir_${STAMP}}"
mkdir -p "${OUT_DIR}/sessions" "${OUT_DIR}/logs"

# 1. PHP version and key session/OPcache settings
{
  echo "=== PHP VERSION ==="
  php -v || true
  echo "=== PHP SESSION / OPCACHE INI ==="
  php -i 2>/dev/null | grep -E "upload_progress|opcache|save_path|serialize_handler|use_strict_mode" || true
} > "${OUT_DIR}/php_status.txt"

# 2. Running processes and active sockets
ps auxf > "${OUT_DIR}/ps_auxf.txt" || true
ss -tunap > "${OUT_DIR}/ss_tunap.txt" 2>/dev/null || netstat -tunap > "${OUT_DIR}/ss_tunap.txt" 2>/dev/null || true

# 3. Copy session files without deleting originals
for dir in /tmp /var/lib/php/sessions; do
  if [ -d "${dir}" ]; then
    ls -la "${dir}"/sess_* >> "${OUT_DIR}/sessions/session_list.txt" 2>/dev/null || true
    cp -a "${dir}"/sess_* "${OUT_DIR}/sessions/" 2>/dev/null || true
  fi
done

# 4. Last 500 lines of Apache and PHP logs
for logf in /var/log/apache2/error.log /var/log/apache2/access.log /var/log/apache2/php_error.log /var/log/php_errors.log; do
  if [ -r "${logf}" ]; then
    tail -n 500 "${logf}" > "${OUT_DIR}/logs/$(basename "${logf}").tail500"
  fi
done

# 5. Optional YARA scan when installed
if command -v yara >/dev/null 2>&1 && [ -f /opt/rules/php_uploadprogress_session_poison.yar ]; then
  yara -s /opt/rules/php_uploadprogress_session_poison.yar "${OUT_DIR}/sessions/" > "${OUT_DIR}/yara_scan.txt" 2>&1 || true
fi

# 6. SHA-256 manifest and archive
(cd "${OUT_DIR}" && find . -type f ! -name "MANIFEST.sha256" -print0 | sort -z | xargs -0 sha256sum > MANIFEST.sha256)
tar -czf "${OUT_DIR}.tar.gz" -C "$(dirname "${OUT_DIR}")" "$(basename "${OUT_DIR}")"
echo "[OK] Evidence bundle ready: ${OUT_DIR}.tar.gz"
