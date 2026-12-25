#!/usr/bin/env php
<?php
/**
 * php_audit.php - 9-check defensive audit script for PHP2Shell (CVE-2026-109618 & CVE-2026-109619).
 * Verifies patched PHP version, session hardening directives, handler consistency, and OPcache status.
 */

$docroot = '/var/www/html';
foreach (array_slice($argv, 1) as $arg) {
    if (strpos($arg, '--docroot=') === 0) {
        $docroot = substr($arg, 10);
    }
}

function is_ini_on(string $key): bool {
    $val = strtolower(trim((string) ini_get($key)));
    return in_array($val, ['1', 'on', 'true', 'yes'], true);
}

$fixedBranches = ['8.5' => '8.5.12', '8.4' => '8.4.27', '8.3' => '8.3.36', '8.2' => '8.2.35'];
$ver = PHP_VERSION;
$branch = implode('.', array_slice(explode('.', $ver), 0, 2));
$results = [];

function record_check(array &$results, string $status, string $name, string $observed, string $detail): void {
    $results[] = ['status' => $status, 'name' => $name, 'observed' => $observed, 'detail' => $detail];
}

// 1. PHP Version
$verPatched = false;
if (isset($fixedBranches[$branch])) {
    $fixedIn = $fixedBranches[$branch];
    if (version_compare($ver, $fixedIn, '>=')) {
        $verPatched = true;
        record_check($results, 'PASS', 'PHP_VERSION', $ver, "Patched (>= $fixedIn)");
    } else {
        record_check($results, 'FAIL', 'PHP_VERSION', $ver, "VULNERABLE (< $fixedIn)");
    }
} elseif (version_compare($branch, '8.2', '<')) {
    record_check($results, 'FAIL', 'PHP_VERSION', $ver, 'EOL branch (<= 8.1)');
} else {
    $verPatched = true;
    record_check($results, 'PASS', 'PHP_VERSION', $ver, 'Branch >= 8.6');
}

// 2-5. Session upload_progress & strict mode
$upEnabled = is_ini_on('session.upload_progress.enabled');
record_check($results, $upEnabled ? 'FAIL' : 'PASS', 'session.upload_progress.enabled', $upEnabled ? 'On' : 'Off', $upEnabled ? 'Allows multipart upload_progress surface' : 'Upload progress disabled');

$upCleanup = is_ini_on('session.upload_progress.cleanup');
record_check($results, $upCleanup ? 'PASS' : 'FAIL', 'session.upload_progress.cleanup', $upCleanup ? 'On' : 'Off', $upCleanup ? 'Cleans progress entry immediately' : 'Leaves progress marker on disk');

$strictMode = is_ini_on('session.use_strict_mode');
record_check($results, $strictMode ? 'PASS' : 'FAIL', 'session.use_strict_mode', $strictMode ? 'On' : 'Off', $strictMode ? 'Rejects uninitialized PHPSESSID' : 'Accepts client-supplied PHPSESSID');

$onlyCookies = is_ini_on('session.use_only_cookies');
record_check($results, $onlyCookies ? 'PASS' : 'FAIL', 'session.use_only_cookies', $onlyCookies ? 'On' : 'Off', $onlyCookies ? 'Cookies only' : 'Allows URL PHPSESSID');

// 6. Handler consistency
$defaultHandler = trim((string) ini_get('session.serialize_handler')) ?: 'php';
$foundHandlers = [];
if (is_dir($docroot)) {
    $it = new RecursiveIteratorIterator(new RecursiveDirectoryIterator($docroot, FilesystemIterator::SKIP_DOTS));
    foreach ($it as $file) {
        if ($file->isFile() && $file->getFilename() === '.htaccess') {
            $content = @file_get_contents($file->getPathname());
            if ($content !== false && preg_match_all('/^\s*php_value\s+session\.serialize_handler\s+(\S+)/mi', $content, $m)) {
                foreach ($m[1] as $h) {
                    $foundHandlers[$h] = true;
                }
            }
        }
    }
}
if (count($foundHandlers) > 1) {
    record_check($results, 'FAIL', 'session.serialize_handler', 'MISMATCH', 'Mixed .htaccess handlers');
} else {
    $obs = count($foundHandlers) === 1 ? array_key_first($foundHandlers) : $defaultHandler;
    record_check($results, 'PASS', 'session.serialize_handler', $obs, 'Consistent handler');
}

// 7-8. Banner & error handling
$exposePhp = is_ini_on('expose_php');
record_check($results, $exposePhp ? 'WARN' : 'PASS', 'expose_php', $exposePhp ? 'On' : 'Off', $exposePhp ? 'Exposes X-Powered-By' : 'Hides X-Powered-By');

$logErr = is_ini_on('log_errors');
$dispErr = is_ini_on('display_errors');
$errOk = ($logErr && !$dispErr);
record_check($results, $errOk ? 'PASS' : 'WARN', 'error_handling', ($logErr ? 'log=On' : 'log=Off') . ',' . ($dispErr ? 'disp=On' : 'disp=Off'), $errOk ? 'Server-side logging only' : 'Set log_errors=On, display_errors=Off');

// 9. opcache.enable (temporary emergency stopgap when unpatched)
$opcacheOn = is_ini_on('opcache.enable');
if (!$opcacheOn) {
    record_check($results, 'PASS', 'opcache.enable', 'Off/0', 'OPcache disabled (emergency mitigation active)');
} elseif ($verPatched) {
    record_check($results, 'PASS', 'opcache.enable', 'On', 'Safe on patched PHP version');
} else {
    record_check($results, 'WARN', 'opcache.enable', 'On', 'Set opcache.enable=0 temporarily until PHP is patched');
}

$counts = ['PASS' => 0, 'WARN' => 0, 'FAIL' => 0];
foreach ($results as $r) {
    $counts[$r['status']]++;
    printf("[%4s] %-32s | %-18s | %s\n", $r['status'], $r['name'], $r['observed'], $r['detail']);
}
printf("SUMMARY (9 checks): PASS=%d | WARN=%d | FAIL=%d\n", $counts['PASS'], $counts['WARN'], $counts['FAIL']);
