<?php
// proxy.php - secure tile proxy with OSM fallback and placeholder
// - BEFORE replacing: backup existing proxy.php
// - Edit $UPSTREAM_BASE to your upstream (prefer https:// if available)
// - Save as UTF-8 WITHOUT BOM, no output before <?php

@ini_set('display_errors', 0);
@ini_set('html_errors', 0);
while (ob_get_level()) { ob_end_clean(); }
set_time_limit(30);

// ---------------------- CONFIG ----------------------
$UPSTREAM_BASE = 'https://cartodb-basemaps-a.global.ssl.fastly.net/light_all'; // CARTO Light (reliable CDN)
$REQUIRE_TOKEN = false;
$API_TOKEN = 'replace-with-strong-token';
$CLIENT_IP_WHITELIST = ['127.0.0.1', '::1']; // allowed client IPs (empty = allow all)

// Corporate proxy for enterprise network
$CORPORATE_PROXY = 'proxy.rd.francetelecom.fr:8080';

// Fallback to OpenStreetMap public tiles if upstream unavailable
$FALLBACK_OSM_ENABLED = false;
$OSM_URL_TEMPLATE = 'http://{s}.tile.openstreetmap.org/{z}/{x}/{y}.png';
$OSM_SUBDOMAINS = ['a','b','c'];
$FALLBACK_CACHE_MAX_AGE = 3600; // seconds for OSM fallback

$LOG_FILE = __DIR__ . '/proxy.access.log';      // access log (append-only)
$ERROR_LOG_FILE = __DIR__ . '/proxy.errors.log';
$MAX_REDIRECTS = 5;
$CONNECT_TIMEOUT = 5;
$REQUEST_TIMEOUT = 5;
$CACHE_MAX_AGE = 86400; // seconds (1 day)
// ----------------------------------------------------

// helper logger
function proxy_log($msg, $err = false) {
    global $LOG_FILE, $ERROR_LOG_FILE;
    $file = $err ? $ERROR_LOG_FILE : $LOG_FILE;
    $line = '[' . date('c') . '] ' . $msg . PHP_EOL;
    @file_put_contents($file, $line, FILE_APPEND | LOCK_EX);
}

// Caller IP whitelist
$clientIp = $_SERVER['REMOTE_ADDR'] ?? 'unknown';
if (!empty($CLIENT_IP_WHITELIST) && !in_array($clientIp, $CLIENT_IP_WHITELIST, true)) {
    http_response_code(403);
    header('Content-Type: text/plain; charset=utf-8');
    echo 'Forbidden';
    proxy_log("DENY IP={$clientIp} REQ=" . ($_SERVER['REQUEST_URI'] ?? ''), true);
    exit;
}

// Optional token authentication (X-Api-Key or ?token=)
if ($REQUIRE_TOKEN) {
    $token = $_SERVER['HTTP_X_API_KEY'] ?? ($_GET['token'] ?? '');
    if (empty($token) || !hash_equals($API_TOKEN, $token)) {
        http_response_code(401);
        header('Content-Type: text/plain; charset=utf-8');
        echo 'Unauthorized';
        proxy_log("DENY TOKEN IP={$clientIp} REQ=" . ($_SERVER['REQUEST_URI'] ?? ''), true);
        exit;
    }
}

// Build path from PATH_INFO or query z,y,x
$path = $_SERVER['PATH_INFO'] ?? '';
if ($path === '' && !empty($_SERVER['QUERY_STRING'])) {
    parse_str($_SERVER['QUERY_STRING'], $q);
    if (isset($q['z'], $q['y'], $q['x'])) {
        $z = intval($q['z']); $y = intval($q['y']); $x = intval($q['x']);
        $path = "/tile/{$z}/{$y}/{$x}";
    }
}

// Validate allowed path: only /tile/z/y/x
if (!preg_match('#^/tile/(\d+)/(\d+)/(\d+)$#', $path, $m)) {
    http_response_code(400);
    header('Content-Type: text/plain; charset=utf-8');
    echo 'Bad Request: path not allowed';
    proxy_log("BAD_REQ IP={$clientIp} REQ=" . ($_SERVER['REQUEST_URI'] ?? '') . " PATH=" . $path, true);
    exit;
}

// Construct upstream URL (preserve other query params except token/z/y/x)
$upstream = rtrim($UPSTREAM_BASE, '/') . $path;
$query = $_SERVER['QUERY_STRING'] ?? '';
if ($query !== '') {
    parse_str($query, $qarr);
    unset($qarr['z'], $qarr['y'], $qarr['x'], $qarr['token']);
    if (!empty($qarr)) {
        $upstream .= '?' . http_build_query($qarr);
    }
}

// Fetch from upstream via cURL
$ch = curl_init($upstream);
curl_setopt($ch, CURLOPT_RETURNTRANSFER, true);
curl_setopt($ch, CURLOPT_FOLLOWLOCATION, true);
curl_setopt($ch, CURLOPT_MAXREDIRS, $MAX_REDIRECTS);
curl_setopt($ch, CURLOPT_HEADER, false);
curl_setopt($ch, CURLOPT_CONNECTTIMEOUT, $CONNECT_TIMEOUT);
curl_setopt($ch, CURLOPT_TIMEOUT, $REQUEST_TIMEOUT);
curl_setopt($ch, CURLOPT_USERAGENT, 'ViSuPlanning-Proxy/1.0');
curl_setopt($ch, CURLOPT_SSL_VERIFYPEER, false);
curl_setopt($ch, CURLOPT_SSL_VERIFYHOST, 0);
if (!empty($CORPORATE_PROXY)) { curl_setopt($ch, CURLOPT_PROXY, $CORPORATE_PROXY); }
// If needed: curl_setopt($ch, CURLOPT_CAINFO, '/path/to/cacert.pem');

$data = curl_exec($ch);
$info = curl_getinfo($ch);
$http_code = isset($info['http_code']) ? intval($info['http_code']) : 0;
$final_url = $info['url'] ?? $upstream;
$content_type = $info['content_type'] ?? 'application/octet-stream';
$size = is_string($data) ? strlen($data) : 0;
curl_close($ch);

// Prevent SSRF: ensure final host matches upstream host
$up_host = parse_url($UPSTREAM_BASE, PHP_URL_HOST);
$final_host = parse_url($final_url, PHP_URL_HOST) ?: '';
if ($up_host !== '' && strcasecmp($up_host, $final_host) !== 0) {
    http_response_code(502);
    header('Content-Type: text/plain; charset=utf-8');
    echo 'Upstream redirect to disallowed host';
    proxy_log("SSRF_BLOCK IP={$clientIp} REQ=" . ($_SERVER['REQUEST_URI'] ?? '') . " UPSTREAM={$upstream} FINAL={$final_url}", true);
    exit;
}

// Log upstream attempt
proxy_log("UPSTREAM IP={$clientIp} REQ=" . ($_SERVER['REQUEST_URI'] ?? '') . " UPSTREAM={$upstream} CODE={$http_code} BYTES={$size}");

// If upstream returned 200 serve it
if ($data !== false && $http_code === 200) {
    header_remove();
    header('Content-Type: ' . $content_type);
    header('Content-Length: ' . $size);
    header('Cache-Control: public, max-age=' . intval($CACHE_MAX_AGE));
    header('X-Content-Type-Options: nosniff');
    header('Strict-Transport-Security: max-age=31536000; includeSubDomains; preload');
    echo $data;
    exit;
}

// Upstream failed — try OSM fallback if enabled
if (!empty($FALLBACK_OSM_ENABLED)) {
    if (preg_match('#^/tile/(\d+)/(\d+)/(\d+)$#', $path, $m2)) {
        $z = $m2[1]; $y = $m2[2]; $x = $m2[3];
        // Build OSM URL (z/x/y)
        $s = $OSM_SUBDOMAINS[array_rand($OSM_SUBDOMAINS)];
        $osm_url = str_replace(['{s}','{z}','{x}','{y}'], [$s, $z, $x, $y], $OSM_URL_TEMPLATE);

        $ch2 = curl_init($osm_url);
        curl_setopt($ch2, CURLOPT_RETURNTRANSFER, true);
        curl_setopt($ch2, CURLOPT_FOLLOWLOCATION, true);
        curl_setopt($ch2, CURLOPT_CONNECTTIMEOUT, $CONNECT_TIMEOUT);
        curl_setopt($ch2, CURLOPT_TIMEOUT, $REQUEST_TIMEOUT);
        curl_setopt($ch2, CURLOPT_USERAGENT, 'ViSuPlanning-Proxy/1.0 (fallback OSM)');
        curl_setopt($ch2, CURLOPT_SSL_VERIFYPEER, false);
        curl_setopt($ch2, CURLOPT_SSL_VERIFYHOST, 0);
        $osm_data = curl_exec($ch2);
        $osm_info = curl_getinfo($ch2);
        $osm_code = isset($osm_info['http_code']) ? intval($osm_info['http_code']) : 0;
        $osm_ct = $osm_info['content_type'] ?? 'image/png';
        curl_close($ch2);

        if ($osm_data !== false && $osm_code === 200) {
            header_remove();
            header('Content-Type: ' . $osm_ct);
            header('Content-Length: ' . strlen($osm_data));
            header('Cache-Control: public, max-age=' . intval($FALLBACK_CACHE_MAX_AGE));
            header('X-Content-Type-Options: nosniff');
            echo $osm_data;
            proxy_log("FALLBACK_OSM IP={$clientIp} REQ=" . ($_SERVER['REQUEST_URI'] ?? '') . " OSM={$osm_url}");
            exit;
        } else {
            proxy_log("OSM_FAIL IP={$clientIp} OSM={$osm_url} CODE={$osm_code}", true);
        }
    }
}

// All failed: return 1x1 transparent PNG placeholder
$fallback_base64 = 'iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR4nGNgYAAAAAMAAWgmWQ0AAAAASUVORK5CYII=';
$png = base64_decode($fallback_base64);
header('Content-Type: image/png');
header('Content-Length: ' . strlen($png));
header('Cache-Control: public, max-age=3600');
proxy_log("UPSTREAM_FAIL IP={$clientIp} REQ=" . ($_SERVER['REQUEST_URI'] ?? '') . " HTTP_CODE={$http_code}", true);
echo $png;
exit;
?>