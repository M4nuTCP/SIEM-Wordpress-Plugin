<?php
// Also used by a standalone pre-WordPress firewall: permit inclusion, not a direct web request.
if (!defined('ABSPATH')) {
    if (realpath((string) filter_input(INPUT_SERVER, 'SCRIPT_FILENAME', FILTER_UNSAFE_RAW)) === __FILE__) { exit; }
}
// Pure bounded matcher, also loaded before WordPress by the firewall bootstrap.
function siemwp_request_rule_printable($value, $max) {
    return is_string($value) && strlen($value) > 0 && strlen($value) <= $max && preg_match('/^[\x20-\x7e]+$/D', $value);
}

function siemwp_request_rule_path($uri) {
    if (!is_string($uri) || strlen($uri) > 4096 || substr($uri, 0, 1) !== '/') { return null; }
    $raw = explode('?', $uri, 2)[0];
    if (preg_match('/%(?![a-fA-F0-9]{2})/', $raw)) { return null; }
    $path = rawurldecode($raw);
    if (!siemwp_request_rule_printable($path, 4096) || strpbrk($path, '\\?#') !== false) { return null; }
    $segments = array();
    foreach (explode('/', $path) as $part) {
        if ($part === '' || $part === '.') { continue; }
        if ($part === '..') { array_pop($segments); } else { $segments[] = $part; }
    }
    return '/' . implode('/', $segments) . (substr($path, -1) === '/' && count($segments) ? '/' : '');
}

function siemwp_validate_request_rules($input) {
    if (!is_array($input) || array_values($input) !== $input || count($input) > 50) { return null; }
    $ids = array(); $result = array();
    $methods = array('GET', 'HEAD', 'POST', 'PUT', 'PATCH', 'DELETE', 'OPTIONS');
    foreach ($input as $rule) {
        if (!is_array($rule) || !isset($rule['id']) || !siemwp_request_rule_printable($rule['id'], 64) || !preg_match('/^[a-zA-Z0-9_-]+$/D', $rule['id']) || isset($ids[$rule['id']])) { return null; }
        $ids[$rule['id']] = true;
        if (!isset($rule['name'], $rule['enabled'], $rule['mode']) || !is_string($rule['name']) || strlen($rule['name']) > 400 || trim($rule['name']) === '' || !preg_match('//u', $rule['name']) || preg_match('/[\x00-\x1f\x7f]/', $rule['name']) || !is_bool($rule['enabled']) || !in_array($rule['mode'], array('observe', 'block'), true)) { return null; }
        if (!isset($rule['path']['match'], $rule['path']['value']) || !in_array($rule['path']['match'], array('exact', 'prefix'), true) || !siemwp_request_rule_printable($rule['path']['value'], 512) || strpos($rule['path']['value'], '?') !== false || siemwp_request_rule_path($rule['path']['value']) !== $rule['path']['value']) { return null; }
        if (!isset($rule['userAgent']['match'], $rule['userAgent']['value']) || !in_array($rule['userAgent']['match'], array('exact', 'contains'), true) || !siemwp_request_rule_printable($rule['userAgent']['value'], 256) || trim($rule['userAgent']['value']) === '') { return null; }
        if (!isset($rule['methods']) || !is_array($rule['methods']) || array_values($rule['methods']) !== $rule['methods'] || !count($rule['methods']) || count($rule['methods']) > 7) { return null; }
        $seen = array();
        foreach ($rule['methods'] as $method) {
            if (!is_string($method) || !in_array($method, $methods, true) || isset($seen[$method])) { return null; }
            $seen[$method] = true;
        }
        $result[] = array('id' => $rule['id'], 'name' => trim($rule['name']), 'enabled' => $rule['enabled'], 'mode' => $rule['mode'], 'path' => array('match' => $rule['path']['match'], 'value' => $rule['path']['value']), 'userAgent' => array('match' => $rule['userAgent']['match'], 'value' => $rule['userAgent']['value']), 'methods' => $rule['methods']);
    }
    return $result;
}

function siemwp_request_rule_recovery($uri) {
    $path = siemwp_request_rule_path($uri);
    if ($path === null) { return true; }
    // Anchored at the site root or after ONE subdirectory segment (WordPress in
    // /blog/), so "/wp-content/uploads/wp-admin/x.php" is not a recovery path.
    if (preg_match('~^(?:/[^/]+)?/(wp-admin(?:/|$)|wp-login\.php(?:/|$)|wp-cron\.php(?:/|$)|xmlrpc\.php(?:/|$))~', $path) || preg_match('~^(?:/[^/]+)?/wp-json/siem-wordpress/v1(?:/|$)~', $path)) { return true; }
    $parts = explode('?', $uri, 2);
    // Only the EFFECTIVE rest_route counts: PHP and WordPress keep the last
    // scalar occurrence of a repeated parameter, so "?rest_route=/siem-wordpress/v1/x
    // &rest_route=" is routed as an empty route, not as the SIEM channel.
    // Names are compared raw (no PHP dot/space rewriting), a repeated array
    // form (rest_route[]) never matches.
    $effective = null;
    foreach (explode('&', isset($parts[1]) ? $parts[1] : '') as $pair) {
        $parameter = explode('=', $pair, 2);
        if (urldecode($parameter[0]) === 'rest_route') { $effective = isset($parameter[1]) ? urldecode($parameter[1]) : ''; }
    }
    return $effective !== null && preg_match('~^/?siem-wordpress/v1(?:/|$)~', $effective) === 1;
}

function siemwp_match_request_rule($rules, $uri, $user_agent, $method) {
    $path = siemwp_request_rule_path($uri);
    if ($path === null || siemwp_request_rule_recovery($uri) || !siemwp_request_rule_printable($user_agent, 2048) || !is_array($rules)) { return null; }
    $observed = null;
    foreach ($rules as $rule) {
        if (empty($rule['enabled']) || !in_array($method, $rule['methods'], true)) { continue; }
        $path_match = $rule['path']['match'] === 'exact' ? $path === $rule['path']['value'] : strpos($path, $rule['path']['value']) === 0;
        $ua_match = $rule['userAgent']['match'] === 'exact' ? $user_agent === $rule['userAgent']['value'] : strpos($user_agent, $rule['userAgent']['value']) !== false;
        if (!$path_match || !$ua_match) { continue; }
        if ($rule['mode'] === 'block') { return $rule; }
        if ($observed === null) { $observed = $rule; }
    }
    return $observed;
}

function siemwp_request_rule_response($rule) {
    if (!headers_sent()) {
        header('X-SIEMWP-Request-Rule: ' . $rule['mode']);
    }
    if ($rule['mode'] !== 'block') { return; }
    if (!headers_sent()) {
        header('HTTP/1.1 403 Forbidden');
        header('Content-Type: text/plain; charset=UTF-8');
        header('Cache-Control: no-store');
        header('X-Content-Type-Options: nosniff');
        header('X-Blocked-By: SIEM WordPress Request Rule');
    }
    echo 'Access denied by a SIEM WordPress request rule.';
    exit;
}
