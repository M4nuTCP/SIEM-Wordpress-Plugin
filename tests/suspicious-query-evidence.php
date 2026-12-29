<?php
/**
 * Offline regression harness: real detector + automatic mitigation decisions.
 * WordPress storage, clock formatting and firewall writes stay in memory.
 * No plugin bootstrap, HTTP calls, subprocesses or filesystem writes.
 * Run on PHP 7.4+: php tests/suspicious-query-evidence.php
 */
define('ABSPATH', dirname(__DIR__) . '/');
date_default_timezone_set('UTC');
error_reporting(E_ALL);
set_error_handler(function ($level, $message, $file, $line) {
    if (error_reporting() & $level) {
        throw new ErrorException($message, 0, $level, $file, $line);
    }
    return false;
});

function get_option($name, $default = false) { return isset($GLOBALS['sq_options'][$name]) ? $GLOBALS['sq_options'][$name] : $default; }
function update_option($name, $value, $autoload = null) { $GLOBALS['sq_options'][$name] = $value; return true; }
function get_transient($name) {
    $row = isset($GLOBALS['sq_transients'][$name]) ? $GLOBALS['sq_transients'][$name] : null;
    return $row && $row['expires'] > time() ? $row['value'] : false;
}
function set_transient($name, $value, $ttl) { $GLOBALS['sq_transients'][$name] = array('value' => $value, 'expires' => time() + $ttl); return true; }
function delete_transient($name) { unset($GLOBALS['sq_transients'][$name]); return true; }
function current_time($format) { return gmdate($format === 'mysql' ? 'Y-m-d H:i:s' : $format); }
function wp_date($format, $timestamp) { return gmdate($format, $timestamp); }
function wp_timezone() { return new DateTimeZone('UTC'); }
function wp_unslash($value) { return stripslashes($value); }
function wp_check_invalid_utf8($value, $strip = false) { return $value; }
function sanitize_key($value) { return preg_replace('/[^a-z0-9_\-]/', '', strtolower($value)); }
function sanitize_text_field($value) { return trim(strip_tags($value)); }
function absint($value) { return abs((int) $value); }
function wp_parse_url($value, $component = -1) { return parse_url($value, $component); }
function get_site_url() { return 'https://site.example'; }
function siemwp_log($message) {}

require dirname(__DIR__) . '/includes/alerts/class-alert-base.php';
require dirname(__DIR__) . '/includes/alerts/class-suspicious-query-alert.php';
require dirname(__DIR__) . '/includes/class-mitigation-manager.php';

class Suspicious_Query_Test_Detector extends SIEMWP_Suspicious_Query_Alert {
    protected function register_hooks() {}
    protected function get_client_ip() { return '192.0.2.15'; }

    // Replace the delivery boundary only. evaluate/process_detections and the
    // mitigation manager are production code, including counters and history.
    protected function create_alert($data) {
        $data['id'] = 'fixture-' . (count($GLOBALS['sq_alerts']) + 1);
        $data['type'] = $this->alert_type;
        $data['timestamp'] = current_time('mysql');
        $GLOBALS['sq_alerts'][] = $data;
        update_option('siemwp_alerts', array_reverse($GLOBALS['sq_alerts']));
        if ($GLOBALS['sq_manager']) {
            $GLOBALS['sq_manager']->check_auto_block($data['id'], $data);
        }
        return $data['id'];
    }

    public function inspect($data) {
        $prepare = new ReflectionMethod('SIEMWP_Suspicious_Query_Alert', 'prepare_value_for_analysis');
        if (PHP_VERSION_ID < 80100) { $prepare->setAccessible(true); }
        array_walk_recursive($data, function (&$value) use ($prepare) {
            if (is_string($value)) {
                $value = $prepare->invoke($this, $value);
            }
        });
        $this->evaluate($data);
    }
}

class Suspicious_Query_Test_Firewall {
    public $syncs = 0;
    public function sync_from_options() { $this->syncs++; return true; }
}

$GLOBALS['sq_assertions'] = 0;
function same($actual, $expected, $label) {
    $GLOBALS['sq_assertions']++;
    if ($actual !== $expected) {
        throw new RuntimeException($label . '\nExpected: ' . var_export($expected, true) . '\nActual: ' . var_export($actual, true));
    }
}
function reset_fixture() {
    $GLOBALS['sq_options'] = array();
    $GLOBALS['sq_transients'] = array();
    $GLOBALS['sq_alerts'] = array();
    $GLOBALS['sq_manager'] = null;
    return new Suspicious_Query_Test_Detector();
}
function request_fixture($uri, $method = 'GET', $ua = 'Mozilla/5.0 (compatible; jscrawler/0.1; +https://github.com/)') {
    return array(
        'get' => array(), 'post' => array(), 'cookie' => array(),
        'server' => array('REQUEST_URI' => $uri, 'REQUEST_METHOD' => $method, 'HTTP_USER_AGENT' => $ua),
    );
}
function signatures() {
    return array_map(function ($alert) {
        return $alert['details']['detection_kind'] . ':' . $alert['severity'];
    }, $GLOBALS['sq_alerts']);
}
function use_rule($min_severity, $threshold = 2, $type = 'suspicious_query') {
    $reflection = new ReflectionClass('SIEMWP_Mitigation_Manager');
    $manager = $reflection->newInstanceWithoutConstructor();
    $property = $reflection->getProperty('firewall_manager');
    if (PHP_VERSION_ID < 80100) { $property->setAccessible(true); }
    $GLOBALS['sq_firewall'] = new Suspicious_Query_Test_Firewall();
    $property->setValue($manager, $GLOBALS['sq_firewall']);
    update_option('siemwp_mitigation_rules', array(array(
        'alertType' => $type, 'enabled' => true, 'minSeverity' => $min_severity,
        'threshold' => $threshold, 'duration' => '1h',
    )));
    $GLOBALS['sq_manager'] = $manager;
    return $manager;
}
function blocked() { return isset($GLOBALS['sq_options']['siemwp_blocked_ips']['192.0.2.15']); }

$swiper = '/wp-content/plugins/elementor/assets/js/${n}lib/swiper/v8/swiper${r}.js';
$fixtures = array(
    // Unrendered front-end templates (synthetic paths).
    'swiper literal' => array($swiper, array('ambiguous_template:low')),
    'dialog literal' => array('/wp-content/plugins/elementor/assets/js/${n}lib/dialog/dialog${r}.js', array('ambiguous_template:low')),
    'share-link literal' => array('/wp-content/plugins/elementor/assets/js/${n}lib/share-link/share-link${r}.js', array('ambiguous_template:low')),
    'swiper encoded' => array(str_replace(array('$', '{', '}'), array('%24', '%7B', '%7D'), $swiper), array('ambiguous_template:low')),
    'normal JS' => array('/wp-content/plugins/elementor/assets/js/frontend.min.js', array()),
    'RCE mixed with template' => array($swiper . '?cmd=system(id)', array('code_execution:critical')),
    'SQLi mixed with template' => array($swiper . '?q=union%20select', array('sql_injection:critical')),
    'template arithmetic' => array('/?q=${7*7}', array('code_execution:critical')),
    'nested substitution' => array('/?q=${${n}}', array('code_execution:critical')),
    'nested expression' => array('/?q=${a${n}}', array('code_execution:critical')),
    'property access' => array('/?q=${request.value}', array('code_execution:critical')),
    'overlapping signatures' => array('/?q=${request.env}', array('code_execution:critical', 'path_traversal:high')),
    'function call' => array('/?q=${someFunction()}', array('code_execution:critical')),
    'variable variable' => array('/?q=$${n}', array('code_execution:critical')),
    'later strong pattern' => array('/?q=${n}$$cmd', array('code_execution:critical')),
    'mixed substitutions' => array('/?q=${n}${7*7}', array('code_execution:critical')),
    'incomplete expression after placeholder' => array('/?q=${n}...${unfinished', array('code_execution:critical')),
    'multiline expression after placeholder' => array('/?q=${n}...${7*' . "\n" . '7}', array('code_execution:critical')),
    'multiline expression' => array('/?q=${7*' . "\n" . '7}', array('code_execution:critical')),
    'plain text with line breaks' => array('/?message=Hello%0D%0Aworld', array()),
    'link to a GitHub site' => array('/?ref=https://docs.github.io/page', array()),
    'exposed repository' => array('/.git/config', array('path_traversal:high')),
    'shell whitespace expansion' => array('/?q=cat${IFS}/etc/passwd', array('code_execution:critical', 'path_traversal:high')),
    'shell separator' => array('/?q=${n};id', array('code_execution:critical')),
    'shell pipe' => array('/?q=${n}|id', array('code_execution:critical')),
    'shell conjunction' => array('/?q=${n}&&id', array('code_execution:critical')),
    'shell backticks' => array('/?q=`id`${n}', array('code_execution:critical')),
    'shell command substitution' => array('/?q=$(id)${n}', array('code_execution:critical')),
    'encoded active expression' => array('/?q=%24%7Bsystem(id)%7D', array('code_execution:critical')),
    'XSS mixed with template' => array($swiper . '?q=%3Cscript%3Ealert(1)%3C/script%3E', array('xss:medium')),
    'traversal mixed with template' => array($swiper . '?file=../../etc/passwd', array('path_traversal:high')),
    'vendor independent syntax' => array('/assets/${asset_name}.css', array('ambiguous_template:low')),
    'query placeholder' => array('/?q=${name}', array('ambiguous_template:low')),
);
foreach ($fixtures as $label => $fixture) {
    $detector = reset_fixture();
    $detector->inspect(request_fixture($fixture[0]));
    same(signatures(), $fixture[1], $label);
    foreach ($GLOBALS['sq_alerts'] as $alert) {
        same($alert['type'], 'suspicious_query', $label . ': compatible event type');
        same($alert['details']['outcome'], 'unknown', $label . ': no inferred execution');
        same(isset($alert['details']['http_status']), false, $label . ': no fabricated response');
        same($alert['details']['evidence_level'], $alert['severity'] === 'low' ? 'pattern_only' : 'attack_pattern', $label . ': evidence');
    }
}

// Method, claimed user-agent and a provisional HTTP status cannot exempt RCE.
foreach (array('GET', 'POST') as $method) {
    foreach (array('', 'Mozilla/5.0', 'jscrawler/0.1') as $ua) {
        foreach (array(200, 404) as $status) {
            http_response_code($status);
            $detector = reset_fixture();
            $detector->inspect(request_fixture($swiper, $method, $ua));
            same(signatures(), array('ambiguous_template:low'), 'syntax classification is independent of UA/method/status');
            $detector = reset_fixture();
            $detector->inspect(request_fixture($swiper . '?q=${7*7}', $method, $ua));
            same(signatures(), array('code_execution:critical'), '404, UA and JS extension cannot exempt active expression');
        }
    }
}

// Strong evidence in a different input must win over URI placeholders.
foreach (array('get', 'post', 'cookie') as $channel) {
    $detector = reset_fixture();
    $request = request_fixture($swiper, 'POST');
    $request[$channel] = array('cmd' => array('nested' => '%73ystem(id)'));
    $detector->inspect($request);
    same(signatures(), array('code_execution:critical'), 'strong nested ' . $channel);
    same($GLOBALS['sq_alerts'][0]['details']['suspicious_patterns'][0]['type'], strtoupper($channel), 'source retained');
    same(count($GLOBALS['sq_alerts'][0]['details']['ambiguous_patterns']), 1, 'other template evidence retained');
}
foreach (array('HTTP_USER_AGENT', 'HTTP_REFERER') as $header) {
    $detector = reset_fixture();
    $request = request_fixture($swiper);
    $request['server'][$header] = '${7*7}';
    $detector->inspect($request);
    same(signatures(), array('code_execution:critical'), 'active header ' . $header);
}

// Existing suppression applies only to internal same-site referer duplicates.
$detector = reset_fixture();
$request = request_fixture('/wp-json/example');
$request['server']['HTTP_REFERER'] = 'https://site.example/?q=${name}';
$detector->inspect($request);
same(signatures(), array(), 'internal referer duplicate remains suppressed');
$request['get']['cmd'] = 'system(id)';
$detector->inspect($request);
same(signatures(), array('code_execution:critical'), 'a strong input is not hidden by referer suppression');

// Ambiguous requests neither create flood nor consume the strong flood budget.
$detector = reset_fixture();
for ($i = 0; $i < 8; $i++) { $detector->inspect(request_fixture($swiper)); }
same(signatures(), array_fill(0, 8, 'ambiguous_template:low'), 'repeated placeholders stay low');
same(get_transient('siemwp_attack_counter_v2_' . md5('192.0.2.15')), false, 'no attack counter for placeholders');
same(get_transient('siemwp_flood_cooldown_' . md5('192.0.2.15')), false, 'no cooldown hiding later strong evidence');
for ($i = 0; $i < 4; $i++) { $detector->inspect(request_fixture('/?q=${7*7}')); }
same(end($GLOBALS['sq_alerts'])['details']['detection_kind'], 'code_execution', 'four strong requests do not include placeholder budget');
same(get_transient('siemwp_attack_counter_v2_' . md5('192.0.2.15'))['count'], 4, 'only strong requests count');
$detector->inspect(request_fixture($swiper));
same(get_transient('siemwp_attack_counter_v2_' . md5('192.0.2.15'))['count'], 4, 'placeholder does not reset or advance strong counter');
$detector->inspect(request_fixture('/?q=${7*7}'));
$flood = end($GLOBALS['sq_alerts']);
same($flood['details']['detection_kind'], 'suspicious_query_flood', 'fifth strong request still floods');
same($flood['severity'], 'critical', 'strong flood stays critical');
same($flood['details']['total_queries'], 5, 'flood count excludes templates');
same($flood['details']['evidence_level'], 'attack_pattern', 'flood evidence contract');
same($flood['details']['outcome'], 'unknown', 'flood is not execution evidence');
same(get_transient('siemwp_flood_cooldown_' . md5('192.0.2.15')), true, 'strong flood keeps existing cooldown');

// A counter without evidence data cannot distinguish four real attacks from
// four literal templates, so its state must not count as evidence.
$detector = reset_fixture();
$old_counter = 'siemwp_attack_counter_' . md5('192.0.2.15');
set_transient($old_counter, array(
    'count' => 4, 'first_seen' => time(), 'last_seen' => time(),
    'attack_types' => array('code_execution'), 'uris' => array($swiper),
), 90);
$detector->inspect(request_fixture($swiper));
$detector->inspect(request_fixture('/?q=${7*7}'));
same(signatures(), array('ambiguous_template:low', 'code_execution:critical'), 'legacy flood evidence is not reused');
same(get_transient('siemwp_attack_counter_v2_' . md5('192.0.2.15'))['count'], 1, 'new evidence starts a fresh short window');
same(get_transient($old_counter)['count'], 4, 'old counter is left to expire, not rewritten');
same(get_transient('siemwp_flood_cooldown_' . md5('192.0.2.15')), false, 'upgrade does not create false flood cooldown');

// Exercise production rule evaluation and historical fallback, with a fake
// firewall boundary. No IP outside these in-memory fixtures is ever blocked.
foreach (array('high', 'critical') as $minimum) {
    foreach (array('suspicious_query', 'all') as $rule_type) {
        $detector = reset_fixture();
        use_rule($minimum, 2, $rule_type);
        for ($i = 0; $i < 8; $i++) { $detector->inspect(request_fixture($swiper)); }
        same(blocked(), false, $minimum . ': template cannot satisfy rule');
        $detector->inspect(request_fixture($swiper . '?cmd=system(id)'));
        same(blocked(), false, $minimum . ': template history cannot supply second strong hit');
        $counter_key = 'siemwp_alert_counter_' . md5('192.0.2.15|' . $rule_type . '|3600');
        delete_transient($counter_key);
        $detector->inspect(request_fixture($swiper . '?cmd=system(id)'));
        same(blocked(), true, $minimum . ': second strong hit blocks through historical fallback');
        same($GLOBALS['sq_firewall']->syncs, 1, $minimum . ': firewall receives strong block');
        same(get_option('siemwp_blocked_ips')['192.0.2.15']['severity'], 'critical', 'strong block severity preserved');
    }
}
$detector = reset_fixture();
use_rule('low', 2);
$detector->inspect(request_fixture($swiper));
same(blocked(), false, 'explicit low threshold still counts requests');
$detector->inspect(request_fixture($swiper));
same(blocked(), true, 'explicit low rule remains effective for ambiguous syntax');
same(get_option('siemwp_blocked_ips')['192.0.2.15']['severity'], 'low', 'low rule does not escalate evidence');

// The new evidence contract is narrow; unknown/legacy alerts keep the catalog.
$detector = reset_fixture();
$manager = use_rule('high', 1);
$resolve = new ReflectionMethod('SIEMWP_Mitigation_Manager', 'resolve_alert_severity');
if (PHP_VERSION_ID < 80100) { $resolve->setAccessible(true); }
$legacy = array('id' => 'legacy', 'type' => 'suspicious_query', 'severity' => 'low', 'details' => array('ip_address' => '192.0.2.15'));
same($resolve->invoke($manager, $legacy), 'high', 'legacy catalog behavior unchanged');
$manager->check_auto_block('legacy', $legacy);
same(blocked(), true, 'legacy mitigation protection unchanged');
foreach (array(
    array('detection_kind' => 'unknown', 'evidence_level' => 'pattern_only'),
    array('detection_kind' => 'code_execution', 'evidence_level' => 'pattern_only'),
    array('detection_kind' => 'ambiguous_template', 'evidence_level' => 'attack_pattern'),
) as $details) {
    $candidate = $legacy;
    $candidate['details'] = $details;
    same($resolve->invoke($manager, $candidate), 'high', 'invalid evidence pair retains legacy fallback');
}
$candidate = $legacy;
$candidate['details'] = array('detection_kind' => 'ambiguous_template', 'evidence_level' => 'pattern_only');
$candidate['type'] = 'suspicious_query_alert';
same($resolve->invoke($manager, $candidate), 'low', 'known type alias honors new evidence');
$candidate['type'] = 'scanner_detected';
same($resolve->invoke($manager, $candidate), 'medium', 'other alert families retain their catalog');
$candidate['type'] = 'suspicious_query';
$candidate['severity'] = 'invalid';
same($resolve->invoke($manager, $candidate), 'high', 'invalid new severity retains catalog fallback');

// Never auto-block a Cloudflare edge on a site behind Cloudflare.
function cf_alert($ip, $type = 'suspicious_query') {
    return array('id' => 'cf-' . $type . '-' . $ip, 'type' => $type, 'severity' => 'critical', 'details' => array('ip_address' => $ip));
}
function cf_blocked($ip) { return isset($GLOBALS['sq_options']['siemwp_blocked_ips'][$ip]); }

// Helpers ABSENT (no ip-utils in this harness): the IP is blocked normally.
same(function_exists('siemwp_ip_is_proxy_edge'), false, 'CF helpers absent in this harness');
reset_fixture();
$manager = use_rule('low', 1);
$manager->check_auto_block('cf-absent', cf_alert('172.70.1.20'));
same(cf_blocked('172.70.1.20'), true, 'helpers absent: CF IP auto-blocked');

// Helpers PRESENT: contract stubs declared at runtime (not hoisted).
$GLOBALS['cf_latched'] = true;
if (!function_exists('siemwp_ip_is_proxy_edge')) {
    function siemwp_cloudflare_ip_ranges() { return array('173.245.48.0/20', '172.64.0.0/13', '2606:4700::/32'); }
    function siemwp_ip_is_cloudflare($ip) {
        foreach (siemwp_cloudflare_ip_ranges() as $range) { if (siemwp_ip_target_contains($range, (string) $ip)) { return true; } }
        return false;
    }
    function siemwp_site_behind_cloudflare() { return $GLOBALS['cf_latched']; }
    function siemwp_ip_is_proxy_edge($ip) { return siemwp_site_behind_cloudflare() && siemwp_ip_is_cloudflare($ip); }
}
reset_fixture();
$manager = use_rule('low', 1);
$manager->check_auto_block('cf-latched', cf_alert('172.70.1.21'));
same(cf_blocked('172.70.1.21'), false, 'latched: CF edge is not auto-blocked');
same($GLOBALS['sq_firewall']->syncs, 0, 'latched: firewall untouched');
same(get_option('siemwp_pending_block_notices', array()), array(), 'latched: nothing queued for Core');
$manager->check_auto_block('cf-real', cf_alert('192.0.2.15'));
same(blocked(), true, 'latched: real client IP still auto-blocked');

// Brute force closed from cron: the guard depends on the site, not on the
// request that runs check_auto_block (REMOTE_ADDR here is the server).
reset_fixture();
$_SERVER['REMOTE_ADDR'] = '10.0.0.5';
$manager = use_rule('low', 1, 'brute_force');
$manager->check_auto_block('cf-cron', array('id' => 'cf-cron', 'type' => 'brute_force', 'severity' => 'high', 'details' => array('ip' => '2606:4700::6810:85e5')));
same(cf_blocked('2606:4700::6810:85e5'), false, 'latched: brute force closed in cron does not block an edge');
unset($_SERVER['REMOTE_ADDR']);

// Detector flood block: same guard.
$detector = reset_fixture();
$block_ip = new ReflectionMethod('SIEMWP_Suspicious_Query_Alert', 'block_ip');
if (PHP_VERSION_ID < 80100) { $block_ip->setAccessible(true); }
$block_ip->invoke($detector, '172.70.1.22');
same(cf_blocked('172.70.1.22'), false, 'latched: flood block skips a CF edge');
same(get_transient('siemwp_flood_block_' . md5('172.70.1.22')), false, 'latched: no flood block transient');

// Not latched: Worker/WARP egress IPs are auto-blocked normally.
$GLOBALS['cf_latched'] = false;
reset_fixture();
$manager = use_rule('low', 1);
$manager->check_auto_block('cf-unlatched', cf_alert('172.70.1.23'));
same(cf_blocked('172.70.1.23'), true, 'not latched: CF IP auto-blocked');

echo 'PASS: ' . $GLOBALS['sq_assertions'] . " assertions; detector, flood and mitigation are offline.\n";
