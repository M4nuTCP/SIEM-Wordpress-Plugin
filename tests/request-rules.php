<?php
require_once dirname(__DIR__) . '/includes/request-rules.php';
$checks = 0;
function verify($condition, $label) {
    global $checks; $checks++;
    if (!$condition) { fwrite(STDERR, "FAIL: $label\n"); exit(1); }
}
$rule = array('id' => 'git-finder', 'name' => 'Escáner Git', 'enabled' => true, 'mode' => 'block', 'path' => array('match' => 'exact', 'value' => '/.git/config'), 'userAgent' => array('match' => 'contains', 'value' => 'GitFinder/'), 'methods' => array('GET', 'HEAD'));
$rules = siemwp_validate_request_rules(array($rule));
verify($rules !== null, 'valid rule with localized name');
$scenarios = array(
    array('/.git/config', 'GitFinder/1.0', 'GET', true),
    array('/.git/config?x=1', 'GitFinder/2.0', 'HEAD', true),
    array('/%2egit/config', 'GitFinder/1.0', 'GET', true),
    array('/a/../.git//config', 'GitFinder/1.0', 'GET', true),
    array('/.git/config', 'Mozilla/5.0', 'GET', false),
    array('/normal', 'GitFinder/1.0', 'GET', false),
    array('/.git/config', 'GitFinder/1.0', 'POST', false),
    array('/.git/config', 'gitfinder/1.0', 'GET', false),
    array('/.git/config.bak', 'GitFinder/1.0', 'GET', false),
    array('/other?x=/.git/config', 'GitFinder/1.0', 'GET', false),
    array('/%252egit/config', 'GitFinder/1.0', 'GET', false),
    array('/%ff', 'GitFinder/1.0', 'GET', false),
    array('/foo%00', 'GitFinder/1.0', 'GET', false),
    array('/%2e%2egit/config', 'GitFinder/1.0', 'GET', false),
    array('/.git/config?rest_route=%2Fsiem-wordpress%2Fv1%2Frequest-rules', 'GitFinder/1.0', 'GET', false),
    array('/.git/config?rest_route=/other&rest_route=/siem-wordpress/v1/ping', 'GitFinder/1.0', 'GET', false),
    // PHP/WordPress keep the LAST scalar occurrence: "/other" is routed, so the rule applies.
    array('/.git/config?rest_route=/siem-wordpress/v1/ping&rest_route=/other', 'GitFinder/1.0', 'GET', true),
    array('/.git/config?rest_route=/siem-wordpress/v1/ping&rest_route=', 'GitFinder/1.0', 'GET', true),
    array('/.git/config?rest_route[]=/siem-wordpress/v1/ping', 'GitFinder/1.0', 'GET', true),
);
foreach ($scenarios as $s) { verify((siemwp_match_request_rule($rules, $s[0], $s[1], $s[2]) !== null) === $s[3], implode(' ', array_slice($s, 0, 3))); }
$broad = $rule; $broad['path'] = array('match' => 'prefix', 'value' => '/');
foreach (array('/wp-login.php', '/blog/wp-admin/admin.php', '/wp-cron.php', '/xmlrpc.php', '/blog/wp-json/siem-wordpress/v1/request-rules', '/?rest_route=%2Fsiem-wordpress%2Fv1%2Frequest-rules') as $uri) { verify(siemwp_match_request_rule(array($broad), $uri, 'GitFinder/1.0', 'GET') === null, $uri); }
verify(siemwp_match_request_rule(array($broad), '/wp-login.php.evil', 'GitFinder/1.0', 'GET') !== null, 'recovery path must have segment boundary');
// Recovery paths are anchored at the root or after ONE subdirectory segment.
foreach (array('/wp-admin/', '/wp-admin', '/blog/wp-admin/', '/blog/wp-admin/admin-ajax.php', '/blog/wp-cron.php', '/wp-json/siem-wordpress/v1') as $uri) { verify(siemwp_request_rule_recovery($uri), "anchored recovery $uri"); }
foreach (array('/wp-content/uploads/wp-admin/x.php', '/a/b/wp-admin/', '/a/b/wp-login.php', '/wp-content/x/xmlrpc.php', '/a/b/wp-json/siem-wordpress/v1/x', '/foo/wp-adminx') as $uri) {
    verify(!siemwp_request_rule_recovery($uri), "deep path is not recovery $uri");
    verify(siemwp_match_request_rule(array($broad), $uri, 'GitFinder/1.0', 'GET') !== null, "deep path still matches rules $uri");
}
$observed = $rule; $observed['id'] = 'observe'; $observed['mode'] = 'observe';
verify(siemwp_match_request_rule(array($observed, $rule), '/.git/config', 'GitFinder/1.0', 'GET')['id'] === $rule['id'], 'observe does not mask block');
$disabled = $rule; $disabled['enabled'] = false;
verify(siemwp_match_request_rule(array($disabled, $observed), '/.git/config', 'GitFinder/1.0', 'GET')['mode'] === 'observe', 'disabled does not block');
foreach (array(array('enabled' => 'false'), array('mode' => 'allow'), array('methods' => array()), array('methods' => array('GET', 'GET')), array('methods' => array('TRACE')), array('name' => ''), array('id' => '../x'), array('path' => array('match' => 'regex', 'value' => '/.*')), array('path' => array('match' => 'exact', 'value' => '/%2egit/config')), array('path' => array('match' => 'exact', 'value' => '/a/../b')), array('userAgent' => array('match' => 'contains', 'value' => ''))) as $patch) { verify(siemwp_validate_request_rules(array(array_merge($rule, $patch))) === null, 'reject invalid '.json_encode($patch)); }
verify(siemwp_validate_request_rules(array($rule, $rule)) === null, 'duplicate IDs');
verify(siemwp_validate_request_rules(array()) === array(), 'clear rules');
verify(siemwp_request_rule_path('/a%5cb') === null, 'backslash');
verify(siemwp_request_rule_path('/a%3fb') === null, 'encoded query separator');
verify(siemwp_request_rule_path('/%zz') === null, 'invalid encoding');
echo "PASS: $checks request-rule checks\n";

// Exercise the actual authenticated route callback independently of transport.
define('ABSPATH', '/synthetic-wordpress/');
function add_action() {}
function wp_cache_delete() {}
function get_option($key, $default = false) { return isset($GLOBALS['options'][$key]) ? $GLOBALS['options'][$key] : $default; }
function update_option($key, $value) { if (!empty($GLOBALS['write_fails'])) { return false; } $GLOBALS['options'][$key] = $value; return true; }
function rest_ensure_response($value) { return $value; }
class WP_Error { public $code; public $data; public function __construct($code, $message, $data) { $this->code = $code; $this->data = $data; } }
class RulesTestDatabase {
    public $prefix = 'wp_'; public $lock_available = true; public $releases = 0;
    public function prepare($sql, $value) { return $sql; }
    public function get_var($sql) { if (strpos($sql, 'RELEASE_LOCK') !== false) { $this->releases++; return '1'; } return $this->lock_available ? '1' : '0'; }
}
class RulesTestRequest { public $body; public function __construct($body) { $this->body = $body; } public function get_json_params() { return $this->body; } }
$GLOBALS['options'] = array(); $wpdb = new RulesTestDatabase();
require_once dirname(__DIR__) . '/includes/class-request-rules.php';
$receiver = new SIEMWP_Request_Rules();
$config = array('version' => 1, 'revision' => 1, 'rules' => $rules);
$response = $receiver->receive(new RulesTestRequest($config));
verify(is_array($response) && $response['applied_revision'] === 1, 'ack persisted revision');
verify($wpdb->releases === 1, 'release lock after success');
$response = $receiver->receive(new RulesTestRequest($config));
verify(is_array($response) && $response['applied_revision'] === 1, 'idempotent delivery');
$config['revision'] = 2; $config['rules'] = array();
verify(is_array($receiver->receive(new RulesTestRequest($config))), 'clear rules at newer revision');
$old = $config; $old['revision'] = 1;
verify($receiver->receive(new RulesTestRequest($old))->code === 'stale_request_rules', 'reject delayed older delivery');
$conflict = $config; $conflict['rules'] = $rules;
verify($receiver->receive(new RulesTestRequest($conflict))->code === 'stale_request_rules', 'same revision cannot carry different rules');
$GLOBALS['write_fails'] = true; $config['revision'] = 3;
verify($receiver->receive(new RulesTestRequest($config))->code === 'request_rules_persistence', 'no false ack after storage failure');
verify(get_option('siemwp_request_rules')['revision'] === 2, 'failed write preserves revision');
$GLOBALS['write_fails'] = false; $wpdb->lock_available = false;
verify($receiver->receive(new RulesTestRequest($config))->code === 'request_rules_busy', 'no concurrent unsynchronized writes');
foreach (array(array(), array('version' => 2, 'revision' => 1, 'rules' => array()), array('version' => 1, 'revision' => '3', 'rules' => array())) as $invalid) { verify($receiver->receive(new RulesTestRequest($invalid))->code === 'invalid_request_rules', 'invalid protocol'); }
echo "PASS: $checks total request-rule checks including callback\n";
