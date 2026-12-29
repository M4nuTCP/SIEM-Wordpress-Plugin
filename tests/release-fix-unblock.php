<?php
/** Real mitigation handlers; WordPress persistence/transport adapters are fault-injected. */
define('ABSPATH', dirname(__DIR__) . '/');
$GLOBALS['options'] = array();
$GLOBALS['write_mode'] = 'ok';
function get_option($key, $default = false) { return array_key_exists($key, $GLOBALS['options']) ? $GLOBALS['options'][$key] : $default; }
function update_option($key, $value) {
    if ($GLOBALS['write_mode'] === 'fail') { return false; }
    if ($GLOBALS['write_mode'] === 'lie') { return true; }
    if ($GLOBALS['write_mode'] === 'corrupt') { $GLOBALS['options'][$key] = array(); return true; }
    $same = get_option($key, null) === $value;
    $GLOBALS['options'][$key] = $value;
    return !$same;
}
function delete_option($key) { unset($GLOBALS['options'][$key]); return true; }
function delete_transient($key) { $GLOBALS['deleted'][] = $key; return true; }
function wp_cache_delete($key, $group) { return true; }
function check_ajax_referer($a, $b, $c) { return true; }
function current_user_can($cap) { return true; }
function sanitize_text_field($text) { return trim($text); }
function wp_unslash($value) { return $value; }
function wp_get_current_user() { return null; }
class ReleaseFixResponse extends Exception {
    public $success;
    public $data;
    public function __construct($success, $data) { $this->success = $success; $this->data = $data; }
}
function wp_send_json_success($data) { throw new ReleaseFixResponse(true, $data); }
function wp_send_json_error($data) { throw new ReleaseFixResponse(false, $data); }
require dirname(__DIR__) . '/includes/ip-utils.php';
require dirname(__DIR__) . '/includes/class-mitigation-manager.php';
class ReleaseFixFirewall {
    public $ok = true;
    public $calls = 0;
    public $state;
    public function sync_from_options() { $this->calls++; if ($this->ok) { $this->state = get_option('siemwp_blocked_ips'); } return $this->ok; }
}
$ref = new ReflectionClass('SIEMWP_Mitigation_Manager');
$manager = $ref->newInstanceWithoutConstructor();
$firewall = new ReleaseFixFirewall();
$property = $ref->getProperty('firewall_manager');
if (PHP_VERSION_ID < 80100) { $property->setAccessible(true); }
$property->setValue($manager, $firewall);
function verify_fix($ok, $label) { if (!$ok) { fwrite(STDERR, "FAIL $label\n"); exit(1); } echo "PASS $label\n"; }
function ajax_fix($manager) { try { $manager->ajax_unblock_ip(); } catch (ReleaseFixResponse $response) { return $response; } throw new Exception('Handler did not respond'); }
if (defined('RELEASE_FIX_FIXTURE_ONLY')) { return; }
$other = array('2001:db8::5' => array('permanent' => true));
$aliases = array('192.0.2.128' => array('permanent' => true), '::ffff:c000:280' => array('permanent' => true), '::ffff:192.0.2.128' => array('permanent' => true)) + $other;
$_POST = array('ip' => '::ffff:192.0.2.128');
$GLOBALS['options']['siemwp_blocked_ips'] = $aliases;
$response = ajax_fix($manager);
verify_fix($response->success && get_option('siemwp_blocked_ips') === $other && $firewall->state === $other, 'AJAX removes entire equivalent class and preserves unrelated block');
foreach (array('fail', 'lie') as $mode) {
    $GLOBALS['options']['siemwp_blocked_ips'] = $aliases;
    $GLOBALS['write_mode'] = $mode;
    $calls = $firewall->calls;
    verify_fix(!ajax_fix($manager)->success && get_option('siemwp_blocked_ips') === $aliases && $firewall->calls === $calls, "AJAX rejects $mode persistence before firewall");
}
$GLOBALS['write_mode'] = 'ok';
$firewall->ok = false;
verify_fix(!ajax_fix($manager)->success && get_option('siemwp_blocked_ips') === $other, 'AJAX rejects firewall failure after durable removal');
$calls = $firewall->calls;
$firewall->ok = true;
verify_fix(ajax_fix($manager)->success && $firewall->calls === $calls + 1 && $firewall->state === $other, 'AJAX retry after durable removal repairs firewall and succeeds');
verify_fix(ajax_fix($manager)->success, 'AJAX duplicate retry remains idempotent');
$_POST['ip'] = 'not-an-ip';
verify_fix(!ajax_fix($manager)->success, 'AJAX invalid identity rejected');
$GLOBALS['options']['siemwp_blocked_ips'] = $aliases;
$GLOBALS['write_mode'] = 'corrupt';
$calls = $firewall->calls;
verify_fix($manager->apply_push_unblock('192.0.2.128') === false && $firewall->calls === $calls, 'REST rejects read-back with lost unrelated block even when target is absent');
$GLOBALS['write_mode'] = 'ok';
$GLOBALS['options']['siemwp_blocked_ips'] = array('2001:0DB8:0000:0000:0000:0000:0000:0008' => array('permanent' => true), '2001:db8::8' => array('permanent' => true)) + $other;
$_POST['ip'] = '2001:DB8::8';
verify_fix(ajax_fix($manager)->success && get_option('siemwp_blocked_ips') === $other, 'AJAX removes expanded and compressed IPv6 aliases');
$GLOBALS['options']['siemwp_blocked_ips'] = $aliases;
verify_fix($manager->apply_push_unblock('::ffff:c000:280') === true && get_option('siemwp_blocked_ips') === $other, 'REST keeps boolean contract and removes complete alias class');
$firewall->ok = false;
verify_fix($manager->apply_push_unblock('192.0.2.128') === false, 'REST absent target still rejects firewall failure');
$firewall->ok = true;
verify_fix($manager->apply_push_unblock('192.0.2.128') === true && $firewall->state === $other, 'REST absent target retries firewall idempotently');
