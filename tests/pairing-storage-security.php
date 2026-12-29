<?php
/** Real storage/restore/auth/uninstall with synthetic credentials and isolated IO. */
$fixture = sys_get_temp_dir() . '/siem-wordpress-pairing-security-' . bin2hex(random_bytes(6));
mkdir($fixture, 0700, true);
define('ABSPATH', $fixture . '/');
define('WP_CONTENT_DIR', $fixture . '/wp-content');
$GLOBALS['pairing_options'] = array();
$GLOBALS['pairing_transients'] = array();
$GLOBALS['pairing_writes'] = 'ok';
$GLOBALS['pairing_uploads'] = WP_CONTENT_DIR . '/uploads';
$GLOBALS['pairing_checks'] = 0;
function get_option($key, $default = false) { return array_key_exists($key, $GLOBALS['pairing_options']) ? $GLOBALS['pairing_options'][$key] : $default; }
function update_option($key, $value, $autoload = null) {
    if (strpos($key, 'siemwp_storage_') === 0 && $GLOBALS['pairing_writes'] !== 'ok') { return $GLOBALS['pairing_writes'] === 'lie'; }
    $same = get_option($key, null) === $value;
    $GLOBALS['pairing_options'][$key] = $value;
    return !$same;
}
function add_option($key, $value, $unused = '', $autoload = null) {
    if (array_key_exists($key, $GLOBALS['pairing_options'])) { return false; }
    return update_option($key, $value, $autoload);
}
function delete_option($key) { unset($GLOBALS['pairing_options'][$key]); return true; }
function get_transient($key) { return isset($GLOBALS['pairing_transients'][$key]) ? $GLOBALS['pairing_transients'][$key] : false; }
function set_transient($key, $value, $ttl) { $GLOBALS['pairing_transients'][$key] = $value; return true; }
function delete_transient($key) { unset($GLOBALS['pairing_transients'][$key]); }
function wp_upload_dir($time = null, $create = false) { return array('basedir' => $GLOBALS['pairing_uploads'], 'error' => false); }
function trailingslashit($path) { return rtrim($path, '/\\') . '/'; }
function untrailingslashit($path) { return rtrim($path, '/\\'); }
function wp_mkdir_p($path) { return is_dir($path) || mkdir($path, 0755, true); }
function wp_is_writable($path) { return is_writable($path); }
function wp_json_encode($value) { return json_encode($value); }
function current_time($format) { return '2026-09-29 12:00:00'; }
function get_site_url() { return 'https://pairing.example.test'; }
function wp_cache_delete($key, $group) { return true; }
function siemwp_log($message) {}
function current_user_can($capability) { return true; }
function esc_html__($message, $domain = '') { return htmlspecialchars($message, ENT_QUOTES, 'UTF-8'); }
function esc_html($message) { return htmlspecialchars($message, ENT_QUOTES, 'UTF-8'); }
function nocache_headers() { $GLOBALS['pairing_nocache'] = true; }
class PairingSecurityStatus extends RuntimeException {}
function status_header($status) { throw new PairingSecurityStatus('HTTP', $status); }
class WP_REST_Request {}
class WP_Error {
    public $code;
    public $data;
    public function __construct($code, $message, $data) { $this->code = $code; $this->data = $data; }
}
require dirname(__DIR__) . '/includes/class-storage.php';
require dirname(__DIR__) . '/includes/class-core.php';
require dirname(__DIR__) . '/includes/class-delegated-login.php';
function check_pairing($ok, $label) {
    $GLOBALS['pairing_checks']++;
    if (!$ok) { fwrite(STDERR, "FAIL $label\n"); exit(1); }
    echo "PASS $label\n";
}
function clean_pairing_fixture($path) {
    if (is_link($path) || is_file($path)) { unlink($path); return; }
    if (!is_dir($path)) { return; }
    foreach (scandir($path) as $entry) { if ($entry !== '.' && $entry !== '..') { clean_pairing_fixture($path . '/' . $entry); } }
    rmdir($path);
}
register_shutdown_function(function() use ($fixture) { clean_pairing_fixture($fixture); });
function reset_pairing_request() {
    foreach (array('pairing_migration_attempted', 'pairing_backup_deleted', 'unsecured_pairing_files') as $name) {
        $property = new ReflectionProperty('SIEMWP_Storage', $name);
        if (PHP_VERSION_ID < 80100) { $property->setAccessible(true); }
        $property->setValue(null, false);
    }
    foreach (array('pairing_migration_paths', 'pairing_imported_path', 'pairing_imported_backup') as $name) {
        $property = new ReflectionProperty('SIEMWP_Storage', $name);
        if (PHP_VERSION_ID < 80100) { $property->setAccessible(true); }
        $property->setValue(null, null);
    }
    $property = new ReflectionProperty('SIEMWP_Storage', 'pairing_observed_paths');
    if (PHP_VERSION_ID < 80100) { $property->setAccessible(true); }
    $property->setValue(null, array());
}
function reset_pairing_state() {
    global $fixture;
    clean_pairing_fixture($fixture);
    mkdir($fixture, 0700, true);
    $GLOBALS['pairing_options'] = array();
    $GLOBALS['pairing_transients'] = array();
    $GLOBALS['pairing_writes'] = 'ok';
    $GLOBALS['pairing_uploads'] = WP_CONTENT_DIR . '/uploads';
    reset_pairing_request();
}
function legacy_pairing_file($value, $suffix = '') {
    $path = SIEMWP_Storage::disk_path_for('pairing_lock') . $suffix;
    wp_mkdir_p(dirname($path));
    file_put_contents($path, is_string($value) ? $value : json_encode($value));
    return $path;
}
$credentials = array('site_id' => 'synthetic-site', 'token' => 'synthetic-bearer', 'signing_secret' => 'synthetic-hmac', 'paired_at' => '2026-09-29 12:00:00', 'site_url' => get_site_url());
$backup_key = 'siemwp_storage_pairing_lock';
$core = (new ReflectionClass('SIEMWP_Core'))->newInstanceWithoutConstructor();

// Exercise the actual uninstall script in fresh processes (its flags are constants).
if (isset($argv[1]) && strpos($argv[1], '--uninstall-') === 0) {
    define('WP_UNINSTALL_PLUGIN', true);
    $full = $argv[1] === '--uninstall-full';
    $failed_backup = $argv[1] === '--uninstall-db-failure';
    if ($failed_backup) { $GLOBALS['pairing_writes'] = 'fail'; }
    $GLOBALS['pairing_options']['siemwp_uninstall_full_purge'] = $full;
    $GLOBALS['pairing_options']['siemwp_config'] = $credentials;
    $GLOBALS['pairing_options']['siemwp_extra_option'] = 'remove';
    $old = legacy_pairing_file($credentials);
    class wpdb {
        public $options = 'wp_options';
        public function esc_like($value) { return $value; }
        public function prepare($query, ...$args) { return $query; }
        public function get_col($query) { return array_keys($GLOBALS['pairing_options']); }
        public function query($query) { return 0; }
    }
    $GLOBALS['wpdb'] = new wpdb();
    function is_multisite() { return false; }
    function wp_unschedule_hook($hook) {}
    function flush_rewrite_rules($hard = true) {}
    function get_home_path() { return ABSPATH; }
    if (!function_exists('wp_delete_file')) {
        function wp_delete_file($file) { if (is_file($file) || is_link($file)) { unlink($file); } }
    }
    // Firewall state written by SIEMWP_Storage in disk mode (uploads/siem-wordpress-data/firewall).
    $fw_blocks = SIEMWP_Storage::disk_path_for('firewall_blocks');
    if (is_string($fw_blocks) && $fw_blocks !== '') {
        @mkdir(dirname($fw_blocks), 0755, true);
        file_put_contents($fw_blocks, "<?php return array();\n");
        file_put_contents(dirname($fw_blocks) . '/.htaccess', "Require all denied\n");
    }
    require dirname(__DIR__) . '/uninstall.php';
    if (!$failed_backup && is_string($fw_blocks) && $fw_blocks !== '') {
        // Directories go through WP_Filesystem (not stubbed here); the files are what matter.
        check_pairing(!file_exists($fw_blocks) && !file_exists(dirname($fw_blocks) . '/.htaccess'), 'uninstall removes uploads/siem-wordpress-data/firewall (blocks.php + .htaccess)');
        check_pairing($full || is_dir(dirname(dirname($fw_blocks))), 'normal uninstall keeps the uploads/siem-wordpress-data root');
    }
    if ($failed_backup) {
        check_pairing(get_option('siemwp_config') === $credentials && file_exists($old), 'failed uninstall backup migration preserves authoritative config and old file');
        check_pairing(get_option('siemwp_extra_option') === false && get_option($backup_key) === false, 'failed uninstall backup still cleans ordinary options without inventing a backup');
        exit;
    }
    check_pairing(!file_exists($old), 'uninstall removes public credential file');
    check_pairing(get_option('siemwp_extra_option') === false && get_option('siemwp_config') === false, 'uninstall removes ordinary plugin options');
    if ($full) {
        check_pairing(get_option($backup_key) === false, 'full purge removes database backup');
    } else {
        check_pairing(get_option($backup_key) === $credentials, 'normal uninstall preserves verified database backup');
        check_pairing($core->restore_pairing_from_lock_if_missing() && get_option('siemwp_config')['token'] === $credentials['token'], 'reinstall restores pairing from retained database');
    }
    exit;
}

foreach (array(SIEMWP_Storage::MODE_AUTO, SIEMWP_Storage::MODE_DISK, SIEMWP_Storage::MODE_DB) as $mode) {
    reset_pairing_state();
    SIEMWP_Storage::set_mode($mode);
    check_pairing(SIEMWP_Storage::write_persistent('pairing_lock', $credentials) === 'db', "$mode stores credentials only in database");
    check_pairing(!file_exists(SIEMWP_Storage::disk_path_for('pairing_lock')), "$mode never creates a public credential file");
    check_pairing(SIEMWP_Storage::write_persistent('pairing_lock', $credentials) === 'db', "$mode identical database write succeeds");
    check_pairing(SIEMWP_Storage::read_persistent('pairing_lock') === $credentials, "$mode reads exact backup");
    check_pairing(!in_array('pairing_lock', SIEMWP_Storage::get_status()['fallback_keys'], true), "$mode credentials do not trigger firewall fallback warning");
    SIEMWP_Storage::set_mode(SIEMWP_Storage::MODE_DISK);
    SIEMWP_Storage::attempt_recovery();
    check_pairing(!file_exists(SIEMWP_Storage::disk_path_for('pairing_lock')) && get_option($backup_key) === $credentials, "$mode disk switch/recovery cannot export secrets");
}

reset_pairing_state();
$old = legacy_pairing_file($credentials);
$tmp = legacy_pairing_file($credentials, '.tmp.Abc123');
check_pairing(SIEMWP_Storage::migrate_legacy_pairing_lock(), 'old disk-only installation migrates');
check_pairing(get_option($backup_key) === $credentials && !file_exists($old) && !file_exists($tmp), 'verified backup retained and main/temp public files removed');
check_pairing($core->restore_pairing_from_lock_if_missing() && get_option('siemwp_config')['signing_secret'] === $credentials['signing_secret'], 'restore keeps existing HMAC credentials without re-pairing');
check_pairing(SIEMWP_Storage::migrate_legacy_pairing_lock(), 'migration is idempotent');

reset_pairing_state();
$GLOBALS['pairing_uploads'] = $fixture . '/custom-media';
$old = legacy_pairing_file($credentials);
check_pairing(SIEMWP_Storage::migrate_legacy_pairing_lock() && !file_exists($old), 'custom upload directory migrates');

foreach (array('later plugin', 'theme', 'request context') as $phase) {
    reset_pairing_state();
    SIEMWP_Storage::migrate_legacy_pairing_lock();
    $GLOBALS['pairing_uploads'] = $fixture . '/late-' . str_replace(' ', '-', $phase);
    $old = legacy_pairing_file($credentials);
    check_pairing(SIEMWP_Storage::read_persistent('pairing_lock') === $credentials && !file_exists($old), "$phase upload path is rechecked before backup restore");
    check_pairing(!SIEMWP_Storage::has_unsecured_pairing_files(), "$phase migration keeps authenticated control available");
}

reset_pairing_state();
SIEMWP_Storage::migrate_legacy_pairing_lock();
$GLOBALS['pairing_uploads'] = $fixture . '/late-permission-failure';
$old = SIEMWP_Storage::disk_path_for('pairing_lock');
wp_mkdir_p($old);
check_pairing(SIEMWP_Storage::has_unsecured_pairing_files(), 'authentication rechecks a late upload path and fails closed on cleanup failure');
$GLOBALS['pairing_uploads'] = $fixture . '/different-request-context';
check_pairing(SIEMWP_Storage::has_unsecured_pairing_files(), 'changing upload context cannot hide an earlier unresolved credential file');

reset_pairing_state();
SIEMWP_Storage::delete_persistent('pairing_lock');
$GLOBALS['pairing_uploads'] = $fixture . '/late-revoked-path';
$old = legacy_pairing_file($credentials);
check_pairing(SIEMWP_Storage::read_persistent('pairing_lock') === null && !file_exists($old), 'late path change after explicit disconnect cannot restore revoked backup');
check_pairing(SIEMWP_Storage::write_persistent('pairing_lock', $credentials) === 'db' && SIEMWP_Storage::read_persistent('pairing_lock') === $credentials, 'fresh authorized pairing still works after disconnect in the same request');

$historical = $credentials;
$historical['token'] = 'historical-synthetic-token';
reset_pairing_state();
legacy_pairing_file($historical);
SIEMWP_Storage::migrate_legacy_pairing_lock();
$GLOBALS['pairing_uploads'] = $fixture . '/late-authoritative-path';
$old = legacy_pairing_file($credentials);
check_pairing(SIEMWP_Storage::read_persistent('pairing_lock') === $credentials && !file_exists($old), 'late effective path replaces only the provisional early import from this request');
check_pairing($core->restore_pairing_from_lock_if_missing() && get_option('siemwp_config')['token'] === $credentials['token'], 'reinstall with two historical locations restores the effective path credentials');

foreach (array('existing database backup', 'active configuration', 'fresh pairing') as $authority) {
    reset_pairing_state();
    if ($authority === 'existing database backup') { $GLOBALS['pairing_options'][$backup_key] = $credentials; }
    if ($authority === 'active configuration') { $GLOBALS['pairing_options']['siemwp_config'] = $credentials; }
    legacy_pairing_file($historical);
    SIEMWP_Storage::migrate_legacy_pairing_lock();
    if ($authority === 'fresh pairing') { SIEMWP_Storage::write_persistent('pairing_lock', $credentials); }
    $GLOBALS['pairing_uploads'] = $fixture . '/late-obsolete-path';
    legacy_pairing_file($historical);
    check_pairing(SIEMWP_Storage::read_persistent('pairing_lock') === $credentials, "late disk data cannot override $authority");
}

reset_pairing_state();
$stale = $credentials;
$stale['token'] = 'stale-synthetic-token';
legacy_pairing_file($stale);
$GLOBALS['pairing_options']['siemwp_config'] = $credentials;
check_pairing(SIEMWP_Storage::migrate_legacy_pairing_lock() && get_option($backup_key) === $credentials, 'active configuration takes precedence over stale disk credentials');

foreach (array('fail', 'lie') as $failure) {
    reset_pairing_state();
    $old = legacy_pairing_file($credentials);
    $GLOBALS['pairing_writes'] = $failure;
    check_pairing(!SIEMWP_Storage::migrate_legacy_pairing_lock() && file_exists($old), "$failure DB migration preserves authoritative file until persistence succeeds");
    check_pairing(SIEMWP_Storage::has_unsecured_pairing_files(), "$failure DB migration blocks remote authentication");
    $request = new WP_REST_Request();
    $denied = SIEMWP_Delegated_Login::get_instance()->verify_v2_request($request);
    check_pairing($denied instanceof WP_Error && $denied->data['status'] === 403, "$failure DB migration blocks delegated API with 403");
    $denied = $core->verify_siem_request($request);
    check_pairing($denied instanceof WP_Error && $denied->data['status'] === 403, "$failure DB migration blocks legacy remote commands with 403");
    try { SIEMWP_Delegated_Login::get_instance()->handle_sso($request); check_pairing(false, 'SSO must reject'); }
    catch (PairingSecurityStatus $error) { check_pairing($error->getCode() === 403, "$failure DB migration blocks outstanding SSO redemption"); }
    $GLOBALS['pairing_writes'] = 'ok';
    reset_pairing_request();
    check_pairing(SIEMWP_Storage::migrate_legacy_pairing_lock() && !file_exists($old) && !SIEMWP_Storage::has_unsecured_pairing_files(), "$failure repaired DB permits migration on next request");
}

reset_pairing_state();
$old = legacy_pairing_file('{broken json');
check_pairing(SIEMWP_Storage::migrate_legacy_pairing_lock() && !file_exists($old) && get_option($backup_key) === false, 'invalid legacy JSON removed without creating bogus backup');

reset_pairing_state();
$old = SIEMWP_Storage::disk_path_for('pairing_lock');
wp_mkdir_p($old); // An undeletable-as-file path deterministically exercises cleanup failure.
check_pairing(!SIEMWP_Storage::migrate_legacy_pairing_lock() && SIEMWP_Storage::has_unsecured_pairing_files(), 'failed unlink and neutralization remain visible and fail closed');
ob_start();
SIEMWP_Storage::pairing_security_notice();
$notice = ob_get_clean();
check_pairing(strpos($notice, 'notice-error') !== false && strpos($notice, 'temporarily blocked') !== false && strpos($notice, $credentials['token']) === false, 'cleanup failure gives critical administrator notice without secrets');
SIEMWP_Storage::delete_persistent('pairing_lock');
check_pairing(get_option($backup_key) === array('revoked' => true), 'failed disconnect cleanup records revocation instead of retaining credentials');
rmdir($old);
legacy_pairing_file($credentials);
reset_pairing_request();
check_pairing(SIEMWP_Storage::migrate_legacy_pairing_lock() && !file_exists($old) && !$core->restore_pairing_from_lock_if_missing(), 'revoked legacy file cannot restore pairing on a later request');

reset_pairing_state();
$clone = $credentials;
$clone['site_url'] = 'https://different.example.test';
legacy_pairing_file($clone);
check_pairing(SIEMWP_Storage::migrate_legacy_pairing_lock() && !$core->restore_pairing_from_lock_if_missing(), 'migration preserves cloned-site restore protection');

reset_pairing_state();
$blocks = array('blocked_ips' => array('192.0.2.99' => array('permanent' => true)));
SIEMWP_Storage::set_mode(SIEMWP_Storage::MODE_DISK);
check_pairing(SIEMWP_Storage::write_persistent('firewall_blocks', $blocks) === 'disk' && SIEMWP_Storage::read_persistent('firewall_blocks') === $blocks, 'firewall disk persistence remains intact');
SIEMWP_Storage::set_mode(SIEMWP_Storage::MODE_DB);
check_pairing(SIEMWP_Storage::read_persistent('firewall_blocks') === $blocks && !file_exists(SIEMWP_Storage::disk_path_for('firewall_blocks')), 'firewall DB mode migration retains blocks');
SIEMWP_Storage::set_mode(SIEMWP_Storage::MODE_DISK);
check_pairing(SIEMWP_Storage::read_persistent('firewall_blocks') === $blocks && file_exists(SIEMWP_Storage::disk_path_for('firewall_blocks')), 'firewall migration back to disk retains blocks');

foreach (array('--uninstall-normal', '--uninstall-full', '--uninstall-db-failure') as $scenario) {
    $command = escapeshellarg(PHP_BINARY) . ' ' . escapeshellarg(__FILE__) . ' ' . escapeshellarg($scenario);
    passthru($command, $exit_code);
    check_pairing($exit_code === 0, $scenario . ' actual uninstall lifecycle passes');
}
echo 'PAIRING STORAGE SECURITY: PASS (' . $GLOBALS['pairing_checks'] . " checks plus uninstall children)\n";
