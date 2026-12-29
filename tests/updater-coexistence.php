<?php
/** Regression: SIEM updates share the native lock without changing native policy. */
$fixture_root = sys_get_temp_dir() . '/siem-wordpress-updater-' . getmypid() . '-' . bin2hex(random_bytes(4)) . '/';
define('ABSPATH', $fixture_root);
define('WP_PLUGIN_DIR', $fixture_root . 'plugins');
mkdir($fixture_root . 'wp-admin/includes', 0700, true);
$fixture_files = array('plugin.php', 'update.php', 'file.php', 'misc.php', 'class-wp-upgrader.php', 'theme.php');
foreach ($fixture_files as $fixture_file) {
    file_put_contents($fixture_root . 'wp-admin/includes/' . $fixture_file, "<?php\n// Isolated test include.\n");
}
register_shutdown_function(function () use ($fixture_root, $fixture_files) {
    foreach ($fixture_files as $fixture_file) {
        unlink($fixture_root . 'wp-admin/includes/' . $fixture_file);
    }
    rmdir($fixture_root . 'wp-admin/includes');
    rmdir($fixture_root . 'wp-admin');
    rmdir($fixture_root);
});

require __DIR__ . '/wp-stubs.php';

class WP_Upgrader {
    public static $locked = false;
    public static $released = 0;
    public static function create_lock($name) {
        if ($name !== 'auto_updater') { throw new RuntimeException('Wrong native lock'); }
        if (self::$locked) { return false; }
        self::$locked = true;
        return true;
    }
    public static function release_lock($name) {
        if ($name !== 'auto_updater') { throw new RuntimeException('Wrong native lock'); }
        self::$released++;
        self::$locked = false;
        return true;
    }
}
class Automatic_Upgrader_Skin {}
class Plugin_Upgrader {
    public static $calls = 0;
    public function __construct($skin) {}
    public function upgrade($file) {
        self::$calls++;
        if (!WP_Upgrader::$locked) { throw new RuntimeException('Upgrade ran without lock'); }
        if (!SIEMWP_Plugin_Change_Alert::$active) { throw new RuntimeException('Missing SIEM alert context'); }
        // A nested concurrent request must not release the outer request's lock.
        $nested = updater_invoke(array('components' => array()));
        updater_check(!$nested['success'] && $nested['retryable'] && WP_Upgrader::$locked, 'nested request rejected and owner lock preserved');
        throw new RuntimeException('Synthetic upgrade exception');
    }
}
class SIEMWP_Plugin_Change_Alert {
    public static $active = false;
    public static function set_siem_update_mode($active) { self::$active = $active; }
}
class SIEMWP_Theme_Change_Alert {
    public static $active = false;
    public static function set_siem_update_mode($active) { self::$active = $active; }
}
function WP_Filesystem() { $GLOBALS['updater_filesystem_calls']++; return true; }
function get_site_transient($key) { return (object) array('response' => array()); }
function set_site_transient($key, $value, $expires = 0) { return true; }
function plugin_basename($file) { return 'siem-wordpress/siem-wordpress.php'; }
function get_plugins() { return array('fixture/fixture.php' => array('Name' => 'Fixture', 'Version' => '1.0')); }
function get_plugin_data($file, $markup = true, $translate = true) { return array('Version' => '1.0'); }

$GLOBALS['updater_filesystem_calls'] = 0;
$GLOBALS['updater_checks'] = 0;
$GLOBALS['updater_core'] = (new ReflectionClass('SIEMWP_Core'))->newInstanceWithoutConstructor();
function updater_invoke($body) {
    $method = new ReflectionMethod('SIEMWP_Core', 'apply_push_trigger_update');
    if (PHP_VERSION_ID < 80100) { $method->setAccessible(true); }
    return $method->invoke($GLOBALS['updater_core'], $body);
}
function updater_check($condition, $label) {
    $GLOBALS['updater_checks']++;
    if (!$condition) { fwrite(STDERR, 'FAIL ' . $label . "\n"); exit(1); }
    echo 'PASS ' . $label . "\n";
}

update_option('auto_update_plugins', array());
update_option('auto_update_themes', array('existing-theme'));
update_option('siemwp_update_exclusions', array('unchanged'));
$saved = $wpdb->store;
WP_Upgrader::$locked = true;
foreach (array(array(), array(array('slug' => 'fixture', 'type' => 'plugin'))) as $targets) {
    $result = updater_invoke(array('components' => $targets, 'exclusions' => array()));
    updater_check($result['success'] === false && $result['retryable'] === true && $result['error_code'] === 'update_in_progress', 'busy response is explicit and retryable');
    updater_check($result['updated_count'] === 0 && $result['failed_count'] > 0 && $result['sync_triggered'] === false, 'busy batch cannot be reported as success');
    updater_check(count($result['results']) === count($targets) && $result['message'] === $result['error'], 'busy response reports only requested targets and supplies upstream error text');
    if ($targets) {
        updater_check($result['results'][0]['slug'] === 'fixture' && $result['results'][0]['type'] === 'plugin', 'busy component keeps its actual slug and type');
    }
    updater_check(WP_Upgrader::$locked && WP_Upgrader::$released === 0, 'busy request never releases another owner lock');
    updater_check($wpdb->store === $saved && $GLOBALS['updater_filesystem_calls'] === 0, 'busy request does not mutate preferences or initialize filesystem');
}

WP_Upgrader::$locked = false;
$result = updater_invoke(array('components' => array(
    array('slug' => 'siem-wordpress', 'type' => 'plugin'),
    array('slug' => 'excluded', 'type' => 'plugin'),
    array('slug' => 'missing', 'type' => 'plugin'),
), 'exclusions' => array(array('component_slug' => 'excluded', 'component_type' => 'plugin'))));
updater_check($result['skipped_count'] === 2 && $result['failed_count'] === 1, 'existing self exclusion, configured exclusion and missing target behavior retained');
updater_check(!WP_Upgrader::$locked && WP_Upgrader::$released === 1, 'completed request releases its own lock');
updater_check(!SIEMWP_Plugin_Change_Alert::$active && !SIEMWP_Theme_Change_Alert::$active, 'completed request restores alert context');

try {
    updater_invoke(array('components' => array(array('slug' => 'fixture', 'type' => 'plugin'))));
    updater_check(false, 'fixture exception must propagate');
} catch (RuntimeException $error) {
    updater_check($error->getMessage() === 'Synthetic upgrade exception', 'upgrader reached independently of disabled native preferences');
}
updater_check(Plugin_Upgrader::$calls === 1, 'remote plugin upgrade still invoked exactly once');
updater_check(!WP_Upgrader::$locked && WP_Upgrader::$released === 2, 'exception releases only the acquired lock');
updater_check(!SIEMWP_Plugin_Change_Alert::$active && !SIEMWP_Theme_Change_Alert::$active, 'exception restores both alert contexts');
updater_check(get_option('auto_update_plugins') === array() && get_option('auto_update_themes') === array('existing-theme'), 'native saved preferences untouched by remote requests');
echo 'UPDATER COEXISTENCE: PASS (' . $GLOBALS['updater_checks'] . " checks)\n";
