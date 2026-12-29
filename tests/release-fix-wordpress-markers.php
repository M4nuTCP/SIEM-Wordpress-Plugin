<?php
/** Execute WordPress's real insert_with_markers in the wordpress Docker image. */
define('ABSPATH', '/usr/src/wordpress/');
if (!is_file(ABSPATH . 'wp-admin/includes/misc.php')) { fwrite(STDERR, "Requires wordpress:php8.3-apache image with /usr/src/wordpress\n"); exit(2); }
function switch_to_locale($locale) { return false; }
function get_locale() { return 'en_US'; }
function __($value) { return $value; }
function wp_json_encode($value, $flags = 0) { return json_encode($value, $flags); }
function siemwp_log($value) {}
function get_option($key, $default = false) { return $default; }
function apply_filters($key, $value) { return $key === 'siemwp_firewall_use_apache_deny' ? !empty($GLOBALS['deny']) : $value; }
require ABSPATH . 'wp-admin/includes/misc.php';
require dirname(__DIR__) . '/includes/ip-utils.php';
require dirname(__DIR__) . '/includes/class-firewall-manager.php';
$dir = sys_get_temp_dir() . '/release-fix-wordpress-' . getmypid();
mkdir($dir);
$ref = new ReflectionClass('SIEMWP_Firewall_Manager');
$manager = $ref->newInstanceWithoutConstructor();
foreach (array('data_dir' => $dir . '/data', 'data_file' => $dir . '/data/blocks.php', 'data_dir_candidates' => array($dir . '/data'), 'legacy_data_dir_candidates' => array(), 'htaccess_path' => $dir . '/.htaccess', 'bootstrap_file' => dirname(__DIR__) . '/firewall/bootstrap.php') as $key => $value) { $p = $ref->getProperty($key); if (PHP_VERSION_ID < 80100) { $p->setAccessible(true); } $p->setValue($manager, $value); }
$wordpress = "# BEGIN WordPress\nRewriteEngine On\n# END WordPress\n";
file_put_contents($dir . '/.htaccess', $wordpress);
foreach (array(false, true) as $deny) {
    $GLOBALS['deny'] = $deny;
    foreach (array(array('192.0.2.128' => array('permanent' => true)), array(), array()) as $blocks) {
        if ($manager->sync_firewall_state($blocks, array()) !== true) { throw new Exception('Real WordPress marker sync failed'); }
        $text = file_get_contents($dir . '/.htaccess');
        if (strpos($text, trim($wordpress)) === false || substr_count($text, '# BEGIN SIEM WordPress') !== 1) { throw new Exception('WordPress marker changed or SIEM WordPress marker duplicated'); }
        if ((strpos($text, 'Require not ip 192.0.2.128') !== false) !== ($deny && !empty($blocks))) { throw new Exception('Stale/missing deny directive'); }
        echo 'PASS real WordPress marker helper, deny=' . (int) $deny . ', blocks=' . count($blocks) . "\n";
    }
}
