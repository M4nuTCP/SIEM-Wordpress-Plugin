<?php
/** Real public firewall sync, real temp files; marker helper success is fault-injected. */
define('ABSPATH', dirname(__DIR__) . '/');
function wp_json_encode($value, $flags = 0) { return json_encode($value, $flags); }
function siemwp_log($message) {}
function get_option($key, $default = false) { return $default; }
function apply_filters($key, $value) { return $key === 'siemwp_firewall_use_apache_deny' ? !empty($GLOBALS['deny']) : $value; }
function insert_with_markers($path, $marker, $lines) {
    if ($GLOBALS['marker_mode'] === 'lie') { return true; }
    if ($GLOBALS['marker_mode'] === 'fallback') { return false; }
    $prefix = "# BEGIN WordPress\nRewriteEngine On\n# END WordPress\n";
    $block = '# BEGIN ' . $marker . "\n# WordPress generated instructions\n" . implode("\n", $lines) . "\n# END " . $marker . "\n";
    if ($GLOBALS['marker_mode'] === 'stale') { $block = str_replace('auto_prepend_file', 'wrong_directive', $block); }
    if ($GLOBALS['marker_mode'] === 'duplicate') { $block .= $block; }
    if ($GLOBALS['marker_mode'] === 'crlf') { $block = str_replace("\n", "\r\n", $block); }
    file_put_contents($path, $prefix . $block);
    return true;
}
require dirname(__DIR__) . '/includes/ip-utils.php';
require dirname(__DIR__) . '/includes/class-firewall-manager.php';
function firewall_check($ok, $label) { if (!$ok) { fwrite(STDERR, "FAIL $label\n"); exit(1); } echo "PASS $label\n"; }
$dir = sys_get_temp_dir() . '/release-fix-htaccess-' . getmypid();
mkdir($dir);
$ref = new ReflectionClass('SIEMWP_Firewall_Manager');
$manager = $ref->newInstanceWithoutConstructor();
foreach (array('data_dir' => $dir . '/data', 'data_file' => $dir . '/data/blocks.php', 'data_dir_candidates' => array($dir . '/data'), 'legacy_data_dir_candidates' => array(), 'htaccess_path' => $dir . '/.htaccess', 'bootstrap_file' => dirname(__DIR__) . '/firewall/bootstrap.php') as $key => $value) {
    $p = $ref->getProperty($key); if (PHP_VERSION_ID < 80100) { $p->setAccessible(true); } $p->setValue($manager, $value);
}
$blocks = array('192.0.2.128' => array('permanent' => true));
$GLOBALS['marker_mode'] = 'lie';
firewall_check($manager->sync_firewall_state($blocks, array()) === false, 'no ACK for helper true without materialized htaccess');
foreach (array('ok', 'stale', 'duplicate', 'crlf', 'fallback') as $mode) {
    $GLOBALS['marker_mode'] = $mode;
    foreach (array(false, true) as $deny) {
        $GLOBALS['deny'] = $deny;
        // Isolate cases, including fallback after a deliberately malformed duplicate.
        file_put_contents($dir . '/.htaccess', "# BEGIN WordPress\nRewriteEngine On\n# END WordPress\n");
        $expected = !in_array($mode, array('stale', 'duplicate'), true);
        firewall_check($manager->sync_firewall_state($blocks, array()) === $expected, "$mode marker, apache_deny=" . (int) $deny);
        if ($expected) {
            $content = file_get_contents($dir . '/.htaccess');
            firewall_check(strpos($content, "# BEGIN WordPress\nRewriteEngine On\n# END WordPress") !== false, 'WordPress block preserved');
            firewall_check((strpos($content, 'Require not ip 192.0.2.128') !== false) === $deny, 'PHP-only versus Apache deny mode preserved');
        }
    }
}
$GLOBALS['marker_mode'] = 'ok';
firewall_check($manager->sync_firewall_state(array(), array()) === true, 'retry materializes unblocked state');
firewall_check(strpos(file_get_contents($dir . '/.htaccess'), 'Require not ip') === false, 'unblock removes stale Apache deny rules');
