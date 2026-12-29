<?php
/** Regression test for firewall persistence result propagation. */
define('ABSPATH', dirname(__DIR__) . '/');

function wp_json_encode($value, $flags = 0) {
    return json_encode($value, $flags);
}
function siemwp_log($message) {
    // Expected failures stay silent in this isolated test.
}

class SIEMWP_Storage {
    public static $result = false;
    public static $writes = 0;
    public static $persisted = null;
    public static $store_on_write = true;

    public static function write_persistent($key, $data) {
        self::$writes++;
        if (self::$store_on_write && in_array(self::$result, array('disk', 'db'), true)) {
            self::$persisted = $data;
        }
        return self::$result;
    }

    public static function read_persistent($key) {
        return self::$persisted;
    }
}

require dirname(__DIR__) . '/includes/ip-utils.php';
require dirname(__DIR__) . '/includes/class-firewall-manager.php';

function get_option($name, $default = false) {
    return array_key_exists($name, $GLOBALS['siemwp_test_options'])
        ? $GLOBALS['siemwp_test_options'][$name]
        : $default;
}
function apply_filters($name, $value) {
    if ($name === 'siemwp_trust_private_proxies' && array_key_exists('siemwp_test_trust_private_proxies', $GLOBALS)) {
        return (bool) $GLOBALS['siemwp_test_trust_private_proxies'];
    }
    return $value;
}

function assert_firewall_sync($condition, $message) {
    if (!$condition) {
        fwrite(STDERR, "FAIL {$message}\n");
        exit(1);
    }
    echo "PASS {$message}\n";
}

$reflection = new ReflectionClass('SIEMWP_Firewall_Manager');
$manager = $reflection->newInstanceWithoutConstructor();
$data_file = $reflection->getProperty('data_file');
if (PHP_VERSION_ID < 80100) { $data_file->setAccessible(true); }
$data_file->setValue($manager, '/dev/null/siem-wordpress-firewall/blocks.php');

$write = $reflection->getMethod('write_data_file');
if (PHP_VERSION_ID < 80100) { $write->setAccessible(true); }
$state = array(
    'generated_at' => '2026-09-05T16:00:00+00:00',
    'blocked_ips' => array(),
    'whitelist' => array('2001:db8:1:2:0:3:4:5'),
    'trusted_proxies' => array(),
);

assert_firewall_sync($write->invoke($manager, $state) === false, 'fallo total de almacenamiento devuelve false');
assert_firewall_sync(SIEMWP_Storage::$writes === 1, 'el primer intento llega al almacenamiento persistente');

SIEMWP_Storage::$result = 'disk';
assert_firewall_sync($write->invoke($manager, $state) === true, 'el reintento devuelve true al persistir');
assert_firewall_sync(SIEMWP_Storage::$writes === 2, 'un fallo previo no se memoriza como estado aplicado');

// Even when the in-process hash matches, persistence may have disappeared.
// A retry must verify the backend instead of acknowledging memory alone.
SIEMWP_Storage::$result = false;
SIEMWP_Storage::$persisted = null;
assert_firewall_sync(
    $write->invoke($manager, $state) === false,
    'hash en memoria sin backend persistente devuelve false'
);
assert_firewall_sync(
    SIEMWP_Storage::$writes === 3,
    'hash coincidente vuelve a intentar la persistencia real'
);

SIEMWP_Storage::$result = 'disk';
SIEMWP_Storage::$store_on_write = false;
assert_firewall_sync(
    $write->invoke($manager, $state) === false,
    'backend que afirma persistir pero no relee el estado devuelve false'
);

$GLOBALS['siemwp_test_options'] = array(
    'siemwp_blocked_ips' => array(
        '192.0.2.128' => array('reason' => 'local-permanent', 'source' => 'manual_block', 'permanent' => true),
        '::ffff:c000:280' => array('reason' => 'remote-temporary', 'source' => 'siem_sync', 'permanent' => false, 'expires_at' => 4070908800),
    ),
    'siemwp_ip_whitelist' => array(),
    'siemwp_trusted_proxies' => array(),
);
$build_state = $reflection->getMethod('build_state');
if (PHP_VERSION_ID < 80100) { $build_state->setAccessible(true); }
$built = $build_state->invoke(
    $manager,
    $GLOBALS['siemwp_test_options']['siemwp_blocked_ips'],
    $GLOBALS['siemwp_test_options']['siemwp_ip_whitelist']
);
assert_firewall_sync(count($built['blocked_ips']) === 1, 'build_state unifica los alias de campo admitidos');
assert_firewall_sync($built['blocked_ips']['192.0.2.128']['permanent'] === true, 'build_state no debilita un bloqueo permanente');
assert_firewall_sync($built['blocked_ips']['192.0.2.128']['reason'] === 'local-permanent', 'build_state conserva metadatos del bloqueo permanente');
$GLOBALS['siemwp_test_trust_private_proxies'] = false;
$untrusted_private_state = $build_state->invoke($manager, array(), array());
unset($GLOBALS['siemwp_test_trust_private_proxies']);
assert_firewall_sync(
    isset($untrusted_private_state['trust_private_proxies']) && $untrusted_private_state['trust_private_proxies'] === false,
    'build_state persiste la política runtime de proxies privados para el bootstrap'
);

// A persisted data file is insufficient if Apache cannot install the early WAF
// bootstrap. The public sync contract must fail closed in that case.
$sync_manager = $reflection->newInstanceWithoutConstructor();
foreach (array(
    'data_dir' => sys_get_temp_dir() . '/siem-wordpress-firewall-sync',
    'data_file' => sys_get_temp_dir() . '/siem-wordpress-firewall-sync/blocks.php',
    'data_dir_candidates' => array(sys_get_temp_dir() . '/siem-wordpress-firewall-sync'),
    'legacy_data_dir_candidates' => array(),
    'htaccess_path' => '/proc/siem-wordpress-firewall-sync/.htaccess',
    'bootstrap_file' => dirname(__DIR__) . '/firewall/bootstrap.php',
) as $property_name => $property_value) {
    $property = $reflection->getProperty($property_name);
    if (PHP_VERSION_ID < 80100) { $property->setAccessible(true); }
    $property->setValue($sync_manager, $property_value);
}
SIEMWP_Storage::$result = 'disk';
SIEMWP_Storage::$store_on_write = true;
assert_firewall_sync(
    $sync_manager->sync_firewall_state(array(), array()) === false,
    'sync devuelve false cuando .htaccess no puede persistirse'
);

// nginx never reads .htaccess: the persisted PHP state is the enforcement layer,
// so an unwritable .htaccess must not reject SIEM block/unblock pushes. Apache
// keeps failing closed.
$previous_software = isset($_SERVER['SERVER_SOFTWARE']) ? $_SERVER['SERVER_SOFTWARE'] : null;
$_SERVER['SERVER_SOFTWARE'] = 'nginx/1.24.0';
assert_firewall_sync(
    $sync_manager->sync_firewall_state(array(), array()) === true,
    'en nginx el sync es true aunque .htaccess no pueda escribirse'
);
$_SERVER['SERVER_SOFTWARE'] = 'Apache/2.4.62 (Debian)';
assert_firewall_sync(
    $sync_manager->sync_firewall_state(array(), array()) === false,
    'en Apache el sync sigue fallando cerrado si .htaccess no puede escribirse'
);
$_SERVER['SERVER_SOFTWARE'] = 'nginx/1.24.0';
SIEMWP_Storage::$result = false;
$unwritable_dirs = $reflection->getProperty('data_dir_candidates');
if (PHP_VERSION_ID < 80100) { $unwritable_dirs->setAccessible(true); }
$unwritable_dirs->setValue($sync_manager, array('/proc/siem-wordpress-firewall-sync'));
$state_hash = $reflection->getProperty('last_state_hash');
if (PHP_VERSION_ID < 80100) { $state_hash->setAccessible(true); }
$state_hash->setValue($sync_manager, null);
SIEMWP_Storage::$persisted = null;
assert_firewall_sync(
    $sync_manager->sync_firewall_state(array(), array()) === false,
    'en nginx el sync sigue fallando si el estado del firewall no se puede persistir'
);
SIEMWP_Storage::$result = 'disk';
if ($previous_software === null) {
    unset($_SERVER['SERVER_SOFTWARE']);
} else {
    $_SERVER['SERVER_SOFTWARE'] = $previous_software;
}

// El estado que consume el bootstrap pre-WP exporta ip_trust (modo
// Cloudflare, proxies del panel y latch "detrás de Cloudflare"). Los proxies
// del panel NUNCA entran en trusted_proxies (shim HTTPS y /sso intactos).
$default_trust_state = $build_state->invoke($manager, array(), array());
assert_firewall_sync(
    isset($default_trust_state['ip_trust'])
    && $default_trust_state['ip_trust'] === array('mode' => 'auto', 'proxies' => array(), 'behind_cloudflare' => false),
    'build_state exporta ip_trust por defecto (auto, sin proxies, sin latch)'
);
$GLOBALS['siemwp_test_options']['siemwp_ip_trust'] = array(
    'version' => 1, 'site_id' => 'site-1', 'revision' => 7, 'cloudflare' => 'on',
    'proxies' => array('203.0.113.7', '10.20.0.0/16'),
);
$on_trust_state = $build_state->invoke($manager, array(), array());
assert_firewall_sync(
    $on_trust_state['ip_trust'] === array('mode' => 'on', 'proxies' => array('10.20.0.0/16', '203.0.113.7'), 'behind_cloudflare' => true),
    'build_state exporta modo on, proxies del panel normalizados y behind_cloudflare'
);
assert_firewall_sync(
    $on_trust_state['trusted_proxies'] === array(),
    'los proxies del panel no se mezclan con trusted_proxies (HTTPS sin cambios)'
);
$GLOBALS['siemwp_test_options']['siemwp_ip_trust']['cloudflare'] = 'auto';
$GLOBALS['siemwp_test_options']['siemwp_ip_trust_observed'] = array('behind_cloudflare' => true, 'last_cf_at' => time() - 60, 'cf' => 25, 'other' => 1, 'window_start' => time() - 3600);
$auto_latched_state = $build_state->invoke($manager, array(), array());
assert_firewall_sync(
    $auto_latched_state['ip_trust']['mode'] === 'auto' && $auto_latched_state['ip_trust']['behind_cloudflare'] === true,
    'build_state en modo auto exporta el latch observado'
);
$GLOBALS['siemwp_test_options']['siemwp_ip_trust']['cloudflare'] = 'off';
$off_state = $build_state->invoke($manager, array(), array());
assert_firewall_sync(
    $off_state['ip_trust']['mode'] === 'off' && $off_state['ip_trust']['behind_cloudflare'] === false,
    'build_state en modo off ignora el latch (sin rama Cloudflare)'
);
$GLOBALS['siemwp_test_options']['siemwp_ip_trust_observed']['last_cf_at'] = time() - (8 * 86400);
$GLOBALS['siemwp_test_options']['siemwp_ip_trust']['cloudflare'] = 'auto';
$expired_state = $build_state->invoke($manager, array(), array());
assert_firewall_sync(
    $expired_state['ip_trust']['behind_cloudflare'] === false,
    'un latch sin tráfico Cloudflare en 7 días no se exporta'
);

SIEMWP_Storage::$result = 'disk';
SIEMWP_Storage::$store_on_write = true;
SIEMWP_Storage::$persisted = null;
$state_hash->setValue($manager, null);
assert_firewall_sync($write->invoke($manager, $on_trust_state) === true, 'write_data_file persiste el estado con ip_trust');
assert_firewall_sync(
    is_array(SIEMWP_Storage::$persisted) && isset(SIEMWP_Storage::$persisted['ip_trust'])
    && SIEMWP_Storage::$persisted['ip_trust'] === $on_trust_state['ip_trust'],
    'el fichero de estado exportado incluye ip_trust'
);
assert_firewall_sync(
    !isset(SIEMWP_Storage::$persisted['trust_private_proxies']),
    'trust_private_proxies no forma parte del export'
);
assert_firewall_sync($write->invoke($manager, $state) === true, 'write_data_file acepta estados sin ip_trust');
assert_firewall_sync(
    SIEMWP_Storage::$persisted['ip_trust'] === array('mode' => 'auto', 'proxies' => array(), 'behind_cloudflare' => false),
    'un estado sin ip_trust exporta los defaults que asume el bootstrap'
);
unset($GLOBALS['siemwp_test_options']['siemwp_ip_trust'], $GLOBALS['siemwp_test_options']['siemwp_ip_trust_observed']);
