<?php
define('ABSPATH', dirname(__DIR__) . '/');
define('SIEMWP_BASE_URL', 'https://core.test/functions/v1');

$GLOBALS['siemwp_test_options'] = array();
$GLOBALS['siemwp_test_update_fails'] = false;
function get_option($name, $default = false) {
    return array_key_exists($name, $GLOBALS['siemwp_test_options'])
        ? $GLOBALS['siemwp_test_options'][$name]
        : $default;
}
function update_option($name, $value) {
    if ($GLOBALS['siemwp_test_update_fails']) {
        return false;
    }
    $GLOBALS['siemwp_test_options'][$name] = $value;
    return true;
}
function current_time($type) {
    return $type === 'mysql' ? '2026-09-02 15:00:00' : time();
}
function wp_json_encode($value, $flags = 0) { return json_encode($value, $flags); }
function wp_remote_post($url, $args) { return $GLOBALS['siemwp_test_remote_response']; }
function wp_remote_retrieve_response_code($response) { return $response['response']['code']; }
function wp_remote_retrieve_body($response) { return $response['body']; }
function is_wp_error($value) { return false; }
function apply_filters($hook, $value) { return $value; }

require dirname(__DIR__) . '/includes/ip-utils.php';
require dirname(__DIR__) . '/includes/backend-config.php';
require dirname(__DIR__) . '/includes/class-mitigation-manager.php';

class SIEMWP_Test_Firewall_Manager {
    public $syncs = 0;
    public $sync_succeeds = true;
    public function sync_from_options() {
        $this->syncs++;
        return $this->sync_succeeds;
    }
}

function assert_whitelist($condition, $message) {
    if (!$condition) {
        fwrite(STDERR, "FAIL {$message}\n");
        exit(1);
    }
    echo "PASS {$message}\n";
}

$reflection = new ReflectionClass('SIEMWP_Mitigation_Manager');
$manager = $reflection->newInstanceWithoutConstructor();
$firewall = new SIEMWP_Test_Firewall_Manager();
$property = $reflection->getProperty('firewall_manager');
if (PHP_VERSION_ID < 80100) { $property->setAccessible(true); }
$property->setValue($manager, $firewall);

$sample_ip = '2001:db8:1:2:0:3:4:5';
$equivalent_ip = '2001:DB8:1:2::3:4:5';

$GLOBALS['siemwp_test_options']['siemwp_ip_whitelist'] = array($sample_ip);
assert_whitelist($manager->apply_whitelist_add($equivalent_ip) === true, 'IPv6 equivalente se acepta');
$stored = get_option('siemwp_ip_whitelist');
assert_whitelist(count($stored) === 1, 'IPv6 equivalente no se duplica');
assert_whitelist($stored[0] === $sample_ip, 'IPv6 se guarda normalizada');
assert_whitelist($firewall->syncs === 1, 'una entrada ya presente confirma la persistencia del firewall');

assert_whitelist($manager->apply_whitelist_remove($equivalent_ip) === true, 'IPv6 equivalente se elimina');
assert_whitelist(get_option('siemwp_ip_whitelist') === array(), 'la whitelist queda vacía');
assert_whitelist($firewall->syncs === 2, 'la eliminación sincroniza el firewall');

$GLOBALS['siemwp_test_options']['siemwp_ip_whitelist'] = array('192.0.2.128');
assert_whitelist($manager->apply_whitelist_add('::ffff:192.0.2.128') === true, 'IPv4-mapped no duplica una IPv4 nativa');
assert_whitelist(get_option('siemwp_ip_whitelist') === array('192.0.2.128'), 'IPv4 nativa y mapped se guardan como una identidad');
assert_whitelist($manager->apply_whitelist_remove('::ffff:c000:280') === true, 'IPv4-mapped hexadecimal elimina la IPv4 nativa equivalente');
assert_whitelist(get_option('siemwp_ip_whitelist') === array(), 'la eliminación mapped retira la identidad IPv4');

$GLOBALS['siemwp_test_options']['siemwp_ip_whitelist'] = array(
    '192.0.2.128',
    '::ffff:192.0.2.128',
    '::ffff:c000:280',
);
assert_whitelist(
    $manager->apply_whitelist_add('192.0.2.128') === true,
    'añadir una identidad existente consolida aliases históricos'
);
assert_whitelist(
    get_option('siemwp_ip_whitelist') === array('192.0.2.128'),
    'la whitelist histórica queda persistida en forma canónica única'
);

$firewall->sync_succeeds = false;
assert_whitelist($manager->apply_whitelist_add('2001:db8::10') === false, 'fallo del firewall produce ACK negativo al añadir whitelist');
assert_whitelist(in_array('2001:db8::10', get_option('siemwp_ip_whitelist'), true), 'la opción persistida queda disponible para reintento');
$firewall->sync_succeeds = true;
assert_whitelist($manager->apply_whitelist_add('2001:db8::10') === true, 'reintentar una entrada ya persistida vuelve a sincronizar el firewall');

$firewall->sync_succeeds = false;
assert_whitelist($manager->apply_whitelist_remove('2001:db8::10') === false, 'fallo del firewall produce ACK negativo al retirar whitelist');
assert_whitelist(!in_array('2001:db8::10', get_option('siemwp_ip_whitelist'), true), 'la retirada persistida queda disponible para reintento');
$firewall->sync_succeeds = true;
assert_whitelist($manager->apply_whitelist_remove('2001:db8::10') === true, 'reintentar una retirada ya persistida vuelve a sincronizar el firewall');

$firewall->sync_succeeds = false;
assert_whitelist(
    $manager->apply_push_block('2001:db8::20', 'test', 'permanent', null) === false,
    'fallo del firewall produce ACK negativo al bloquear'
);
assert_whitelist(
    isset(get_option('siemwp_blocked_ips', array())['2001:db8::20']),
    'el bloqueo persistido queda disponible para reintento'
);
$firewall->sync_succeeds = true;
assert_whitelist(
    $manager->apply_push_block('2001:db8::20', 'test', 'permanent', null) === true,
    'reintentar un bloqueo vuelve a sincronizar el firewall'
);
$GLOBALS['siemwp_test_options']['siemwp_blocked_ips'] = array(
    '192.0.2.128' => array('reason' => 'native'),
    '::ffff:c000:280' => array('reason' => 'mapped'),
);
assert_whitelist(
    $manager->apply_push_block('::ffff:192.0.2.128', 'canonical', 'permanent', null) === true,
    'bloquear consolida todas las claves históricas equivalentes'
);
assert_whitelist(
    array_keys(get_option('siemwp_blocked_ips')) === array('192.0.2.128'),
    'el bloqueo persistido conserva una sola clave canónica'
);
$firewall->sync_succeeds = false;
assert_whitelist(
    $manager->apply_push_unblock('2001:db8::20') === false,
    'fallo del firewall produce ACK negativo al desbloquear'
);
assert_whitelist(
    !isset(get_option('siemwp_blocked_ips', array())['2001:db8::20']),
    'el desbloqueo persistido queda disponible para reintento'
);
$firewall->sync_succeeds = true;
assert_whitelist(
    $manager->apply_push_unblock('2001:db8::20') === true,
    'reintentar un desbloqueo ya persistido vuelve a sincronizar el firewall'
);
$firewall->sync_succeeds = false;
assert_whitelist(
    $manager->apply_push_rules(array()) === false,
    'fallo del firewall produce ACK negativo al sincronizar reglas'
);
$firewall->sync_succeeds = true;

assert_whitelist($manager->apply_whitelist_add('999.1.1.1') === false, 'IPv4 inválida se rechaza');
assert_whitelist($manager->apply_whitelist_add('2001:db8::1::2') === false, 'IPv6 inválida se rechaza');

$GLOBALS['siemwp_test_options']['siemwp_ip_whitelist'] = array('legacy-invalid', '192.168.1.1');
assert_whitelist($manager->apply_whitelist_add('2001:db8::1') === true, 'añadir no elimina entradas históricas ajenas');
assert_whitelist(in_array('legacy-invalid', get_option('siemwp_ip_whitelist'), true), 'entrada histórica inválida se conserva');

$before_failed_add = get_option('siemwp_ip_whitelist');
$GLOBALS['siemwp_test_update_fails'] = true;
assert_whitelist($manager->apply_whitelist_add('2001:db8::2') === false, 'fallo de persistencia al añadir produce ACK negativo');
assert_whitelist(get_option('siemwp_ip_whitelist') === $before_failed_add, 'fallo al añadir no altera la opción');
assert_whitelist($manager->apply_whitelist_remove('2001:db8::1') === false, 'fallo de persistencia al eliminar produce ACK negativo');
$GLOBALS['siemwp_test_options']['siemwp_blocked_ips'] = array();
assert_whitelist(
    $manager->apply_push_block('2001:db8::3', 'test', 'permanent', null) === false,
    'fallo de persistencia al bloquear produce ACK negativo'
);
$matching_block_data = array(
    'reason' => 'same',
    'blocked_at' => '2026-09-02 15:00:00',
    'expires_at' => null,
    'duration' => 'permanent',
    'source' => 'siem_push',
    'permanent' => true,
);
$GLOBALS['siemwp_test_options']['siemwp_blocked_ips'] = array(
    '192.0.2.128' => $matching_block_data,
    '::ffff:c000:280' => $matching_block_data,
);
assert_whitelist(
    $manager->apply_push_block('::ffff:192.0.2.128', 'same', 'permanent', null) === false,
    'fallo al consolidar aliases no puede reutilizar un alias antiguo como ACK'
);
$GLOBALS['siemwp_test_options']['siemwp_blocked_ips'] = array(
    '2001:0DB8:0:0:0:0:0:4' => array('permanent' => true),
);
assert_whitelist(
    $manager->apply_push_unblock('2001:db8::4') === false,
    'fallo de persistencia al desbloquear produce ACK negativo'
);
$before_push_rules_syncs = $firewall->syncs;
$GLOBALS['siemwp_test_update_fails'] = true;
assert_whitelist(
    $manager->apply_push_rules(array(
        'mitigation_rules' => array(array('id' => 'new-rule')),
        'whitelist' => array('192.0.2.128', '::ffff:192.0.2.128', '::ffff:c000:280'),
    )) === false,
    'fallo de persistencia en push_rules produce ACK negativo'
);
assert_whitelist(
    !isset($GLOBALS['siemwp_test_options']['siemwp_mitigation_rules']),
    'push_rules no finge haber persistido reglas nuevas'
);
assert_whitelist(
    $firewall->syncs === $before_push_rules_syncs,
    'push_rules no sincroniza el estado antiguo tras fallar la opción'
);
$GLOBALS['siemwp_test_update_fails'] = false;
assert_whitelist(
    $manager->apply_push_rules(array(
        'whitelist' => array('192.0.2.128', '::ffff:192.0.2.128', '::ffff:c000:280'),
    )) === true,
    'push_rules persiste una whitelist válida'
);
assert_whitelist(
    get_option('siemwp_ip_whitelist') === array('192.0.2.128', '127.0.0.1', '::1'),
    'push_rules canonicaliza y deduplica aliases mapped'
);
$GLOBALS['siemwp_test_options']['siemwp_blocked_ips'] = array(
    '192.0.2.128' => array('source' => 'siem_sync'),
    '::ffff:c000:280' => array('source' => 'siem_sync'),
);
assert_whitelist(
    $manager->apply_push_rules(array(
        'blocked_ips' => array(array('ip_address' => '::ffff:192.0.2.128')),
    )) === true,
    'push_rules consolida bloqueos históricos equivalentes'
);
assert_whitelist(
    array_keys(get_option('siemwp_blocked_ips')) === array('192.0.2.128'),
    'push_rules persiste una sola clave canónica por identidad'
);

$merge_blacklist = $reflection->getMethod('merge_siemwp_blacklist');
if (PHP_VERSION_ID < 80100) { $merge_blacklist->setAccessible(true); }
$local_permanent = array(
    'reason' => 'local-permanent',
    'source' => 'manual_block',
    'permanent' => true,
    'blocked_at' => '2026-09-01 10:00:00',
);
$GLOBALS['siemwp_test_options']['siemwp_blocked_ips'] = array(
    '192.0.2.128' => $local_permanent,
    '::ffff:c000:280' => array(
        'reason' => 'remote-temporary',
        'source' => 'siem_sync',
        'permanent' => false,
        'expires_at' => 4070908800,
    ),
);
assert_whitelist(
    $merge_blacklist->invoke($manager, array(array(
        'ip_address' => '::ffff:192.0.2.128',
        'reason' => 'global-blacklist',
    ))) === true,
    'blacklist global consolida aliases equivalentes'
);
assert_whitelist(
    get_option('siemwp_blocked_ips') === array('192.0.2.128' => $local_permanent),
    'blacklist global conserva el bloqueo local y una sola clave canónica'
);

$finder = $reflection->getMethod('find_equivalent_ip_key');
if (PHP_VERSION_ID < 80100) { $finder->setAccessible(true); }
$historical_blocks = array('2001:DB8:1:2::3:4:5' => array('permanent' => true));
assert_whitelist(
    $finder->invoke(null, $historical_blocks, $sample_ip) === '2001:DB8:1:2::3:4:5',
    'una clave bloqueada histórica coincide con la IPv6 canónica'
);

$normalizer = $reflection->getMethod('normalize_ip_keyed_entries');
if (PHP_VERSION_ID < 80100) { $normalizer->setAccessible(true); }
$normalized_blocks = $normalizer->invoke(null, array(
    '2001:DB8:1:2::3:4:5' => array('permanent' => true),
));
assert_whitelist(isset($normalized_blocks[$sample_ip]), 'la caché temprana canonicaliza claves IPv6 históricas');

$historical_mapped_blocks = array('::ffff:c000:280' => array('permanent' => true));
assert_whitelist(
    $finder->invoke(null, $historical_mapped_blocks, '192.0.2.128') === '::ffff:c000:280',
    'una clave IPv4-mapped histórica coincide con la IPv4 nativa'
);
$normalized_mapped_blocks = $normalizer->invoke(null, $historical_mapped_blocks);
assert_whitelist(isset($normalized_mapped_blocks['192.0.2.128']), 'la caché temprana unifica IPv4-mapped con IPv4 nativa');

$local_permanent_push = array(
    '::ffff:c000:280' => array(
        'source' => 'manual_block',
        'permanent' => true,
        'expires_at' => null,
        'reason' => 'manual-permanent',
    ),
);
update_option('siemwp_blocked_ips', $local_permanent_push);
assert_whitelist(
    $manager->apply_push_block('192.0.2.128', 'remote-temporary', '1h', '2099-01-01 00:00:00') === false,
    'push temporal no confirma una caducidad distinta del bloqueo permanente conservado'
);
$after_push = get_option('siemwp_blocked_ips', array());
assert_whitelist(
    isset($after_push['192.0.2.128'])
    && $after_push['192.0.2.128']['source'] === 'manual_block'
    && !empty($after_push['192.0.2.128']['permanent'])
    && count($after_push) === 1,
    'push remoto temporal no debilita bloqueo manual permanente alias'
);

update_option('siemwp_blocked_ips', array(
    '::ffff:c000:280' => array(
        'source' => 'manual_block',
        'permanent' => false,
        'expires_at' => '2000-01-01 00:00:00',
        'reason' => 'expired-local',
    ),
));
$reconcile = $reflection->getMethod('reconcile_siem_blocked_ips');
if (PHP_VERSION_ID < 80100) { $reconcile->setAccessible(true); }
$reconcile->invoke($manager, array(
    array('ip_address' => '192.0.2.128', 'reason' => 'active-remote', 'expires_at' => '2099-01-01 00:00:00'),
));
$after_reconcile = get_option('siemwp_blocked_ips', array());
assert_whitelist(
    isset($after_reconcile['192.0.2.128'])
    && $after_reconcile['192.0.2.128']['source'] === 'siem_sync'
    && $after_reconcile['192.0.2.128']['reason'] === 'active-remote'
    && count($after_reconcile) === 1,
    'local caducado no elimina bloqueo SIEM vigente'
);

$permanent_over_temporary = $normalizer->invoke(null, array(
    '192.0.2.128' => array('source' => 'auto_block', 'permanent' => false, 'expires_at' => '2099-01-01 00:00:00'),
    '::ffff:c000:280' => array('source' => 'siemwp_blacklist', 'permanent' => true, 'expires_at' => null),
));
assert_whitelist(
    isset($permanent_over_temporary['192.0.2.128'])
    && $permanent_over_temporary['192.0.2.128']['source'] === 'siemwp_blacklist',
    'blacklist permanente prevalece sobre bloqueo local temporal'
);

$GLOBALS['siemwp_test_options']['siemwp_config'] = array('site_id' => 'site-test', 'token' => 'token-test');
$GLOBALS['siemwp_test_options']['siemwp_blocked_ips'] = array();
$GLOBALS['siemwp_test_remote_response'] = array(
    'response' => array('code' => 200),
    'body' => json_encode(array(
        'success' => true,
        'data' => array(
            'mitigation_rules' => array(array('id' => 'remote-rule')),
            'whitelist' => array('::ffff:192.0.2.128'),
            'blocked_ips' => array(),
        ),
    )),
);
$GLOBALS['siemwp_test_update_fails'] = true;
assert_whitelist(
    $manager->sync_mitigation_config() === false,
    'sync remoto devuelve false si wp_options no persiste'
);
$GLOBALS['siemwp_test_update_fails'] = false;
$firewall->sync_succeeds = false;
assert_whitelist(
    $manager->sync_mitigation_config() === false,
    'sync remoto devuelve false si el estado PHP del firewall no persiste'
);

// ---------------------------------------------------------------------------
// ip_trust en push_rules. Se aplica al final, aislado y
// best-effort: nunca cambia el resultado de reglas, whitelist y bloqueos.
// ---------------------------------------------------------------------------
$firewall->sync_succeeds = true;
$GLOBALS['siemwp_test_update_fails'] = false;
$GLOBALS['siemwp_test_lock'] = true;
$GLOBALS['siemwp_test_options']['siemwp_config'] = array('site_id' => 'site-test', 'token' => 'token-test');
unset($GLOBALS['siemwp_test_options']['siemwp_ip_trust']);
// Fronteras que usa siemwp_apply_ip_trust(): lock MySQL, firewall y WP.
class SIEMWP_Test_IP_Trust_DB {
    public $prefix = 'wp_';
    public function prepare($sql, ...$args) { return $sql; }
    public function get_var($sql) { return $GLOBALS['siemwp_test_lock'] ? '1' : '0'; }
    public function query($sql) { return 1; }
}
$GLOBALS['wpdb'] = new SIEMWP_Test_IP_Trust_DB();
class SIEMWP_Firewall_Manager {
    public static function get_instance() { return $GLOBALS['firewall']; }
}
if (!function_exists('wp_cache_delete')) { function wp_cache_delete($key, $group = '') { return true; } }
if (!function_exists('siemwp_log')) { function siemwp_log($message, $prefix = '') {} }

function ip_trust_payload($revision, $cloudflare, $proxies = array(), $site_id = 'site-test') {
    return array('version' => 1, 'site_id' => $site_id, 'revision' => $revision, 'cloudflare' => $cloudflare, 'proxies' => $proxies);
}
function stored_ip_trust() {
    return isset($GLOBALS['siemwp_test_options']['siemwp_ip_trust']) ? $GLOBALS['siemwp_test_options']['siemwp_ip_trust'] : null;
}
$rules_only = array('whitelist' => array('192.0.2.128'));

assert_whitelist($manager->apply_push_rules($rules_only) === true, 'ip_trust ausente: push_rules sigue con éxito');
assert_whitelist($manager->get_last_ip_trust_ack() === null, 'ip_trust ausente: sin acuse');
assert_whitelist(stored_ip_trust() === null, 'ip_trust ausente: no se crea la opción');

// Este harness carga el ip-utils real: el helper TIENE que existir, para que
// las comprobaciones siguientes no se puedan saltar en silencio.
assert_whitelist(function_exists('siemwp_apply_ip_trust'), 'siemwp_apply_ip_trust existe (ip-utils cargado)');
{
    $ack = function ($status, $revision = false) use ($manager) {
        $got = $manager->get_last_ip_trust_ack();
        if (!is_array($got) || $got['ip_trust_format'] !== 'v1' || $got['ip_trust_status'] !== $status) { return false; }
        return $revision === false || $got['ip_trust_applied_revision'] === $revision;
    };

    $syncs = $firewall->syncs;
    assert_whitelist(
        $manager->apply_push_rules($rules_only + array('ip_trust' => ip_trust_payload(5, 'off', array('198.51.100.0/24')))) === true,
        'ip_trust válido: push_rules con éxito'
    );
    assert_whitelist($ack('applied', 5), 'ip_trust válido: acuse applied con la revisión');
    $stored = stored_ip_trust();
    assert_whitelist(is_array($stored) && $stored['cloudflare'] === 'off' && (int) $stored['revision'] === 5, 'ip_trust válido: persistido');
    assert_whitelist($firewall->syncs >= $syncs + 2, 'ip_trust cambiado: el firewall se resincroniza');

    $syncs = $firewall->syncs;
    assert_whitelist($manager->apply_push_rules($rules_only + array('ip_trust' => ip_trust_payload(5, 'off', array('198.51.100.0/24')))) === true, 'ip_trust idéntico: push con éxito');
    assert_whitelist($ack('unchanged', 5), 'ip_trust idéntico: acuse unchanged');
    assert_whitelist($firewall->syncs === $syncs + 1, 'ip_trust idéntico: sin resincronización extra');

    assert_whitelist($manager->apply_push_rules($rules_only) === true && $manager->get_last_ip_trust_ack() === null, 'clave ausente tras aplicar: sin acuse');
    assert_whitelist(stored_ip_trust() === $stored, 'clave ausente = mantener lo guardado');

    assert_whitelist($manager->apply_push_rules($rules_only + array('ip_trust' => ip_trust_payload(4, 'on'))) === true, 'revisión antigua: push con éxito');
    assert_whitelist($ack('stale_revision'), 'revisión antigua: stale_revision');
    assert_whitelist(stored_ip_trust() === $stored, 'revisión antigua: no cambia lo guardado');

    assert_whitelist($manager->apply_push_rules($rules_only + array('ip_trust' => ip_trust_payload(5, 'on'))) === true, 'misma revisión, otro valor: push con éxito');
    assert_whitelist($ack('stale_revision'), 'misma revisión, otro valor: stale_revision');
    assert_whitelist(stored_ip_trust() === $stored, 'misma revisión, otro valor: no cambia lo guardado');

    assert_whitelist($manager->apply_push_rules($rules_only + array('ip_trust' => ip_trust_payload(9, 'on', array(), 'other-site'))) === true, 'otro site_id: push con éxito');
    assert_whitelist($ack('site_mismatch'), 'otro site_id: site_mismatch');
    assert_whitelist(stored_ip_trust() === $stored, 'otro site_id: no cambia lo guardado');

    $invalid = array(
        'versión desconocida' => array('version' => 2) + ip_trust_payload(9, 'on'),
        'modo desconocido' => ip_trust_payload(9, 'maybe'),
        'revisión negativa' => ip_trust_payload(-1, 'on'),
        '0.0.0.0/0' => ip_trust_payload(9, 'on', array('0.0.0.0/0')),
        '::/0' => ip_trust_payload(9, 'on', array('::/0')),
        'IPv4 más ancho que /16' => ip_trust_payload(9, 'on', array('10.0.0.0/8')),
        'IPv6 más ancho que /32' => ip_trust_payload(9, 'on', array('2001:db8::/16')),
        'proxy no IP' => ip_trust_payload(9, 'on', array('proxy.example')),
        'más de 32 proxies' => ip_trust_payload(9, 'on', array_map(function ($i) { return '198.51.100.' . $i; }, range(1, 33))),
        'no es un objeto' => 'garbage',
    );
    foreach ($invalid as $label => $payload) {
        assert_whitelist($manager->apply_push_rules($rules_only + array('ip_trust' => $payload)) === true, 'ip_trust inválido (' . $label . '): push con éxito');
        assert_whitelist($ack('invalid'), 'ip_trust inválido (' . $label . '): acuse invalid');
        assert_whitelist(stored_ip_trust() === $stored, 'ip_trust inválido (' . $label . '): no cambia lo guardado');
    }

    $GLOBALS['siemwp_test_lock'] = false;
    assert_whitelist($manager->apply_push_rules($rules_only + array('ip_trust' => ip_trust_payload(9, 'on'))) === true, 'lock ocupado: push con éxito');
    assert_whitelist($ack('lock_busy'), 'lock ocupado: acuse lock_busy');
    assert_whitelist(stored_ip_trust() === $stored, 'lock ocupado: no cambia lo guardado');
    $GLOBALS['siemwp_test_lock'] = true;

    // El resultado de reglas manda: un ip_trust válido no convierte un fallo en éxito.
    $firewall->sync_succeeds = false;
    assert_whitelist($manager->apply_push_rules($rules_only + array('ip_trust' => ip_trust_payload(9, 'on'))) === false, 'fallo del firewall en reglas sigue siendo ACK negativo con ip_trust');
    $firewall->sync_succeeds = true;

    $revision = 1762128000000; // revisión de Core = updated_at en ms
    assert_whitelist($manager->apply_push_rules($rules_only + array('ip_trust' => ip_trust_payload($revision, 'auto'))) === true, 'revisión en ms: push con éxito');
    assert_whitelist($ack('applied', $revision), 'revisión en ms: applied');
    $stored = stored_ip_trust();
    assert_whitelist($stored['cloudflare'] === 'auto' && $stored['proxies'] === array(), 'Automático explícito: vuelve a auto sin proxies');
}
