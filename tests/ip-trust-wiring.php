<?php
/**
 * Cableado de ip_trust / ip_resolution con Core.
 *
 * Ejercita el código REAL (siem-wordpress.php, class-core.php,
 * class-mitigation-manager.php, class-siem-connector.php, ip-utils.php) sobre
 * los stubs compartidos de tests/wp-stubs.php:
 *
 *   W0  siem-wordpress.php real cargado (constructor de SIEM WordPress detenido por la guarda
 *       de versión para no arrastrar Core ni escribir el firewall en disco)
 *   H   respuesta del heartbeat: config.ip_trust directo, envuelto
 *       ({config_value:{...}}), revisión antigua, ausente, inválido, otra web,
 *       lock ocupado y el ciclo completo de check_heartbeat()
 *   B   cuerpo del heartbeat: ip_resolution con sus 8 claves (check_heartbeat y
 *       SIEMWP_SIEM_Connector::send_heartbeat, éste sólo con status online)
 *   M   receive-mitigation push_rules / push_full_config: acuse del ip_trust,
 *       sin ip_trust no hay claves ip_trust_*, y la respuesta de fallo no cambia
 *   D   on-demand-sync: data.ip_resolution
 *
 *   php tests/ip-trust-wiring.php
 */

require __DIR__ . '/wp-stubs.php';

/* ------------------------------------------------------------------ */
/* Harness                                                             */
/* ------------------------------------------------------------------ */

$GLOBALS['iw_count'] = 0;
$GLOBALS['iw_fail']  = 0;

function iw_check($label, $ok, $detail = '') {
    $GLOBALS['iw_count']++;
    if ($ok) {
        echo "PASS  {$label}\n";
        return;
    }
    $GLOBALS['iw_fail']++;
    echo "FAIL  {$label}" . ($detail !== '' ? ' — ' . $detail : '') . "\n";
}

function iw_call_private($object, $method, array $args = array()) {
    $ref = new ReflectionMethod(get_class($object), $method);
    if (PHP_VERSION_ID < 80100) { $ref->setAccessible(true); }
    return $ref->invokeArgs($object, $args);
}

function iw_set_private($object, $class, $property, $value) {
    $ref = new ReflectionProperty($class, $property);
    if (PHP_VERSION_ID < 80100) { $ref->setAccessible(true); }
    $ref->setValue($object, $value);
}

/* ------------------------------------------------------------------ */
/* Stubs de entorno que wp-stubs.php no trae                           */
/* ------------------------------------------------------------------ */

function get_locale() { return 'en_US'; }
function register_activation_hook($file, $callback) {}
function register_deactivation_hook($file, $callback) {}
if (!defined('SIEMWP_PLUGIN_BASENAME')) {
    define('SIEMWP_PLUGIN_BASENAME', 'siem-wordpress/siem-wordpress.php');
}

// Health warnings reprueba la carpeta de logs en cada latido: el repo está
// montado en sólo lectura, así que la sonda de disco se sustituye (mismo
// patrón que health-warnings-scenario.php). siem-wordpress.php la define con
// function_exists(), igual que la guarda de versión de abajo.
function siemwp_refresh_log_storage_notice() { return false; }

// Guarda de versión: la 1ª llamada (top-level de siem-wordpress.php) deja declarar
// la clase SIEM WordPress; la 2ª (su constructor) devuelve "no soportado" para que
// get_instance() no cargue SIEMWP_Core con todas sus dependencias (firewall
// real, monitor de seguridad, ...). check_heartbeat() y
// apply_heartbeat_ip_trust() no dependen de nada que haga el constructor.
$GLOBALS['iw_gate_calls'] = 0;
$GLOBALS['iw_gate_mode']  = 'load';
function siemwp_is_unsupported_wp_version() {
    $GLOBALS['iw_gate_calls']++;
    return $GLOBALS['iw_gate_mode'] === 'load' && $GLOBALS['iw_gate_calls'] >= 2;
}

/* Firewall falso: siemwp_ip_trust_sync_firewall() y el mitigation manager
   sólo necesitan sync_from_options(); refresh_storage_notice() lo pide el
   registry de health warnings. */
class SIEMWP_Firewall_Manager {
    private static $instance = null;
    public $ok = true;
    public $syncs = 0;
    public static function get_instance() {
        if (self::$instance === null) {
            self::$instance = new self();
        }
        return self::$instance;
    }
    public function sync_from_options() {
        $this->syncs++;
        return $this->ok;
    }
    public function refresh_storage_notice() {}
}

/* on-demand-sync lee los ajustes de hardening. */
class SIEMWP_Static_Security {
    private static $instance = null;
    public static function get_instance() {
        if (self::$instance === null) {
            self::$instance = new self();
        }
        return self::$instance;
    }
    public function get_settings() { return array('fixture' => true); }
}

class IW_Fake_Inventory {
    public function get_inventory_data($mode) {
        return array('site_id' => 'x', 'scan_type' => $mode, 'plugins' => array());
    }
}

/* wpdb con el lock consultivo de MySQL (GET_LOCK/RELEASE_LOCK) que usa
   siemwp_apply_ip_trust(); el resto, el fake compartido. */
class IW_WPDB extends SIEMWP_Fake_WPDB {
    public $lock_busy = false;
    public $lock_calls = array();
    public function get_var($sql) {
        if (stripos($sql, 'GET_LOCK(') !== false) {
            $this->queries[] = $sql;
            $this->lock_calls[] = 'get';
            return $this->lock_busy ? '0' : '1';
        }
        if (stripos($sql, 'RELEASE_LOCK(') !== false) {
            $this->queries[] = $sql;
            $this->lock_calls[] = 'release';
            return '1';
        }
        return parent::get_var($sql);
    }
}
global $wpdb;
$wpdb = new IW_WPDB();

/* ------------------------------------------------------------------ */
/* Código real                                                         */
/* ------------------------------------------------------------------ */

require_once dirname(__DIR__) . '/includes/class-siem-connector.php';
require_once dirname(__DIR__) . '/includes/class-mitigation-manager.php';

// wp-stubs.php ya define SIEMWP_VERSION; siem-wordpress.php lo redefine sin guarda.
// Sólo se silencia ese aviso concreto mientras se carga el fichero.
set_error_handler(function ($severity, $message, $file) {
    return strpos($message, 'SIEMWP_VERSION') !== false && strpos($message, 'already defined') !== false;
});
require dirname(__DIR__) . '/siem-wordpress.php';
restore_error_handler();
$GLOBALS['iw_gate_mode'] = 'supported';

// Desde aquí cualquier aviso/notice del código real es un fallo.
set_error_handler(function ($severity, $message, $file, $line) {
    throw new ErrorException($message, 0, $severity, $file, $line);
});

iw_check('W0 siem-wordpress.php real cargado; el constructor de SIEM WordPress no arrastra Core',
    class_exists('SIEMWP') && method_exists('SIEMWP', 'check_heartbeat')
    && $GLOBALS['iw_gate_calls'] === 2 && !class_exists('SIEMWP_Alert_Manager')
    && function_exists('siemwp_apply_ip_trust') && function_exists('siemwp_get_ip_resolution_report')
    && defined('SIEMWP_CF_RANGES_VERSION'),
    'gate_calls=' . $GLOBALS['iw_gate_calls']);

$siemwp  = SIEMWP::get_instance();
$firewall = SIEMWP_Firewall_Manager::get_instance();

const IW_SITE  = '11111111-1111-4111-8111-111111111111';
const IW_OTHER = '22222222-2222-4222-8222-222222222222';
$IW_REPORT_KEYS = array('version', 'mode', 'behind_cloudflare', 'cf_share', 'sample', 'cf_ranges_version', 'proxies_count', 'ip_trust_revision');

function iw_reset() {
    global $wpdb;
    $wpdb->store      = array();
    $wpdb->ids        = array();
    $wpdb->next_id    = 1;
    $wpdb->queries    = array();
    $wpdb->lock_busy  = false;
    $wpdb->lock_calls = array();
    $GLOBALS['siemwp_test_transients']        = array();
    $GLOBALS['siemwp_test_http_log']          = array();
    $GLOBALS['siemwp_test_log']               = array();
    $GLOBALS['siemwp_test_http']              = array('mode' => 'code', 'code' => 200, 'body' => '');
    $GLOBALS['siemwp_test_readonly_options']  = array();
    $firewall = SIEMWP_Firewall_Manager::get_instance();
    $firewall->ok    = true;
    $firewall->syncs = 0;
    update_option('siemwp_config', array('site_id' => IW_SITE, 'token' => 'tok-1', 'status' => 'active'));
    siemwp_reset_ip_trust_cache();
}

function iw_trust($revision, $mode = 'on', $proxies = array(), $site_id = IW_SITE) {
    return array('version' => 1, 'site_id' => $site_id, 'revision' => $revision, 'cloudflare' => $mode, 'proxies' => $proxies);
}

/** Valor crudo de la opción (para comprobar que no se reescribe). */
function iw_raw_trust() {
    global $wpdb;
    return array_key_exists('siemwp_ip_trust', $wpdb->store) ? $wpdb->store['siemwp_ip_trust'] : null;
}

function iw_seed_trust(array $trust) {
    update_option('siemwp_ip_trust', $trust, true);
    siemwp_reset_ip_trust_cache();
}

function iw_log_has($needle) {
    foreach ($GLOBALS['siemwp_test_log'] as $line) {
        if (strpos($line, $needle) !== false) {
            return true;
        }
    }
    return false;
}

/** apply_heartbeat_ip_trust() (privado) con captura de excepciones. */
function iw_hb_apply($decoded) {
    global $siemwp;
    try {
        iw_call_private($siemwp, 'apply_heartbeat_ip_trust', array($decoded));
        return 'ok';
    } catch (\Throwable $e) {
        return get_class($e) . ': ' . $e->getMessage();
    }
}

/** Último POST a /heartbeat con su cuerpo JSON decodificado. */
function iw_last_heartbeat_body() {
    $log = $GLOBALS['siemwp_test_http_log'];
    for ($i = count($log) - 1; $i >= 0; $i--) {
        if (substr($log[$i]['url'], -strlen('/heartbeat')) === '/heartbeat') {
            $body = isset($log[$i]['args']['body']) ? json_decode((string) $log[$i]['args']['body'], true) : null;
            return array('args' => $log[$i]['args'], 'body' => $body);
        }
    }
    return null;
}

function iw_heartbeat_posts() {
    $count = 0;
    foreach ($GLOBALS['siemwp_test_http_log'] as $entry) {
        if (substr($entry['url'], -strlen('/heartbeat')) === '/heartbeat') {
            $count++;
        }
    }
    return $count;
}

/* ------------------------------------------------------------------ */
/* H — config.ip_trust en la respuesta del heartbeat                   */
/* ------------------------------------------------------------------ */

iw_reset();
$h_trust = iw_trust(5, 'on', array('203.0.113.0/24'));
$h_err = iw_hb_apply(array('success' => true, 'config' => array('ip_trust' => $h_trust)));
iw_check('H1.1 config.ip_trust válido => se guarda tal cual',
    $h_err === 'ok' && get_option('siemwp_ip_trust', null) === $h_trust, $h_err . ' ' . json_encode(get_option('siemwp_ip_trust', null)));
iw_check('H1.2 el ajuste efectivo pasa a modo on con el proxy del panel',
    siemwp_get_ip_trust() === $h_trust && in_array('203.0.113.0/24', siemwp_get_client_ip_proxy_entries(), true));
iw_check('H1.3 cambio efectivo => firewall reescrito una vez, lock tomado y liberado',
    $firewall->syncs === 1 && $wpdb->lock_calls === array('get', 'release'),
    'syncs=' . $firewall->syncs . ' locks=' . json_encode($wpdb->lock_calls));
iw_check('H1.4 log con el estado del heartbeat (applied, fuente heartbeat)',
    iw_log_has('Heartbeat ip_trust: applied') && iw_log_has('applied from heartbeat'), json_encode($GLOBALS['siemwp_test_log']));

iw_reset();
$h_wrapped = iw_trust(6, 'off');
$h_err = iw_hb_apply(array('config' => array('ip_trust' => array('config_value' => $h_wrapped))));
iw_check('H2.1 fila envuelta {config_value:{...}} => se desenvuelve y se aplica',
    $h_err === 'ok' && get_option('siemwp_ip_trust', null) === $h_wrapped && siemwp_get_ip_trust() === $h_wrapped, $h_err);

iw_reset();
$h_row = array(
    'id' => 'c0ffee00-0000-4000-8000-000000000001',
    'site_id' => IW_SITE,
    'config_key' => 'ip_trust',
    'config_value' => iw_trust(8, 'auto', array('198.51.100.0/24')),
    'updated_at' => '2026-11-03T10:00:00Z',
);
$h_err = iw_hb_apply(array('config' => array('ip_trust' => $h_row)));
iw_check('H2.2 fila completa de site_configurations (con id/config_key) => se aplica config_value',
    $h_err === 'ok' && get_option('siemwp_ip_trust', null) === $h_row['config_value'], $h_err);

iw_reset();
iw_seed_trust(iw_trust(10, 'on', array('203.0.113.0/24')));
$h_before = iw_raw_trust();
$h_err = iw_hb_apply(array('config' => array('ip_trust' => iw_trust(9, 'off'))));
iw_check('H3.1 revisión más antigua => stale: no pisa el valor guardado',
    $h_err === 'ok' && iw_raw_trust() === $h_before && siemwp_get_ip_trust()['revision'] === 10 && siemwp_get_ip_trust()['cloudflare'] === 'on');
iw_check('H3.2 stale => sin reescritura del firewall y con log stale_revision',
    $firewall->syncs === 0 && iw_log_has('Heartbeat ip_trust: stale_revision') && iw_log_has('revision 9 < 10'),
    json_encode($GLOBALS['siemwp_test_log']));

$GLOBALS['siemwp_test_log'] = array();
$h_err = iw_hb_apply(array('config' => array('ip_trust' => array('config_value' => iw_trust(9, 'off')))));
iw_check('H3.3 revisión antigua envuelta => tampoco pisa',
    $h_err === 'ok' && iw_raw_trust() === $h_before && iw_log_has('stale_revision'));

$GLOBALS['siemwp_test_log'] = array();
$h_err = iw_hb_apply(array('config' => array('ip_trust' => iw_trust(10, 'off'))));
iw_check('H3.4 misma revisión con otro valor => no pisa (stale_revision)',
    $h_err === 'ok' && iw_raw_trust() === $h_before && iw_log_has('Heartbeat ip_trust: stale_revision'));

$GLOBALS['siemwp_test_log'] = array();
$h_err = iw_hb_apply(array('config' => array('ip_trust' => iw_trust(10, 'on', array('203.0.113.0/24')))));
iw_check('H3.5 mismo valor y revisión => unchanged, sin log ni firewall',
    $h_err === 'ok' && iw_raw_trust() === $h_before && $firewall->syncs === 0
    && !iw_log_has('Heartbeat ip_trust'), json_encode($GLOBALS['siemwp_test_log']));

iw_reset();
iw_seed_trust(iw_trust(10, 'on'));
$h_before = iw_raw_trust();
$wpdb->queries = array();
$h_absent_errors = array();
foreach (array(
    'sin config'             => array('success' => true),
    'config vacío'           => array('config' => array()),
    'config sin ip_trust'    => array('config' => array('other' => 1)),
    'ip_trust null'          => array('config' => array('ip_trust' => null)),
    'config no array'        => array('config' => 'ip_trust'),
    'cuerpo null'            => null,
    'cuerpo string'          => 'not-json',
    'organization_whitelist' => array('organization_whitelist' => array('version' => 1)),
) as $h_label => $h_decoded) {
    $h_err = iw_hb_apply($h_decoded);
    if ($h_err !== 'ok') {
        $h_absent_errors[] = $h_label . ': ' . $h_err;
    }
}
iw_check('H4.1 ip_trust ausente => la opción queda intacta, sin excepciones',
    empty($h_absent_errors) && iw_raw_trust() === $h_before, implode('; ', $h_absent_errors));
iw_check('H4.2 ausente => ni lock ni firewall ni log',
    $firewall->syncs === 0 && $wpdb->lock_calls === array() && !iw_log_has('ip_trust'),
    json_encode($GLOBALS['siemwp_test_log']));

iw_reset();
$h_err = iw_hb_apply(array('config' => array()));
iw_check('H4.3 ausente sin nada guardado => no crea la opción',
    $h_err === 'ok' && iw_raw_trust() === null && get_option('siemwp_ip_trust', 'missing') === 'missing');

iw_reset();
iw_seed_trust(iw_trust(10, 'on', array('203.0.113.0/24')));
$h_before = iw_raw_trust();
$h_invalid_errors = array();
$h_invalid_cases = array(
    'string'                => 'garbage',
    'int'                   => 42,
    'true'                  => true,
    'array vacío'           => array(),
    'version 2'             => array('version' => 2, 'site_id' => IW_SITE, 'revision' => 11, 'cloudflare' => 'on', 'proxies' => array()),
    'version "1"'           => array('version' => '1', 'site_id' => IW_SITE, 'revision' => 11, 'cloudflare' => 'on'),
    'modo desconocido'      => iw_trust(11, 'maybe'),
    'revisión negativa'     => iw_trust(-1, 'off'),
    'revisión string'       => iw_trust('11', 'off'),
    'revisión float'        => iw_trust(11.5, 'off'),
    'sin revisión'          => array('version' => 1, 'site_id' => IW_SITE, 'cloudflare' => 'off'),
    'proxy 0.0.0.0/0'       => iw_trust(11, 'on', array('0.0.0.0/0')),
    'proxy ::/0'            => iw_trust(11, 'on', array('::/0')),
    'proxy basura'          => iw_trust(11, 'on', array('not-an-ip')),
    'proxies no array'      => array('version' => 1, 'site_id' => IW_SITE, 'revision' => 11, 'cloudflare' => 'on', 'proxies' => '203.0.113.4'),
    '33 proxies'            => iw_trust(11, 'on', array_map(function ($i) { return '10.2.' . $i . '.0/24'; }, range(1, 33))),
    'site_id con espacios'  => iw_trust(11, 'off', array(), 'bad site id'),
    'site_id no string'     => array('version' => 1, 'site_id' => 7, 'revision' => 11, 'cloudflare' => 'off'),
    'config_value string'   => array('config_value' => 'x'),
    'config_value inválido' => array('config_value' => iw_trust(11, 'nope')),
    'config_value anidado'  => array('config_value' => array('config_value' => iw_trust(11, 'off'))),
    'otra web'              => iw_trust(11, 'off', array(), IW_OTHER),
    'otra web envuelta'     => array('config_value' => iw_trust(11, 'off', array(), IW_OTHER)),
);
foreach ($h_invalid_cases as $h_label => $h_payload) {
    $h_err = iw_hb_apply(array('config' => array('ip_trust' => $h_payload)));
    if ($h_err !== 'ok') {
        $h_invalid_errors[] = $h_label . ': ' . $h_err;
    }
    if (iw_raw_trust() !== $h_before) {
        $h_invalid_errors[] = $h_label . ': opción reescrita';
    }
}
iw_check('H5.1 ip_trust inválido o de otra web (' . count($h_invalid_cases) . ' variantes) => intacto y sin excepción',
    empty($h_invalid_errors), implode('; ', $h_invalid_errors));
iw_check('H5.2 inválidos => sin reescritura del firewall; se registra invalid y site_mismatch',
    $firewall->syncs === 0 && iw_log_has('Heartbeat ip_trust: invalid') && iw_log_has('Heartbeat ip_trust: site_mismatch'),
    json_encode($GLOBALS['siemwp_test_log']));
iw_check('H5.3 el ajuste efectivo sigue siendo el guardado',
    siemwp_get_ip_trust() === iw_trust(10, 'on', array('203.0.113.0/24')));

iw_reset();
$h_err = iw_hb_apply(array('config' => array('ip_trust' => iw_trust(3, 'on', array(), ''))));
iw_check('H5.4 site_id vacío en el payload => se acepta (un Core puede no enviarlo)',
    $h_err === 'ok' && get_option('siemwp_ip_trust', null) === iw_trust(3, 'on', array(), ''));

iw_reset();
iw_seed_trust(iw_trust(10, 'on'));
$h_before = iw_raw_trust();
$wpdb->lock_busy = true;
$h_err = iw_hb_apply(array('config' => array('ip_trust' => iw_trust(11, 'off'))));
iw_check('H6 lock ocupado => no aplica, sin excepción, log lock_busy',
    $h_err === 'ok' && iw_raw_trust() === $h_before && $firewall->syncs === 0 && iw_log_has('Heartbeat ip_trust: lock_busy'));

iw_reset();
$firewall->ok = false;
$h_err = iw_hb_apply(array('config' => array('ip_trust' => iw_trust(4, 'off'))));
iw_check('H7 fallo al reescribir el firewall => guardado, sin excepción, log sync_failed',
    $h_err === 'ok' && get_option('siemwp_ip_trust', null) === iw_trust(4, 'off') && iw_log_has('Heartbeat ip_trust: sync_failed'));

/* H8 — ciclo completo por check_heartbeat() (respuesta HTTP real del stub). */
iw_reset();
$GLOBALS['siemwp_test_http'] = array('mode' => 'code', 'code' => 200, 'body' => json_encode(array(
    'success' => true,
    'config'  => array('ip_trust' => iw_trust(20, 'on', array('203.0.113.0/24'))),
)));
$h8_result = $siemwp->check_heartbeat();
$h8_post = iw_last_heartbeat_body();
iw_check('H8.1 check_heartbeat 200 con config.ip_trust => aplicado',
    $h8_result === true && get_option('siemwp_ip_trust', null) === iw_trust(20, 'on', array('203.0.113.0/24')) && $firewall->syncs === 1);
iw_check('H8.2 el cuerpo enviado lleva ip_resolution (calculado ANTES de aplicar la respuesta)',
    is_array($h8_post) && isset($h8_post['body']['ip_resolution'])
    && $h8_post['body']['ip_resolution']['mode'] === 'auto'
    && $h8_post['body']['ip_resolution']['ip_trust_revision'] === 0,
    json_encode($h8_post ? $h8_post['body'] : null));

$h8_result = $siemwp->check_heartbeat();
$h8_post = iw_last_heartbeat_body();
$h8_report = is_array($h8_post) && isset($h8_post['body']['ip_resolution']) ? $h8_post['body']['ip_resolution'] : array();
iw_check('H8.3 el siguiente latido informa del ajuste aplicado (on, revisión 20, 1 proxy)',
    $h8_result === true && isset($h8_report['mode']) && $h8_report['mode'] === 'on'
    && $h8_report['ip_trust_revision'] === 20 && $h8_report['proxies_count'] === 1
    && $h8_report['behind_cloudflare'] === true,
    json_encode($h8_report));

$GLOBALS['siemwp_test_http'] = array('mode' => 'code', 'code' => 200, 'body' => json_encode(array(
    'success' => true,
    'config'  => array('ip_trust' => iw_trust(19, 'off')),
)));
$h8_result = $siemwp->check_heartbeat();
iw_check('H8.4 latido con revisión más antigua que el push => no pisa y el latido sigue OK',
    $h8_result === true && siemwp_get_ip_trust()['revision'] === 20 && siemwp_get_ip_trust()['cloudflare'] === 'on');

$GLOBALS['siemwp_test_http'] = array('mode' => 'code', 'code' => 200, 'body' => json_encode(array(
    'success' => true,
    'config'  => array('ip_trust' => 'garbage'),
)));
$h8_result = $siemwp->check_heartbeat();
$h8_state = get_option('siemwp_heartbeat_status', array());
iw_check('H8.5 latido con ip_trust inválido => éxito del latido intacto (failures=0, last_status 200)',
    $h8_result === true && siemwp_get_ip_trust()['revision'] === 20
    && isset($h8_state['failures']) && $h8_state['failures'] === 0 && $h8_state['last_status'] === 200);

$GLOBALS['siemwp_test_http'] = array('mode' => 'code', 'code' => 200, 'body' => 'not json');
$h8_result = $siemwp->check_heartbeat();
iw_check('H8.6 latido 200 sin JSON => éxito y ajuste intacto',
    $h8_result === true && siemwp_get_ip_trust()['revision'] === 20);

$GLOBALS['siemwp_test_http'] = array('mode' => 'code', 'code' => 403, 'body' => json_encode(array(
    'error'  => 'forbidden',
    'config' => array('ip_trust' => iw_trust(30, 'off')),
)));
$h8_result = $siemwp->check_heartbeat();
iw_check('H8.7 latido no 2xx => nunca aplica config.ip_trust',
    $h8_result === false && siemwp_get_ip_trust()['revision'] === 20 && siemwp_get_ip_trust()['cloudflare'] === 'on');

/* ------------------------------------------------------------------ */
/* B — ip_resolution en el cuerpo de los latidos                       */
/* ------------------------------------------------------------------ */

iw_reset();
$GLOBALS['siemwp_test_http'] = array('mode' => 'code', 'code' => 200, 'body' => '{"success":true}');
$siemwp->check_heartbeat();
$b_post = iw_last_heartbeat_body();
$b_report = is_array($b_post) && isset($b_post['body']['ip_resolution']) ? $b_post['body']['ip_resolution'] : null;
iw_check('B1.1 check_heartbeat: ip_resolution con exactamente las 8 claves, en orden',
    is_array($b_report) && array_keys($b_report) === $IW_REPORT_KEYS, json_encode($b_report));
iw_check('B1.2 check_heartbeat sin ip_trust guardado => auto, sin latch, sin muestra',
    is_array($b_report) && $b_report['version'] === 1 && $b_report['mode'] === 'auto'
    && $b_report['behind_cloudflare'] === false && $b_report['cf_share'] === null && $b_report['sample'] === 0
    && $b_report['cf_ranges_version'] === SIEMWP_CF_RANGES_VERSION && $b_report['proxies_count'] === 0
    && $b_report['ip_trust_revision'] === 0,
    json_encode($b_report));
iw_check('B1.3 check_heartbeat conserva el resto del contrato del cuerpo',
    is_array($b_post) && $b_post['body']['status'] === 'online' && isset($b_post['body']['system_info']['site_id'])
    && $b_post['body']['system_info']['site_id'] === IW_SITE && array_key_exists('health_warnings', $b_post['body']));

iw_reset();
$b_now = time();
update_option('siemwp_ip_trust_observed', array(
    'version' => 1, 'window_start' => $b_now - 600, 'cf' => 30, 'other' => 2,
    'last_write' => $b_now - 120, 'last_cf_at' => $b_now - 120, 'behind_cloudflare' => true, 'latched_at' => $b_now - 300,
));
iw_seed_trust(iw_trust(1730000000123, 'auto', array('203.0.113.0/24', '2001:db8::/32')));
$GLOBALS['siemwp_test_http'] = array('mode' => 'code', 'code' => 200, 'body' => '{"success":true}');
$siemwp->check_heartbeat();
$b_post = iw_last_heartbeat_body();
$b_report = is_array($b_post) && isset($b_post['body']['ip_resolution']) ? $b_post['body']['ip_resolution'] : null;
iw_check('B1.4 latch observado + 2 proxies + revisión en ms => el informe lo refleja',
    is_array($b_report) && array_keys($b_report) === $IW_REPORT_KEYS
    && $b_report['mode'] === 'auto' && $b_report['behind_cloudflare'] === true
    && abs($b_report['cf_share'] - 0.9375) < 1e-9 && $b_report['sample'] === 32
    && $b_report['proxies_count'] === 2 && $b_report['ip_trust_revision'] === 1730000000123,
    json_encode($b_report));
iw_check('B1.5 el informe del latido es el mismo que siemwp_get_ip_resolution_report()',
    is_array($b_report) && json_encode($b_report) === json_encode(siemwp_get_ip_resolution_report()));

iw_reset();
$GLOBALS['siemwp_test_http'] = array('mode' => 'code', 'code' => 200, 'body' => '');
$b_connector = SIEMWP_SIEM_Connector::get_instance();
$b_result = $b_connector->send_heartbeat('online');
$b_post = iw_last_heartbeat_body();
$b_report = is_array($b_post) && isset($b_post['body']['ip_resolution']) ? $b_post['body']['ip_resolution'] : null;
iw_check('B2.1 send_heartbeat(online) => ip_resolution con las 8 claves',
    $b_result === array('success' => true) && is_array($b_report) && array_keys($b_report) === $IW_REPORT_KEYS
    && json_encode($b_report) === json_encode(siemwp_get_ip_resolution_report()),
    json_encode($b_post ? $b_post['body'] : null));
iw_check('B2.2 send_heartbeat(online) sigue siendo fire-and-forget con health_warnings',
    is_array($b_post) && $b_post['args']['blocking'] === false && $b_post['body']['status'] === 'online'
    && array_key_exists('health_warnings', $b_post['body']));

$GLOBALS['siemwp_test_http_log'] = array();
$b_connector->send_heartbeat('offline');
$b_post = iw_last_heartbeat_body();
iw_check('B2.3 send_heartbeat(offline) => sin ip_resolution ni health_warnings',
    is_array($b_post) && $b_post['body']['status'] === 'offline'
    && !array_key_exists('ip_resolution', $b_post['body']) && !array_key_exists('health_warnings', $b_post['body']),
    json_encode($b_post ? $b_post['body'] : null));

delete_option('siemwp_config');
$GLOBALS['siemwp_test_http_log'] = array();
$b_result = $b_connector->send_heartbeat('online');
iw_check('B2.4 send_heartbeat sin emparejamiento => no envía nada',
    empty($b_result['success']) && iw_heartbeat_posts() === 0);

/* ------------------------------------------------------------------ */
/* M — receive-mitigation push_rules / push_full_config                */
/* ------------------------------------------------------------------ */

$m_core_ref = new ReflectionClass('SIEMWP_Core');
$core = $m_core_ref->newInstanceWithoutConstructor();
$m_mm_ref = new ReflectionClass('SIEMWP_Mitigation_Manager');
$mm = $m_mm_ref->newInstanceWithoutConstructor();
iw_set_private($mm, 'SIEMWP_Mitigation_Manager', 'firewall_manager', $firewall);
iw_set_private($core, 'SIEMWP_Core', 'mitigation_manager', $mm);
iw_set_private($core, 'SIEMWP_Core', 'inventory_sync', new IW_Fake_Inventory());

function iw_push($action, array $extra = array()) {
    global $core;
    $body = array_merge(array(
        'action'           => $action,
        'mitigation_rules' => array('brute_force' => array('enabled' => true, 'threshold' => 5)),
        'whitelist'        => array('192.0.2.10'),
    ), $extra);
    return $core->handle_receive_mitigation(new WP_REST_Request($body));
}

function iw_iso_recent($value) {
    if (!is_string($value) || !preg_match('/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\+00:00$/', $value)) {
        return false;
    }
    $ts = strtotime($value);
    return $ts !== false && abs(time() - $ts) <= 5;
}

$M_BASE_KEYS    = array('success', 'applied', 'block_target_format', 'message');
$M_RECEIPT_KEYS = array_merge($M_BASE_KEYS, array('applied_at', 'ip_trust_format', 'ip_trust_status', 'ip_trust_applied_revision'));
$M_FAILURE      = array('success' => false, 'applied' => false, 'message' => 'Failed to apply configuration');

function iw_base_ok($data) {
    return is_array($data) && $data['success'] === true && $data['applied'] === true
        && $data['block_target_format'] === 'cidr-v1' && $data['message'] === 'Configuration updated';
}

iw_reset();
$m_resp = iw_push('push_rules', array('ip_trust' => iw_trust(7, 'on', array('203.0.113.0/24'))));
iw_check('M1.1 push_rules + ip_trust => 200 con success/applied/block_target_format/message sin cambios',
    $m_resp instanceof WP_REST_Response && $m_resp->status === 200 && iw_base_ok($m_resp->data), json_encode($m_resp->data));
iw_check('M1.2 ... más applied_at y el acuse ip_trust_* (claves exactas, en orden)',
    array_keys($m_resp->data) === $M_RECEIPT_KEYS && iw_iso_recent($m_resp->data['applied_at'])
    && $m_resp->data['ip_trust_format'] === 'v1' && $m_resp->data['ip_trust_status'] === 'applied'
    && $m_resp->data['ip_trust_applied_revision'] === 7,
    json_encode($m_resp->data));
iw_check('M1.3 reglas y ip_trust persistidos; firewall reescrito por las reglas y por el cambio de ip_trust',
    get_option('siemwp_ip_trust', null) === iw_trust(7, 'on', array('203.0.113.0/24'))
    && get_option('siemwp_ip_whitelist', null) === array('192.0.2.10', '127.0.0.1', '::1')
    && $firewall->syncs === 2,
    'syncs=' . $firewall->syncs);

$firewall->syncs = 0;
$m_resp = iw_push('push_rules', array('ip_trust' => iw_trust(7, 'on', array('203.0.113.0/24'))));
iw_check('M2 mismo ip_trust otra vez => unchanged, revisión 7, sin segunda reescritura por ip_trust',
    $m_resp->status === 200 && iw_base_ok($m_resp->data) && array_keys($m_resp->data) === $M_RECEIPT_KEYS
    && $m_resp->data['ip_trust_status'] === 'unchanged' && $m_resp->data['ip_trust_applied_revision'] === 7
    && $firewall->syncs === 1,
    json_encode($m_resp->data) . ' syncs=' . $firewall->syncs);

$m_resp = iw_push('push_rules', array('ip_trust' => iw_trust(6, 'off')));
iw_check('M3 revisión más antigua => stale_revision con la revisión vigente (7); reglas aplicadas igual',
    $m_resp->status === 200 && iw_base_ok($m_resp->data)
    && $m_resp->data['ip_trust_status'] === 'stale_revision' && $m_resp->data['ip_trust_applied_revision'] === 7
    && siemwp_get_ip_trust()['cloudflare'] === 'on',
    json_encode($m_resp->data));

$m_resp = iw_push('push_rules', array('ip_trust' => iw_trust(8, 'sometimes')));
iw_check('M4.1 ip_trust inválido => invalid con la revisión vigente; el push sigue siendo un éxito',
    $m_resp->status === 200 && iw_base_ok($m_resp->data) && array_keys($m_resp->data) === $M_RECEIPT_KEYS
    && $m_resp->data['ip_trust_status'] === 'invalid' && $m_resp->data['ip_trust_applied_revision'] === 7,
    json_encode($m_resp->data));

$m_resp = iw_push('push_rules', array('ip_trust' => iw_trust(9, 'off', array(), IW_OTHER)));
iw_check('M4.2 ip_trust de otra web => site_mismatch; el valor guardado no cambia',
    $m_resp->status === 200 && iw_base_ok($m_resp->data)
    && $m_resp->data['ip_trust_status'] === 'site_mismatch' && $m_resp->data['ip_trust_applied_revision'] === 7
    && siemwp_get_ip_trust()['revision'] === 7,
    json_encode($m_resp->data));

iw_reset();
$m_resp = iw_push('push_rules', array('ip_trust' => 'garbage'));
iw_check('M4.3 ip_trust inválido sin nada guardado => invalid con ip_trust_applied_revision null (clave presente)',
    $m_resp->status === 200 && iw_base_ok($m_resp->data) && array_keys($m_resp->data) === $M_RECEIPT_KEYS
    && $m_resp->data['ip_trust_status'] === 'invalid' && $m_resp->data['ip_trust_applied_revision'] === null
    && iw_raw_trust() === null,
    json_encode($m_resp->data));

iw_reset();
$m_resp = iw_push('push_full_config', array('ip_trust' => iw_trust(12, 'off')));
iw_check('M5 push_full_config + ip_trust => mismo recibo (applied, revisión 12)',
    $m_resp->status === 200 && iw_base_ok($m_resp->data) && array_keys($m_resp->data) === $M_RECEIPT_KEYS
    && $m_resp->data['ip_trust_status'] === 'applied' && $m_resp->data['ip_trust_applied_revision'] === 12
    && iw_iso_recent($m_resp->data['applied_at']),
    json_encode($m_resp->data));

$m_resp = iw_push('push_rules');
iw_check('M6.1 push_rules sin ip_trust (tras uno con ip_trust) => applied_at y NINGUNA clave ip_trust_*',
    $m_resp->status === 200 && iw_base_ok($m_resp->data)
    && array_keys($m_resp->data) === array_merge($M_BASE_KEYS, array('applied_at'))
    && iw_iso_recent($m_resp->data['applied_at']),
    json_encode($m_resp->data));
iw_check('M6.2 ... y el ip_trust guardado no se toca',
    siemwp_get_ip_trust() === iw_trust(12, 'off'));

$m_resp = iw_push('push_full_config', array('ip_trust' => null));
iw_check('M6.3 push_full_config con ip_trust null => como ausente (sin claves ip_trust_*)',
    $m_resp->status === 200 && array_keys($m_resp->data) === array_merge($M_BASE_KEYS, array('applied_at')),
    json_encode($m_resp->data));

iw_reset();
$firewall->ok = false;
$m_resp = iw_push('push_rules', array('ip_trust' => iw_trust(13, 'on')));
iw_check('M7.1 reglas que fallan (firewall) con ip_trust => 500 con la respuesta de fallo de siempre, sin claves nuevas',
    $m_resp->status === 500 && $m_resp->data === $M_FAILURE, json_encode($m_resp->data));
$m_resp = iw_push('push_rules');
iw_check('M7.2 reglas que fallan sin ip_trust => idéntica respuesta de fallo',
    $m_resp->status === 500 && $m_resp->data === $M_FAILURE, json_encode($m_resp->data));
$m_resp = iw_push('push_full_config', array('ip_trust' => iw_trust(14, 'off')));
iw_check('M7.3 push_full_config que falla con ip_trust => idéntica respuesta de fallo',
    $m_resp->status === 500 && $m_resp->data === $M_FAILURE, json_encode($m_resp->data));

iw_reset();
$GLOBALS['siemwp_test_readonly_options'] = array('siemwp_mitigation_rules');
$m_resp = iw_push('push_rules', array('ip_trust' => iw_trust(15, 'on')));
iw_check('M7.4 reglas que no se persisten con ip_trust => idéntica respuesta de fallo',
    $m_resp->status === 500 && $m_resp->data === $M_FAILURE, json_encode($m_resp->data));
$GLOBALS['siemwp_test_readonly_options'] = array();

iw_reset();
$m_resp = iw_push('push_unblock', array('ip' => '', 'ip_trust' => iw_trust(16, 'on')));
iw_check('M8 otras acciones (push_unblock) => ni applied_at ni acuse ni aplican ip_trust',
    $m_resp->status === 500 && $m_resp->data === $M_FAILURE && iw_raw_trust() === null,
    json_encode($m_resp->data));

/* ------------------------------------------------------------------ */
/* D — on-demand-sync                                                  */
/* ------------------------------------------------------------------ */

iw_reset();
iw_seed_trust(iw_trust(21, 'on', array('203.0.113.0/24')));
$d_resp = $core->handle_on_demand_sync(new WP_REST_Request(array()));
$d_report = isset($d_resp->data['data']['ip_resolution']) ? $d_resp->data['data']['ip_resolution'] : null;
iw_check('D1.1 on-demand-sync => 200 con data.ip_resolution (8 claves, en orden)',
    $d_resp instanceof WP_REST_Response && $d_resp->status === 200 && $d_resp->data['success'] === true
    && $d_resp->data['site_id'] === IW_SITE && is_array($d_report) && array_keys($d_report) === $IW_REPORT_KEYS,
    json_encode($d_resp->data));
iw_check('D1.2 ip_resolution refleja el ajuste guardado (on, revisión 21, 1 proxy)',
    is_array($d_report) && $d_report === siemwp_get_ip_resolution_report()
    && $d_report['mode'] === 'on' && $d_report['ip_trust_revision'] === 21 && $d_report['proxies_count'] === 1
    && $d_report['behind_cloudflare'] === true);
iw_check('D1.3 el resto de data no cambia (inventory sin site_id/scan_type, mitigation, hardening)',
    array_keys($d_resp->data['data']) === array('inventory', 'mitigation', 'hardening', 'ip_resolution')
    && !isset($d_resp->data['data']['inventory']['site_id']) && !isset($d_resp->data['data']['inventory']['scan_type'])
    && $d_resp->data['data']['hardening'] === array('fixture' => true));

// S1: install_or_upgrade() (activación y run_upgrade) siembra las dos opciones
// con autoload, para que leerlas en cada petición no cueste una consulta.
$s_ref = new ReflectionMethod('SIEMWP', 'install_or_upgrade');
$s_lines = file($s_ref->getFileName());
$s_src = implode('', array_slice($s_lines, $s_ref->getStartLine() - 1, $s_ref->getEndLine() - $s_ref->getStartLine() + 1));
foreach (array('siemwp_ip_trust', 'siemwp_ip_trust_observed') as $s_opt) {
    iw_check('S1 install_or_upgrade siembra ' . $s_opt . ' con autoload',
        preg_match('/add_option\(\s*\'' . preg_quote($s_opt, '/') . '\'\s*,\s*array\(\)\s*,\s*\'\'\s*,\s*\'yes\'\s*\)/', $s_src) === 1);
}
iw_check('S2 la semilla vacía de la observación es el estado inicial (sin latch, sin DNS)',
    siemwp_normalize_cloudflare_observation(array()) === siemwp_normalize_cloudflare_observation(null)
    && siemwp_normalize_cloudflare_observation(array())['behind_cloudflare'] === false);

/* ================================================================== */
restore_error_handler();
printf("\n%d/%d checks OK\n", $GLOBALS['iw_count'] - $GLOBALS['iw_fail'], $GLOBALS['iw_count']);
if ($GLOBALS['iw_fail'] > 0) {
    echo "SUITE: FAIL\n";
    exit(1);
}
echo "SUITE: OK\n";
exit(0);
