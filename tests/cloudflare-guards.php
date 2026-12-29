<?php
/**
 * Guards de "edge de Cloudflare" con el código REAL (sin stubs de los
 * helpers): includes/ip-utils.php + includes/cloudflare-ranges.php reales y la
 * opción siemwp_ip_trust_observed con el latch puesto o no.
 *
 *   A. Fixture: el latch y los modos de siemwp_ip_trust se leen como espera
 *      el runtime (siemwp_site_behind_cloudflare / siemwp_ip_is_proxy_edge).
 *   B. SIEMWP_Mitigation_Manager::check_auto_block: edge de CF en una web
 *      detrás de CF => ni bloqueo ni aviso a Core; IP real del cliente =>
 *      bloqueada y avisada; sin latch, latch caducado o modo 'off' =>
 *      el edge también se bloquea.
 *   C. SIEMWP_Static_Security::record_failed_login: principal que sigue
 *      siendo un edge (CF-Worker) => ni intento ni lockout; cliente real =>
 *      cuenta y bloquea el login.
 *   D. Cierre de ventanas de brute-force desde el cron (wp_doing_cron() true,
 *      REMOTE_ADDR loopback): edge con latch => alerta sí, bloqueo no; cliente
 *      real => bloqueado y notificado; sin latch => edge bloqueado.
 *   E. SIEMWP_Mitigation_Manager::early_blocking_check real en subproceso.
 *
 * Uso: php tests/cloudflare-guards.php
 */

$cfg_repo = dirname(__DIR__);

/* ------------------------------------------------------------------ */
/* Subproceso: early_blocking_check real                                */
/* ------------------------------------------------------------------ */
if (isset($argv[1]) && $argv[1] === 'mm-child') {
    $GLOBALS['cfg_ctx'] = json_decode((string) getenv('CFG_CTX'), true);
    define('ABSPATH', '/srv/wp/');
    define('WP_USE_THEMES', true);
    foreach (array_keys($_SERVER) as $cfg_key) {
        if ($cfg_key === 'REMOTE_ADDR' || strpos((string) $cfg_key, 'HTTP_') === 0) { unset($_SERVER[$cfg_key]); }
    }
    foreach ($GLOBALS['cfg_ctx']['server'] as $cfg_key => $cfg_value) { $_SERVER[$cfg_key] = $cfg_value; }
    $_SERVER['REQUEST_URI'] = '/';
    $_SERVER['SCRIPT_FILENAME'] = '/srv/wp/index.php';
    $_SERVER['REQUEST_METHOD'] = 'GET';
    $_SERVER['HTTP_USER_AGENT'] = 'Mozilla/5.0';
    function get_option($name, $default = false) {
        return array_key_exists($name, $GLOBALS['cfg_ctx']['options']) ? $GLOBALS['cfg_ctx']['options'][$name] : $default;
    }
    function apply_filters($tag, $value, ...$args) { return $value; }
    function add_action() {}
    function wp_cache_delete() {}
    function wp_unslash($v) { return $v; }
    function is_user_logged_in() { return false; }
    function get_transient($n) { return false; }
    function set_transient($n, $v, $e = 0) { return true; }
    function current_time($type) { return '2026-11-03 10:00:00'; }
    function wp_date($format, $ts) { return gmdate($format, $ts); }
    function plugins_url($path, $file) { return 'https://example.test/wp-content/plugins/siem-wordpress/' . ltrim($path, './'); }
    function esc_html($v) { return htmlspecialchars((string) $v, ENT_QUOTES); }
    function esc_url($v) { return (string) $v; }
    function wp_kses($v, $allowed) { return $v; }
    function siemwp_log($m) { echo 'LOG[' . $m . '];'; }
    function is_admin() { return false; }
    function wp_validate_auth_cookie($cookie = '', $scheme = '') { return false; }
    require $cfg_repo . '/includes/ip-utils.php';
    require $cfg_repo . '/includes/backend-config.php';
    if (!function_exists('siemwp_ip_is_cloudflare') || !function_exists('siemwp_site_behind_cloudflare')) { echo 'FIXTURE_BROKEN'; exit(3); }
    $cfg_src = str_replace("\r\n", "\n", (string) file_get_contents($cfg_repo . '/includes/class-mitigation-manager.php'));
    $cfg_src = str_replace("PHP_SAPI === 'cli'", 'false', $cfg_src, $cfg_sapi);
    $cfg_src = str_replace("require_once __DIR__ . '/", 'require_once ' . var_export($cfg_repo . '/includes/', true) . " . '", $cfg_src, $cfg_req);
    if ($cfg_sapi < 1 || $cfg_req < 1) { echo 'FIXTURE_BROKEN'; exit(3); }
    $cfg_tmp = tempnam(sys_get_temp_dir(), 'cfg');
    file_put_contents($cfg_tmp, $cfg_src);
    require $cfg_tmp;
    unlink($cfg_tmp);
    SIEMWP_Mitigation_Manager::early_blocking_check();
    echo 'PASSED_THROUGH';
    exit(0);
}

$cfg_checks = 0;
$cfg_failures = 0;
function cfg_check($label, $condition, $detail = '') {
    global $cfg_checks, $cfg_failures;
    $cfg_checks++;
    if ($condition) {
        echo "PASS  $label\n";
        return;
    }
    $cfg_failures++;
    echo "FAIL  $label" . ($detail !== '' ? " — $detail" : '') . "\n";
}

/* ------------------------------------------------------------------ */
/* Stubs de WordPress (en memoria)                                      */
/* ------------------------------------------------------------------ */
define('ABSPATH', '/srv/wp/');
define('SIEMWP_BASE_URL', 'http://fixture.invalid');
define('SIEMWP_VERSION', '1.4.7');
define('MINUTE_IN_SECONDS', 60);
define('HOUR_IN_SECONDS', 3600);
date_default_timezone_set('UTC');

$GLOBALS['cfg_base_options'] = array(
    'siemwp_config' => array('site_id' => 'site-a', 'token' => 'synthetic-token'),
    'siemwp_mitigation_rules' => array(
        array('enabled' => true, 'alertType' => 'scanner_detected', 'threshold' => 1, 'duration' => '1h', 'minSeverity' => 'low'),
        array('enabled' => true, 'alertType' => 'brute_force', 'threshold' => 1, 'duration' => '1h', 'minSeverity' => 'low'),
    ),
    'siemwp_hardening_settings' => array('limit_login_attempts' => true, 'login_attempt_limit' => 3, 'login_lockout_minutes' => 5),
);
$GLOBALS['cfg_options'] = $GLOBALS['cfg_base_options'];
$GLOBALS['cfg_transients'] = array();
$GLOBALS['cfg_hooks'] = array();
$GLOBALS['cfg_log'] = array();
$GLOBALS['cfg_http'] = array();
$GLOBALS['cfg_siem'] = array();

// Declaración condicional: sin early binding, no choca con los stubs del subproceso.
if (true) {
    function get_option($name, $default = false) {
        return array_key_exists($name, $GLOBALS['cfg_options']) ? $GLOBALS['cfg_options'][$name] : $default;
    }
    function update_option($name, $value, $autoload = null) { $GLOBALS['cfg_options'][$name] = $value; return true; }
    function delete_option($name) { unset($GLOBALS['cfg_options'][$name]); return true; }
    function get_transient($name) { return array_key_exists($name, $GLOBALS['cfg_transients']) ? $GLOBALS['cfg_transients'][$name] : false; }
    function set_transient($name, $value, $expiration = 0) { $GLOBALS['cfg_transients'][$name] = $value; return true; }
    function delete_transient($name) { unset($GLOBALS['cfg_transients'][$name]); return true; }
    function apply_filters($tag, $value, ...$args) { return $value; }
    function add_action($tag, $callback, $priority = 10, $accepted_args = 1) { $GLOBALS['cfg_hooks'][$tag][] = $callback; return true; }
    function add_filter($tag, $callback, $priority = 10, $accepted_args = 1) { return true; }
    function do_action($tag, ...$args) {
        if (empty($GLOBALS['cfg_hooks'][$tag])) { return; }
        foreach ($GLOBALS['cfg_hooks'][$tag] as $callback) {
            if (is_callable($callback)) { call_user_func_array($callback, $args); }
        }
    }
    function did_action($tag) { return 1; }
    function wp_next_scheduled($hook) { return time() + 60; }
    function wp_schedule_event($ts, $recurrence, $hook, $args = array()) { return true; }
    function wp_schedule_single_event($ts, $hook, $args = array()) { return true; }
    function wp_doing_cron() { return defined('DOING_CRON') && DOING_CRON; }
    function siemwp_log($message, $prefix = '') { $GLOBALS['cfg_log'][] = (string) $message; }
    function wp_cache_delete($key, $group = '') { return true; }
    function wp_json_encode($v) { return json_encode($v); }
    function wp_remote_post($url, $args) { $GLOBALS['cfg_http'][] = array('url' => $url, 'args' => $args); return array('status' => 200, 'body' => '{"success":true}'); }
    function is_wp_error($v) { return $v instanceof WP_Error; }
    function wp_remote_retrieve_response_code($r) { return $r['status']; }
    function wp_remote_retrieve_body($r) { return $r['body']; }
    function current_time($format, $gmt = false) { return gmdate($format === 'mysql' ? 'Y-m-d H:i:s' : $format); }
    function wp_date($format, $ts) { return gmdate($format, $ts); }
    function wp_timezone() { return new DateTimeZone('UTC'); }
    function absint($v) { return abs((int) $v); }
    function sanitize_text_field($v) { return trim(strip_tags((string) $v)); }
    function sanitize_key($v) { return preg_replace('/[^a-z0-9_\-]/', '', strtolower((string) $v)); }
    function wp_parse_args($args, $defaults = array()) { return array_merge($defaults, (array) $args); }
    function wp_strip_all_tags($v) { return trim(strip_tags((string) $v)); }
    function __($text, $domain = 'default') { return $text; }
    function _n($single, $plural, $number, $domain = 'default') { return $number === 1 ? $single : $plural; }
    function wp_generate_password($length = 12, $special = true) { return substr(md5(uniqid('', true)), 0, $length); }
    function get_bloginfo($show = '') { return $show === 'version' ? '6.6' : 'Fixture'; }
    function get_site_url() { return 'https://site.example'; }
    class WP_Error {
        private $code;
        public function __construct($code = '', $message = '') { $this->code = $code; }
        public function get_error_code() { return $this->code; }
    }
    class Cfg_Fake_Firewall {
        public $syncs = 0;
        public function sync_from_options() { $this->syncs++; return true; }
    }
    class SIEMWP_Firewall_Manager {
        private static $fake = null;
        public static function get_instance() {
            if (self::$fake === null) { self::$fake = new Cfg_Fake_Firewall(); }
            return self::$fake;
        }
    }
    // Frontera de entrega de alertas a Core (no es objeto de este harness).
    class SIEMWP_SIEM_Connector {
        public static function get_instance() { return new self(); }
        public function send_alert($alert) { $GLOBALS['cfg_siem'][] = $alert; return array('success' => true, 'data' => array()); }
    }
}

require $cfg_repo . '/includes/ip-utils.php';
require $cfg_repo . '/includes/backend-config.php';
require $cfg_repo . '/includes/class-mitigation-manager.php';
require $cfg_repo . '/includes/alerts/class-alert-base.php';
require $cfg_repo . '/includes/alerts/class-brute-force-alert.php';
require $cfg_repo . '/includes/class-static-security.php';

// Direcciones públicas de bloques de uso especial (AS112/AMT, registro de la
// IANA): son globalmente alcanzables y no pertenecen a ninguna organización. No
// se usa TEST-NET porque algunas versiones de PHP la marcan como reservada.
$EDGE = '172.70.1.1';       // dentro de 172.64.0.0/13
$EDGE6 = '2606:4700::1';
$CLIENT = '192.31.196.10';
$SPOOF = '192.175.48.9';
$PANEL_PROXY = '192.52.193.1';  // dentro de un proxy declarado en el panel (192.52.193.0/24)

$cfg_server_keys = array('REMOTE_ADDR', 'HTTP_X_FORWARDED_FOR', 'HTTP_X_FORWARDED', 'HTTP_X_CLUSTER_CLIENT_IP', 'HTTP_FORWARDED_FOR', 'HTTP_FORWARDED', 'HTTP_CF_CONNECTING_IP', 'HTTP_CF_CONNECTING_IPV6', 'HTTP_CF_WORKER', 'HTTP_X_REAL_IP', 'HTTP_TRUE_CLIENT_IP', 'HTTP_HOST');
function cfg_set_server(array $server) {
    global $cfg_server_keys;
    foreach ($cfg_server_keys as $key) { unset($_SERVER[$key]); }
    foreach ($server as $key => $value) { $_SERVER[$key] = $value; }
}
/** Observación "detrás de Cloudflare": latched | stale (8 días sin CF) | unlatched | none. */
function cfg_observation($state) {
    $now = time();
    $latched = array('version' => 1, 'window_start' => $now - 3600, 'cf' => 50, 'other' => 2, 'last_write' => $now - 120,
        'last_cf_at' => $now - 120, 'behind_cloudflare' => true, 'latched_at' => $now - 3000);
    if ($state === 'latched') { return $latched; }
    if ($state === 'stale') { return array_merge($latched, array('last_cf_at' => $now - 8 * 86400, 'last_write' => $now - 8 * 86400)); }
    if ($state === 'unlatched') { return array_merge($latched, array('cf' => 5, 'other' => 40, 'behind_cloudflare' => false, 'latched_at' => 0)); }
    return null;
}
function cfg_trust($mode, array $proxies = array()) {
    return array('version' => 1, 'site_id' => 'site-a', 'revision' => 7, 'cloudflare' => $mode, 'proxies' => $proxies);
}
/** Estado limpio + latch + modo (null = ajuste ausente => 'auto'). */
function cfg_reset($latch, $mode = null, array $proxies = array()) {
    $GLOBALS['cfg_options'] = $GLOBALS['cfg_base_options'];
    $GLOBALS['cfg_transients'] = array();
    $GLOBALS['cfg_log'] = array();
    $GLOBALS['cfg_http'] = array();
    $GLOBALS['cfg_siem'] = array();
    $observation = cfg_observation($latch);
    if ($observation !== null) { $GLOBALS['cfg_options']['siemwp_ip_trust_observed'] = $observation; }
    if ($mode !== null) { $GLOBALS['cfg_options']['siemwp_ip_trust'] = cfg_trust($mode, $proxies); }
    siemwp_reset_ip_trust_cache();
    SIEMWP_Static_Security::flush_settings_cache();
}
function cfg_log_has($needle) {
    foreach ($GLOBALS['cfg_log'] as $line) { if (strpos($line, $needle) !== false) { return true; } }
    return false;
}
function cfg_block_posts() {
    $out = array();
    foreach ($GLOBALS['cfg_http'] as $request) {
        if (substr($request['url'], -strlen('/mitigation-update')) === '/mitigation-update') {
            $body = json_decode($request['args']['body'], true);
            $out[] = isset($body['ip_address']) ? $body['ip_address'] : '';
        }
    }
    return $out;
}
function cfg_counter_transients() {
    return array_values(array_filter(array_keys($GLOBALS['cfg_transients']), function ($key) {
        return strpos($key, 'siemwp_alert_counter_') === 0;
    }));
}

cfg_check('fixture: cloudflare-ranges.php real cargado por ip-utils', function_exists('siemwp_ip_is_cloudflare') && defined('SIEMWP_CF_RANGES_VERSION'));
cfg_check('fixture: helpers reales de ip-utils presentes', function_exists('siemwp_ip_is_proxy_edge') && function_exists('siemwp_site_behind_cloudflare'));
cfg_check('fixture: 172.70.1.1 es un edge de CF y 192.31.196.10 no', siemwp_ip_is_cloudflare($EDGE) && siemwp_ip_is_cloudflare($EDGE6) && !siemwp_ip_is_cloudflare($CLIENT));

/* ------------------------------------------------------------------ */
/* A. Latch y modos leídos por el runtime                               */
/* ------------------------------------------------------------------ */
echo "\n== A. latch / modo => siemwp_ip_is_proxy_edge ==\n";
foreach (array(
    // [etiqueta, latch, modo, proxies, behind esperado, edge(EDGE) esperado]
    array('latch puesto y reciente', 'latched', null, array(), true, true),
    array('sin observación', 'none', null, array(), false, false),
    array('observación sin latch', 'unlatched', null, array(), false, false),
    array('latch caducado (8 días sin CF)', 'stale', null, array(), false, false),
    array("modo 'off' con latch", 'latched', 'off', array(), false, false),
    array("modo 'on' sin observación", 'none', 'on', array(), true, true),
    array("modo 'auto' explícito con latch", 'latched', 'auto', array(), true, true),
) as $case) {
    list($label, $latch, $mode, $proxies, $behind, $edge) = $case;
    cfg_reset($latch, $mode, $proxies);
    cfg_check("A $label: behind_cloudflare=" . var_export($behind, true), siemwp_site_behind_cloudflare() === $behind);
    cfg_check("A $label: edge 172.70.1.1 es proxy edge=" . var_export($edge, true), siemwp_ip_is_proxy_edge($EDGE) === $edge);
    cfg_check("A $label: el cliente real nunca es proxy edge", siemwp_ip_is_proxy_edge($CLIENT) === false);
}
cfg_reset('latched', 'auto', array('192.52.193.0/24'));
cfg_check('A proxy del panel con latch => proxy edge', siemwp_ip_is_proxy_edge($PANEL_PROXY) === true && siemwp_ip_is_proxy_edge($CLIENT) === false);
cfg_reset('none', 'auto', array('192.52.193.0/24'));
cfg_check('A proxy del panel sin latch => no es proxy edge', siemwp_ip_is_proxy_edge($PANEL_PROXY) === false);

/* ------------------------------------------------------------------ */
/* B. check_auto_block                                                  */
/* ------------------------------------------------------------------ */
echo "\n== B. SIEMWP_Mitigation_Manager::check_auto_block ==\n";
$cfg_manager = SIEMWP_Mitigation_Manager::get_instance();
cfg_check('B get_instance real engancha check_auto_block y handle_alert_sent',
    !empty($GLOBALS['cfg_hooks']['siemwp_alert_created']) && !empty($GLOBALS['cfg_hooks']['siemwp_alert_sent']));
$cfg_alert_seq = 0;
/** Alerta automática (scanner) contra $ip + intento de entrega del aviso de bloqueo. */
function cfg_auto_alert($ip) {
    global $cfg_manager, $cfg_alert_seq;
    $cfg_alert_seq++;
    $id = 'cf-auto-' . $cfg_alert_seq;
    $alert = array('id' => $id, 'type' => 'scanner_detected', 'severity' => 'high', 'title' => 'Scanner', 'message' => 'scan', 'details' => array('ip' => $ip));
    $cfg_manager->check_auto_block($id, $alert);
    $pending_before = get_option('siemwp_pending_block_notices', array());
    $cfg_manager->handle_alert_sent($id, $alert);
    return $pending_before;
}
function cfg_blocked() { $blocked = get_option('siemwp_blocked_ips', array()); return is_array($blocked) ? $blocked : array(); }

foreach (array(
    // [etiqueta, latch, modo, proxies, ip, se bloquea]
    array('latch + edge IPv4', 'latched', null, array(), $EDGE, false),
    array('latch + edge IPv6', 'latched', null, array(), $EDGE6, false),
    array('latch + edge IPv4-mapped', 'latched', null, array(), '::ffff:' . $EDGE, false),
    array('latch + proxy del panel', 'latched', 'auto', array('192.52.193.0/24'), $PANEL_PROXY, false),
    array("modo 'on' sin observación + edge", 'none', 'on', array(), $EDGE, false),
    array('latch + IP real del cliente', 'latched', null, array(), $CLIENT, true),
    array('sin latch + edge (Worker/WARP)', 'none', null, array(), $EDGE, true),
    array('observación sin latch + edge', 'unlatched', null, array(), $EDGE, true),
    array('latch caducado + edge', 'stale', null, array(), $EDGE, true),
    array("modo 'off' + latch + edge", 'latched', 'off', array(), $EDGE, true),
    array("modo 'off' + latch + proxy del panel", 'latched', 'off', array('192.52.193.0/24'), $PANEL_PROXY, true),
) as $case) {
    list($label, $latch, $mode, $proxies, $ip, $should_block) = $case;
    cfg_reset($latch, $mode, $proxies);
    $key = siemwp_normalize_ip_value($ip);
    $pending = cfg_auto_alert($ip);
    $blocked = cfg_blocked();
    if ($should_block) {
        cfg_check("B $label => bloqueada", isset($blocked[$key]) && $blocked[$key]['source'] === 'auto_block', json_encode(array_keys($blocked)));
        cfg_check("B $label => aviso encolado para Core", count($pending) === 1);
        cfg_check("B $label => aviso entregado a /mitigation-update", cfg_block_posts() === array($key), json_encode(cfg_block_posts()));
        cfg_check("B $label => cola de avisos vacía tras el ACK", get_option('siemwp_pending_block_notices', array()) === array());
    } else {
        cfg_check("B $label => sin bloqueo", $blocked === array(), json_encode(array_keys($blocked)));
        cfg_check("B $label => sin aviso encolado", $pending === array());
        cfg_check("B $label => sin POST a /mitigation-update", cfg_block_posts() === array());
        cfg_check("B $label => cortado en check_auto_block (sin contador ni transient)", cfg_counter_transients() === array() && empty($GLOBALS['cfg_transients']));
        cfg_check("B $label => queda registrado en el log", cfg_log_has('Auto-block skipped for proxy edge IP ' . $key));
    }
}

/* ------------------------------------------------------------------ */
/* C. record_failed_login                                               */
/* ------------------------------------------------------------------ */
echo "\n== C. SIEMWP_Static_Security::record_failed_login ==\n";
$cfg_security = (new ReflectionClass('SIEMWP_Static_Security'))->newInstanceWithoutConstructor();
function cfg_attempts_for($ip) { $v = get_transient('siemwp_login_attempts_' . md5($ip)); return $v === false ? 0 : (int) $v; }
function cfg_locked($ip) { $v = get_transient('siemwp_login_lockout_' . md5($ip)); return $v !== false && $v > time(); }

$s_worker = array('REMOTE_ADDR' => $EDGE, 'HTTP_CF_WORKER' => 'worker.example', 'HTTP_CF_CONNECTING_IP' => $CLIENT, 'HTTP_X_FORWARDED_FOR' => $SPOOF);
$s_cf = array('REMOTE_ADDR' => $EDGE, 'HTTP_CF_CONNECTING_IP' => $CLIENT, 'HTTP_X_FORWARDED_FOR' => $SPOOF . ', ' . $CLIENT);
$s_direct = array('REMOTE_ADDR' => $CLIENT);
foreach (array(
    // [etiqueta, latch, modo, $_SERVER, principal esperada, cuenta]
    array('latch + CF-Worker (principal = edge)', 'latched', null, $s_worker, $EDGE, false),
    array("modo 'on' + CF-Worker (principal = edge)", 'none', 'on', $s_worker, $EDGE, false),
    array('latch + CF-Connecting-IP (principal = cliente)', 'latched', null, $s_cf, $CLIENT, true),
    array('latch + cliente directo', 'latched', null, $s_direct, $CLIENT, true),
    array('sin latch + CF-Worker (cuenta el edge)', 'none', null, $s_worker, $EDGE, true),
    array('latch caducado + CF-Worker', 'stale', null, $s_worker, $EDGE, true),
    array("modo 'off' + latch + CF (principal = edge)", 'latched', 'off', $s_cf, $EDGE, true),
) as $case) {
    list($label, $latch, $mode, $server, $principal, $counts) = $case;
    cfg_reset($latch, $mode);
    cfg_set_server($server);
    cfg_check("C $label: principal resuelta = $principal", siemwp_resolve_client_ip() === $principal, siemwp_resolve_client_ip());
    $cfg_security->record_failed_login('admin');
    if ($counts) {
        cfg_check("C $label: el intento cuenta contra $principal", cfg_attempts_for($principal) === 1);
        $cfg_security->record_failed_login('admin');
        $cfg_security->record_failed_login('admin');
        cfg_check("C $label: lockout de $principal al llegar al límite", cfg_locked($principal));
        cfg_check("C $label: el login queda bloqueado", is_wp_error($cfg_security->enforce_login_attempt_limit('user', 'admin', 'pw')));
        if ($principal !== $EDGE) {
            cfg_check("C $label: el edge nunca acumula intentos", cfg_attempts_for($EDGE) === 0 && !cfg_locked($EDGE));
        }
    } else {
        for ($i = 0; $i < 5; $i++) { $cfg_security->record_failed_login('admin'); }
        cfg_check("C $label: ningún intento registrado", cfg_attempts_for($principal) === 0 && cfg_attempts_for($CLIENT) === 0);
        cfg_check("C $label: sin lockout", !cfg_locked($principal) && !cfg_locked($CLIENT));
        cfg_check("C $label: sin aviso de login guardado", get_transient('siemwp_login_notice_' . md5($principal)) === false);
        cfg_check("C $label: el login no se bloquea", $cfg_security->enforce_login_attempt_limit('user', 'admin', 'pw') === 'user');
        cfg_check("C $label: queda registrado en el log", cfg_log_has('Login attempt not recorded for proxy edge IP ' . $principal));
    }
}

/* ------------------------------------------------------------------ */
/* D. Brute-force cerrado desde el cron                                 */
/* ------------------------------------------------------------------ */
echo "\n== D. ventanas de brute-force cerradas desde el cron ==\n";
define('DOING_CRON', true);
cfg_check('D contexto cron: wp_doing_cron() === true', wp_doing_cron() === true);

// El muestreo de la observación no corre en cron aunque la petición sea CF.
cfg_reset('none');
$cfg_obs_before = array_merge(cfg_observation('latched'), array('last_write' => time() - 3600));
$GLOBALS['cfg_options']['siemwp_ip_trust_observed'] = $cfg_obs_before;
cfg_set_server(array('REMOTE_ADDR' => $EDGE, 'HTTP_CF_CONNECTING_IP' => $CLIENT, 'HTTP_HOST' => 'site.example'));
cfg_check('D la petición se clasificaría como CF', siemwp_classify_cloudflare_observation() === 'cf');
siemwp_record_cloudflare_observation();
cfg_check('D en cron no se escribe siemwp_ip_trust_observed', get_option('siemwp_ip_trust_observed') === $cfg_obs_before);

$cfg_bf = new SIEMWP_Brute_Force_Alert();
/** Fallos de login en una petición normal, luego cierre de la ventana desde el cron. */
function cfg_bruteforce_cycle(array $request_server, $attempts = 4) {
    global $cfg_bf;
    cfg_set_server($request_server);
    for ($i = 0; $i < $attempts; $i++) { $cfg_bf->handle_login_failed('admin' . $i); }
    $ip = siemwp_resolve_client_ip();
    $key = 'siemwp_bf_window_' . md5($ip);
    $window = get_transient($key);
    if (!is_array($window)) { return array($ip, false); }
    $window['started_at'] = time() - 61;
    $window['expires_at'] = time() - 1;
    set_transient($key, $window, 70);
    // El cron no trae la IP del atacante: WP-Cron llama por loopback.
    cfg_set_server(array('REMOTE_ADDR' => '127.0.0.1'));
    $cfg_bf->process_aggregation_windows();
    return array($ip, true);
}
function cfg_bf_alerts($ip) {
    return array_values(array_filter((array) get_option('siemwp_alerts', array()), function ($a) use ($ip) {
        return isset($a['type'], $a['details']['ip']) && $a['type'] === 'brute_force' && $a['details']['ip'] === $ip;
    }));
}

foreach (array(
    // [etiqueta, latch, modo, $_SERVER de la petición, IP esperada, se bloquea]
    array('latch + edge (CF-Worker)', 'latched', null, $s_worker, $EDGE, false),
    array('latch + cliente real tras CF', 'latched', null, $s_cf, $CLIENT, true),
    array('sin latch + edge', 'none', null, $s_worker, $EDGE, true),
    array("modo 'off' + latch + edge", 'latched', 'off', $s_cf, $EDGE, true),
) as $case) {
    list($label, $latch, $mode, $server, $expected_ip, $should_block) = $case;
    cfg_reset($latch, $mode);
    list($ip, $window_ok) = cfg_bruteforce_cycle($server);
    cfg_check("D $label: ventana abierta para $expected_ip", $window_ok && $ip === $expected_ip, $ip);
    cfg_check("D $label: el cron cierra la ventana", get_option(SIEMWP_Brute_Force_Alert::WINDOW_INDEX_OPTION, array()) === array());
    cfg_check("D $label: la alerta de brute-force se crea igual", count(cfg_bf_alerts($expected_ip)) === 1);
    cfg_check("D $label: la alerta se envía a Core", count(array_filter($GLOBALS['cfg_siem'], function ($a) { return $a['type'] === 'brute_force'; })) === 1);
    $blocked = cfg_blocked();
    if ($should_block) {
        cfg_check("D $label: $expected_ip bloqueada", isset($blocked[$expected_ip]) && $blocked[$expected_ip]['reason'] === 'brute_force', json_encode(array_keys($blocked)));
        cfg_check("D $label: bloqueo notificado a /mitigation-update", cfg_block_posts() === array($expected_ip), json_encode(cfg_block_posts()));
    } else {
        cfg_check("D $label: sin bloqueo", $blocked === array(), json_encode(array_keys($blocked)));
        cfg_check("D $label: sin aviso de bloqueo a Core", cfg_block_posts() === array() && get_option('siemwp_pending_block_notices', array()) === array());
        cfg_check("D $label: el loopback del cron tampoco se bloquea", !isset($blocked['127.0.0.1']));
        cfg_check("D $label: queda registrado en el log", cfg_log_has('Auto-block skipped for proxy edge IP ' . $expected_ip));
    }
}

/* ------------------------------------------------------------------ */
/* E. early_blocking_check real (subproceso)                            */
/* ------------------------------------------------------------------ */
echo "\n== E. SIEMWP_Mitigation_Manager::early_blocking_check ==\n";
function cfg_child(array $ctx) {
    $env = array('CFG_CTX' => json_encode($ctx), 'PATH' => (string) getenv('PATH'));
    $pipes = array();
    $process = proc_open(escapeshellarg(PHP_BINARY) . ' ' . escapeshellarg(__FILE__) . ' mm-child', array(0 => array('pipe', 'r'), 1 => array('pipe', 'w'), 2 => array('pipe', 'w')), $pipes, null, $env);
    fclose($pipes[0]);
    $out = stream_get_contents($pipes[1]);
    $err = stream_get_contents($pipes[2]);
    fclose($pipes[1]);
    fclose($pipes[2]);
    $code = proc_close($process);
    return array($code, $out, $err);
}
function cfg_mm($label, array $server, array $blocked, $latch, $mode, $expect, $shown_ip = null) {
    $options = array(
        'siemwp_config' => array('site_id' => 'site-a', 'status' => 'active'),
        'siemwp_blocked_ips' => array(),
        'siemwp_ip_whitelist' => array(),
    );
    foreach ($blocked as $target) {
        $options['siemwp_blocked_ips'][$target] = array('permanent' => true, 'reason' => 'test', 'blocked_at' => '2026-11-03 10:00:00');
    }
    $observation = cfg_observation($latch);
    if ($observation !== null) { $options['siemwp_ip_trust_observed'] = $observation; }
    if ($mode !== null) { $options['siemwp_ip_trust'] = cfg_trust($mode); }
    list($code, $out, $err) = cfg_child(array('server' => $server, 'options' => $options));
    $blocked_page = strpos($out, 'Access Denied') !== false && strpos($out, 'PASSED_THROUGH') === false;
    $passed = strpos($out, 'PASSED_THROUGH') !== false && strpos($out, 'Access Denied') === false;
    $ok = $code === 0 && ($expect === 'block' ? $blocked_page : $passed);
    if ($ok && $shown_ip !== null) {
        $ok = strpos($out, '<div class="v">' . $shown_ip . '</div>') !== false;
    }
    cfg_check("E $label => $expect" . ($shown_ip !== null ? " ($shown_ip)" : ''), $ok, 'rc=' . $code . ' out=' . substr(strip_tags($out), 0, 200) . ' err=' . substr($err, 0, 200));
    return $out;
}

$e_worker = array('REMOTE_ADDR' => $EDGE, 'HTTP_CF_WORKER' => 'worker.example', 'HTTP_CF_CONNECTING_IP' => $CLIENT);
$cfg_out = cfg_mm('latch + REMOTE_ADDR en CF + CF-Worker + edge bloqueado', $e_worker, array($EDGE), 'latched', null, 'pass');
cfg_check('E el target de CF ignorado queda en el log', strpos($cfg_out, 'Cloudflare edge block target ignored on a site behind Cloudflare: ' . $EDGE) !== false);
cfg_mm('latch + CF-Worker + bloqueo CIDR dentro de CF (172.64.0.0/13)', $e_worker, array('172.64.0.0/13'), 'latched', null, 'pass');
cfg_mm('latch + CF-Worker + target más ancho fuera de CF (172.0.0.0/8)', $e_worker, array('172.0.0.0/8'), 'latched', null, 'block', $EDGE);
cfg_mm('latch + CF-Worker + edge y 172.0.0.0/8 bloqueados', $e_worker, array($EDGE, '172.0.0.0/8'), 'latched', null, 'block', $EDGE);
cfg_mm('latch + CF-Worker + 172.64.0.0/12 (más ancho que el rango CF)', $e_worker, array('172.64.0.0/12'), 'latched', null, 'block', $EDGE);
cfg_mm('sin latch + CF-Worker + edge bloqueado', $e_worker, array($EDGE), 'none', null, 'block', $EDGE);
cfg_mm('observación sin latch + edge bloqueado', $e_worker, array($EDGE), 'unlatched', null, 'block', $EDGE);
cfg_mm('latch caducado + edge bloqueado', $e_worker, array($EDGE), 'stale', null, 'block', $EDGE);
cfg_mm("modo 'off' + latch + edge bloqueado", $e_worker, array($EDGE), 'latched', 'off', 'block', $EDGE);
cfg_mm("modo 'off' + latch + CF-Connecting-IP + edge bloqueado", array('REMOTE_ADDR' => $EDGE, 'HTTP_CF_CONNECTING_IP' => $CLIENT), array($EDGE), 'latched', 'off', 'block', $EDGE);
cfg_mm("modo 'on' sin observación + CF-Worker + edge bloqueado", $e_worker, array($EDGE), 'none', 'on', 'pass');
cfg_mm('latch + CF-Connecting-IP: cliente real bloqueado', array('REMOTE_ADDR' => $EDGE, 'HTTP_CF_CONNECTING_IP' => $CLIENT), array($CLIENT), 'latched', null, 'block', $CLIENT);
cfg_mm('latch + CF-Connecting-IP: solo el edge bloqueado => pasa', array('REMOTE_ADDR' => $EDGE, 'HTTP_CF_CONNECTING_IP' => $CLIENT), array($EDGE), 'latched', null, 'pass');
cfg_mm('latch + XFF falsificada bloqueada tras CF no cuenta', array('REMOTE_ADDR' => $EDGE, 'HTTP_CF_CONNECTING_IP' => $CLIENT, 'HTTP_X_FORWARDED_FOR' => $SPOOF), array($SPOOF), 'latched', null, 'pass');
cfg_mm('latch + REMOTE_ADDR fuera de CF con CF-Connecting-IP falsificado', array('REMOTE_ADDR' => $SPOOF, 'HTTP_CF_CONNECTING_IP' => $EDGE), array($SPOOF), 'latched', null, 'block', $SPOOF);
// La exención exige REMOTE_ADDR en CF: un X-Real-IP (tras un LB privado) que
// nombra un edge de CF no la consigue.
cfg_mm('latch + LB privado + X-Real-IP = edge bloqueado (REMOTE_ADDR no es CF)', array('REMOTE_ADDR' => '10.0.0.5', 'HTTP_X_REAL_IP' => $EDGE), array($EDGE), 'latched', null, 'block', $EDGE);

echo "\n$cfg_checks checks, $cfg_failures failures\n";
exit($cfg_failures === 0 ? 0 : 1);
