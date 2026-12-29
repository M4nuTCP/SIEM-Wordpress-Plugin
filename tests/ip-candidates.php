<?php
/**
 * Candidatas de IP de cliente y decisiones fail-closed.
 *
 * Tras un proxy confiable solo UNA cabecera forwarded la fija el proxy; el resto
 * las manda el cliente. siemwp_resolve_client_ip_candidates() (ip-utils) y su
 * gemela pre-WordPress siemwp_firewall_resolve_client_ip_candidates()
 * (firewall/bootstrap.php) devuelven todas las identidades plausibles, y las
 * decisiones bloquean si CUALQUIER candidata está bloqueada y eximen (whitelist,
 * localhost) solo si TODAS lo están.
 *
 *   A. Candidatas de ip-utils (en proceso) + la principal esperada.
 *   B. Gemela del bootstrap con los mismos escenarios (mismo resultado).
 *   C. Registro de discrepancias sin spam.
 *   D. SIEMWP_Mitigation_Manager::early_blocking_check real (subproceso).
 *   E. SIEMWP_Request_Rules::enforce real: whitelist (subproceso).
 *   F. firewall/bootstrap.php real como auto_prepend_file.
 *
 * Uso: php tests/ip-candidates.php
 */

$ipc_repo = dirname(__DIR__);

/* ------------------------------------------------------------------ */
/* Subprocesos                                                          */
/* ------------------------------------------------------------------ */
if (isset($argv[1]) && ($argv[1] === 'mm-child' || $argv[1] === 'rr-child')) {
    $GLOBALS['ipc_ctx'] = json_decode((string) getenv('IPC_CTX'), true);
    define('ABSPATH', '/srv/wp/');
    define('WP_USE_THEMES', true);
    foreach (array_keys($_SERVER) as $ipc_key) {
        if ($ipc_key === 'REMOTE_ADDR' || strpos((string) $ipc_key, 'HTTP_') === 0) { unset($_SERVER[$ipc_key]); }
    }
    foreach ($GLOBALS['ipc_ctx']['server'] as $ipc_key => $ipc_value) { $_SERVER[$ipc_key] = $ipc_value; }
    $_SERVER['REQUEST_URI'] = $GLOBALS['ipc_ctx']['uri'];
    $_SERVER['SCRIPT_FILENAME'] = '/srv/wp/index.php';
    $_SERVER['REQUEST_METHOD'] = 'GET';
    $_SERVER['HTTP_USER_AGENT'] = 'Scanner/1.0';
    function get_option($name, $default = false) {
        return array_key_exists($name, $GLOBALS['ipc_ctx']['options']) ? $GLOBALS['ipc_ctx']['options'][$name] : $default;
    }
    function apply_filters($tag, $value, ...$args) {
        if ($tag === 'siemwp_should_block_ip' && isset($GLOBALS['ipc_ctx']['exempt']) && $args[0] === $GLOBALS['ipc_ctx']['exempt']) {
            echo 'FILTER_EXEMPT;';
            return false;
        }
        return $value;
    }
    function add_action() {}
    function wp_cache_delete() {}
    function wp_unslash($v) { return $v; }
    function is_user_logged_in() { return false; }
    function get_transient($n) { return false; }
    function set_transient($n, $v, $e = 0) { return true; }
    function current_time($type) { return '2026-10-15 10:00:00'; }
    function wp_date($format, $ts) { return gmdate($format, $ts); }
    function plugins_url($path, $file) { return 'https://example.test/wp-content/plugins/siem-wordpress/' . ltrim($path, './'); }
    function esc_html($v) { return htmlspecialchars((string) $v, ENT_QUOTES); }
    function esc_url($v) { return (string) $v; }
    function wp_kses($v, $allowed) { return $v; }
    function siemwp_log($m) { echo 'LOG[' . $m . '];'; }
    function is_admin() { return false; }
    function home_url($path = '') { return 'https://example.test/' . ltrim($path, '/'); }
    function wp_validate_auth_cookie($cookie = '', $scheme = '') { return false; }
    require $ipc_repo . '/includes/ip-utils.php';
    if ($argv[1] === 'mm-child') {
        $ipc_src = str_replace("\r\n", "\n", (string) file_get_contents($ipc_repo . '/includes/class-mitigation-manager.php'));
        $ipc_src = str_replace("PHP_SAPI === 'cli'", 'false', $ipc_src, $ipc_sapi);
        $ipc_src = str_replace("require_once __DIR__ . '/", 'require_once ' . var_export($ipc_repo . '/includes/', true) . " . '", $ipc_src, $ipc_req);
        if ($ipc_sapi < 1 || $ipc_req < 1) { echo 'FIXTURE_BROKEN'; exit(3); }
        $ipc_tmp = tempnam(sys_get_temp_dir(), 'ipc');
        file_put_contents($ipc_tmp, $ipc_src);
        require $ipc_tmp;
        unlink($ipc_tmp);
        SIEMWP_Mitigation_Manager::early_blocking_check();
    } else {
        require $ipc_repo . '/includes/class-request-rules.php';
        $ipc_rules = new SIEMWP_Request_Rules();
        $ipc_rules->enforce();
    }
    echo 'PASSED_THROUGH';
    exit(0);
}

$ipc_checks = 0;
$ipc_failures = 0;
function ipc_check($label, $condition, $detail = '') {
    global $ipc_checks, $ipc_failures;
    $ipc_checks++;
    if ($condition) {
        echo "PASS  $label\n";
        return;
    }
    $ipc_failures++;
    echo "FAIL  $label" . ($detail !== '' ? " — $detail" : '') . "\n";
}

/* ------------------------------------------------------------------ */
/* Stubs mínimos (en proceso)                                           */
/* ------------------------------------------------------------------ */
define('ABSPATH', '/srv/wp/');
define('SIEMWP_FIREWALL_BYPASS', true);
$GLOBALS['ipc_options'] = array(
    // Lista fija: siemwp_get_trusted_proxy_entries() la cachea en un static.
    'siemwp_trusted_proxies' => array('203.0.113.250'),
);
$GLOBALS['ipc_trust_private'] = true;
$GLOBALS['ipc_log'] = array();
$GLOBALS['ipc_transients'] = array();
// Declaración condicional: sin hoisting, no choca con los stubs de los subprocesos.
if (true) {
    function get_option($name, $default = false) {
        return array_key_exists($name, $GLOBALS['ipc_options']) ? $GLOBALS['ipc_options'][$name] : $default;
    }
    function apply_filters($tag, $value) {
        if ($tag === 'siemwp_trust_private_proxies') { return $GLOBALS['ipc_trust_private']; }
        return $value;
    }
    function siemwp_log($message, $prefix = '') { $GLOBALS['ipc_log'][] = (string) $message; }
    function get_transient($name) { return isset($GLOBALS['ipc_transients'][$name]) ? $GLOBALS['ipc_transients'][$name] : false; }
    function set_transient($name, $value, $expiration = 0) { $GLOBALS['ipc_transients'][$name] = $value; return true; }
}

require $ipc_repo . '/includes/ip-utils.php';
require $ipc_repo . '/firewall/bootstrap.php';

$ipc_header_keys = array('REMOTE_ADDR', 'HTTP_X_FORWARDED_FOR', 'HTTP_X_FORWARDED', 'HTTP_X_CLUSTER_CLIENT_IP', 'HTTP_FORWARDED_FOR', 'HTTP_FORWARDED', 'HTTP_CF_CONNECTING_IP', 'HTTP_X_REAL_IP', 'HTTP_TRUE_CLIENT_IP');
function ipc_set_server(array $server) {
    global $ipc_header_keys;
    foreach ($ipc_header_keys as $key) { unset($_SERVER[$key]); }
    foreach ($server as $key => $value) { $_SERVER[$key] = $value; }
}
function ipc_sorted($list) { $list = array_values($list); sort($list, SORT_STRING); return $list; }

/*
 * Escenarios: [etiqueta, $_SERVER, confiar privados, candidatas esperadas,
 * principal esperada de siemwp_resolve_client_ip()].
 * REMOTE_ADDR 203.0.113.250 = proxy declarado (Cloudflare declarado, etc.).
 */
$ipc_scenarios = array(
    array('nginx privado solo X-Real-IP real + XFF falsificada',
        array('REMOTE_ADDR' => '10.0.0.5', 'HTTP_X_REAL_IP' => '203.0.113.9', 'HTTP_X_FORWARDED_FOR' => '198.51.100.77'),
        true, array('198.51.100.77', '203.0.113.9'), '198.51.100.77'),
    array('proxy que solo fija XFF + X-Real-IP falsificado',
        array('REMOTE_ADDR' => '10.0.0.5', 'HTTP_X_FORWARDED_FOR' => '198.51.100.77, 203.0.113.9', 'HTTP_X_REAL_IP' => '198.51.100.88'),
        true, array('198.51.100.88', '203.0.113.9'), '203.0.113.9'),
    array('Cloudflare declarado coherente (XFF = CF-Connecting-IP)',
        array('REMOTE_ADDR' => '203.0.113.250', 'HTTP_X_FORWARDED_FOR' => '198.51.100.20', 'HTTP_CF_CONNECTING_IP' => '198.51.100.20'),
        true, array('198.51.100.20'), '198.51.100.20'),
    array('Cloudflare -> nginx local coherente (XFF, CF y X-Real-IP)',
        array('REMOTE_ADDR' => '127.0.0.1', 'HTTP_X_FORWARDED_FOR' => '198.51.100.20', 'HTTP_CF_CONNECTING_IP' => '198.51.100.20', 'HTTP_X_REAL_IP' => '198.51.100.20'),
        true, array('198.51.100.20'), '198.51.100.20'),
    array('Plesk/cPanel nginx->apache, cliente añade XFF propia',
        array('REMOTE_ADDR' => '127.0.0.1', 'HTTP_X_FORWARDED_FOR' => '192.0.2.4, 198.51.100.21', 'HTTP_X_REAL_IP' => '198.51.100.21'),
        true, array('198.51.100.21'), '198.51.100.21'),
    array('salto inmediato NO confiable con cabeceras => solo REMOTE_ADDR',
        array('REMOTE_ADDR' => '198.51.100.99', 'HTTP_X_FORWARDED_FOR' => '192.0.2.4', 'HTTP_X_REAL_IP' => '192.0.2.8', 'HTTP_CF_CONNECTING_IP' => '192.0.2.9'),
        true, array('198.51.100.99'), '198.51.100.99'),
    array('cadena XFF con saltos privados',
        array('REMOTE_ADDR' => '10.0.0.5', 'HTTP_X_FORWARDED_FOR' => '192.0.2.4, 198.51.100.30, 10.0.0.7, 172.16.0.3'),
        true, array('198.51.100.30'), '198.51.100.30'),
    array('X-Real-IP apunta al balanceador privado + XFF pública',
        array('REMOTE_ADDR' => '10.0.0.5', 'HTTP_X_FORWARDED_FOR' => '198.51.100.40', 'HTTP_X_REAL_IP' => '10.0.0.6'),
        true, array('198.51.100.40'), '198.51.100.40'),
    array('proxy privado sin cabeceras => REMOTE_ADDR',
        array('REMOTE_ADDR' => '10.0.0.5'),
        true, array('10.0.0.5'), '10.0.0.5'),
    array('proxy privado solo X-Real-IP (la principal sigue siendo REMOTE_ADDR)',
        array('REMOTE_ADDR' => '10.0.0.5', 'HTTP_X_REAL_IP' => '203.0.113.9'),
        true, array('203.0.113.9'), '10.0.0.5'),
    array('red interna: todo privado se conserva',
        array('REMOTE_ADDR' => '10.0.0.5', 'HTTP_X_FORWARDED_FOR' => '10.0.0.9', 'HTTP_X_REAL_IP' => '10.0.0.8'),
        true, array('10.0.0.8', '10.0.0.9'), '10.0.0.9'),
    array('trust_private_proxies=false: privado no declarado => solo REMOTE_ADDR',
        array('REMOTE_ADDR' => '10.0.0.5', 'HTTP_X_FORWARDED_FOR' => '198.51.100.77', 'HTTP_X_REAL_IP' => '203.0.113.9'),
        false, array('10.0.0.5'), '10.0.0.5'),
    array('Forwarded (RFC 7239) y XFF discrepan',
        array('REMOTE_ADDR' => '10.0.0.5', 'HTTP_FORWARDED' => 'for=198.51.100.70;proto=https', 'HTTP_X_FORWARDED_FOR' => '198.51.100.71'),
        true, array('198.51.100.70', '198.51.100.71'), '198.51.100.71'),
    array('proxy declarado: True-Client-IP falsificado frente a CF-Connecting-IP',
        array('REMOTE_ADDR' => '203.0.113.250', 'HTTP_CF_CONNECTING_IP' => '198.51.100.20', 'HTTP_TRUE_CLIENT_IP' => '198.51.100.21'),
        true, array('198.51.100.20', '198.51.100.21'), '198.51.100.20'),
    array('IPv6 coherente con notación distinta',
        array('REMOTE_ADDR' => 'fd00::5', 'HTTP_X_FORWARDED_FOR' => '2620:4f:8000::1111', 'HTTP_X_REAL_IP' => '2620:4f:8000:0:0:0:0:1111'),
        true, array('2620:4f:8000::1111'), '2620:4f:8000::1111'),
    array('IPv6 discrepante',
        array('REMOTE_ADDR' => 'fd00::5', 'HTTP_X_FORWARDED_FOR' => '2620:4f:8000::1', 'HTTP_X_REAL_IP' => '2620:4f:8000:1::1'),
        true, array('2620:4f:8000::1', '2620:4f:8000:1::1'), '2620:4f:8000::1'),
    array('IPv4-mapped en X-Real-IP = misma IPv4 que XFF',
        array('REMOTE_ADDR' => '::ffff:10.0.0.5', 'HTTP_X_FORWARDED_FOR' => '198.51.100.50', 'HTTP_X_REAL_IP' => '::ffff:198.51.100.50'),
        true, array('198.51.100.50'), '198.51.100.50'),
    array('localhost directo',
        array('REMOTE_ADDR' => '127.0.0.1'),
        true, array('127.0.0.1'), '127.0.0.1'),
    array('localhost IPv6 directo',
        array('REMOTE_ADDR' => '::1'),
        true, array('::1'), '::1'),
    array('XFF falsificada "127.0.0.1" tras nginx local que fija X-Real-IP',
        array('REMOTE_ADDR' => '127.0.0.1', 'HTTP_X_FORWARDED_FOR' => '127.0.0.1', 'HTTP_X_REAL_IP' => '198.51.100.60'),
        true, array('198.51.100.60'), '127.0.0.1'),
    array('sin REMOTE_ADDR => sin candidatas',
        array(),
        true, array(), 'unknown'),
);

/* ------------------------------------------------------------------ */
/* A. ip-utils                                                          */
/* ------------------------------------------------------------------ */
echo "== A. siemwp_resolve_client_ip_candidates (ip-utils) ==\n";
foreach ($ipc_scenarios as $s) {
    ipc_set_server($s[1]);
    $GLOBALS['ipc_trust_private'] = $s[2];
    $got = siemwp_resolve_client_ip_candidates();
    ipc_check('A ' . $s[0], ipc_sorted($got) === ipc_sorted($s[3]), json_encode($got));
    $principal = siemwp_resolve_client_ip();
    ipc_check('A principal: ' . $s[0], $principal === $s[4], $principal);
    ipc_check('A sin duplicados: ' . $s[0], count($got) === count(array_unique($got)));
}
$GLOBALS['ipc_trust_private'] = true;

/* ------------------------------------------------------------------ */
/* B. Gemela del bootstrap                                              */
/* ------------------------------------------------------------------ */
echo "\n== B. siemwp_firewall_resolve_client_ip_candidates (bootstrap) ==\n";
foreach ($ipc_scenarios as $s) {
    ipc_set_server($s[1]);
    $data = array('trusted_proxies' => array('203.0.113.250'), 'trust_private_proxies' => $s[2]);
    $got = siemwp_firewall_resolve_client_ip_candidates($data);
    ipc_check('B ' . $s[0], ipc_sorted($got) === ipc_sorted($s[3]), json_encode($got));
}
// Ficheros de estado antiguos sin la clave trust_private_proxies: default histórico true.
ipc_set_server(array('REMOTE_ADDR' => '10.0.0.5', 'HTTP_X_REAL_IP' => '203.0.113.9', 'HTTP_X_FORWARDED_FOR' => '198.51.100.77'));
ipc_check('B estado sin trust_private_proxies => confía privados (default histórico)',
    ipc_sorted(siemwp_firewall_resolve_client_ip_candidates(array('trusted_proxies' => array()))) === array('198.51.100.77', '203.0.113.9'));
// La principal del bootstrap conserva su orden histórico.
ipc_set_server(array('REMOTE_ADDR' => '10.0.0.5', 'HTTP_X_REAL_IP' => '203.0.113.9'));
ipc_check('B principal del bootstrap (X-Real-IP tras privado)', siemwp_firewall_resolve_client_ip(array()) === '203.0.113.9');
ipc_set_server(array('REMOTE_ADDR' => '10.0.0.5', 'HTTP_FORWARDED' => 'for=198.51.100.70', 'HTTP_X_FORWARDED_FOR' => '198.51.100.71'));
ipc_check('B principal del bootstrap (Forwarded prevalece)', siemwp_firewall_resolve_client_ip(array()) === '198.51.100.70');
ipc_set_server(array());
ipc_check('B principal del bootstrap sin REMOTE_ADDR => unknown', siemwp_firewall_resolve_client_ip(array()) === 'unknown');

/* ------------------------------------------------------------------ */
/* C. Registro sin spam                                                 */
/* ------------------------------------------------------------------ */
echo "\n== C. registro de discrepancias ==\n";
$GLOBALS['ipc_log'] = array();
$GLOBALS['ipc_transients'] = array();
ipc_set_server(array('REMOTE_ADDR' => '10.0.0.5', 'HTTP_X_FORWARDED_FOR' => '198.51.100.20', 'HTTP_X_REAL_IP' => '198.51.100.20'));
siemwp_resolve_client_ip_candidates();
ipc_check('C cabeceras coherentes => sin log', count($GLOBALS['ipc_log']) === 0);
ipc_set_server(array('REMOTE_ADDR' => '10.0.0.5', 'HTTP_X_FORWARDED_FOR' => '10.0.0.9', 'HTTP_X_REAL_IP' => '10.0.0.8'));
siemwp_resolve_client_ip_candidates();
ipc_check('C solo privadas => sin log', count($GLOBALS['ipc_log']) === 0);
// Par no usado en A: el static por request de A ya contiene los pares de A.
ipc_set_server(array('REMOTE_ADDR' => '10.0.0.5', 'HTTP_X_REAL_IP' => '203.0.113.19', 'HTTP_X_FORWARDED_FOR' => '198.51.100.177'));
siemwp_resolve_client_ip_candidates();
siemwp_resolve_client_ip_candidates();
ipc_check('C discrepancia pública => una sola línea', count($GLOBALS['ipc_log']) === 1, json_encode($GLOBALS['ipc_log']));
ipc_check('C la línea nombra ambas candidatas',
    isset($GLOBALS['ipc_log'][0]) && strpos($GLOBALS['ipc_log'][0], '198.51.100.177') !== false && strpos($GLOBALS['ipc_log'][0], '203.0.113.19') !== false);
// El transient (compartido entre requests) recuerda el par ya registrado.
$ipc_state = $GLOBALS['ipc_transients']['siemwp_ip_candidate_mismatch'];
ipc_check('C transient registra el par', is_array($ipc_state) && count($ipc_state) === 1);
for ($i = 1; $i <= 30; $i++) {
    ipc_set_server(array('REMOTE_ADDR' => '10.0.0.5', 'HTTP_X_REAL_IP' => '203.0.113.9', 'HTTP_X_FORWARDED_FOR' => '198.51.100.' . $i));
    siemwp_resolve_client_ip_candidates();
}
ipc_check('C presupuesto acotado: como mucho 20 combinaciones por ventana', count($GLOBALS['ipc_transients']['siemwp_ip_candidate_mismatch']) === 20 && count($GLOBALS['ipc_log']) === 20, count($GLOBALS['ipc_log']) . ' logs');

/* ------------------------------------------------------------------ */
/* D. early_blocking_check real                                         */
/* ------------------------------------------------------------------ */
echo "\n== D. SIEMWP_Mitigation_Manager::early_blocking_check ==\n";

function ipc_child($mode, array $ctx) {
    $ctx = array_merge(array('uri' => '/', 'server' => array(), 'options' => array()), $ctx);
    $ctx['options'] = array_merge(array(
        'siemwp_trusted_proxies' => array('203.0.113.250'),
        'siemwp_config' => array('site_id' => 'site-1', 'status' => 'active'),
    ), $ctx['options']);
    $env = array('IPC_CTX' => json_encode($ctx), 'PATH' => (string) getenv('PATH'));
    $pipes = array();
    $process = proc_open(escapeshellarg(PHP_BINARY) . ' ' . escapeshellarg(__FILE__) . ' ' . $mode, array(0 => array('pipe', 'r'), 1 => array('pipe', 'w'), 2 => array('pipe', 'w')), $pipes, null, $env);
    fclose($pipes[0]);
    $out = stream_get_contents($pipes[1]);
    $err = stream_get_contents($pipes[2]);
    fclose($pipes[1]);
    fclose($pipes[2]);
    $code = proc_close($process);
    return array($code, $out, $err);
}

function ipc_mm($label, array $server, array $blocked, array $whitelist, $expect, $shown_ip = null, array $extra = array()) {
    $options = array('siemwp_blocked_ips' => array(), 'siemwp_ip_whitelist' => $whitelist);
    foreach ($blocked as $target) {
        $options['siemwp_blocked_ips'][$target] = array('permanent' => true, 'reason' => 'test', 'blocked_at' => '2026-10-15 10:00:00');
    }
    if (isset($extra['options'])) { $options = array_merge($options, $extra['options']); unset($extra['options']); }
    list($code, $out, $err) = ipc_child('mm-child', array_merge(array('server' => $server, 'options' => $options), $extra));
    $blocked_page = strpos($out, 'Access Denied') !== false && strpos($out, 'PASSED_THROUGH') === false;
    $passed = strpos($out, 'PASSED_THROUGH') !== false && strpos($out, 'Access Denied') === false;
    $ok = $code === 0 && ($expect === 'block' ? $blocked_page : $passed);
    if ($ok && $shown_ip !== null) {
        $ok = strpos($out, '<div class="v">' . $shown_ip . '</div>') !== false;
    }
    ipc_check("D $label => $expect" . ($shown_ip !== null ? " ($shown_ip)" : ''), $ok, 'rc=' . $code . ' out=' . substr(strip_tags($out), 0, 200) . ' err=' . substr($err, 0, 200));
    return $out;
}

$s_xri = array('REMOTE_ADDR' => '10.0.0.5', 'HTTP_X_REAL_IP' => '203.0.113.9', 'HTTP_X_FORWARDED_FOR' => '198.51.100.77');
$s_xff = array('REMOTE_ADDR' => '10.0.0.5', 'HTTP_X_FORWARDED_FOR' => '203.0.113.9', 'HTTP_X_REAL_IP' => '198.51.100.88');
$s_cf = array('REMOTE_ADDR' => '203.0.113.250', 'HTTP_X_FORWARDED_FOR' => '198.51.100.20', 'HTTP_CF_CONNECTING_IP' => '198.51.100.20');

ipc_mm('X-Real-IP real bloqueada + XFF falsificada (antes: evadía)', $s_xri, array('203.0.113.9'), array(), 'block', '203.0.113.9');
ipc_mm('XFF falsificada en whitelist, real bloqueada (antes: suplantaba whitelist)', $s_xri, array('203.0.113.9'), array('198.51.100.77'), 'block', '203.0.113.9');
ipc_mm('todas las candidatas en whitelist => exenta', $s_xri, array('203.0.113.9'), array('198.51.100.77', '203.0.113.9'), 'pass');
ipc_mm('solo la real en whitelist, la falsa bloqueada => bloquea (fail closed)', $s_xri, array('198.51.100.77'), array('203.0.113.9'), 'block', '198.51.100.77');
ipc_mm('ninguna bloqueada => pasa', $s_xri, array('192.0.2.1'), array(), 'pass');
ipc_mm('bloqueo CIDR sobre la real', $s_xri, array('203.0.113.0/24'), array(), 'block', '203.0.113.9');
ipc_mm('proxy solo XFF: real bloqueada + X-Real-IP falsificado', $s_xff, array('203.0.113.9'), array(), 'block', '203.0.113.9');
ipc_mm('proxy solo XFF: X-Real-IP falsificado en whitelist heredada de la organización', $s_xff, array('203.0.113.9'), array(), 'block', '203.0.113.9',
    array('options' => array('siemwp_organization_whitelist' => array('site_id' => 'site-1', 'ips' => array('198.51.100.88')))));
ipc_mm('whitelist heredada con todas las candidatas => exenta', $s_xff, array('203.0.113.9'), array('203.0.113.9'), 'pass', null,
    array('options' => array('siemwp_organization_whitelist' => array('site_id' => 'site-1', 'ips' => array('198.51.100.88')))));
ipc_mm('Cloudflare coherente bloqueada', $s_cf, array('198.51.100.20'), array(), 'block', '198.51.100.20');
ipc_mm('Cloudflare coherente en whitelist', $s_cf, array('198.51.100.20'), array('198.51.100.20'), 'pass');
ipc_mm('salto no confiable: XFF con IP bloqueada se ignora', array('REMOTE_ADDR' => '198.51.100.99', 'HTTP_X_FORWARDED_FOR' => '203.0.113.9'), array('203.0.113.9'), array(), 'pass');
ipc_mm('salto no confiable bloqueado', array('REMOTE_ADDR' => '198.51.100.99', 'HTTP_X_FORWARDED_FOR' => '203.0.113.9'), array('198.51.100.99'), array('203.0.113.9'), 'block', '198.51.100.99');
ipc_mm('localhost directo nunca se bloquea', array('REMOTE_ADDR' => '127.0.0.1'), array('127.0.0.1'), array(), 'pass');
ipc_mm('XFF "127.0.0.1" falsificada no exime a la real bloqueada', array('REMOTE_ADDR' => '127.0.0.1', 'HTTP_X_FORWARDED_FOR' => '127.0.0.1', 'HTTP_X_REAL_IP' => '198.51.100.60'), array('198.51.100.60'), array(), 'block', '198.51.100.60');
ipc_mm('IPv4-mapped en X-Real-IP casa con bloqueo IPv4', array('REMOTE_ADDR' => '10.0.0.5', 'HTTP_X_REAL_IP' => '::ffff:198.51.100.50'), array('198.51.100.50'), array(), 'block', '198.51.100.50');
ipc_mm('IPv6 discrepante: la otra bloqueada', array('REMOTE_ADDR' => 'fd00::5', 'HTTP_X_FORWARDED_FOR' => '2620:4f:8000::1', 'HTTP_X_REAL_IP' => '2620:4f:8000:1::1'), array('2620:4f:8000:1::/64'), array('2620:4f:8000::1'), 'block', '2620:4f:8000:1::1');
$ipc_out = ipc_mm('filtro siemwp_should_block_ip exime la candidata bloqueada', $s_xri, array('203.0.113.9'), array(), 'pass', null, array('exempt' => '203.0.113.9'));
ipc_check('D el filtro recibe la candidata bloqueada', strpos($ipc_out, 'FILTER_EXEMPT;') !== false);
ipc_mm('filtro que exime otra candidata no levanta el bloqueo', $s_xri, array('203.0.113.9'), array(), 'block', '203.0.113.9', array('exempt' => '198.51.100.77'));
ipc_mm('ambas bloqueadas, el filtro exime una => bloquea por la otra', $s_xri, array('203.0.113.9', '198.51.100.77'), array(), 'block', '203.0.113.9', array('exempt' => '198.51.100.77'));
ipc_mm('X-Real-IP de balanceador privado no cuenta', array('REMOTE_ADDR' => '10.0.0.5', 'HTTP_X_FORWARDED_FOR' => '198.51.100.40', 'HTTP_X_REAL_IP' => '10.0.0.6'), array('10.0.0.6'), array('198.51.100.40'), 'pass');

/* ------------------------------------------------------------------ */
/* E. Request rules: whitelist                                          */
/* ------------------------------------------------------------------ */
echo "\n== E. SIEMWP_Request_Rules::enforce (whitelist) ==\n";
$ipc_rule = array('id' => 'scanner', 'name' => 'Scanner', 'enabled' => true, 'mode' => 'block', 'path' => array('match' => 'exact', 'value' => '/secret'), 'userAgent' => array('match' => 'contains', 'value' => 'Scanner/'), 'methods' => array('GET'));
function ipc_rr($label, array $server, array $whitelist, $expect) {
    global $ipc_rule;
    list($code, $out, $err) = ipc_child('rr-child', array('uri' => '/secret', 'server' => $server, 'options' => array(
        'siemwp_ip_whitelist' => $whitelist,
        'siemwp_request_rules' => array('version' => 1, 'revision' => 1, 'rules' => array($ipc_rule)),
    )));
    $denied = strpos($out, 'Access denied by a SIEM WordPress request rule.') !== false && strpos($out, 'PASSED_THROUGH') === false;
    $passed = strpos($out, 'PASSED_THROUGH') !== false;
    ipc_check("E $label => $expect", $code === 0 && ($expect === 'deny' ? $denied : $passed), 'rc=' . $code . ' out=' . substr($out, 0, 200) . ' err=' . substr($err, 0, 200));
}
ipc_rr('regla aplica sin whitelist', $s_cf, array(), 'deny');
ipc_rr('Cloudflare coherente en whitelist', $s_cf, array('198.51.100.20'), 'pass');
ipc_rr('XFF falsificada en whitelist no exime', $s_xri, array('198.51.100.77'), 'deny');
ipc_rr('todas las candidatas en whitelist => exenta', $s_xri, array('198.51.100.77', '203.0.113.9'), 'pass');
ipc_rr('salto no confiable en whitelist', array('REMOTE_ADDR' => '198.51.100.99', 'HTTP_X_FORWARDED_FOR' => '192.0.2.4'), array('198.51.100.99'), 'pass');
ipc_rr('salto no confiable: XFF con IP de whitelist se ignora', array('REMOTE_ADDR' => '198.51.100.99', 'HTTP_X_FORWARDED_FOR' => '192.0.2.4'), array('192.0.2.4'), 'deny');

/* ------------------------------------------------------------------ */
/* F. Bootstrap real como auto_prepend_file                             */
/* ------------------------------------------------------------------ */
echo "\n== F. firewall/bootstrap.php auto_prepend_file ==\n";
function ipc_rmtree($path) {
    if (is_file($path) || is_link($path)) { @unlink($path); return; }
    foreach ((array) @scandir($path) as $entry) {
        if ($entry !== '.' && $entry !== '..') { ipc_rmtree($path . '/' . $entry); }
    }
    @rmdir($path);
}
$ipc_root = rtrim(sys_get_temp_dir(), '/\\') . '/siem-wordpress-ipc-' . bin2hex(random_bytes(6));
$ipc_fw = $ipc_root . '/wp-content/plugins/siem-wordpress/firewall';
$ipc_bootstrap = str_replace("\r\n", "\n", (string) file_get_contents($ipc_repo . '/firewall/bootstrap.php'));
$ipc_bootstrap = str_replace("if (PHP_SAPI === 'cli') {\n            return;\n        }", "if (false) {\n            return;\n        }", $ipc_bootstrap, $ipc_cli_cut);
$ipc_setup = $ipc_cli_cut === 1
    && @mkdir($ipc_fw, 0700, true)
    && @mkdir($ipc_root . '/wp-content/plugins/siem-wordpress/includes', 0700, true)
    && @mkdir($ipc_root . '/wp-content/uploads/siem-wordpress-data/firewall', 0700, true)
    && copy($ipc_repo . '/includes/ip-target.php', $ipc_root . '/wp-content/plugins/siem-wordpress/includes/ip-target.php')
    && file_put_contents($ipc_fw . '/bootstrap.php', $ipc_bootstrap) !== false
    && file_put_contents($ipc_root . '/wp-load.php', "<?php\n") !== false
    && file_put_contents($ipc_root . '/index.php', "<?php echo 'ENTRY_REACHED';\n") !== false;
ipc_check('F fixture WordPress mínima creada', $ipc_setup);

function ipc_prepend($label, array $server, array $state, $expect, $shown_ip = null) {
    global $ipc_root, $ipc_fw;
    $state = array_merge(array('whitelist' => array(), 'blocked_ips' => array(), 'trusted_proxies' => array('203.0.113.250'), 'trust_private_proxies' => true), $state);
    file_put_contents($ipc_root . '/wp-content/uploads/siem-wordpress-data/firewall/blocks.php', '<?php return ' . var_export($state, true) . ';');
    clearstatcache();
    $env = array_merge(array('REQUEST_URI' => '/', 'QUERY_STRING' => '', 'PATH' => (string) getenv('PATH')), $server);
    $pipes = array();
    $process = proc_open(
        escapeshellarg(PHP_BINARY) . ' -d auto_prepend_file=' . escapeshellarg($ipc_fw . '/bootstrap.php') . ' ' . escapeshellarg($ipc_root . '/index.php'),
        array(0 => array('pipe', 'r'), 1 => array('pipe', 'w'), 2 => array('pipe', 'w')),
        $pipes, $ipc_root, $env
    );
    fclose($pipes[0]);
    $out = stream_get_contents($pipes[1]);
    $err = stream_get_contents($pipes[2]);
    fclose($pipes[1]);
    fclose($pipes[2]);
    $code = proc_close($process);
    $ok = $code === 0 && ($expect === 'block'
        ? (strpos($out, 'Access Denied') !== false && strpos($out, 'ENTRY_REACHED') === false)
        : $out === 'ENTRY_REACHED');
    if ($ok && $shown_ip !== null) {
        $ok = strpos($out, '>' . $shown_ip . '<') !== false;
    }
    ipc_check("F $label => $expect" . ($shown_ip !== null ? " ($shown_ip)" : ''), $ok, 'rc=' . $code . ' out=' . substr(strip_tags($out), 0, 160) . ' err=' . substr($err, 0, 200));
}
function ipc_blocks(array $targets) {
    $out = array();
    foreach ($targets as $t) { $out[$t] = array('expires_at' => 0, 'reason' => 'test', 'blocked_at' => '2026-10-15 10:00:00'); }
    return $out;
}

if ($ipc_setup) {
    ipc_prepend('X-Real-IP real bloqueada + XFF falsificada', $s_xri, array('blocked_ips' => ipc_blocks(array('203.0.113.9'))), 'block', '203.0.113.9');
    ipc_prepend('XFF falsificada en whitelist, real bloqueada', $s_xri, array('blocked_ips' => ipc_blocks(array('203.0.113.9')), 'whitelist' => array('198.51.100.77')), 'block', '203.0.113.9');
    ipc_prepend('todas las candidatas en whitelist', $s_xri, array('blocked_ips' => ipc_blocks(array('203.0.113.9')), 'whitelist' => array('198.51.100.77', '203.0.113.9')), 'pass');
    ipc_prepend('proxy solo XFF: real bloqueada + X-Real-IP falsificado', $s_xff, array('blocked_ips' => ipc_blocks(array('203.0.113.9'))), 'block', '203.0.113.9');
    ipc_prepend('Cloudflare coherente bloqueada', $s_cf, array('blocked_ips' => ipc_blocks(array('198.51.100.20'))), 'block', '198.51.100.20');
    ipc_prepend('Cloudflare coherente en whitelist', $s_cf, array('blocked_ips' => ipc_blocks(array('198.51.100.20')), 'whitelist' => array('198.51.100.20')), 'pass');
    ipc_prepend('salto no confiable: XFF con IP bloqueada se ignora', array('REMOTE_ADDR' => '198.51.100.99', 'HTTP_X_FORWARDED_FOR' => '203.0.113.9'), array('blocked_ips' => ipc_blocks(array('203.0.113.9'))), 'pass');
    ipc_prepend('trust_private_proxies=false: cabeceras ignoradas', $s_xri, array('blocked_ips' => ipc_blocks(array('203.0.113.9')), 'trust_private_proxies' => false), 'pass');
    ipc_prepend('bloqueo CIDR IPv6 sobre candidata discrepante', array('REMOTE_ADDR' => 'fd00::5', 'HTTP_X_FORWARDED_FOR' => '2620:4f:8000::1', 'HTTP_X_REAL_IP' => '2620:4f:8000:1::1'), array('blocked_ips' => ipc_blocks(array('2620:4f:8000:1::/64'))), 'block', '2620:4f:8000:1::1');
    ipc_prepend('ninguna candidata bloqueada', $s_xri, array('blocked_ips' => ipc_blocks(array('192.0.2.1'))), 'pass');
}
ipc_rmtree($ipc_root);

echo "\n$ipc_checks checks, $ipc_failures failures\n";
exit($ipc_failures === 0 ? 0 : 1);
