<?php
/**
 * IP real detrás de Cloudflare.
 *
 *   A. includes/cloudflare-ranges.php: rangos, IPv4-mapped, contención de targets.
 *   B. Resolución en ip-utils: rama Cloudflare estricta, Worker, cabeceras
 *      falsificadas, pseudo-IPv4, LB privado delante de CF, proxies del panel,
 *      modo 'off' sin rama CF, HTTPS intacto.
 *   C. Paridad ip-utils <-> firewall/bootstrap.php (principal y candidatas).
 *   D. Ajuste ip_trust: validación y siemwp_apply_ip_trust().
 *   E. Latch "detrás de Cloudflare" (DNS 'cf' + >= 20 muestras CF, sin umbral
 *      de proporción; suelta por DNS 'other' o 7 días sin CF),
 *      siemwp_apply_cloudflare_dns_state() y guard de edge (siemwp_ip_is_proxy_edge).
 *   F. firewall/bootstrap.php real como auto_prepend_file sin ABSPATH: rama CF,
 *      exención de edges casados, fichero de rangos ausente o a medias (=> sin
 *      rama CF y respuesta 200) y estado sin ip_trust.
 *   G. ip-utils en subproceso: rangos ausentes, escritura del latch con DNS
 *      en línea (sin wp_schedule_*) y por cron (reserva + evento
 *      siemwp_cloudflare_dns_check + siemwp_run_cloudflare_dns_check()),
 *      throttle por tipo (cf => last_cf_at, other => last_write), webs sin
 *      tráfico CF que nunca escriben, modos on/off sin DNS, avisos del cron
 *      y relectura fresca, siemwp_cloudflare_dns_state() (filtro, privadas
 *      ignoradas, 'home' guardado, reintento DNS_A de dns_get_record() y
 *      gethostbynamel() que solo confirma) y siemwp_cloudflare_chain_hop().
 *   H. Paridad XFF ip-utils <-> bootstrap en una SAPI real (php -S).
 *
 * Uso: php tests/cloudflare-trust.php
 */

$cft_repo = dirname(__DIR__);
$cft_checks = 0;
$cft_failures = 0;
function cft_check($label, $condition, $detail = '') {
    global $cft_checks, $cft_failures;
    $cft_checks++;
    if ($condition) {
        echo "PASS  $label\n";
        return;
    }
    $cft_failures++;
    echo "FAIL  $label" . ($detail !== '' ? " — $detail" : '') . "\n";
}

/* ------------------------------------------------------------------ */
/* Stubs mínimos                                                        */
/* ------------------------------------------------------------------ */
define('ABSPATH', '/srv/wp/');
define('SIEMWP_FIREWALL_BYPASS', true);
$GLOBALS['cft_options'] = array(
    'siemwp_trusted_proxies' => array('203.0.113.250'),
    'siemwp_config' => array('site_id' => 'site-a'),
);
$GLOBALS['cft_trust_private'] = true;
$GLOBALS['cft_log'] = array();
$GLOBALS['cft_synced'] = 0;
function get_option($name, $default = false) {
    return array_key_exists($name, $GLOBALS['cft_options']) ? $GLOBALS['cft_options'][$name] : $default;
}
function update_option($name, $value, $autoload = null) { $GLOBALS['cft_options'][$name] = $value; return true; }
function delete_option($name) { unset($GLOBALS['cft_options'][$name]); return true; }
function apply_filters($tag, $value) {
    if ($tag === 'siemwp_trust_private_proxies') { return $GLOBALS['cft_trust_private']; }
    return $value;
}
function siemwp_log($message, $prefix = '') { $GLOBALS['cft_log'][] = (string) $message; }
function get_transient($name) { return false; }
function set_transient($name, $value, $expiration = 0) { return true; }
function wp_cache_delete($key, $group = '') { return true; }
class SIEMWP_Firewall_Manager {
    public static function get_instance() { return new self(); }
    public function sync_from_options() { $GLOBALS['cft_synced']++; return true; }
}

require $cft_repo . '/includes/ip-utils.php';
require $cft_repo . '/firewall/bootstrap.php';

$cft_server_keys = array('REMOTE_ADDR', 'HTTP_X_FORWARDED_FOR', 'HTTP_X_FORWARDED', 'HTTP_X_CLUSTER_CLIENT_IP', 'HTTP_FORWARDED_FOR', 'HTTP_FORWARDED', 'HTTP_CF_CONNECTING_IP', 'HTTP_CF_CONNECTING_IPV6', 'HTTP_CF_WORKER', 'HTTP_X_REAL_IP', 'HTTP_TRUE_CLIENT_IP', 'HTTP_X_FORWARDED_PROTO');
function cft_set_server(array $server) {
    global $cft_server_keys;
    foreach ($cft_server_keys as $key) { unset($_SERVER[$key]); }
    foreach ($server as $key => $value) { $_SERVER[$key] = $value; }
}
function cft_set_trust($trust) {
    if ($trust === null) { unset($GLOBALS['cft_options']['siemwp_ip_trust']); } else { $GLOBALS['cft_options']['siemwp_ip_trust'] = $trust; }
    siemwp_reset_ip_trust_cache();
}
function cft_trust($mode, array $proxies = array(), $revision = 1, $site_id = 'site-a') {
    return array('version' => 1, 'site_id' => $site_id, 'revision' => $revision, 'cloudflare' => $mode, 'proxies' => $proxies);
}
function cft_sorted($list) { $list = array_values($list); sort($list, SORT_STRING); return $list; }

// Direcciones públicas de bloques de uso especial (AS112/AMT, registro de la
// IANA): son globalmente alcanzables y no pertenecen a ninguna organización. No
// se usa TEST-NET porque algunas versiones de PHP la marcan como reservada.
$EDGE = '172.70.1.1';      // dentro de 172.64.0.0/13
$EDGE6 = '2606:4700::5';
$CLIENT = '192.31.196.10';
$CLIENT6 = '2620:4f:8000::1';
$SPOOF = '192.175.48.9';

/* ------------------------------------------------------------------ */
/* A. Rangos                                                            */
/* ------------------------------------------------------------------ */
echo "== A. cloudflare-ranges.php ==\n";
cft_check('A versión de rangos definida', defined('SIEMWP_CF_RANGES_VERSION') && SIEMWP_CF_RANGES_VERSION !== '');
cft_check('A 22 rangos oficiales (15 IPv4 + 7 IPv6)', count(siemwp_cloudflare_ip_ranges()) === 22);
foreach (array(
    '172.70.1.1' => true, '104.16.0.1' => true, '173.245.63.255' => true, '2606:4700::5' => true, '2a06:98c0:3600::103' => true,
    '::ffff:172.70.1.1' => true, '[2606:4700::5]' => true, '172.63.255.255' => false, '192.31.196.10' => false, '2620:4f:8000::1' => false,
    '' => false, 'garbage' => false, '10.0.0.1' => false, '::1' => false,
) as $ip => $expected) {
    cft_check('A siemwp_ip_is_cloudflare(' . var_export($ip, true) . ')', siemwp_ip_is_cloudflare($ip) === $expected);
}
cft_check('A siemwp_ip_is_cloudflare(no string) => false', siemwp_ip_is_cloudflare(null) === false && siemwp_ip_is_cloudflare(array()) === false);
foreach (array('172.70.1.1' => true, '172.64.0.0/13' => true, '172.70.0.0/16' => true, '172.64.0.0/12' => false, '0.0.0.0/0' => false,
    '2606:4700:10::/48' => true, '2606::/16' => false, '::ffff:172.70.0.0/112' => true, '192.31.196.10' => false, 'nope' => false) as $target => $expected) {
    cft_check('A siemwp_ip_target_within_cloudflare(' . $target . ')', siemwp_ip_target_within_cloudflare($target) === $expected);
}
cft_check('A siemwp_ip_in_cidr_list con IP y CIDR', siemwp_ip_in_cidr_list('192.52.193.3', array('10.0.0.0/8', '192.52.193.0/24'))
    && !siemwp_ip_in_cidr_list('192.175.48.3', array('192.52.193.0/24', 'basura')) && !siemwp_ip_in_cidr_list('192.52.193.3', array()));

/* ------------------------------------------------------------------ */
/* B + C. Resolución y paridad con el bootstrap                         */
/* ------------------------------------------------------------------ */
echo "\n== B/C. resolución ip-utils y gemela del bootstrap ==\n";
/*
 * [etiqueta, $_SERVER, ip_trust (null = ausente), principal esperada, candidatas esperadas]
 */
$cft_scenarios = array(
    array('CF IPv4: CF-Connecting-IP es la identidad', array('REMOTE_ADDR' => $EDGE, 'HTTP_CF_CONNECTING_IP' => $CLIENT, 'HTTP_X_FORWARDED_FOR' => $CLIENT),
        null, $CLIENT, array($CLIENT)),
    array('CF IPv6 (edge y cliente IPv6)', array('REMOTE_ADDR' => $EDGE6, 'HTTP_CF_CONNECTING_IP' => $CLIENT6),
        null, $CLIENT6, array($CLIENT6)),
    array('CF con REMOTE_ADDR IPv4-mapped', array('REMOTE_ADDR' => '::ffff:' . $EDGE, 'HTTP_CF_CONNECTING_IP' => $CLIENT),
        null, $CLIENT, array($CLIENT)),
    array('CF: XFF, X-Real-IP, True-Client-IP y Forwarded falsificados se ignoran', array('REMOTE_ADDR' => $EDGE, 'HTTP_CF_CONNECTING_IP' => $CLIENT,
        'HTTP_X_FORWARDED_FOR' => $SPOOF . ', ' . $CLIENT, 'HTTP_X_REAL_IP' => $SPOOF, 'HTTP_TRUE_CLIENT_IP' => $SPOOF, 'HTTP_FORWARDED' => 'for=' . $SPOOF),
        null, $CLIENT, array($CLIENT)),
    array('CF-Connecting-IP falsificado desde una IP que no es CF', array('REMOTE_ADDR' => $SPOOF, 'HTTP_CF_CONNECTING_IP' => $CLIENT),
        null, $SPOOF, array($SPOOF)),
    array('CF-Worker presente => principal REMOTE_ADDR', array('REMOTE_ADDR' => $EDGE, 'HTTP_CF_CONNECTING_IP' => $CLIENT, 'HTTP_CF_WORKER' => 'example.com'),
        null, $EDGE, array($EDGE)),
    array('CF-Worker vacío también cuenta', array('REMOTE_ADDR' => $EDGE, 'HTTP_CF_CONNECTING_IP' => $CLIENT, 'HTTP_CF_WORKER' => ''),
        null, $EDGE, array($EDGE)),
    array('CF sin CF-Connecting-IP: XFF/X-Real-IP no cuentan', array('REMOTE_ADDR' => $EDGE, 'HTTP_X_FORWARDED_FOR' => $SPOOF, 'HTTP_X_REAL_IP' => $SPOOF),
        null, $EDGE, array($EDGE)),
    array('CF-Connecting-IP privada: no hay exención desde cabecera', array('REMOTE_ADDR' => $EDGE, 'HTTP_CF_CONNECTING_IP' => '10.0.0.1'),
        null, $EDGE, array($EDGE)),
    array('CF-Connecting-IP loopback: no hay exención desde cabecera', array('REMOTE_ADDR' => $EDGE, 'HTTP_CF_CONNECTING_IP' => '127.0.0.1'),
        null, $EDGE, array($EDGE)),
    array('CF-Connecting-IP basura', array('REMOTE_ADDR' => $EDGE, 'HTTP_CF_CONNECTING_IP' => '192.0.2.4, 192.0.2.8'),
        null, $EDGE, array($EDGE)),
    array('pseudo-IPv4 240/4 => CF-Connecting-IPv6', array('REMOTE_ADDR' => $EDGE, 'HTTP_CF_CONNECTING_IP' => '240.16.0.1', 'HTTP_CF_CONNECTING_IPV6' => $CLIENT6),
        null, $CLIENT6, array($CLIENT6)),
    array('pseudo-IPv4 sin IPv6 válida => REMOTE_ADDR', array('REMOTE_ADDR' => $EDGE, 'HTTP_CF_CONNECTING_IP' => '240.16.0.1', 'HTTP_CF_CONNECTING_IPV6' => 'fd00::1'),
        null, $EDGE, array($EDGE)),
    // Cloudflare añade la IP del cliente a la XFF y el LB añade el edge.
    array('LB privado delante de CF: principal CF-Connecting-IP, saltos CF de confianza', array('REMOTE_ADDR' => '10.0.0.5', 'HTTP_X_FORWARDED_FOR' => $SPOOF . ', ' . $CLIENT . ', ' . $EDGE, 'HTTP_CF_CONNECTING_IP' => $CLIENT),
        null, $CLIENT, array($CLIENT)),
    array('LB privado delante de CF: X-Real-IP discrepante sigue siendo candidata (fail-closed)', array('REMOTE_ADDR' => '10.0.0.5', 'HTTP_X_FORWARDED_FOR' => $SPOOF . ', ' . $CLIENT . ', ' . $EDGE, 'HTTP_CF_CONNECTING_IP' => $CLIENT, 'HTTP_X_REAL_IP' => $SPOOF),
        null, $CLIENT, array($CLIENT, $SPOOF)),
    // nginx que fija X-Real-IP y reenvía la XFF del cliente sin añadir nada.
    array('proxy local que reenvía XFF falsa con un edge CF: la IP real sigue de candidata', array('REMOTE_ADDR' => '127.0.0.1', 'HTTP_X_FORWARDED_FOR' => '173.245.48.1', 'HTTP_CF_CONNECTING_IP' => '192.175.48.8', 'HTTP_X_REAL_IP' => $SPOOF),
        null, '192.175.48.8', array('192.175.48.8', '173.245.48.1', $SPOOF)),
    array('XFF de más de 4096 bytes no activa la rama CF', array('REMOTE_ADDR' => '10.0.0.5', 'HTTP_X_FORWARDED_FOR' => str_repeat('192.31.196.1, ', 410) . $EDGE . ', ' . $SPOOF, 'HTTP_CF_CONNECTING_IP' => $CLIENT),
        null, $SPOOF, array($SPOOF, '192.31.196.1', $CLIENT)),
    // XFF con comillas: ~3.850 bytes en crudo (< 4096) pero > 4096 si se midiera
    // tras FILTER_SANITIZE_FULL_SPECIAL_CHARS. En CLI ip-utils lee el crudo
    // (filter_input no ve $_SERVER modificado); la SAPI real se prueba en H.
    array('XFF con comillas < 4096 en crudo: rama CF activa', array('REMOTE_ADDR' => '10.0.0.5', 'HTTP_X_FORWARDED_FOR' => str_repeat('"192.31.196.1", ', 240) . '"' . $EDGE . '"', 'HTTP_CF_CONNECTING_IP' => $CLIENT),
        null, $CLIENT, array($CLIENT, '192.31.196.1')),
    // > 4096 en crudo con el edge CF como último salto (el caso de arriba
    // termina en $SPOOF y no discrimina el corte). Sin comillas: en CLI el
    // fallback de ip-utils no sanea y el del bootstrap sí (filter_var), así que
    // las comillas solo medirían esa diferencia del arnés, no el corte.
    array('XFF > 4096 en crudo terminada en edge CF: sin rama CF', array('REMOTE_ADDR' => '10.0.0.5', 'HTTP_X_FORWARDED_FOR' => str_repeat('192.31.196.1, ', 410) . $EDGE, 'HTTP_CF_CONNECTING_IP' => $CLIENT),
        null, $EDGE, array($EDGE, '192.31.196.1', $CLIENT)),
    array('LB privado, último salto no CF (directo al origen): recorrido normal de XFF', array('REMOTE_ADDR' => '10.0.0.5', 'HTTP_X_FORWARDED_FOR' => $EDGE . ', ' . $SPOOF, 'HTTP_CF_CONNECTING_IP' => $CLIENT),
        null, $SPOOF, array($CLIENT, $SPOOF)),
    array('proxy declarado (no CF): recorre XFF', array('REMOTE_ADDR' => '203.0.113.250', 'HTTP_X_FORWARDED_FOR' => $CLIENT),
        null, $CLIENT, array($CLIENT)),
    array('modo off: CF no es de confianza (edge)', array('REMOTE_ADDR' => $EDGE, 'HTTP_CF_CONNECTING_IP' => $CLIENT),
        cft_trust('off'), $EDGE, array($EDGE)),
    array('modo on: igual que auto para la IP', array('REMOTE_ADDR' => $EDGE, 'HTTP_CF_CONNECTING_IP' => $CLIENT),
        cft_trust('on'), $CLIENT, array($CLIENT)),
    array('proxy del panel: recorre XFF', array('REMOTE_ADDR' => '192.52.193.1', 'HTTP_X_FORWARDED_FOR' => $CLIENT),
        cft_trust('auto', array('192.52.193.0/24')), $CLIENT, array($CLIENT)),
    array('proxy del panel en modo off: no cuenta', array('REMOTE_ADDR' => '192.52.193.1', 'HTTP_X_FORWARDED_FOR' => $CLIENT),
        cft_trust('off', array('192.52.193.0/24')), '192.52.193.1', array('192.52.193.1')),
    array('proxy del panel delante de CF: CF-Connecting-IP', array('REMOTE_ADDR' => '192.52.193.1', 'HTTP_X_FORWARDED_FOR' => $SPOOF . ', ' . $CLIENT . ', ' . $EDGE, 'HTTP_CF_CONNECTING_IP' => $CLIENT),
        cft_trust('auto', array('192.52.193.0/24')), $CLIENT, array($CLIENT)),
    array('IP pública directa sin cabeceras', array('REMOTE_ADDR' => $CLIENT),
        null, $CLIENT, array($CLIENT)),
);

foreach ($cft_scenarios as $s) {
    cft_set_trust($s[2]);
    cft_set_server($s[1]);
    $principal = siemwp_resolve_client_ip();
    $candidates = siemwp_resolve_client_ip_candidates();
    cft_check('B ' . $s[0] . ' (principal)', $principal === $s[3], $principal);
    cft_check('B ' . $s[0] . ' (candidatas)', cft_sorted($candidates) === cft_sorted($s[4]), json_encode($candidates));

    $trust = siemwp_get_ip_trust();
    $state = array(
        'trusted_proxies' => array('203.0.113.250'),
        'trust_private_proxies' => true,
        'ip_trust' => array('mode' => $trust['cloudflare'], 'proxies' => $trust['proxies'], 'behind_cloudflare' => false),
    );
    $fw_principal = siemwp_firewall_resolve_client_ip($state);
    $fw_candidates = siemwp_firewall_resolve_client_ip_candidates($state);
    cft_check('C paridad bootstrap ' . $s[0], $fw_principal === $principal && cft_sorted($fw_candidates) === cft_sorted($candidates),
        $fw_principal . ' ' . json_encode($fw_candidates));
}

// Un estado de firewall sin ip_trust aplica 'auto'.
cft_set_trust(null);
cft_set_server(array('REMOTE_ADDR' => $EDGE, 'HTTP_CF_CONNECTING_IP' => $CLIENT));
cft_check('C bootstrap con estado sin ip_trust => auto', siemwp_firewall_resolve_client_ip(array('trusted_proxies' => array())) === $CLIENT);

// HTTPS intacto: ni CF ni los proxies del panel son saltos de confianza.
foreach (array(null, cft_trust('on', array('172.70.0.0/16', '192.52.193.0/24'))) as $trust) {
    cft_set_trust($trust);
    cft_set_server(array('REMOTE_ADDR' => $EDGE, 'HTTP_CF_CONNECTING_IP' => $CLIENT, 'HTTP_X_FORWARDED_PROTO' => 'https'));
    $hop_cf = siemwp_immediate_hop_is_trusted_proxy();
    cft_set_server(array('REMOTE_ADDR' => '192.52.193.1', 'HTTP_X_FORWARDED_PROTO' => 'https'));
    $hop_panel = siemwp_immediate_hop_is_trusted_proxy();
    cft_check('B HTTPS: edge CF y proxy del panel no son saltos de confianza (' . ($trust === null ? 'auto' : 'on+proxies') . ')',
        $hop_cf === false && $hop_panel === false && !in_array('192.52.193.0/24', siemwp_get_trusted_proxy_entries(), true));
}
cft_set_trust(null);

/* ------------------------------------------------------------------ */
/* D. Ajuste ip_trust                                                   */
/* ------------------------------------------------------------------ */
echo "\n== D. validación y aplicación de ip_trust ==\n";
$valid = siemwp_validate_ip_trust_payload(array('version' => 1, 'site_id' => 'site-a', 'revision' => 1762171234567,
    'cloudflare' => 'auto', 'proxies' => array('192.52.193.3/24', '::ffff:192.175.48.0/120', '2620:4f:8000::/48', '192.52.193.0/24')));
cft_check('D válido: proxies normalizados, deduplicados y ordenados', is_array($valid)
    && $valid['proxies'] === array('192.175.48.0/24', '192.52.193.0/24', '2620:4f:8000::/48') && $valid['revision'] === 1762171234567, json_encode($valid));
cft_check('D revisión en ms como float entero', is_array(siemwp_validate_ip_trust_payload(array('version' => 1, 'revision' => 1762171234567.0, 'cloudflare' => 'on'))));
$v = siemwp_validate_ip_trust_payload(array('version' => 1, 'revision' => 1762171234567.0, 'cloudflare' => 'on'));
cft_check('D float entero dentro de int => se guarda como int', is_array($v) && (PHP_INT_SIZE === 4 ? $v['revision'] === 1762171234567.0 : $v['revision'] === 1762171234567),
    is_array($v) ? var_export($v['revision'], true) : 'null');
$v = siemwp_validate_ip_trust_payload(array('version' => 1, 'revision' => 5.0, 'cloudflare' => 'on'));
cft_check('D float 5.0 => int 5', is_array($v) && $v['revision'] === 5, is_array($v) ? var_export($v['revision'], true) : 'null');
$v = siemwp_validate_ip_trust_payload(array('version' => 1, 'revision' => 9007199254740991.0, 'cloudflare' => 'on'));
cft_check('D float 2^53-1 (límite exacto) => válido', is_array($v) && $v['revision'] == 9007199254740991, is_array($v) ? var_export($v['revision'], true) : 'null');
if (PHP_INT_SIZE === 4) {
    cft_check('D (32 bits) float entero > PHP_INT_MAX se conserva como float', is_array($v) && is_float($v['revision']));
} else {
    echo "NOTE  D float > PHP_INT_MAX conservado como float: solo observable en PHP de 32 bits (PHP_INT_SIZE=" . PHP_INT_SIZE . ")\n";
}
$too_many = array();
for ($i = 0; $i < 33; $i++) { $too_many[] = '10.' . $i . '.0.0/16'; }
foreach (array(
    'versión 2' => array('version' => 2, 'revision' => 1, 'cloudflare' => 'auto'),
    'versión "1"' => array('version' => '1', 'revision' => 1, 'cloudflare' => 'auto'),
    'modo desconocido' => array('version' => 1, 'revision' => 1, 'cloudflare' => 'yes'),
    'sin revisión' => array('version' => 1, 'cloudflare' => 'auto'),
    'revisión negativa' => array('version' => 1, 'revision' => -1, 'cloudflare' => 'auto'),
    'revisión fraccionaria' => array('version' => 1, 'revision' => 1.5, 'cloudflare' => 'auto'),
    'revisión float 2^53' => array('version' => 1, 'revision' => 9007199254740992.0, 'cloudflare' => 'auto'),
    'revisión float 1e18 (no exacta)' => array('version' => 1, 'revision' => 1.0e18, 'cloudflare' => 'auto'),
    'revisión float negativa' => array('version' => 1, 'revision' => -1.0, 'cloudflare' => 'auto'),
    'revisión INF' => array('version' => 1, 'revision' => INF, 'cloudflare' => 'auto'),
    'revisión NAN' => array('version' => 1, 'revision' => NAN, 'cloudflare' => 'auto'),
    'revisión string' => array('version' => 1, 'revision' => '12', 'cloudflare' => 'auto'),
    '0.0.0.0/0' => array('version' => 1, 'revision' => 1, 'cloudflare' => 'auto', 'proxies' => array('0.0.0.0/0')),
    '::/0' => array('version' => 1, 'revision' => 1, 'cloudflare' => 'auto', 'proxies' => array('::/0')),
    'IPv4 /15' => array('version' => 1, 'revision' => 1, 'cloudflare' => 'auto', 'proxies' => array('10.0.0.0/15')),
    'IPv6 /31' => array('version' => 1, 'revision' => 1, 'cloudflare' => 'auto', 'proxies' => array('2001:db8::/31')),
    'mapped /95' => array('version' => 1, 'revision' => 1, 'cloudflare' => 'auto', 'proxies' => array('::ffff:0.0.0.0/95')),
    'prefijo con cero a la izquierda' => array('version' => 1, 'revision' => 1, 'cloudflare' => 'auto', 'proxies' => array('10.0.0.0/016')),
    'entrada basura' => array('version' => 1, 'revision' => 1, 'cloudflare' => 'auto', 'proxies' => array('proxy.example')),
    '33 proxies' => array('version' => 1, 'revision' => 1, 'cloudflare' => 'auto', 'proxies' => $too_many),
    'site_id con caracteres raros' => array('version' => 1, 'revision' => 1, 'cloudflare' => 'auto', 'site_id' => "a'b"),
    'no es array' => 'auto',
) as $label => $payload) {
    cft_check('D inválido: ' . $label, siemwp_validate_ip_trust_payload($payload) === null);
}

$GLOBALS['cft_synced'] = 0;
cft_set_trust(null);
$r = siemwp_apply_ip_trust(cft_trust('on', array(), 10));
cft_check('D primera aplicación => applied + sync del firewall', $r === array('status' => 'applied', 'revision' => 10) && $GLOBALS['cft_synced'] === 1, json_encode($r));
cft_check('D el ajuste efectivo cambia en la misma petición', siemwp_get_ip_trust()['cloudflare'] === 'on');
$r = siemwp_apply_ip_trust(cft_trust('on', array(), 10));
cft_check('D misma revisión y valor => unchanged, sin sync', $r['status'] === 'unchanged' && $GLOBALS['cft_synced'] === 1);
$r = siemwp_apply_ip_trust(cft_trust('off', array(), 10));
cft_check('D misma revisión con otro valor => stale_revision', $r === array('status' => 'stale_revision', 'revision' => 10));
$r = siemwp_apply_ip_trust(cft_trust('off', array(), 9));
cft_check('D revisión anterior => stale_revision y no cambia', $r['status'] === 'stale_revision' && siemwp_get_ip_trust()['cloudflare'] === 'on');
$r = siemwp_apply_ip_trust(cft_trust('off', array(), 99, 'site-b'));
cft_check('D otro site_id => site_mismatch', $r['status'] === 'site_mismatch' && siemwp_get_ip_trust()['cloudflare'] === 'on');
$r = siemwp_apply_ip_trust(array('version' => 1, 'cloudflare' => 'nope', 'revision' => 11));
cft_check('D inválido => invalid y conserva la revisión aplicada', $r === array('status' => 'invalid', 'revision' => 10));
$r = siemwp_apply_ip_trust(cft_trust('on', array(), 11));
cft_check('D revisión nueva sin cambio efectivo => applied sin sync', $r['status'] === 'applied' && $GLOBALS['cft_synced'] === 1);
// Volver a 'auto' desde 'on' invalida la confirmación DNS y el latch guardados
// (fuera de 'auto' el DNS no se recomprueba).
$GLOBALS['cft_options']['siemwp_ip_trust_observed'] = array('version' => 1, 'window_start' => time(), 'cf' => 25, 'other' => 0, 'last_write' => time(), 'last_cf_at' => time(), 'behind_cloudflare' => true, 'latched_at' => time() - 60, 'dns' => 'cf', 'dns_checked_at' => time() - 60);
$r = siemwp_apply_ip_trust(cft_trust('auto', array('192.52.193.0/24'), 12));
cft_check('D proxies nuevos => applied + sync', $r['status'] === 'applied' && $GLOBALS['cft_synced'] === 2 && siemwp_get_ip_trust()['proxies'] === array('192.52.193.0/24'));
$cft_obs_after = siemwp_get_cloudflare_observation();
cft_check('D on => auto: DNS y latch reiniciados, contadores conservados', $cft_obs_after['dns'] === '' && $cft_obs_after['dns_checked_at'] === 0
    && $cft_obs_after['behind_cloudflare'] === false && $cft_obs_after['cf'] === 25, json_encode($cft_obs_after));
$GLOBALS['cft_options']['siemwp_ip_trust_observed']['dns'] = 'cf';
$r = siemwp_apply_ip_trust(cft_trust('auto', array(), 13));
cft_check('D auto => auto (otro cambio): no reinicia la observación', $r['status'] === 'applied' && siemwp_get_cloudflare_observation()['dns'] === 'cf');
unset($GLOBALS['cft_options']['siemwp_ip_trust_observed']);
// Lo que sigue parte de lo guardado en la revisión 12.
cft_set_trust(cft_trust('auto', array('192.52.193.0/24'), 12));

// Orden de revisiones cuando falta el site_id (en el payload o en lo guardado):
// solo un emparejamiento nuevo (ambos site_id presentes y distintos) lo omite.
function cft_trust_nosite($mode, $revision, array $proxies = array()) {
    return array('version' => 1, 'revision' => $revision, 'cloudflare' => $mode, 'proxies' => $proxies);
}
$GLOBALS['cft_synced'] = 0;
$r = siemwp_apply_ip_trust(cft_trust_nosite('off', 11));
cft_check('D payload sin site_id, revisión menor => stale_revision', $r === array('status' => 'stale_revision', 'revision' => 12)
    && siemwp_get_ip_trust()['cloudflare'] === 'auto' && $GLOBALS['cft_synced'] === 0, json_encode($r));
$r = siemwp_apply_ip_trust(cft_trust_nosite('off', 12));
cft_check('D payload sin site_id, misma revisión y otro valor => stale_revision', $r === array('status' => 'stale_revision', 'revision' => 12)
    && siemwp_get_ip_trust()['cloudflare'] === 'auto' && $GLOBALS['cft_synced'] === 0, json_encode($r));
$r = siemwp_apply_ip_trust(cft_trust_nosite('auto', 12, array('192.52.193.0/24')));
cft_check("D payload sin site_id, misma revisión y mismo valor efectivo => 'unchanged', no se reescribe ni sincroniza",
    $r === array('status' => 'unchanged', 'revision' => 12)
    && siemwp_get_ip_trust()['site_id'] === 'site-a' && $GLOBALS['cft_synced'] === 0, json_encode($r));
$r = siemwp_apply_ip_trust(cft_trust_nosite('auto', 12.0, array('192.52.193.0/24')));
cft_check("D misma revisión como float 12.0, mismo valor, sin site_id => 'unchanged' con revisión int", $r === array('status' => 'unchanged', 'revision' => 12)
    && $GLOBALS['cft_synced'] === 0, json_encode($r));
$r = siemwp_apply_ip_trust(cft_trust_nosite('off', 13));
cft_check('D payload sin site_id, revisión mayor => applied + sync', $r === array('status' => 'applied', 'revision' => 13)
    && siemwp_get_ip_trust()['cloudflare'] === 'off' && $GLOBALS['cft_synced'] === 1, json_encode($r));
// Ahora lo guardado no tiene site_id.
$r = siemwp_apply_ip_trust(cft_trust('on', array(), 12, 'site-a'));
cft_check('D guardado sin site_id, revisión menor con site_id => stale_revision', $r === array('status' => 'stale_revision', 'revision' => 13)
    && siemwp_get_ip_trust()['cloudflare'] === 'off', json_encode($r));
$r = siemwp_apply_ip_trust(cft_trust('on', array(), 13, 'site-a'));
cft_check('D guardado sin site_id, misma revisión y otro valor => stale_revision', $r === array('status' => 'stale_revision', 'revision' => 13)
    && siemwp_get_ip_trust()['cloudflare'] === 'off' && $GLOBALS['cft_synced'] === 1, json_encode($r));
// Emparejamiento nuevo: otro site_id no vacío gana aunque su revisión sea menor o igual.
$GLOBALS['cft_options']['siemwp_config'] = array('site_id' => 'site-b');
cft_set_trust(cft_trust('on', array(), 100, 'site-a'));
$r = siemwp_apply_ip_trust(cft_trust('off', array(), 5, 'site-b'));
cft_check('D emparejamiento nuevo (site-b, revisión 5 < 100) => applied + sync', $r === array('status' => 'applied', 'revision' => 5)
    && siemwp_get_ip_trust()['site_id'] === 'site-b' && siemwp_get_ip_trust()['cloudflare'] === 'off' && $GLOBALS['cft_synced'] === 2, json_encode($r));
$r = siemwp_apply_ip_trust(cft_trust_nosite('on', 4));
cft_check('D tras el emparejamiento, payload sin site_id y revisión menor => stale_revision', $r === array('status' => 'stale_revision', 'revision' => 5), json_encode($r));
$r = siemwp_apply_ip_trust(cft_trust('on', array(), 500, 'site-a'));
cft_check('D tras el emparejamiento, el site_id antiguo => site_mismatch', $r['status'] === 'site_mismatch' && siemwp_get_ip_trust()['cloudflare'] === 'off', json_encode($r));
cft_set_trust(cft_trust('on', array(), 100, 'site-a'));
$r = siemwp_apply_ip_trust(cft_trust('off', array(), 100, 'site-b'));
cft_check('D emparejamiento nuevo con la misma revisión y otro valor => applied', $r === array('status' => 'applied', 'revision' => 100)
    && siemwp_get_ip_trust()['site_id'] === 'site-b', json_encode($r));
$GLOBALS['cft_options']['siemwp_config'] = array();
cft_set_trust(cft_trust('on', array(), 100, 'site-a'));
$r = siemwp_apply_ip_trust(cft_trust('off', array(), 5, 'site-c'));
cft_check('D sin site_id local, otro site_id no vacío => applied (emparejamiento nuevo)', $r === array('status' => 'applied', 'revision' => 5)
    && siemwp_get_ip_trust()['site_id'] === 'site-c', json_encode($r));
$GLOBALS['cft_options']['siemwp_config'] = array('site_id' => 'site-a');
cft_set_trust(null);
// El ack conserva el tipo numérico de la revisión (float entero => int en 64 bits).
$r = siemwp_apply_ip_trust(cft_trust('auto', array(), 1762171234567.0));
cft_check('D ack de revisión en ms (float JSON) => applied con revisión numérica', $r['status'] === 'applied'
    && (PHP_INT_SIZE === 4 ? $r['revision'] === 1762171234567.0 : $r['revision'] === 1762171234567), json_encode($r) . ' ' . gettype($r['revision']));
$r = siemwp_apply_ip_trust(cft_trust('auto', array(), 1762171234567));
cft_check("D misma revisión como int tras guardarla desde float => 'unchanged'", $r['status'] === 'unchanged' && $r['revision'] == 1762171234567, json_encode($r));
cft_set_trust(null);

/* ------------------------------------------------------------------ */
/* E. Latch y guard de edge                                             */
/* ------------------------------------------------------------------ */
echo "\n== E. latch detrás de Cloudflare y guard de edge ==\n";
$t0 = 1762171200;
$cfdns = array('dns' => 'cf', 'dns_checked_at' => $t0);
cft_check('E observación normalizada con dns/dns_checked_at', siemwp_normalize_cloudflare_observation(array())['dns'] === ''
    && siemwp_normalize_cloudflare_observation(array())['dns_checked_at'] === 0
    && siemwp_normalize_cloudflare_observation(array('dns' => 'CF'))['dns'] === ''
    && siemwp_normalize_cloudflare_observation(array('dns' => 'other', 'dns_checked_at' => '5'))['dns'] === 'other'
    && siemwp_normalize_cloudflare_observation(array('dns' => 'other', 'dns_checked_at' => '5'))['dns_checked_at'] === 5);
$obs = $cfdns;
for ($i = 0; $i < 19; $i++) { $obs = siemwp_cloudflare_observation_step($obs, 'cf', $t0 + $i * 60); }
cft_check('E DNS cf + 19 muestras CF => sin latch', $obs['behind_cloudflare'] === false && $obs['cf'] === 19);
$obs = siemwp_cloudflare_observation_step($obs, 'cf', $t0 + 19 * 60);
cft_check('E DNS cf + 20 muestras CF al 100 % => latch', $obs['behind_cloudflare'] === true && $obs['latched_at'] === $t0 + 19 * 60 && $obs['dns'] === 'cf');
foreach (array('' => 'DNS sin confirmar', 'other' => "DNS 'other'") as $dns => $label) {
    $o = array('dns' => $dns);
    for ($i = 0; $i < 40; $i++) { $o = siemwp_cloudflare_observation_step($o, 'cf', $t0 + $i * 60); }
    cft_check('E ' . $label . ': 40 de 40 CF (100 %) => nunca latch', $o['behind_cloudflare'] === false && $o['latched_at'] === 0 && $o['cf'] === 40, json_encode($o));
}
// Sin proporción: con DNS cf basta con >= 20 muestras CF en la ventana; el
// tráfico directo al origen ('other', de cualquiera) no puede vetar el latch.
$mixed = $cfdns;
for ($i = 0; $i < 6; $i++) { $mixed = siemwp_cloudflare_observation_step($mixed, 'other', $t0 + $i); }
for ($i = 0; $i < 19; $i++) { $mixed = siemwp_cloudflare_observation_step($mixed, 'cf', $t0 + 10 + $i); }
cft_check('E DNS cf, 19 CF de 25 => sin latch (faltan muestras CF)', $mixed['behind_cloudflare'] === false && $mixed['cf'] === 19 && $mixed['other'] === 6, json_encode($mixed));
$mixed = siemwp_cloudflare_observation_step($mixed, 'cf', $t0 + 40);
cft_check('E DNS cf, 20 CF de 26 (76,9 %) => latch (sin umbral de proporción)', $mixed['behind_cloudflare'] === true && $mixed['latched_at'] === $t0 + 40, json_encode($mixed));
$flood = $cfdns;
for ($i = 0; $i < 500; $i++) { $flood = siemwp_cloudflare_observation_step($flood, 'other', $t0 + $i); }
for ($i = 0; $i < 19; $i++) { $flood = siemwp_cloudflare_observation_step($flood, 'cf', $t0 + 600 + $i); }
cft_check('E DNS cf, flood de 500 other + 19 CF => aún sin latch', $flood['behind_cloudflare'] === false && $flood['other'] === 500 && $flood['cf'] === 19, json_encode($flood));
$flood = siemwp_cloudflare_observation_step($flood, 'cf', $t0 + 700);
cft_check('E DNS cf, flood de 500 other no impide el latch: 20 CF de 520 (3,8 %) => latch', $flood['behind_cloudflare'] === true
    && $flood['latched_at'] === $t0 + 700 && $flood['cf'] === 20 && $flood['other'] === 500, json_encode($flood));
$inter = $cfdns;
$latched_at_cf = 0;
for ($i = 0, $cf_seen = 0; $i < 525 && $latched_at_cf === 0; $i++) {
    $kind = ($i % 25 === 24) ? 'cf' : 'other';
    $inter = siemwp_cloudflare_observation_step($inter, $kind, $t0 + $i);
    if ($kind === 'cf') { $cf_seen++; }
    if ($inter['behind_cloudflare']) { $latched_at_cf = $cf_seen; }
}
cft_check('E DNS cf, flood intercalado (1 CF cada 25) => latch exactamente con la 20.ª muestra CF', $latched_at_cf === 20 && $inter['other'] === 480, json_encode($inter));
$noflood = array('dns' => '');
for ($i = 0; $i < 500; $i++) { $noflood = siemwp_cloudflare_observation_step($noflood, 'other', $t0 + $i); }
for ($i = 0; $i < 40; $i++) { $noflood = siemwp_cloudflare_observation_step($noflood, 'cf', $t0 + 600 + $i); }
cft_check("E DNS '' + 40 CF (con o sin flood) => sin latch: el DNS sigue siendo obligatorio", $noflood['behind_cloudflare'] === false && $noflood['cf'] === 40, json_encode($noflood));

// siemwp_apply_cloudflare_dns_state(): paso puro del resultado DNS.
$ap_now = $t0 + 9000;
$ap_latched = array('version' => 1, 'window_start' => $ap_now - 100, 'cf' => 25, 'other' => 3, 'last_write' => $ap_now - 70, 'last_cf_at' => $ap_now - 70,
    'behind_cloudflare' => true, 'latched_at' => $ap_now - 500, 'dns' => 'cf', 'dns_checked_at' => $ap_now - 90000);
$a = siemwp_apply_cloudflare_dns_state(array(), 'cf', $ap_now);
cft_check("E apply: 'cf' sobre observación vacía => dns 'cf', comprobado ahora, sin latch", $a['dns'] === 'cf' && $a['dns_checked_at'] === $ap_now
    && $a['behind_cloudflare'] === false && $a['cf'] === 0, json_encode($a));
$a = siemwp_apply_cloudflare_dns_state(array_merge($ap_latched, array('behind_cloudflare' => false, 'latched_at' => 0, 'dns' => '')), 'cf', $ap_now);
cft_check("E apply: 'cf' con 25 CF y sin latch => no fija el latch (lo fija el muestreo)", $a['behind_cloudflare'] === false && $a['latched_at'] === 0
    && $a['dns'] === 'cf' && $a['cf'] === 25 && $a['other'] === 3, json_encode($a));
$a = siemwp_apply_cloudflare_dns_state($ap_latched, 'cf', $ap_now);
cft_check("E apply: 'cf' con latch => sigue, contadores intactos", $a['behind_cloudflare'] === true && $a['latched_at'] === $ap_now - 500
    && $a['dns_checked_at'] === $ap_now && $a['cf'] === 25 && $a['last_write'] === $ap_now - 70, json_encode($a));
$a = siemwp_apply_cloudflare_dns_state($ap_latched, 'other', $ap_now);
cft_check("E apply: 'other' con latch => suelta al momento (latched_at 0)", $a['behind_cloudflare'] === false && $a['latched_at'] === 0
    && $a['dns'] === 'other' && $a['dns_checked_at'] === $ap_now && $a['last_cf_at'] === $ap_now - 70, json_encode($a));
$a = siemwp_apply_cloudflare_dns_state($ap_latched, '', $ap_now);
cft_check("E apply: '' con latch y 'cf' previo => conserva 'cf' y el latch, reintento en 1 h", $a['behind_cloudflare'] === true && $a['dns'] === 'cf'
    && $a['dns_checked_at'] === $ap_now - 86400 + 3600, json_encode($a));
$a = siemwp_apply_cloudflare_dns_state(array_merge($ap_latched, array('behind_cloudflare' => false, 'latched_at' => 0, 'dns' => 'other')), '', $ap_now);
cft_check("E apply: '' con 'other' previo => conserva 'other', reintento en 1 h", $a['dns'] === 'other' && $a['behind_cloudflare'] === false
    && $a['dns_checked_at'] === $ap_now - 82800, json_encode($a));
$a = siemwp_apply_cloudflare_dns_state(array_merge($ap_latched, array('dns' => 'other')), '', $ap_now);
cft_check("E apply: '' sobre latch incoherente con 'other' guardado => se suelta", $a['behind_cloudflare'] === false && $a['latched_at'] === 0, json_encode($a));
foreach (array('CF', 'OTHER', null, 1, array('cf')) as $bad) {
    $a = siemwp_apply_cloudflare_dns_state($ap_latched, $bad, $ap_now);
    cft_check('E apply: resultado DNS no válido ' . json_encode($bad) . " => como ''", $a['dns'] === 'cf' && $a['behind_cloudflare'] === true
        && $a['dns_checked_at'] === $ap_now - 82800, json_encode($a));
}
$a = siemwp_apply_cloudflare_dns_state('basura', 'other', $ap_now);
cft_check("E apply: observación corrupta => normalizada + dns 'other'", $a['dns'] === 'other' && $a['behind_cloudflare'] === false && $a['cf'] === 0
    && $a['dns_checked_at'] === $ap_now, json_encode($a));
$later = siemwp_cloudflare_observation_step($obs, 'other', $t0 + 86400 + 120);
cft_check('E ventana de 24 h: contadores a cero, el latch sigue', $later['cf'] === 0 && $later['other'] === 1 && $later['behind_cloudflare'] === true
    && $later['latched_at'] === $obs['latched_at'] && $later['window_start'] === $t0 + 86400 + 120);
$released = siemwp_cloudflare_observation_step($obs, 'other', $obs['last_cf_at'] + 7 * 86400 + 1);
cft_check('E 7 días (+1 s) sin tráfico CF => se suelta', $released['behind_cloudflare'] === false && $released['latched_at'] === 0);
$kept = siemwp_cloudflare_observation_step($obs, 'other', $obs['last_cf_at'] + 7 * 86400);
cft_check('E justo 7 días sin tráfico CF => sigue', $kept['behind_cloudflare'] === true);
$o = $obs;
$o['dns'] = 'other';
$o = siemwp_cloudflare_observation_step($o, 'cf', $t0 + 20 * 60);
cft_check("E latch + DNS 'other' => se suelta aunque el tráfico sea 100 % CF", $o['behind_cloudflare'] === false && $o['latched_at'] === 0 && $o['cf'] === 21, json_encode($o));
for ($i = 1; $i <= 30; $i++) { $o = siemwp_cloudflare_observation_step($o, 'cf', $t0 + 20 * 60 + $i); }
cft_check("E tras soltarse por DNS, 51 de 51 CF con DNS 'other' no vuelve a fijarlo", $o['behind_cloudflare'] === false, json_encode($o));
$o['dns'] = 'cf';
$o = siemwp_cloudflare_observation_step($o, 'cf', $t0 + 20 * 60 + 31);
cft_check('E el DNS vuelve a Cloudflare => vuelve a fijarlo', $o['behind_cloudflare'] === true && $o['latched_at'] === $t0 + 20 * 60 + 31, json_encode($o));
$o = $obs;
$o['dns'] = '';
$o = siemwp_cloudflare_observation_step($o, 'other', $t0 + 20 * 60);
cft_check("E latch + DNS '' (no resuelve) => sigue", $o['behind_cloudflare'] === true && $o['latched_at'] === $obs['latched_at'], json_encode($o));
$o = siemwp_cloudflare_observation_step(array_merge($obs, array('last_cf_at' => 0)), 'other', $t0 + 20 * 60);
cft_check('E latch sin last_cf_at (estado corrupto) + muestra other => se suelta', $o['behind_cloudflare'] === false, json_encode($o));

// Clasificación y muestreo real (siemwp_record_cloudflare_observation es una
// vez por petición: aquí se prueba la clasificación y el paso por separado).
cft_set_trust(null);
$classify = array(
    'cf' => array('REMOTE_ADDR' => $EDGE, 'HTTP_CF_CONNECTING_IP' => $CLIENT),
    'other' => array('REMOTE_ADDR' => $CLIENT),
    '' => array('REMOTE_ADDR' => $EDGE, 'HTTP_CF_CONNECTING_IP' => $CLIENT, 'HTTP_CF_WORKER' => 'w.example'),
);
foreach ($classify as $expected => $server) {
    cft_set_server($server);
    cft_check('E clasificación ' . json_encode($server) . " => '" . $expected . "'", siemwp_classify_cloudflare_observation() === $expected);
}
foreach (array(
    'cross-zone Worker (CF-Connecting-IP dentro de CF)' => array('REMOTE_ADDR' => $EDGE, 'HTTP_CF_CONNECTING_IP' => '2a06:98c0:3600::103'),
    'CF sin CF-Connecting-IP' => array('REMOTE_ADDR' => $EDGE),
    'loopback directo' => array('REMOTE_ADDR' => '127.0.0.1'),
) as $label => $server) {
    cft_set_server($server);
    cft_check('E no cuenta: ' . $label, siemwp_classify_cloudflare_observation() === '');
}
cft_set_server(array('REMOTE_ADDR' => '10.0.0.5', 'HTTP_X_FORWARDED_FOR' => $CLIENT . ', ' . $EDGE, 'HTTP_CF_CONNECTING_IP' => $CLIENT));
cft_check('E LB privado delante de CF cuenta como cf', siemwp_classify_cloudflare_observation() === 'cf');

cft_set_server(array('REMOTE_ADDR' => $EDGE, 'HTTP_CF_CONNECTING_IP' => $CLIENT));
$GLOBALS['cft_options']['siemwp_ip_trust_observed'] = array('version' => 1, 'window_start' => time() - 100, 'cf' => 3, 'other' => 0, 'last_write' => time() - 10, 'last_cf_at' => time() - 10, 'behind_cloudflare' => false, 'latched_at' => 0);
siemwp_record_cloudflare_observation();
cft_check('E escritura como mucho una vez por minuto', $GLOBALS['cft_options']['siemwp_ip_trust_observed']['cf'] === 3);

// siemwp_site_behind_cloudflare / siemwp_ip_is_proxy_edge.
$GLOBALS['cft_options']['siemwp_ip_trust_observed'] = array('version' => 1, 'window_start' => time(), 'cf' => 30, 'other' => 0, 'last_write' => time(), 'last_cf_at' => time() - 60, 'behind_cloudflare' => true, 'latched_at' => time() - 3600, 'dns' => 'other', 'dns_checked_at' => time() - 60);
cft_set_trust(null);
cft_check("E auto + latch guardado pero DNS 'other' => no detrás de CF ni edge", siemwp_site_behind_cloudflare() === false && siemwp_ip_is_proxy_edge($EDGE) === false);
$GLOBALS['cft_options']['siemwp_ip_trust_observed']['dns'] = '';
cft_check("E auto + latch con DNS '' (latch anterior / sin resolver) => detrás de CF", siemwp_site_behind_cloudflare() === true);
$GLOBALS['cft_options']['siemwp_ip_trust_observed']['dns'] = 'cf';
cft_check('E auto + latch + DNS cf => detrás de CF', siemwp_site_behind_cloudflare() === true);
cft_set_trust(cft_trust('on'));
$GLOBALS['cft_options']['siemwp_ip_trust_observed']['dns'] = 'other';
cft_check("E modo on con DNS 'other' => sigue detrás de CF (decisión del panel)", siemwp_site_behind_cloudflare() === true);
$GLOBALS['cft_options']['siemwp_ip_trust_observed']['dns'] = 'cf';
cft_set_trust(null);
cft_check('E guard de edge: edge CF IPv4/IPv6/mapped', siemwp_ip_is_proxy_edge($EDGE) && siemwp_ip_is_proxy_edge($EDGE6) && siemwp_ip_is_proxy_edge('::ffff:' . $EDGE));
cft_check('E guard de edge: la IP real del cliente se bloquea', siemwp_ip_is_proxy_edge($CLIENT) === false);
cft_set_trust(cft_trust('auto', array('192.52.193.0/24')));
cft_check('E guard de edge: proxy del panel con latch', siemwp_ip_is_proxy_edge('192.52.193.3') === true);
cft_set_trust(cft_trust('off', array('192.52.193.0/24')));
cft_check('E modo off: nunca detrás de CF ni edge', siemwp_site_behind_cloudflare() === false && siemwp_ip_is_proxy_edge($EDGE) === false);
$GLOBALS['cft_options']['siemwp_ip_trust_observed']['last_cf_at'] = time() - 8 * 86400;
cft_set_trust(null);
cft_check('E latch caducado (8 días) => no', siemwp_site_behind_cloudflare() === false && siemwp_ip_is_proxy_edge($EDGE) === false);
cft_set_trust(cft_trust('on'));
cft_check('E modo on fuerza detrás de CF', siemwp_site_behind_cloudflare() === true && siemwp_ip_is_proxy_edge($EDGE) === true);
unset($GLOBALS['cft_options']['siemwp_ip_trust_observed']);
cft_set_trust(null);
cft_check('E sin latch: los edges (Workers/WARP) se siguen bloqueando', siemwp_ip_is_proxy_edge($EDGE) === false);
$report = siemwp_get_ip_resolution_report();
cft_check('E informe ip_resolution', array_keys($report) === array('version', 'mode', 'behind_cloudflare', 'cf_share', 'sample', 'cf_ranges_version', 'proxies_count', 'ip_trust_revision')
    && $report['mode'] === 'auto' && $report['behind_cloudflare'] === false && $report['cf_share'] === null && $report['sample'] === 0
    && $report['cf_ranges_version'] === SIEMWP_CF_RANGES_VERSION, json_encode($report));
cft_set_trust(cft_trust('auto', array(), 1762171234567));
$report = siemwp_get_ip_resolution_report();
cft_check('E informe: ip_trust_revision conserva el tipo numérico (int en 64 bits)', $report['ip_trust_revision'] === 1762171234567
    || (PHP_INT_SIZE === 4 && $report['ip_trust_revision'] === 1762171234567.0), var_export($report['ip_trust_revision'], true));
cft_set_trust(null);

// Clasificación con REMOTE_ADDR privada/loopback (LB o proxy local delante de PHP).
cft_set_trust(null);
foreach (array(
    array('LB privado + XFF con IP pública no CF', array('REMOTE_ADDR' => '10.0.0.5', 'HTTP_X_FORWARDED_FOR' => $CLIENT, 'HTTP_CF_CONNECTING_IP' => $CLIENT), 'other'),
    array('LB privado + XFF con edge CF falso a la izquierda y pública no CF al final', array('REMOTE_ADDR' => '10.0.0.5', 'HTTP_X_FORWARDED_FOR' => $EDGE . ', ' . $SPOOF, 'HTTP_CF_CONNECTING_IP' => $CLIENT), 'other'),
    array('loopback + XFF con IP pública no CF', array('REMOTE_ADDR' => '127.0.0.1', 'HTTP_X_FORWARDED_FOR' => $CLIENT), 'other'),
    array('LB privado + XFF solo con saltos privados', array('REMOTE_ADDR' => '10.0.0.5', 'HTTP_X_FORWARDED_FOR' => '192.168.1.7, 10.0.0.9', 'HTTP_CF_CONNECTING_IP' => $CLIENT), ''),
    array('LB privado sin XFF', array('REMOTE_ADDR' => '10.0.0.5', 'HTTP_CF_CONNECTING_IP' => $CLIENT), ''),
    array('LB privado + XFF de más de 4096 bytes', array('REMOTE_ADDR' => '10.0.0.5', 'HTTP_X_FORWARDED_FOR' => str_repeat('192.31.196.1, ', 410) . $EDGE, 'HTTP_CF_CONNECTING_IP' => $CLIENT), ''),
    array('LB privado + edge CF + CF-Worker', array('REMOTE_ADDR' => '10.0.0.5', 'HTTP_X_FORWARDED_FOR' => $EDGE, 'HTTP_CF_CONNECTING_IP' => $CLIENT, 'HTTP_CF_WORKER' => 'w.example'), ''),
    array('LB privado + edge CF + CF-Connecting-IP privada', array('REMOTE_ADDR' => '10.0.0.5', 'HTTP_X_FORWARDED_FOR' => $EDGE, 'HTTP_CF_CONNECTING_IP' => '10.1.1.1'), ''),
    array('LB privado + edge CF sin CF-Connecting-IP', array('REMOTE_ADDR' => '10.0.0.5', 'HTTP_X_FORWARDED_FOR' => $CLIENT . ', ' . $EDGE), ''),
) as $c) {
    cft_set_server($c[1]);
    $got = siemwp_classify_cloudflare_observation();
    cft_check("E clasificación: " . $c[0] . " => '" . $c[2] . "'", $got === $c[2], var_export($got, true));
}
// Sin confianza automática en saltos privados: el LB solo cuenta si está declarado.
$GLOBALS['cft_trust_private'] = false;
cft_set_server(array('REMOTE_ADDR' => '10.0.0.5', 'HTTP_X_FORWARDED_FOR' => $CLIENT . ', ' . $EDGE, 'HTTP_CF_CONNECTING_IP' => $CLIENT));
cft_check("E clasificación: LB privado no declarado sin siemwp_trust_private_proxies => ''", siemwp_classify_cloudflare_observation() === '');
cft_set_server(array('REMOTE_ADDR' => '10.0.0.5', 'HTTP_X_FORWARDED_FOR' => $SPOOF));
cft_check("E clasificación: LB privado no declarado + XFF pública => '' (no cuenta como other)", siemwp_classify_cloudflare_observation() === '');
cft_set_trust(cft_trust('auto', array('10.0.0.0/16')));
cft_set_server(array('REMOTE_ADDR' => '10.0.0.5', 'HTTP_X_FORWARDED_FOR' => $CLIENT . ', ' . $EDGE, 'HTTP_CF_CONNECTING_IP' => $CLIENT));
cft_check("E clasificación: LB privado declarado como proxy del panel => 'cf'", siemwp_classify_cloudflare_observation() === 'cf');
cft_set_server(array('REMOTE_ADDR' => '10.0.0.5', 'HTTP_X_FORWARDED_FOR' => $SPOOF));
cft_check("E clasificación: LB privado declarado + XFF pública no CF => 'other'", siemwp_classify_cloudflare_observation() === 'other');
$GLOBALS['cft_trust_private'] = true;
cft_set_trust(null);

// Sin suelta por proporción: un flood directo al origen (tráfico 'other') no
// suelta el latch de una web cuyo DNS sigue en Cloudflare; solo el DNS o 7 días
// sin ninguna muestra CF lo sueltan.
$hnow = $t0 + 5000;
$hbase = array('version' => 1, 'window_start' => $hnow - 1000, 'last_write' => $hnow - 120, 'last_cf_at' => $hnow - 60, 'behind_cloudflare' => true,
    'latched_at' => $hnow - 900, 'dns' => 'cf', 'dns_checked_at' => $hnow - 3600);
foreach (array(array(9, 10), array(0, 50), array(0, 0)) as $counts) {
    $h = siemwp_cloudflare_observation_step(array_merge($hbase, array('cf' => $counts[0], 'other' => $counts[1])), 'other', $hnow);
    cft_check('E sin suelta por proporción: latch + ' . $counts[0] . ' CF de ' . ($counts[0] + $counts[1] + 1) . " (DNS cf, último CF hace 60 s) => sigue",
        $h['behind_cloudflare'] === true && $h['latched_at'] === $hnow - 900 && $h['other'] === $counts[1] + 1, json_encode($h));
}
$h = array_merge($hbase, array('cf' => 0, 'other' => 0));
for ($i = 1; $i <= 500; $i++) { $h = siemwp_cloudflare_observation_step($h, 'other', $hnow + $i * 60); }
cft_check('E flood directo al origen (500 other, 0 % CF en la ventana, < 7 días) => sigue', $h['behind_cloudflare'] === true && $h['cf'] === 0 && $h['other'] === 500, json_encode($h));
$h = siemwp_cloudflare_observation_step($h, 'other', $hbase['last_cf_at'] + 7 * 86400 + 1);
cft_check('E ... y solo se suelta a los 7 días sin muestras CF', $h['behind_cloudflare'] === false && $h['latched_at'] === 0, json_encode($h));

/* ------------------------------------------------------------------ */
/* F. Bootstrap real como auto_prepend_file (sin ABSPATH)               */
/* ------------------------------------------------------------------ */
echo "\n== F. firewall/bootstrap.php auto_prepend_file ==\n";
function cft_rmtree($path) {
    if (is_file($path) || is_link($path)) { @unlink($path); return; }
    foreach ((array) @scandir($path) as $entry) {
        if ($entry !== '.' && $entry !== '..') { cft_rmtree($path . '/' . $entry); }
    }
    @rmdir($path);
}
$cft_bootstrap = str_replace("\r\n", "\n", (string) file_get_contents($cft_repo . '/firewall/bootstrap.php'));
$cft_bootstrap = str_replace("if (PHP_SAPI === 'cli') {\n            return;\n        }", "if (false) {\n            return;\n        }", $cft_bootstrap, $cft_cli_cut);
$cft_ranges_src = (string) file_get_contents($cft_repo . '/includes/cloudflare-ranges.php');

/**
 * Crea una web mínima con el árbol del plugin. $ranges: 'full', 'missing' o 'half'.
 */
function cft_fixture($ranges) {
    global $cft_repo, $cft_bootstrap, $cft_ranges_src;
    $root = rtrim(sys_get_temp_dir(), '/\\') . '/siem-wordpress-cft-' . bin2hex(random_bytes(6));
    $plugin = $root . '/wp-content/plugins/siem-wordpress';
    $ok = @mkdir($plugin . '/firewall', 0700, true)
        && @mkdir($plugin . '/includes', 0700, true)
        && @mkdir($root . '/wp-content/uploads/siem-wordpress-data/firewall', 0700, true)
        && copy($cft_repo . '/includes/ip-target.php', $plugin . '/includes/ip-target.php')
        && file_put_contents($plugin . '/firewall/bootstrap.php', $cft_bootstrap) !== false
        && file_put_contents($root . '/wp-load.php', "<?php\n") !== false
        && file_put_contents($root . '/index.php', "<?php echo 'ENTRY_REACHED';\n") !== false;
    if ($ok && $ranges === 'full') {
        $ok = file_put_contents($plugin . '/includes/cloudflare-ranges.php', $cft_ranges_src) !== false;
    } elseif ($ok && $ranges === 'half') {
        // Copia interrumpida a mitad de una función: error de sintaxis.
        $ok = file_put_contents($plugin . '/includes/cloudflare-ranges.php', substr($cft_ranges_src, 0, (int) (strlen($cft_ranges_src) / 2))) !== false;
    }
    return $ok ? $root : '';
}
function cft_prepend($root, $label, array $server, array $state, $expect, $shown_ip = null) {
    $state = array_merge(array('whitelist' => array(), 'blocked_ips' => array(), 'trusted_proxies' => array(), 'trust_private_proxies' => true), $state);
    file_put_contents($root . '/wp-content/uploads/siem-wordpress-data/firewall/blocks.php', '<?php return ' . var_export($state, true) . ';');
    clearstatcache();
    $env = array_merge(array('REQUEST_URI' => '/', 'QUERY_STRING' => '', 'PATH' => (string) getenv('PATH')), $server);
    $pipes = array();
    $process = proc_open(
        escapeshellarg(PHP_BINARY) . ' -d display_errors=1 -d error_reporting=-1 -d auto_prepend_file=' . escapeshellarg($root . '/wp-content/plugins/siem-wordpress/firewall/bootstrap.php') . ' ' . escapeshellarg($root . '/index.php'),
        array(0 => array('pipe', 'r'), 1 => array('pipe', 'w'), 2 => array('pipe', 'w')),
        $pipes, $root, $env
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
    cft_check("F $label => $expect" . ($shown_ip !== null ? " ($shown_ip)" : ''), $ok, 'rc=' . $code . ' out=' . substr(strip_tags($out), 0, 160) . ' err=' . substr($err, 0, 200));
}
function cft_blocks(array $targets) {
    $out = array();
    foreach ($targets as $t) { $out[$t] = array('expires_at' => 0, 'reason' => 'test', 'blocked_at' => '2026-11-03 10:00:00'); }
    return $out;
}
$latched = array('mode' => 'auto', 'proxies' => array(), 'behind_cloudflare' => true);
$unlatched = array('mode' => 'auto', 'proxies' => array(), 'behind_cloudflare' => false);
$s_cf = array('REMOTE_ADDR' => $EDGE, 'HTTP_CF_CONNECTING_IP' => $CLIENT, 'HTTP_X_FORWARDED_FOR' => $SPOOF);
$s_worker = array('REMOTE_ADDR' => $EDGE, 'HTTP_CF_CONNECTING_IP' => $CLIENT, 'HTTP_CF_WORKER' => 'w.example');

cft_check('F parche CLI del bootstrap aplicado', $cft_cli_cut === 1);
$root = cft_fixture('full');
cft_check('F fixture completa creada', $root !== '');
if ($root !== '' && $cft_cli_cut === 1) {
    cft_prepend($root, 'CF: cliente real bloqueado', $s_cf, array('blocked_ips' => cft_blocks(array($CLIENT)), 'ip_trust' => $unlatched), 'block', $CLIENT);
    cft_prepend($root, 'CF: XFF falsificada bloqueada no cuenta', $s_cf, array('blocked_ips' => cft_blocks(array($SPOOF)), 'ip_trust' => $unlatched), 'pass');
    cft_prepend($root, 'CF: cliente real en whitelist', $s_cf, array('blocked_ips' => cft_blocks(array($CLIENT)), 'whitelist' => array($CLIENT), 'ip_trust' => $unlatched), 'pass');
    cft_prepend($root, 'estado sin ip_trust => auto', $s_cf, array('blocked_ips' => cft_blocks(array($CLIENT))), 'block', $CLIENT);
    cft_prepend($root, 'modo off => edge', $s_cf, array('blocked_ips' => cft_blocks(array($CLIENT)), 'ip_trust' => array('mode' => 'off', 'proxies' => array(), 'behind_cloudflare' => false)), 'pass');
    cft_prepend($root, 'CF-Connecting-IP falsificado desde no-CF', array('REMOTE_ADDR' => $SPOOF, 'HTTP_CF_CONNECTING_IP' => $CLIENT), array('blocked_ips' => cft_blocks(array($SPOOF)), 'ip_trust' => $unlatched), 'block', $SPOOF);
    cft_prepend($root, 'Worker sin latch: edge bloqueado se aplica', $s_worker, array('blocked_ips' => cft_blocks(array($EDGE)), 'ip_trust' => $unlatched), 'block', $EDGE);
    cft_prepend($root, 'Worker con latch: edge bloqueado se ignora', $s_worker, array('blocked_ips' => cft_blocks(array($EDGE)), 'ip_trust' => $latched), 'pass');
    cft_prepend($root, 'Worker con latch: CIDR dentro de CF se ignora', $s_worker, array('blocked_ips' => cft_blocks(array('172.64.0.0/13')), 'ip_trust' => $latched), 'pass');
    cft_prepend($root, 'Worker con latch: bloqueo más ancho que CF se aplica', $s_worker, array('blocked_ips' => cft_blocks(array('172.64.0.0/13', '172.0.0.0/8')), 'ip_trust' => $latched), 'block', $EDGE);
    cft_prepend($root, 'latch y REMOTE_ADDR fuera de CF: sin exención', array('REMOTE_ADDR' => '192.52.193.1'), array('blocked_ips' => cft_blocks(array('192.52.193.1')), 'ip_trust' => $latched), 'block', '192.52.193.1');
    cft_prepend($root, 'pseudo-IPv4 => CF-Connecting-IPv6 bloqueada', array('REMOTE_ADDR' => $EDGE, 'HTTP_CF_CONNECTING_IP' => '240.16.0.1', 'HTTP_CF_CONNECTING_IPV6' => $CLIENT6), array('blocked_ips' => cft_blocks(array('2620:4f:8000::/48')), 'ip_trust' => $unlatched), 'block', $CLIENT6);
    cft_prepend($root, 'LB privado delante de CF', array('REMOTE_ADDR' => '10.0.0.5', 'HTTP_X_FORWARDED_FOR' => $SPOOF . ', ' . $EDGE, 'HTTP_CF_CONNECTING_IP' => $CLIENT), array('blocked_ips' => cft_blocks(array($CLIENT)), 'ip_trust' => $unlatched), 'block', $CLIENT);
    cft_prepend($root, 'proxy del panel recorre XFF', array('REMOTE_ADDR' => '192.52.193.1', 'HTTP_X_FORWARDED_FOR' => $CLIENT), array('blocked_ips' => cft_blocks(array($CLIENT)), 'ip_trust' => array('mode' => 'auto', 'proxies' => array('192.52.193.0/24'), 'behind_cloudflare' => false)), 'block', $CLIENT);
}
cft_rmtree($root);

foreach (array('missing' => 'ausente', 'half' => 'a medias') as $mode => $label) {
    $root = cft_fixture($mode);
    if ($root === '' || $cft_cli_cut !== 1) {
        cft_check('F fixture con rangos ' . $label, false);
        continue;
    }
    cft_prepend($root, 'rangos ' . $label . ': sin rama CF (edge) y 200', $s_cf, array('blocked_ips' => cft_blocks(array($CLIENT)), 'ip_trust' => $latched), 'pass');
    cft_prepend($root, 'rangos ' . $label . ': bloqueo del edge sigue (sin exención)', $s_cf, array('blocked_ips' => cft_blocks(array($EDGE)), 'ip_trust' => $latched), 'block', $EDGE);
    cft_rmtree($root);
}

/* ------------------------------------------------------------------ */
/* G. ip-utils real en subprocesos (tabla de funciones limpia)          */
/* ------------------------------------------------------------------ */
echo "\n== G. ip-utils en subproceso: rangos ausentes, escritura del latch, DNS ==\n";
/*
 * Script hijo autónomo (no puede ser este fichero: sus stubs se declaran en
 * tiempo de compilación). Lee el contexto de CFT_CTX y solo imprime un JSON;
 * cualquier salida de la carga o de las llamadas queda en 'leak'.
 */
$cft_child_src = <<<'CFTCHILD'
<?php
$ctx = json_decode((string) getenv('CFT_CTX'), true);
if (!is_array($ctx)) { echo 'NO_CTX'; exit(3); }
define('ABSPATH', '/srv/wp/');
function c_server(array $server) {
    foreach (array_keys($_SERVER) as $k) {
        if ($k === 'REMOTE_ADDR' || strpos((string) $k, 'HTTP_') === 0) { unset($_SERVER[$k]); }
    }
    foreach ($server as $k => $v) { $_SERVER[$k] = $v; }
}
c_server(array());
$GLOBALS['c_ctx'] = $ctx;
$GLOBALS['c_options'] = isset($ctx['options']) && is_array($ctx['options']) ? $ctx['options'] : array();
$GLOBALS['c_writes'] = array();
$GLOBALS['c_synced'] = 0;
$GLOBALS['c_actions'] = array();
$GLOBALS['c_log'] = array();
// ctx['cache']: emula la caché de objetos de WordPress (alloptions cargado al
// arrancar). get_option() lee de la copia en caché; wp_cache_delete('alloptions')
// la tira y la siguiente lectura va a la "base de datos" (c_options).
$GLOBALS['c_cache'] = !empty($ctx['cache']) ? $GLOBALS['c_options'] : null;
$GLOBALS['c_cache_deletes'] = array();
function get_option($name, $default = false) {
    if (is_array($GLOBALS['c_cache'])) {
        return array_key_exists($name, $GLOBALS['c_cache']) ? $GLOBALS['c_cache'][$name] : $default;
    }
    return array_key_exists($name, $GLOBALS['c_options']) ? $GLOBALS['c_options'][$name] : $default;
}
function update_option($name, $value, $autoload = null) {
    $GLOBALS['c_options'][$name] = $value;
    if (is_array($GLOBALS['c_cache'])) { $GLOBALS['c_cache'][$name] = $value; }
    $GLOBALS['c_writes'][] = $name;
    return true;
}
if (!empty($ctx['cache'])) {
    function wp_cache_delete($key, $group = '') {
        $GLOBALS['c_cache_deletes'][] = array($key, $group, count($GLOBALS['c_dns_calls']));
        if ($key === 'alloptions' && $group === 'options') { $GLOBALS['c_cache'] = null; }
        return true;
    }
}
$GLOBALS['c_dns_calls'] = array();
// 'siemwp_cloudflare_dns_addresses': se anota el host pedido y se devuelve la
// lista de ctx['dns'] (null => resolución real; solo se usa con hosts IP).
// ctx['dns_mutate']: otra petición escribe la observación (solo en la "base de
// datos", no en la caché de este proceso) mientras se resuelve el DNS.
function apply_filters($tag, $value, ...$args) {
    if ($tag === 'siemwp_cloudflare_dns_addresses') {
        $GLOBALS['c_dns_calls'][] = isset($args[0]) ? $args[0] : null;
        if (isset($GLOBALS['c_ctx']['dns_mutate'])) {
            $GLOBALS['c_options']['siemwp_ip_trust_observed'] = $GLOBALS['c_ctx']['dns_mutate'];
        }
        return array_key_exists('dns', $GLOBALS['c_ctx']) ? $GLOBALS['c_ctx']['dns'] : $value;
    }
    return $value;
}
// Resolutores falsos: solo si la función NO existe (php -d disable_functions)
// y en PHP >= 8.0 (antes una función deshabilitada no se puede redeclarar).
// ctx['rec'] / case['rec']: {'A+AAAA': respuesta, 'A': respuesta, 'nss': respuesta}.
$GLOBALS['c_rec_calls'] = array();
if (!empty($ctx['stub_dns_get_record']) && PHP_VERSION_ID >= 80000 && !function_exists('dns_get_record')) {
    function dns_get_record($hostname, $type = DNS_ANY, &$authns = null, &$addtl = null, $raw = false) {
        $key = $type === (DNS_A | DNS_AAAA) ? 'A+AAAA' : ($type === DNS_A ? 'A' : (string) $type);
        $GLOBALS['c_rec_calls'][] = 'dns:' . $key . ':' . $hostname;
        $rec = isset($GLOBALS['c_ctx']['rec']) ? $GLOBALS['c_ctx']['rec'] : array();
        return array_key_exists($key, $rec) ? $rec[$key] : false;
    }
}
if (!empty($ctx['stub_gethostbynamel']) && PHP_VERSION_ID >= 80000 && !function_exists('gethostbynamel')) {
    function gethostbynamel($hostname) {
        $GLOBALS['c_rec_calls'][] = 'nss:' . $hostname;
        $rec = isset($GLOBALS['c_ctx']['rec']) ? $GLOBALS['c_ctx']['rec'] : array();
        return array_key_exists('nss', $rec) ? $rec['nss'] : false;
    }
}
function siemwp_log($message, $prefix = '') { $GLOBALS['c_log'][] = (string) $message; }
class SIEMWP_Firewall_Manager {
    public static function get_instance() { return new self(); }
    public function sync_from_options() { $GLOBALS['c_synced']++; return true; }
}
$c_hooks = isset($ctx['hooks']) ? $ctx['hooks'] : 'none';
if ($c_hooks !== 'none') {
    function add_action($hook, $callback, $priority = 10, $args = 1) {
        $GLOBALS['c_actions'][] = array($hook, is_string($callback) ? $callback : 'closure', $priority);
        return true;
    }
    function did_action($hook) { return ($GLOBALS['c_ctx']['hooks'] === 'post_init' && $hook === 'init') ? 1 : 0; }
}
if (!empty($ctx['cron'])) {
    function wp_doing_cron() { return true; }
}
// Cron de WordPress: sin 'schedule' el hijo no tiene wp_schedule_* y el
// muestreo resuelve el DNS en línea (fallback de entornos sin cron).
$GLOBALS['c_scheduled'] = array();
$GLOBALS['c_next_calls'] = 0;
if (!empty($ctx['schedule'])) {
    $GLOBALS['c_next'] = !empty($ctx['next_scheduled']) ? time() + 30 : false;
    function wp_next_scheduled($hook, $args = array()) {
        $GLOBALS['c_next_calls']++;
        return $hook === 'siemwp_cloudflare_dns_check' ? $GLOBALS['c_next'] : false;
    }
    function wp_schedule_single_event($timestamp, $hook, $args = array(), $wp_error = false) {
        $GLOBALS['c_scheduled'][] = array($hook, (int) $timestamp);
        if ($hook === 'siemwp_cloudflare_dns_check') { $GLOBALS['c_next'] = (int) $timestamp; }
        return true;
    }
}
// Valor 'home' guardado en la base de datos (wp_load_alloptions): null => sin clave.
if (!empty($ctx['alloptions'])) {
    function wp_load_alloptions($force_cache = false) {
        $stored = array_key_exists('stored_home', $GLOBALS['c_ctx']) ? $GLOBALS['c_ctx']['stored_home'] : null;
        return $stored === null ? array('siteurl' => 'https://ignored.example') : array('home' => $stored, 'siteurl' => 'https://ignored.example');
    }
}
if (!empty($ctx['unslash'])) {
    function wp_unslash($value) { return is_string($value) ? stripslashes($value) : $value; }
}
if (isset($ctx['home'])) {
    function home_url($path = '') { return $GLOBALS['c_ctx']['home']; }
    function wp_parse_url($url, $component = -1) { return parse_url($url, $component); }
    if (isset($ctx['site'])) {
        function site_url($path = '') { return $GLOBALS['c_ctx']['site']; }
    }
}
$out = array();
ob_start();
try {
    require $ctx['ip_utils'];
    if ($ctx['mode'] === 'ranges') {
        $out['has_cf'] = function_exists('siemwp_ip_is_cloudflare');
        $out['cases'] = array();
        foreach ($ctx['cases'] as $case) {
            if ($case['trust'] === null) { unset($GLOBALS['c_options']['siemwp_ip_trust']); } else { $GLOBALS['c_options']['siemwp_ip_trust'] = $case['trust']; }
            siemwp_reset_ip_trust_cache();
            c_server($case['server']);
            $out['cases'][] = array(
                'principal' => siemwp_resolve_client_ip(),
                'candidates' => siemwp_resolve_client_ip_candidates(),
                'edge' => siemwp_ip_is_proxy_edge($case['server']['REMOTE_ADDR']),
                'classify' => siemwp_classify_cloudflare_observation(),
                'behind' => siemwp_site_behind_cloudflare(),
            );
        }
        $report = siemwp_get_ip_resolution_report();
        $out['report_ranges'] = $report['cf_ranges_version'];
        $before = count($GLOBALS['c_writes']);
        siemwp_record_cloudflare_observation();
        $out['record_writes'] = count($GLOBALS['c_writes']) - $before;
    } elseif ($ctx['mode'] === 'record') {
        c_server($ctx['server']);
        siemwp_record_cloudflare_observation();
        $out['writes'] = $GLOBALS['c_writes'];
        $out['observed'] = get_option('siemwp_ip_trust_observed', null);
        $out['synced_before_init'] = $GLOBALS['c_synced'];
        $out['actions'] = $GLOBALS['c_actions'];
        foreach ($GLOBALS['c_actions'] as $action) {
            if ($action[0] === 'init' && is_callable($action[1])) { call_user_func($action[1]); }
        }
        $out['synced_after_init'] = $GLOBALS['c_synced'];
    } elseif ($ctx['mode'] === 'dnscheck') {
        // El evento de cron tal cual lo engancha siem-wordpress.php.
        siemwp_run_cloudflare_dns_check();
        $out['writes'] = $GLOBALS['c_writes'];
        $out['observed'] = get_option('siemwp_ip_trust_observed', null);
        $out['synced'] = $GLOBALS['c_synced'];
    } elseif ($ctx['mode'] === 'chainhop') {
        $out['cases'] = array();
        foreach ($ctx['cases'] as $xff) {
            c_server(array('REMOTE_ADDR' => '10.0.0.5', 'HTTP_X_FORWARDED_FOR' => $xff));
            $out['cases'][] = siemwp_cloudflare_chain_hop(array(), true);
        }
    } elseif ($ctx['mode'] === 'dns') {
        $out['idn'] = function_exists('idn_to_ascii');
        $out['cases'] = array();
        foreach ($ctx['cases'] as $case) {
            $GLOBALS['c_ctx']['home'] = $case['home'];
            $GLOBALS['c_ctx']['dns'] = $case['dns'];
            if (array_key_exists('stored', $case)) { $GLOBALS['c_ctx']['stored_home'] = $case['stored']; }
            if (array_key_exists('rec', $case)) { $GLOBALS['c_ctx']['rec'] = $case['rec']; }
            $GLOBALS['c_dns_calls'] = array();
            $GLOBALS['c_rec_calls'] = array();
            $out['cases'][] = array('state' => siemwp_cloudflare_dns_state(), 'hosts' => $GLOBALS['c_dns_calls'], 'rec_calls' => $GLOBALS['c_rec_calls']);
        }
        $out['has_dns_get_record'] = function_exists('dns_get_record');
        $out['has_gethostbynamel'] = function_exists('gethostbynamel');
        $GLOBALS['c_dns_calls'] = array();
    }
} catch (\Throwable $e) {
    $out['throwable'] = get_class($e) . ': ' . $e->getMessage();
}
$out['leak'] = ob_get_clean();
$out['dns_calls'] = $GLOBALS['c_dns_calls'];
$out['scheduled'] = $GLOBALS['c_scheduled'];
$out['next_calls'] = $GLOBALS['c_next_calls'];
$out['cache_deletes'] = $GLOBALS['c_cache_deletes'];
$out['db_observed'] = array_key_exists('siemwp_ip_trust_observed', $GLOBALS['c_options']) ? $GLOBALS['c_options']['siemwp_ip_trust_observed'] : null;
$out['log'] = $GLOBALS['c_log'];
$out['now'] = time();
echo json_encode($out);
CFTCHILD;
$cft_child_file = rtrim(sys_get_temp_dir(), '/\\') . '/siem-wordpress-cft-child-' . bin2hex(random_bytes(6)) . '.php';
$cft_child_ok = file_put_contents($cft_child_file, $cft_child_src) !== false;
cft_check('G script hijo creado', $cft_child_ok);

/**
 * Ejecuta el hijo con display_errors y error_reporting al máximo. Devuelve el
 * JSON decodificado (null si hubo fatal, salida extra o código != 0) y el
 * detalle para el mensaje de fallo.
 */
function cft_child(array $ctx, &$detail = null) {
    global $cft_repo, $cft_child_file;
    if (!isset($ctx['ip_utils'])) { $ctx['ip_utils'] = $cft_repo . '/includes/ip-utils.php'; }
    $env = array('PATH' => (string) getenv('PATH'), 'CFT_CTX' => json_encode($ctx));
    $ini = '';
    if (isset($ctx['php_ini']) && is_array($ctx['php_ini'])) {
        foreach ($ctx['php_ini'] as $setting) { $ini .= ' -d ' . escapeshellarg($setting); }
    }
    $pipes = array();
    $process = proc_open(
        escapeshellarg(PHP_BINARY) . ' -d display_errors=1 -d error_reporting=-1 -d log_errors=0' . $ini . ' ' . escapeshellarg($cft_child_file),
        array(0 => array('pipe', 'r'), 1 => array('pipe', 'w'), 2 => array('pipe', 'w')),
        $pipes, sys_get_temp_dir(), $env
    );
    if (!is_resource($process)) { $detail = 'proc_open failed'; return null; }
    fclose($pipes[0]);
    $out = stream_get_contents($pipes[1]);
    $err = stream_get_contents($pipes[2]);
    fclose($pipes[1]);
    fclose($pipes[2]);
    $code = proc_close($process);
    $detail = 'rc=' . $code . ' out=' . substr((string) $out, 0, 400) . ' err=' . substr((string) $err, 0, 200);
    $json = json_decode((string) $out, true);
    if ($code !== 0 || $err !== '' || !is_array($json)) {
        return null;
    }
    return $json;
}
/** Hijo sin fatal, sin excepción escapada y sin salida (warnings/notices incluidos). */
function cft_child_clean($json) {
    return is_array($json) && !isset($json['throwable']) && $json['leak'] === '';
}

/* --- (a) ip-utils con cloudflare-ranges.php ausente o a medias ------ */
$cft_now = time();
$cft_latched_obs = array('version' => 1, 'window_start' => $cft_now - 600, 'cf' => 30, 'other' => 0, 'last_write' => $cft_now - 3600,
    'last_cf_at' => $cft_now - 60, 'behind_cloudflare' => true, 'latched_at' => $cft_now - 3000);
$cft_cut_valid = strpos($cft_ranges_src, "if (!function_exists('siemwp_ip_is_cloudflare'))");
$cft_ranges_variants = array(
    'full' => $cft_ranges_src,
    'missing' => null,
    'half' => substr($cft_ranges_src, 0, (int) (strlen($cft_ranges_src) / 2)),
    'truncated' => $cft_cut_valid === false ? '' : substr($cft_ranges_src, 0, $cft_cut_valid),
    'empty' => '',
);
cft_check('G corte sintácticamente válido localizado en cloudflare-ranges.php', $cft_cut_valid !== false);
$cft_ranges_cases = array(
    array('server' => array('REMOTE_ADDR' => $EDGE, 'HTTP_CF_CONNECTING_IP' => $CLIENT, 'HTTP_X_FORWARDED_FOR' => $SPOOF), 'trust' => null),
    array('server' => array('REMOTE_ADDR' => $EDGE, 'HTTP_CF_CONNECTING_IP' => $CLIENT, 'HTTP_X_FORWARDED_FOR' => $SPOOF), 'trust' => cft_trust('on')),
);
foreach ($cft_ranges_variants as $variant => $content) {
    $dir = rtrim(sys_get_temp_dir(), '/\\') . '/siem-wordpress-cft-ranges-' . bin2hex(random_bytes(6));
    $made = @mkdir($dir . '/includes', 0700, true)
        && copy($cft_repo . '/includes/ip-utils.php', $dir . '/includes/ip-utils.php')
        && copy($cft_repo . '/includes/ip-target.php', $dir . '/includes/ip-target.php')
        && ($content === null || file_put_contents($dir . '/includes/cloudflare-ranges.php', $content) !== false);
    if (!$made || !$cft_child_ok) {
        cft_check('G(a) fixture ' . $variant, false);
        cft_rmtree($dir);
        continue;
    }
    $detail = '';
    $json = cft_child(array('mode' => 'ranges', 'ip_utils' => $dir . '/includes/ip-utils.php', 'cases' => $cft_ranges_cases,
        'options' => array('siemwp_ip_trust_observed' => $cft_latched_obs)), $detail);
    cft_check('G(a) rangos ' . $variant . ': carga sin fatal ni salida', cft_child_clean($json), $detail);
    if (!cft_child_clean($json)) {
        cft_rmtree($dir);
        continue;
    }
    if ($variant === 'full') {
        // Control: con el fichero completo la rama CF sí se activa (la prueba discrimina).
        cft_check('G(a) control rangos completos: CF-Connecting-IP es la principal', $json['has_cf'] === true
            && $json['cases'][0]['principal'] === $CLIENT && $json['cases'][0]['candidates'] === array($CLIENT)
            && $json['cases'][1]['principal'] === $CLIENT, $detail);
        cft_check('G(a) control rangos completos: edge protegido, cf, latch y escritura', $json['cases'][0]['edge'] === true
            && $json['cases'][1]['edge'] === true && $json['cases'][0]['classify'] === 'cf' && $json['record_writes'] === 1
            && $json['report_ranges'] === SIEMWP_CF_RANGES_VERSION, $detail);
    } else {
        foreach (array('auto + latch' => 0, 'on' => 1) as $label => $index) {
            $c = $json['cases'][$index];
            cft_check('G(a) rangos ' . $variant . ' (' . $label . '): siemwp_resolve_client_ip() === REMOTE_ADDR', $c['principal'] === $EDGE, $detail);
            cft_check('G(a) rangos ' . $variant . ' (' . $label . '): candidatas === [REMOTE_ADDR]', $c['candidates'] === array($EDGE), $detail);
            cft_check('G(a) rangos ' . $variant . ' (' . $label . '): siemwp_ip_is_proxy_edge(edge) === false', $c['edge'] === false && $c['behind'] === true, $detail);
            cft_check('G(a) rangos ' . $variant . ' (' . $label . '): no clasifica', $c['classify'] === '', $detail);
        }
        cft_check('G(a) rangos ' . $variant . ': funciones de rangos ausentes y sin escritura del latch', $json['has_cf'] === false && $json['record_writes'] === 0, $detail);
        // También 'truncated' (la constante puede existir sin el matcher).
        cft_check('G(a) rangos ' . $variant . ': informe sin versión de rangos', $json['report_ranges'] === null, $detail);
    }
    cft_rmtree($dir);
}

/* --- (b) escritura de la observación, DNS y sync del firewall -------- */
$cft_cf_server = array('REMOTE_ADDR' => $EDGE, 'HTTP_CF_CONNECTING_IP' => $CLIENT);
$cft_dns_cf = array('104.16.0.1', '2606:4700::5');
$cft_dns_other = array('104.16.0.1', '192.31.196.10');
/*
 * Throttle por tipo: una muestra 'cf' se limita por last_cf_at y una 'other'
 * por last_write (60 s cada una). Por defecto last_cf_at = hace 61 s, así que
 * $last_write solo limita las muestras 'other'.
 */
function cft_obs($cf, $other, $last_write, $behind = false, $last_cf_at = null, $dns = '', $dns_checked_at = 0) {
    $now = time();
    return array('version' => 1, 'window_start' => $now - 1000, 'cf' => $cf, 'other' => $other, 'last_write' => $last_write,
        'last_cf_at' => $last_cf_at === null ? $now - 61 : $last_cf_at, 'behind_cloudflare' => $behind, 'latched_at' => $behind ? $now - 900 : 0,
        'dns' => $dns, 'dns_checked_at' => $dns_checked_at);
}
/**
 * $dns: lo que devuelve el filtro siemwp_cloudflare_dns_addresses en el hijo
 * ('cf' / 'other' = listas fijas, array = tal cual) o 'nohome' (sin home_url()).
 */
function cft_record(array $server, $obs, $hooks = 'pre_init', $cron = false, &$detail = null, $dns = 'cf', array $extra = array()) {
    global $cft_dns_cf, $cft_dns_other;
    // $extra['options'] se suma a la observación (p. ej. siemwp_ip_trust); $obs === null => opción ausente.
    $options = $obs === null ? array() : array('siemwp_ip_trust_observed' => $obs);
    if (isset($extra['options'])) { $options = array_merge($options, $extra['options']); unset($extra['options']); }
    $ctx = array_merge(array('mode' => 'record', 'server' => $server, 'options' => $options, 'hooks' => $hooks), $extra);
    if ($dns !== 'nohome') {
        $ctx['home'] = 'https://www.example.com/';
        $ctx['dns'] = $dns === 'cf' ? $cft_dns_cf : ($dns === 'other' ? $cft_dns_other : $dns);
    }
    if ($cron) { $ctx['cron'] = true; }
    $json = cft_child($ctx, $detail);
    return cft_child_clean($json) ? $json : null;
}
function cft_log_has($j, $needle) {
    return $j !== null && count($j['log']) === 1 && strpos($j['log'][0], $needle) !== false;
}
/** Log con exactamente estas entradas, en este orden. */
function cft_log_seq($j, array $needles) {
    if ($j === null || count($j['log']) !== count($needles)) { return false; }
    foreach (array_values($needles) as $i => $needle) {
        if (strpos($j['log'][$i], $needle) === false) { return false; }
    }
    return true;
}
$cft_init_action = array(array('init', 'siemwp_ip_trust_sync_firewall', 99));
$cft_msg_latch = 'site detected behind Cloudflare (20 of 20 sampled requests, DNS confirmed)';
$cft_msg_dns = 'the site host no longer resolves to Cloudflare: Cloudflare detection released';
$cft_msg_7d = 'no Cloudflare traffic for 7 days: Cloudflare detection released';
if ($cft_child_ok) {
    $start = time();
    $j = cft_record($cft_cf_server, cft_obs(19, 0, $start - 61), 'pre_init', false, $detail);
    cft_check('G(b) last_write > 60 s y muestra cf => contador persistido', $j !== null && $j['writes'] === array('siemwp_ip_trust_observed')
        && $j['observed']['cf'] === 20 && $j['observed']['other'] === 0 && $j['observed']['last_write'] >= $start && $j['observed']['last_cf_at'] >= $start, $detail);
    cft_check('G(b) sin wp_schedule_* => DNS resuelto en línea una vez para el host de home_url(), sin programar nada', $j !== null && $j['dns_calls'] === array('www.example.com')
        && $j['observed']['dns'] === 'cf' && $j['observed']['dns_checked_at'] === $j['observed']['last_write'] && $j['scheduled'] === array(), $detail);
    cft_check('G(b) sin wp_schedule_*: DNS cf + 20 de 20 => latch en la MISMA muestra (DNS antes del paso)', $j !== null && $j['observed']['behind_cloudflare'] === true
        && $j['observed']['latched_at'] === $j['observed']['last_write'] && $j['observed']['cf'] === 20, $detail);
    cft_check('G(b) flip antes de init => sync diferido a init (prioridad 99)', $j !== null && $j['synced_before_init'] === 0
        && $j['actions'] === $cft_init_action && $j['synced_after_init'] === 1, $detail);
    cft_check('G(b) flip registrado en el log con el motivo', cft_log_has($j, $cft_msg_latch), $detail);

    $j = cft_record($cft_cf_server, cft_obs(19, 0, time() - 3600), 'none', false, $detail);
    cft_check('G(b) flip sin add_action/did_action => sync inmediato', $j !== null && $j['observed']['behind_cloudflare'] === true
        && $j['synced_before_init'] === 1 && $j['actions'] === array(), $detail);
    $j = cft_record($cft_cf_server, cft_obs(19, 0, time() - 3600), 'post_init', false, $detail);
    cft_check('G(b) flip con init ya disparado => sync inmediato, sin add_action', $j !== null && $j['observed']['behind_cloudflare'] === true
        && $j['synced_before_init'] === 1 && $j['actions'] === array() && $j['synced_after_init'] === 1, $detail);

    $j = cft_record($cft_cf_server, cft_obs(3, 0, time() - 3600), 'pre_init', false, $detail);
    cft_check('G(b) escritura sin flip => persiste sin sync ni acción', $j !== null && $j['writes'] === array('siemwp_ip_trust_observed')
        && $j['observed']['cf'] === 4 && $j['observed']['behind_cloudflare'] === false && $j['synced_after_init'] === 0 && $j['actions'] === array(), $detail);

    // El tráfico solo no basta: sin DNS en Cloudflare no hay latch.
    $j = cft_record($cft_cf_server, cft_obs(19, 0, time() - 3600), 'pre_init', false, $detail, 'other');
    cft_check("G(b) 20 de 20 CF pero DNS 'other' => sin latch, sin sync ni log", $j !== null && $j['dns_calls'] === array('www.example.com')
        && $j['observed']['dns'] === 'other' && $j['observed']['cf'] === 20 && $j['observed']['behind_cloudflare'] === false
        && $j['actions'] === array() && $j['synced_after_init'] === 0 && $j['log'] === array(), $detail);

    // DNS sin respuesta: se conserva el dns anterior y se reintenta en 1 h.
    $j = cft_record($cft_cf_server, cft_obs(19, 0, time() - 3600), 'pre_init', false, $detail, array());
    cft_check("G(b) DNS sin respuesta (dns '' previo) => sin latch, dns '' y reintento en 1 h", $j !== null && $j['dns_calls'] === array('www.example.com')
        && $j['observed']['dns'] === '' && $j['observed']['dns_checked_at'] === $j['observed']['last_write'] - 86400 + 3600
        && $j['observed']['behind_cloudflare'] === false && $j['synced_after_init'] === 0 && $j['log'] === array(), $detail);
    $j = cft_record($cft_cf_server, cft_obs(19, 0, time() - 3600, false, null, 'cf', time() - 90000), 'pre_init', false, $detail, array('garbage'));
    cft_check("G(b) DNS sin respuesta con 'cf' previo => conserva 'cf' (fija el latch) y reintento en 1 h", $j !== null && count($j['dns_calls']) === 1
        && $j['observed']['dns'] === 'cf' && $j['observed']['dns_checked_at'] === $j['observed']['last_write'] - 86400 + 3600
        && $j['observed']['behind_cloudflare'] === true && cft_log_has($j, $cft_msg_latch), $detail);
    $j = cft_record($cft_cf_server, cft_obs(19, 0, time() - 3600, false, null, 'other', time() - 90000), 'pre_init', false, $detail, array());
    cft_check("G(b) DNS sin respuesta con 'other' previo => conserva 'other' (sin latch)", $j !== null && count($j['dns_calls']) === 1
        && $j['observed']['dns'] === 'other' && $j['observed']['behind_cloudflare'] === false, $detail);
    $j = cft_record($cft_cf_server, cft_obs(3, 0, time() - 3600, false, null, '', time() - 82800 - 1800), 'pre_init', false, $detail);
    cft_check('G(b) reintento programado hace 30 min => aún no resuelve', $j !== null && $j['dns_calls'] === array()
        && $j['observed']['dns'] === '' && $j['observed']['cf'] === 4, $detail);
    $j = cft_record($cft_cf_server, cft_obs(3, 0, time() - 3600, false, null, '', time() - 82800 - 3700), 'pre_init', false, $detail);
    cft_check('G(b) reintento programado hace > 1 h => resuelve', $j !== null && $j['dns_calls'] === array('www.example.com')
        && $j['observed']['dns'] === 'cf' && $j['observed']['dns_checked_at'] === $j['observed']['last_write'], $detail);
    $j = cft_record($cft_cf_server, cft_obs(19, 0, time() - 3600), 'pre_init', false, $detail, 'nohome');
    cft_check("G(b) sin home_url() => dns '' sin filtro, reintento en 1 h y sin latch", $j !== null && $j['dns_calls'] === array()
        && $j['observed']['dns'] === '' && $j['observed']['dns_checked_at'] === $j['observed']['last_write'] - 86400 + 3600
        && $j['observed']['behind_cloudflare'] === false, $detail);

    // Como mucho una resolución al día.
    $chk = time() - 3600;
    $j = cft_record($cft_cf_server, cft_obs(19, 0, time() - 3600, false, null, 'cf', $chk), 'pre_init', false, $detail, 'other');
    cft_check("G(b) DNS comprobado hace 1 h => no se vuelve a resolver; el 'cf' guardado fija el latch", $j !== null && $j['dns_calls'] === array()
        && $j['observed']['dns'] === 'cf' && $j['observed']['dns_checked_at'] === $chk && $j['observed']['behind_cloudflare'] === true, $detail);
    $j = cft_record($cft_cf_server, cft_obs(3, 0, time() - 3600, false, null, 'cf', time() - 86400 - 5), 'pre_init', false, $detail, 'other');
    cft_check('G(b) DNS comprobado hace > 24 h => se vuelve a resolver', $j !== null && $j['dns_calls'] === array('www.example.com')
        && $j['observed']['dns'] === 'other' && $j['observed']['dns_checked_at'] === $j['observed']['last_write'], $detail);
    $j = cft_record($cft_cf_server, cft_obs(3, 0, time() - 3600, false, null, 'cf', time() + 3600), 'pre_init', false, $detail, 'other');
    cft_check('G(b) dns_checked_at en el futuro (reloj atrasado) => se vuelve a resolver', $j !== null && count($j['dns_calls']) === 1
        && $j['observed']['dns'] === 'other' && $j['observed']['dns_checked_at'] === $j['observed']['last_write'], $detail);

    // Muestras 'other' en una web sin latch: nunca resuelve el DNS.
    $j = cft_record(array('REMOTE_ADDR' => $CLIENT), cft_obs(3, 2, time() - 3600), 'pre_init', false, $detail);
    cft_check("G(b) muestra 'other' en web sin latch => other incrementado y DNS sin resolver", $j !== null && $j['observed']['cf'] === 3
        && $j['observed']['other'] === 3 && $j['synced_after_init'] === 0 && $j['dns_calls'] === array()
        && $j['observed']['dns'] === '' && $j['observed']['dns_checked_at'] === 0, $detail);

    // Web con latch: se resuelve también con muestras 'other'.
    $j = cft_record(array('REMOTE_ADDR' => $CLIENT), cft_obs(9, 10, time() - 120, true, time() - 100, 'cf', 0), 'pre_init', false, $detail);
    cft_check("G(b) latch + muestra 'other' (9 de 20) + DNS cf => resuelve y sigue (sin suelta por proporción)", $j !== null
        && $j['dns_calls'] === array('www.example.com') && $j['observed']['behind_cloudflare'] === true && $j['observed']['other'] === 11
        && $j['actions'] === array() && $j['synced_after_init'] === 0 && $j['log'] === array(), $detail);
    $j = cft_record(array('REMOTE_ADDR' => $CLIENT), cft_obs(9, 10, time() - 120, true, time() - 100, 'cf', 0), 'pre_init', false, $detail, 'other');
    cft_check("G(b) latch + DNS pasa a 'other' => se suelta, persistido y sync diferido", $j !== null && count($j['dns_calls']) === 1
        && $j['observed']['dns'] === 'other' && $j['observed']['behind_cloudflare'] === false && $j['observed']['latched_at'] === 0
        && $j['synced_before_init'] === 0 && $j['actions'] === $cft_init_action && $j['synced_after_init'] === 1, $detail);
    cft_check('G(b) suelta por DNS registrada con su motivo', cft_log_has($j, $cft_msg_dns), $detail);
    $j = cft_record($cft_cf_server, cft_obs(30, 0, time() - 120, true, time() - 100, 'cf', time() - 90000), 'none', false, $detail, 'other');
    cft_check("G(b) latch + muestra cf + DNS pasa a 'other' => se suelta igualmente (sync inmediato sin hooks)", $j !== null
        && $j['observed']['behind_cloudflare'] === false && $j['synced_before_init'] === 1 && cft_log_has($j, $cft_msg_dns), $detail);
    $j = cft_record(array('REMOTE_ADDR' => $CLIENT), cft_obs(0, 10, time() - 120, true, time() - 100, 'cf', 0), 'pre_init', false, $detail, array());
    cft_check("G(b) latch + DNS sin respuesta => sigue con 'cf' y reintento en 1 h", $j !== null && count($j['dns_calls']) === 1
        && $j['observed']['dns'] === 'cf' && $j['observed']['behind_cloudflare'] === true
        && $j['observed']['dns_checked_at'] === $j['observed']['last_write'] - 86400 + 3600 && $j['actions'] === array(), $detail);
    $j = cft_record(array('REMOTE_ADDR' => $CLIENT), cft_obs(0, 10, time() - 120, true, time() - 8 * 86400, 'cf', time() - 3600), 'pre_init', false, $detail);
    cft_check('G(b) latch + 8 días sin CF (DNS cf reciente) => se suelta, sync diferido y motivo en el log', $j !== null && $j['dns_calls'] === array()
        && $j['observed']['behind_cloudflare'] === false && $j['actions'] === $cft_init_action && $j['synced_after_init'] === 1
        && cft_log_has($j, $cft_msg_7d), $detail);

    // Web sin Cloudflare inundada de tráfico a través de una zona CF ajena
    // (zona propia o Host override de un Load Balancer): el DNS lo impide.
    $j = cft_record($cft_cf_server, cft_obs(29, 0, time() - 3600), 'pre_init', false, $detail, 'other');
    $flood_ok = $j !== null && $j['observed']['behind_cloudflare'] === false && $j['observed']['dns'] === 'other';
    $flood_calls = $j !== null ? count($j['dns_calls']) : 0;
    $o = $j !== null ? $j['observed'] : array();
    for ($i = 0; $flood_ok && $i < 5; $i++) {
        // Un minuto después (las muestras 'cf' se limitan por last_cf_at).
        $o['last_write'] = time() - 61;
        $o['last_cf_at'] = time() - 61;
        $j = cft_record($cft_cf_server, $o, 'pre_init', false, $detail, 'other');
        $flood_ok = $j !== null && $j['observed']['behind_cloudflare'] === false && $j['log'] === array() && $j['actions'] === array();
        if ($flood_ok) {
            $flood_calls += count($j['dns_calls']);
            $o = $j['observed'];
        }
    }
    cft_check("G(b) web no-CF inundada con tráfico CF (35 de 35, DNS 'other') => nunca latch; DNS resuelto una sola vez", $flood_ok
        && $flood_calls === 1 && $o['cf'] === 35 && $o['other'] === 0, $detail);
    if ($flood_ok) {
        $o['last_write'] = time() - 61;
        $o['last_cf_at'] = time() - 61;
        $o['dns_checked_at'] = time() - 86400;
        $j = cft_record($cft_cf_server, $o, 'pre_init', false, $detail, 'other');
        cft_check('G(b) ... al día siguiente vuelve a resolver (1 llamada) y sigue sin latch', $j !== null && count($j['dns_calls']) === 1
            && $j['observed']['behind_cloudflare'] === false && $j['observed']['dns'] === 'other' && $j['observed']['cf'] === 36, $detail);
    }

    $j = cft_record($cft_cf_server, cft_obs(19, 0, time() + 3600), 'pre_init', false, $detail);
    cft_check('G(b) last_write en el futuro (reloj atrasado) => escribe igualmente', $j !== null && $j['writes'] === array('siemwp_ip_trust_observed')
        && $j['observed']['cf'] === 20 && $j['observed']['last_write'] <= $j['now'], $detail);
    // Estado natural tras una muestra CF hace 30 s (last_write = last_cf_at).
    $j = cft_record($cft_cf_server, cft_obs(19, 0, time() - 30, false, time() - 30), 'pre_init', false, $detail);
    cft_check("G(b) muestra 'cf' hace 30 s => la siguiente 'cf' no escribe, no resuelve DNS ni sincroniza", $j !== null && $j['writes'] === array() && $j['dns_calls'] === array()
        && $j['synced_after_init'] === 0 && $j['actions'] === array(), $detail);
    // Control: con last_write igual de reciente pero last_cf_at de hace 61 s, sí escribe (la anterior discrimina last_cf_at).
    $j = cft_record($cft_cf_server, cft_obs(19, 0, time() - 30, false, time() - 61), 'pre_init', false, $detail);
    cft_check("G(b) throttle por tipo: last_write hace 30 s pero last_cf_at hace 61 s => la muestra 'cf' escribe", $j !== null
        && $j['writes'] === array('siemwp_ip_trust_observed') && $j['observed']['cf'] === 20 && $j['observed']['last_cf_at'] >= $j['now'] - 2, $detail);
    $j = cft_record($cft_cf_server, cft_obs(19, 0, time() - 61, false, time() + 3600), 'pre_init', false, $detail);
    cft_check("G(b) last_cf_at en el futuro (reloj atrasado) => la muestra 'cf' escribe igualmente", $j !== null
        && $j['writes'] === array('siemwp_ip_trust_observed') && $j['observed']['cf'] === 20 && $j['observed']['last_cf_at'] <= $j['now'], $detail);

    // Throttle por tipo: el tráfico directo al origen no roba el hueco CF.
    $j = cft_record($cft_cf_server, cft_obs(5, 7, time() - 10, false, time() - 61), 'pre_init', false, $detail, 'cf');
    cft_check("G(b) throttle por tipo: muestra 'other' hace 10 s no bloquea una 'cf'", $j !== null && $j['writes'] === array('siemwp_ip_trust_observed')
        && $j['observed']['cf'] === 6 && $j['observed']['other'] === 7, $detail);
    $j = cft_record(array('REMOTE_ADDR' => $CLIENT), cft_obs(5, 7, time() - 10, false, time() - 61), 'pre_init', false, $detail, 'cf');
    cft_check("G(b) throttle por tipo: muestra 'other' hace 10 s bloquea la siguiente 'other'", $j !== null && $j['writes'] === array()
        && $j['dns_calls'] === array(), $detail);
    // Latch: last_cf_at hace 30 s (con last_write más antiguo) bloquea 'cf' pero no 'other'.
    $j = cft_record($cft_cf_server, cft_obs(25, 3, time() - 61, true, time() - 30, 'cf', time() - 3600), 'pre_init', false, $detail, 'cf');
    cft_check("G(b) latch: muestra 'cf' hace 30 s bloquea la siguiente 'cf'", $j !== null && $j['writes'] === array() && $j['dns_calls'] === array(), $detail);
    $j = cft_record(array('REMOTE_ADDR' => $CLIENT), cft_obs(25, 3, time() - 61, true, time() - 30, 'cf', time() - 3600), 'pre_init', false, $detail, 'cf');
    cft_check("G(b) latch: muestra 'cf' hace 30 s NO bloquea una 'other' (se limita por last_write, hace 61 s)", $j !== null
        && $j['writes'] === array('siemwp_ip_trust_observed') && $j['observed']['other'] === 4 && $j['observed']['cf'] === 25
        && $j['observed']['behind_cloudflare'] === true && $j['dns_calls'] === array() && $j['actions'] === array(), $detail);
    // Estado natural: una escritura 'cf' también fija last_write, así que la 'other' espera su minuto.
    $j = cft_record(array('REMOTE_ADDR' => $CLIENT), cft_obs(25, 3, time() - 30, true, time() - 30, 'cf', time() - 3600), 'pre_init', false, $detail, 'cf');
    cft_check("G(b) latch, estado natural (last_write = last_cf_at hace 30 s) => la 'other' no escribe", $j !== null && $j['writes'] === array(), $detail);

    // Webs sin tráfico Cloudflare: las muestras 'other' nunca escriben la opción.
    $j = cft_record(array('REMOTE_ADDR' => $CLIENT), null, 'pre_init', false, $detail, 'cf');
    cft_check("G(b) web no-CF: muestra 'other' sin opción guardada => no escribe ni resuelve", $j !== null && $j['writes'] === array()
        && $j['observed'] === null && $j['dns_calls'] === array(), $detail);
    $j = cft_record(array('REMOTE_ADDR' => $CLIENT), cft_obs(0, 40, time() - 3600, false, 0), 'pre_init', false, $detail, 'cf');
    cft_check("G(b) web no-CF: ventana viva con cf = 0 => la muestra 'other' no escribe", $j !== null && $j['writes'] === array()
        && $j['observed']['other'] === 40, $detail);
    $expired = cft_obs(30, 2, time() - 3600);
    $expired['window_start'] = time() - 86400 - 10;
    $j = cft_record(array('REMOTE_ADDR' => $CLIENT), $expired, 'pre_init', false, $detail, 'cf');
    cft_check("G(b) web sin latch: ventana caducada (aunque tuviera cf = 30) => la muestra 'other' no escribe", $j !== null && $j['writes'] === array(), $detail);
    $future = cft_obs(30, 2, time() - 3600);
    $future['window_start'] = time() + 3600;
    $j = cft_record(array('REMOTE_ADDR' => $CLIENT), $future, 'pre_init', false, $detail, 'cf');
    cft_check("G(b) web sin latch: window_start en el futuro => la muestra 'other' no escribe", $j !== null && $j['writes'] === array(), $detail);
    $j = cft_record(array('REMOTE_ADDR' => $CLIENT), cft_obs(1, 0, time() - 3600), 'pre_init', false, $detail, 'cf');
    cft_check("G(b) web con 1 muestra CF en la ventana viva => la muestra 'other' sí escribe", $j !== null
        && $j['writes'] === array('siemwp_ip_trust_observed') && $j['observed']['cf'] === 1 && $j['observed']['other'] === 1
        && $j['dns_calls'] === array(), $detail);
    // Secuencia: sin opción -> 'other' (nada) -> 'cf' (crea) -> 'other' un minuto después (cuenta).
    $j = cft_record($cft_cf_server, null, 'pre_init', false, $detail, 'other');
    $seq_ok = $j !== null && $j['writes'] === array('siemwp_ip_trust_observed') && $j['observed']['cf'] === 1 && $j['observed']['other'] === 0;
    if ($seq_ok) {
        $o = $j['observed'];
        $o['last_write'] = time() - 61;
        $j = cft_record(array('REMOTE_ADDR' => $CLIENT), $o, 'pre_init', false, $detail, 'other');
        $seq_ok = $j !== null && $j['writes'] === array('siemwp_ip_trust_observed') && $j['observed']['cf'] === 1 && $j['observed']['other'] === 1;
    }
    cft_check("G(b) secuencia: la primera muestra 'cf' crea la opción y desde entonces las 'other' cuentan", $seq_ok, $detail);
    // Con latch, una ventana caducada no impide contar 'other' (reinicia la ventana).
    $latched_expired = cft_obs(30, 2, time() - 3600, true, time() - 100, 'cf', time() - 3600);
    $latched_expired['window_start'] = time() - 86400 - 10;
    $j = cft_record(array('REMOTE_ADDR' => $CLIENT), $latched_expired, 'pre_init', false, $detail, 'cf');
    cft_check("G(b) latch + ventana caducada => la muestra 'other' escribe y reinicia la ventana", $j !== null
        && $j['writes'] === array('siemwp_ip_trust_observed') && $j['observed']['cf'] === 0 && $j['observed']['other'] === 1
        && $j['observed']['window_start'] >= $j['now'] - 2 && $j['observed']['behind_cloudflare'] === true, $detail);

    // Modos 'on'/'off': el latch no se usa; nunca se reserva, programa ni resuelve DNS.
    foreach (array('on', 'off') as $mode) {
        foreach (array('inline' => array(), 'cron' => array('schedule' => true)) as $path => $sched) {
            $extra = array_merge($sched, array('options' => array('siemwp_ip_trust' => cft_trust($mode))));
            $j = cft_record($cft_cf_server, cft_obs(19, 0, time() - 3600), 'pre_init', false, $detail, 'cf', $extra);
            cft_check("G(b) modo $mode ($path): muestra 'cf' => cuenta pero sin reservar, programar ni resolver DNS; sin latch", $j !== null
                && $j['writes'] === array('siemwp_ip_trust_observed') && $j['observed']['cf'] === 20 && $j['dns_calls'] === array()
                && $j['scheduled'] === array() && $j['next_calls'] === 0 && $j['observed']['dns_checked_at'] === 0 && $j['observed']['dns'] === ''
                && $j['observed']['behind_cloudflare'] === false && $j['actions'] === array() && $j['log'] === array(), $detail);
            $chk = time() - 90000;
            $j = cft_record(array('REMOTE_ADDR' => $CLIENT), cft_obs(9, 10, time() - 120, true, time() - 100, 'cf', $chk), 'pre_init', false, $detail, 'other', $extra);
            cft_check("G(b) modo $mode ($path): latch guardado + muestra 'other' con DNS caducado => sin reservar, programar ni resolver", $j !== null
                && $j['writes'] === array('siemwp_ip_trust_observed') && $j['observed']['other'] === 11
                && $j['dns_calls'] === array() && $j['scheduled'] === array() && $j['next_calls'] === 0
                && $j['observed']['dns'] === 'cf' && $j['observed']['dns_checked_at'] === $chk, $detail);
        }
    }
    // Control del modo: con 'auto' explícito la misma muestra sí reserva y programa.
    $j = cft_record($cft_cf_server, cft_obs(19, 0, time() - 3600), 'pre_init', false, $detail, 'cf',
        array('schedule' => true, 'options' => array('siemwp_ip_trust' => cft_trust('auto'))));
    cft_check("G(b) control: modo 'auto' explícito => la muestra 'cf' reserva y programa el evento", $j !== null && count($j['scheduled']) === 1
        && $j['observed']['dns_checked_at'] === $j['observed']['last_write'] - 82800, $detail);
    $j = cft_record($cft_cf_server, cft_obs(19, 0, time() - 3600), 'pre_init', false, $detail, 'cf',
        array('options' => array('siemwp_ip_trust' => cft_trust('auto'))));
    cft_check("G(b) control: modo 'auto' explícito sin wp_schedule_* => resuelve en línea", $j !== null && $j['dns_calls'] === array('www.example.com')
        && $j['observed']['behind_cloudflare'] === true, $detail);
    $j = cft_record($cft_cf_server, cft_obs(19, 0, time() - 3600), 'pre_init', true, $detail);
    cft_check('G(b) wp_doing_cron => no muestrea ni resuelve DNS', $j !== null && $j['writes'] === array() && $j['dns_calls'] === array()
        && $j['synced_after_init'] === 0, $detail);
    $j = cft_record(array('REMOTE_ADDR' => $EDGE, 'HTTP_CF_CONNECTING_IP' => $CLIENT, 'HTTP_CF_WORKER' => ''), cft_obs(19, 0, time() - 3600), 'pre_init', false, $detail);
    cft_check('G(b) Worker => no muestrea ni resuelve DNS', $j !== null && $j['writes'] === array() && $j['dns_calls'] === array(), $detail);
}

/* --- (b2) ruta de cron: reserva + evento único + siemwp_run_cloudflare_dns_check() --- */
$cft_sched = array('schedule' => true);
$cft_msg_hint = 'could not resolve the site host to confirm Cloudflare; if the site is behind Cloudflare, set the Cloudflare mode to "Always Cloudflare" in the SIEM WordPress panel';
$cft_msg_hint_other = 'the site host resolves outside Cloudflare (check /etc/hosts or the local resolver) although its traffic arrives through Cloudflare; if the site is behind Cloudflare, set the Cloudflare mode to "Always Cloudflare" in the SIEM WordPress panel';
/** dns_checked_at fijado como reserva por el proceso que terminó en $j['now'] (tolerancia de 2 s entre time() internos). */
function cft_claimed($j, $start) {
    return $j !== null && $j['observed']['dns_checked_at'] >= $start - 82800 && $j['observed']['dns_checked_at'] <= $j['now'] - 82800;
}
function cft_dnscheck(array $obs, $dns, array $extra = array(), &$detail = null) {
    return cft_record(array(), $obs, 'none', true, $detail, $dns, array_merge(array('mode' => 'dnscheck'), $extra));
}
if ($cft_child_ok) {
    // 1) Muestra 'cf' en una web nunca comprobada: reserva y evento, sin DNS en la petición.
    $start = time();
    $j = cft_record($cft_cf_server, cft_obs(19, 0, $start - 3600), 'pre_init', false, $detail, 'cf', $cft_sched);
    cft_check('G(b2) cron: muestra cf sin comprobación previa => reserva escrita (dns_checked_at = ahora - 82800)', $j !== null
        && $j['writes'] === array('siemwp_ip_trust_observed') && $j['observed']['dns_checked_at'] === $j['observed']['last_write'] - 82800
        && $j['observed']['dns'] === '' && $j['observed']['cf'] === 20, $detail);
    cft_check('G(b2) cron: evento siemwp_cloudflare_dns_check programado una vez, para ahora', $j !== null
        && $j['scheduled'] === array(array('siemwp_cloudflare_dns_check', $j['observed']['last_write'])) && $j['next_calls'] === 1, $detail);
    cft_check('G(b2) cron: el filtro DNS NO se consulta en la petición y no hay latch todavía (dns sin confirmar)', $j !== null
        && $j['dns_calls'] === array() && $j['observed']['behind_cloudflare'] === false && $j['log'] === array() && $j['actions'] === array(), $detail);
    $cft_cron_obs = $j !== null ? $j['observed'] : null;

    // 2) Otra petición dentro de la hora: la reserva impide reprogramar.
    if ($cft_cron_obs !== null) {
        $o = $cft_cron_obs;
        $o['last_write'] = time() - 61;
        $o['last_cf_at'] = time() - 61;
        $j = cft_record($cft_cf_server, $o, 'pre_init', false, $detail, 'cf', $cft_sched);
        cft_check('G(b2) cron: segunda petición dentro de la hora => no programa nada ni resuelve; reserva intacta', $j !== null
            && $j['scheduled'] === array() && $j['next_calls'] === 0 && $j['dns_calls'] === array()
            && $j['observed']['dns_checked_at'] === $cft_cron_obs['dns_checked_at'] && $j['observed']['cf'] === 21, $detail);
    }
    // Reserva caducada pero el evento sigue pendiente: nueva reserva, sin duplicar el evento.
    $j = cft_record($cft_cf_server, cft_obs(5, 0, time() - 3600, false, null, '', time() - 82800 - 3700), 'pre_init', false, $detail, 'cf',
        array('schedule' => true, 'next_scheduled' => true));
    cft_check('G(b2) cron: evento ya pendiente => no se duplica, pero la reserva se renueva', $j !== null && $j['scheduled'] === array()
        && $j['next_calls'] === 1 && $j['dns_calls'] === array() && $j['observed']['dns_checked_at'] === $j['observed']['last_write'] - 82800, $detail);
    // Web con latch y comprobación de hace > 24 h: también una muestra 'other' programa.
    $j = cft_record(array('REMOTE_ADDR' => $CLIENT), cft_obs(9, 10, time() - 120, true, time() - 100, 'cf', time() - 86400 - 5), 'pre_init', false, $detail, 'other', $cft_sched);
    cft_check("G(b2) cron: latch + muestra 'other' + DNS de hace > 24 h => programa; el latch sigue hasta que corra el cron", $j !== null
        && count($j['scheduled']) === 1 && $j['scheduled'][0][0] === 'siemwp_cloudflare_dns_check' && $j['dns_calls'] === array()
        && $j['observed']['behind_cloudflare'] === true && $j['observed']['dns'] === 'cf' && $j['observed']['dns_checked_at'] === $j['observed']['last_write'] - 82800, $detail);
    // Web sin latch con muestra 'other': nunca programa.
    $j = cft_record(array('REMOTE_ADDR' => $CLIENT), cft_obs(3, 2, time() - 3600), 'pre_init', false, $detail, 'cf', $cft_sched);
    cft_check("G(b2) cron: muestra 'other' en web sin latch => sin reserva ni evento", $j !== null && $j['scheduled'] === array()
        && $j['next_calls'] === 0 && $j['observed']['dns_checked_at'] === 0, $detail);
    // Comprobación del día (< 24 h): nada que programar, y el 'cf' guardado fija el latch.
    $j = cft_record($cft_cf_server, cft_obs(19, 0, time() - 3600, false, null, 'cf', time() - 3600), 'pre_init', false, $detail, 'other', $cft_sched);
    cft_check("G(b2) cron: DNS 'cf' de hace 1 h + 20.ª muestra CF => latch sin programar nada", $j !== null && $j['scheduled'] === array()
        && $j['dns_calls'] === array() && $j['observed']['behind_cloudflare'] === true && cft_log_has($j, $cft_msg_latch), $detail);

    // 3) El evento de cron.
    if ($cft_cron_obs !== null) {
        $start = time();
        $j = cft_dnscheck($cft_cron_obs, 'cf', array(), $detail);
        cft_check("G(b2) dns_check: DNS cf => dns 'cf' guardado y comprobado ahora; el cron no fija el latch", $j !== null
            && $j['writes'] === array('siemwp_ip_trust_observed') && $j['dns_calls'] === array('www.example.com')
            && $j['observed']['dns'] === 'cf' && $j['observed']['dns_checked_at'] >= $start && $j['observed']['dns_checked_at'] <= $j['now']
            && $j['observed']['behind_cloudflare'] === false && $j['observed']['cf'] === 20 && $j['log'] === array() && $j['synced'] === 0, $detail);
        if ($j !== null) {
            // La siguiente muestra CF (21 de 21) fija el latch sin volver a programar.
            $o = $j['observed'];
            $o['last_write'] = time() - 61;
            $o['last_cf_at'] = time() - 61;
            $j = cft_record($cft_cf_server, $o, 'pre_init', false, $detail, 'other', $cft_sched);
            cft_check('G(b2) tras el cron: la siguiente muestra CF fija el latch (sin programar ni resolver) y sincroniza en init', $j !== null
                && $j['observed']['behind_cloudflare'] === true && $j['observed']['cf'] === 21 && $j['scheduled'] === array() && $j['dns_calls'] === array()
                && $j['actions'] === $cft_init_action && $j['synced_after_init'] === 1
                && cft_log_has($j, 'site detected behind Cloudflare (21 of 21 sampled requests, DNS confirmed)'), $detail);
        }
    }
    $cft_latched_cf = cft_obs(25, 4, time() - 120, true, time() - 100, 'cf', time() - 90000);
    $j = cft_dnscheck($cft_latched_cf, 'other', array(), $detail);
    cft_check("G(b2) dns_check: DNS 'other' con latch => suelta al momento, aviso de resolución fuera de CF + motivo de la suelta y firewall sincronizado", $j !== null
        && $j['observed']['dns'] === 'other' && $j['observed']['behind_cloudflare'] === false && $j['observed']['latched_at'] === 0
        && $j['observed']['cf'] === 25 && cft_log_seq($j, array($cft_msg_hint_other, $cft_msg_dns)) && $j['synced'] === 1, $detail);
    $j = cft_dnscheck(cft_obs(25, 4, time() - 120, false, time() - 100, '', 0), 'other', array(), $detail);
    cft_check("G(b2) dns_check: DNS 'other' sin latch pero cf >= 20 en la ventana viva => guarda 'other', solo el aviso (sin suelta ni sync)", $j !== null
        && $j['observed']['dns'] === 'other' && $j['observed']['behind_cloudflare'] === false && cft_log_seq($j, array($cft_msg_hint_other))
        && $j['synced'] === 0, $detail);
    $j = cft_dnscheck(cft_obs(19, 40, time() - 120, false, time() - 100, '', 0), 'other', array(), $detail);
    cft_check("G(b2) dns_check: DNS 'other' sin latch y cf < 20 => guarda 'other' sin log ni sync", $j !== null && $j['observed']['dns'] === 'other'
        && $j['observed']['behind_cloudflare'] === false && $j['log'] === array() && $j['synced'] === 0, $detail);
    $stale = cft_obs(30, 0, time() - 120, false, time() - 100, '', 0);
    $stale['window_start'] = time() - 86400 - 10;
    $j = cft_dnscheck($stale, 'other', array(), $detail);
    cft_check("G(b2) dns_check: DNS 'other' sin latch, cf = 30 pero ventana caducada => sin log", $j !== null && $j['observed']['dns'] === 'other'
        && $j['log'] === array() && $j['synced'] === 0, $detail);
    $j = cft_dnscheck($stale, array(), array(), $detail);
    cft_check("G(b2) dns_check: DNS '' sin latch, cf = 30 pero ventana caducada => sin aviso", $j !== null && $j['observed']['dns'] === ''
        && $j['log'] === array() && $j['synced'] === 0, $detail);
    $j = cft_dnscheck(cft_obs(25, 4, time() - 120, false, time() - 100, '', 0), 'cf', array(), $detail);
    cft_check("G(b2) dns_check: DNS 'cf' con cf >= 20 => sin aviso", $j !== null && $j['observed']['dns'] === 'cf' && $j['log'] === array(), $detail);
    // Aviso 'other' con latch y ventana caducada (latch = CF fuerte por sí solo).
    $latched_stale = $cft_latched_cf;
    $latched_stale['window_start'] = time() - 86400 - 10;
    $j = cft_dnscheck($latched_stale, 'other', array(), $detail);
    cft_check("G(b2) dns_check: DNS 'other' con latch y ventana caducada => aviso + suelta", $j !== null
        && cft_log_seq($j, array($cft_msg_hint_other, $cft_msg_dns)) && $j['synced'] === 1, $detail);

    // Modos 'on'/'off': el evento no hace nada (ni resuelve ni escribe ni avisa).
    foreach (array('on', 'off') as $mode) {
        $extra = array('options' => array('siemwp_ip_trust' => cft_trust($mode)));
        foreach (array('other' => 'other', "''" => array()) as $label => $dns) {
            $j = cft_dnscheck($cft_latched_cf, $dns, $extra, $detail);
            cft_check("G(b2) dns_check en modo $mode (DNS $label) => no-op: sin DNS, escritura, log ni sync", $j !== null
                && $j['dns_calls'] === array() && $j['writes'] === array() && $j['log'] === array() && $j['synced'] === 0
                && $j['observed'] === $cft_latched_cf, $detail);
        }
    }
    $j = cft_dnscheck($cft_latched_cf, 'other', array('options' => array('siemwp_ip_trust' => cft_trust('auto'))), $detail);
    cft_check("G(b2) dns_check en modo 'auto' explícito (control) => resuelve y suelta", $j !== null && $j['dns_calls'] === array('www.example.com')
        && $j['observed']['behind_cloudflare'] === false && $j['synced'] === 1, $detail);

    // Lectura fresca: otra petición escribe la observación mientras se resuelve
    // el DNS; el evento vacía la caché (alloptions + la opción) DESPUÉS de
    // resolver y construye sobre lo nuevo, no sobre la copia del arranque.
    $fresh = $cft_latched_cf;
    $fresh['cf'] = 26;
    $fresh['last_cf_at'] = time();
    $fresh['last_write'] = time();
    $j = cft_dnscheck($cft_latched_cf, 'cf', array('cache' => true, 'dns_mutate' => $fresh), $detail);
    cft_check('G(b2) dns_check: relee la opción tras resolver (no pisa la muestra escrita durante la consulta)', $j !== null
        && $j['writes'] === array('siemwp_ip_trust_observed') && $j['observed']['cf'] === 26 && $j['observed']['last_cf_at'] === $fresh['last_cf_at']
        && $j['observed']['dns'] === 'cf' && $j['db_observed'] === $j['observed'], $detail);
    $deleted = $j !== null ? array_map(function ($d) { return $d[0] . '/' . $d[1] . '@' . $d[2]; }, $j['cache_deletes']) : array();
    cft_check('G(b2) dns_check: wp_cache_delete(alloptions, options) y (siemwp_ip_trust_observed, options) después de la consulta DNS', $j !== null
        && in_array('alloptions/options@1', $deleted, true) && in_array('siemwp_ip_trust_observed/options@1', $deleted, true), json_encode($deleted));
    // Sin wp_cache_delete() (no hay caché de objetos) lee directamente la opción: también la nueva.
    $j = cft_dnscheck($cft_latched_cf, 'cf', array('dns_mutate' => $fresh), $detail);
    cft_check('G(b2) dns_check sin wp_cache_delete(): también usa la observación nueva', $j !== null && $j['observed']['cf'] === 26
        && $j['cache_deletes'] === array(), $detail);
    $start = time();
    $j = cft_dnscheck($cft_latched_cf, array(), array(), $detail);
    cft_check("G(b2) dns_check: DNS '' con latch => conserva 'cf' y el latch, reintento en 1 h, aviso de modo \"Always Cloudflare\"", $j !== null
        && $j['observed']['dns'] === 'cf' && $j['observed']['behind_cloudflare'] === true && cft_claimed($j, $start)
        && cft_log_has($j, $cft_msg_hint) && $j['synced'] === 0, $detail);
    $j = cft_dnscheck(cft_obs(20, 50, time() - 120, false, time() - 100, '', time() - 90000), array(), array(), $detail);
    cft_check("G(b2) dns_check: DNS '' sin latch pero cf >= 20 => aviso, sin latch ni sync", $j !== null && $j['observed']['dns'] === ''
        && $j['observed']['behind_cloudflare'] === false && cft_log_has($j, $cft_msg_hint) && $j['synced'] === 0, $detail);
    $j = cft_dnscheck(cft_obs(19, 0, time() - 120, false, time() - 100, '', time() - 90000), array(), array(), $detail);
    cft_check("G(b2) dns_check: DNS '' sin latch y cf < 20 => sin aviso", $j !== null && $j['observed']['dns'] === '' && $j['log'] === array(), $detail);
    $j = cft_dnscheck($cft_latched_cf, 'nohome', array(), $detail);
    cft_check("G(b2) dns_check: sin home_url() en un sitio con latch => '' (aviso, reintento en 1 h, latch intacto)", $j !== null
        && $j['dns_calls'] === array() && $j['observed']['behind_cloudflare'] === true && cft_log_has($j, $cft_msg_hint), $detail);
    // home guardado distinto del home_url() de la petición: no resuelve (no se consulta el filtro).
    $j = cft_dnscheck($cft_latched_cf, 'other', array('alloptions' => true, 'stored_home' => 'https://other-site.example/'), $detail);
    cft_check("G(b2) dns_check: home guardado != home_url() => '' sin consultar el filtro; un 'other' forjado no suelta el latch", $j !== null
        && $j['dns_calls'] === array() && $j['observed']['dns'] === 'cf' && $j['observed']['behind_cloudflare'] === true
        && cft_log_has($j, $cft_msg_hint) && $j['synced'] === 0, $detail);
    $j = cft_dnscheck($cft_latched_cf, 'other', array('alloptions' => true, 'stored_home' => 'https://WWW.example.com./'), $detail);
    cft_check("G(b2) dns_check: home guardado == home_url() (mayúsculas/punto final) => resuelve y suelta con 'other'", $j !== null
        && $j['dns_calls'] === array('www.example.com') && $j['observed']['behind_cloudflare'] === false && $j['synced'] === 1, $detail);
}

/* --- (c) siemwp_cloudflare_dns_state() ------------------------------- */
if ($cft_child_ok) {
    /* [etiqueta, home_url(), direcciones del filtro (null => resolución real, solo hosts IP), estado, hosts pasados al filtro] */
    $dns_cases = array(
        array('todas en Cloudflare (A + AAAA)', 'https://www.example.com/', $cft_dns_cf, 'cf', array('www.example.com')),
        array('IPv4-mapped de Cloudflare', 'https://www.example.com', array('::ffff:172.70.1.1'), 'cf', array('www.example.com')),
        array('una A fuera de Cloudflare', 'https://www.example.com', array('104.16.0.1', '192.31.196.10'), 'other', array('www.example.com')),
        array('una AAAA fuera de Cloudflare', 'https://www.example.com', array('2606:4700::5', '2620:4f:8000::1'), 'other', array('www.example.com')),
        // Respuestas privadas/reservadas (split-horizon, hosts) se ignoran: decide el resto.
        array('una privada + Cloudflare => decide Cloudflare', 'https://www.example.com', array('104.16.0.1', '10.0.0.1'), 'cf', array('www.example.com')),
        array('loopback/ULA + Cloudflare => decide Cloudflare', 'https://www.example.com', array('127.0.0.1', 'fd00::1', '::1', '2606:4700::5'), 'cf', array('www.example.com')),
        array('una privada + pública no CF => other', 'https://www.example.com', array('192.168.1.10', '192.31.196.10'), 'other', array('www.example.com')),
        array('todas privadas/reservadas => sin respuesta', 'https://www.example.com', array('10.0.0.1', '127.0.0.1', '::1', 'fd00::1', '169.254.1.1'), '', array('www.example.com')),
        array('IPv4-mapped privada => ignorada', 'https://www.example.com', array('::ffff:10.0.0.1'), '', array('www.example.com')),
        array('lista vacía', 'https://www.example.com', array(), '', array('www.example.com')),
        array('solo basura', 'https://www.example.com', array('garbage', '', 'x.example'), '', array('www.example.com')),
        array('basura + Cloudflare', 'https://www.example.com', array('garbage', '104.16.0.1'), 'cf', array('www.example.com')),
        array('mayúsculas, punto final y puerto', 'https://WWW.Example.COM.:8443/blog', array('104.16.0.1'), 'cf', array('www.example.com')),
        array('home IPv4 literal en Cloudflare', 'https://172.70.1.1/', null, 'cf', array('172.70.1.1')),
        array('home IPv4 literal fuera de Cloudflare', 'http://192.31.196.10:8080/', null, 'other', array('192.31.196.10')),
        array('home IPv6 literal en Cloudflare', 'https://[2606:4700::5]/', null, 'cf', array('2606:4700::5')),
        array('home IPv6 literal fuera de Cloudflare', 'https://[2620:4f:8000::1]:8443/', null, 'other', array('2620:4f:8000::1')),
        array('filtro que no devuelve array => resolución normal', 'https://172.70.1.1/', 'bogus', 'cf', array('172.70.1.1')),
        array('el filtro manda sobre el host IP literal', 'https://172.70.1.1/', array('192.31.196.10'), 'other', array('172.70.1.1')),
        array('home sin host', 'not a url', $cft_dns_cf, '', array()),
        array('home vacío', '', $cft_dns_cf, '', array()),
        array('IDN', 'https://bücher.example/', array('104.16.0.1'), 'cf', null),
    );
    $cases = array();
    foreach ($dns_cases as $dc) { $cases[] = array('home' => $dc[1], 'dns' => $dc[2]); }
    $detail = '';
    $json = cft_child(array('mode' => 'dns', 'home' => 'https://www.example.com/', 'cases' => $cases), $detail);
    cft_check('G(c) hijo con home_url/wp_parse_url sin fatal ni salida', cft_child_clean($json), $detail);
    if (cft_child_clean($json)) {
        foreach ($dns_cases as $i => $dc) {
            $got = $json['cases'][$i];
            $hosts_ok = $dc[4] === null || $got['hosts'] === $dc[4];
            cft_check("G(c) dns_state " . $dc[0] . " => '" . $dc[3] . "'", $got['state'] === $dc[3] && $hosts_ok, json_encode($got));
        }
        $idn = $json['cases'][count($dns_cases) - 1];
        if ($json['idn'] === true) {
            cft_check('G(c) dns_state IDN => host en ASCII (punycode) para el filtro', $idn['hosts'] === array('xn--bcher-kva.example'), json_encode($idn));
        } else {
            echo "NOTE  G(c) IDN a ASCII no comprobado: idn_to_ascii no existe en esta imagen (sin ext-intl); host pasado tal cual: " . json_encode($idn['hosts']) . "\n";
        }
    }
    $json = cft_child(array('mode' => 'dns', 'cases' => array(array('home' => 'https://www.example.com/', 'dns' => $cft_dns_cf))), $detail);
    cft_check("G(c) dns_state sin home_url() => '' y sin consultar el filtro", cft_child_clean($json)
        && $json['cases'][0] === array('state' => '', 'hosts' => array(), 'rec_calls' => array()), $detail);

    // home_url() puede venir de la petición (WP_HOME con HTTP_HOST, plugins de
    // dominios): solo se resuelve si coincide con el 'home' GUARDADO (crudo).
    // "Igual" = igual tras minúsculas y quitar el punto final; www NO se quita.
    /* [etiqueta, home_url(), home guardado (null => sin clave), estado, hosts pasados al filtro] */
    $stored_cases = array(
        array('guardado idéntico', 'https://www.example.com/', 'https://www.example.com', 'cf', array('www.example.com')),
        array('guardado con mayúsculas y punto final', 'https://www.example.com/', 'HTTPS://WWW.Example.COM./blog', 'cf', array('www.example.com')),
        array('home_url con mayúsculas y punto final, guardado normal', 'https://WWW.EXAMPLE.com./', 'https://www.example.com', 'cf', array('www.example.com')),
        array('guardado con otro puerto y ruta (mismo host)', 'https://www.example.com/', 'http://www.example.com:8443/wp', 'cf', array('www.example.com')),
        array('guardado sin www, home_url con www', 'https://www.example.com/', 'https://example.com', '', array()),
        array('guardado con www, home_url sin www', 'https://example.com/', 'https://www.example.com', '', array()),
        array('home_url derivado de un Host forjado', 'https://attacker.example/', 'https://www.example.com', '', array()),
        array('subdominio del guardado', 'https://cdn.www.example.com/', 'https://www.example.com', '', array()),
        array('sin clave home guardada', 'https://www.example.com/', null, '', array()),
        array('home guardado vacío', 'https://www.example.com/', '', '', array()),
        array('home guardado sin host', 'https://www.example.com/', 'not a url', '', array()),
        array('home guardado no string', 'https://www.example.com/', 12345, '', array()),
        array('IP literal guardada idéntica', 'https://172.70.1.1/', 'https://172.70.1.1', 'cf', array('172.70.1.1')),
    );
    $cases = array();
    foreach ($stored_cases as $sc) { $cases[] = array('home' => $sc[1], 'stored' => $sc[2], 'dns' => in_array($sc[1], array('https://172.70.1.1/'), true) ? null : $cft_dns_cf); }
    $json = cft_child(array('mode' => 'dns', 'home' => 'https://www.example.com/', 'alloptions' => true, 'cases' => $cases), $detail);
    cft_check('G(c) hijo con wp_load_alloptions sin fatal ni salida', cft_child_clean($json), $detail);
    if (cft_child_clean($json)) {
        foreach ($stored_cases as $i => $sc) {
            $got = $json['cases'][$i];
            cft_check("G(c) home guardado: " . $sc[0] . " => '" . $sc[3] . "'" . ($sc[3] === '' ? ' sin consultar el filtro' : ''),
                $got['state'] === $sc[3] && $got['hosts'] === $sc[4], json_encode($got));
        }
    }

    // Resolución real (filtro sin array): dns_get_record() y, sin ella, gethostbynamel().
    // Los resolutores falsos se declaran en el hijo SOLO si la función no existe:
    // se quita con -d disable_functions (en PHP >= 8.0 se puede redeclarar).
    $home = 'https://www.example.com/';
    $rec_ip = function ($ip) { return array('type' => 'A', 'ip' => $ip); };
    $rec_ip6 = function ($ip) { return array('type' => 'AAAA', 'ipv6' => $ip); };
    $q_both = 'dns:A+AAAA:www.example.com';
    $q_a = 'dns:A:www.example.com';
    $q_nss = 'nss:www.example.com';
    if (PHP_VERSION_ID >= 80000) {
        /* [etiqueta, respuestas por consulta, estado, consultas esperadas] */
        $rec_cases = array(
            array('A + AAAA en Cloudflare', array('A+AAAA' => array($rec_ip('104.16.0.1'), $rec_ip6('2606:4700::5'))), 'cf', array($q_both)),
            array('A + AAAA con una AAAA fuera de CF', array('A+AAAA' => array($rec_ip('104.16.0.1'), $rec_ip6('2620:4f:8000::1'))), 'other', array($q_both)),
            array('A+AAAA false => reintento solo A en CF', array('A+AAAA' => false, 'A' => array($rec_ip('104.16.0.1'))), 'cf', array($q_both, $q_a)),
            array('A+AAAA false => reintento solo A fuera de CF', array('A+AAAA' => false, 'A' => array($rec_ip('192.31.196.10'))), 'other', array($q_both, $q_a)),
            array('A+AAAA false y A false => \'\' (se conserva y reintenta en 1 h)', array('A+AAAA' => false, 'A' => false), '', array($q_both, $q_a)),
            array('A+AAAA vacío => \'\' sin reintento', array('A+AAAA' => array()), '', array($q_both)),
            array('solo privadas => \'\'', array('A+AAAA' => array($rec_ip('10.0.0.1'), $rec_ip6('fd00::1'))), '', array($q_both)),
            array('registros mal formados ignorados + CF', array('A+AAAA' => array(array('type' => 'A'), 'x', array('ip' => 5), $rec_ip('104.16.0.1'))), 'cf', array($q_both)),
        );
        $cases = array();
        foreach ($rec_cases as $rc) { $cases[] = array('home' => $home, 'dns' => null, 'rec' => $rc[1]); }
        $json = cft_child(array('mode' => 'dns', 'home' => $home, 'cases' => $cases, 'stub_dns_get_record' => true,
            'php_ini' => array('disable_functions=dns_get_record,gethostbynamel')), $detail);
        cft_check('G(c) hijo con dns_get_record() falso sin fatal ni salida', cft_child_clean($json) && $json['has_dns_get_record'] === true, $detail);
        if (cft_child_clean($json)) {
            foreach ($rec_cases as $i => $rc) {
                $got = $json['cases'][$i];
                cft_check("G(c) dns_get_record: " . $rc[0] . " => '" . $rc[2] . "'", $got['state'] === $rc[2] && $got['rec_calls'] === $rc[3]
                    && $got['hosts'] === array('www.example.com'), json_encode($got));
            }
        }

        $nss_cases = array(
            array('todas en Cloudflare => confirma', array('104.16.0.1', '172.70.1.1'), 'cf'),
            array('privada + Cloudflare => confirma', array('10.0.0.1', '104.16.0.1'), 'cf'),
            array('fuera de Cloudflare => \'\' (nunca niega)', array('192.31.196.10'), ''),
            array('CF + fuera de CF => \'\' (nunca niega)', array('104.16.0.1', '192.31.196.10'), ''),
            array('solo loopback (/etc/hosts) => \'\'', array('127.0.0.1'), ''),
            array('false => \'\'', false, ''),
        );
        $cases = array();
        foreach ($nss_cases as $nc) { $cases[] = array('home' => $home, 'dns' => null, 'rec' => array('nss' => $nc[1])); }
        $json = cft_child(array('mode' => 'dns', 'home' => $home, 'cases' => $cases, 'stub_gethostbynamel' => true,
            'php_ini' => array('disable_functions=dns_get_record,gethostbynamel')), $detail);
        cft_check('G(c) hijo sin dns_get_record() y con gethostbynamel() falso sin fatal ni salida', cft_child_clean($json)
            && $json['has_dns_get_record'] === false && $json['has_gethostbynamel'] === true, $detail);
        if (cft_child_clean($json)) {
            foreach ($nss_cases as $i => $nc) {
                $got = $json['cases'][$i];
                cft_check("G(c) gethostbynamel (solo confirma): " . $nc[0], $got['state'] === $nc[2] && $got['rec_calls'] === array($q_nss), json_encode($got));
            }
        }
    } else {
        echo "NOTE  G(c) reintento DNS_A de dns_get_record() y respuestas de gethostbynamel() con resolutores falsos no comprobados en PHP " . PHP_VERSION
            . " (< 8.0 no permite redeclarar una función deshabilitada); se cubren en PHP 8 y abajo con los resolutores reales\n";
    }
    // Sin ningún resolutor: '' sin fatal.
    $json = cft_child(array('mode' => 'dns', 'home' => $home, 'cases' => array(array('home' => $home, 'dns' => null)),
        'php_ini' => array('disable_functions=dns_get_record,gethostbynamel')), $detail);
    cft_check("G(c) sin dns_get_record() ni gethostbynamel() => ''", cft_child_clean($json) && $json['has_dns_get_record'] === false
        && $json['has_gethostbynamel'] === false && $json['cases'][0]['state'] === '', $detail);
    // gethostbynamel() REAL (sin dns_get_record): glibc acepta la forma numérica
    // corta "a.b.c" (inet_aton), que FILTER_VALIDATE_IP no reconoce como IP.
    $nss_real = @gethostbynamel('172.70.257');
    if ($nss_real === array('172.70.1.1') && @gethostbynamel('192.31.50186') === array('192.31.196.10')) {
        $json = cft_child(array('mode' => 'dns', 'home' => $home, 'php_ini' => array('disable_functions=dns_get_record'), 'cases' => array(
            array('home' => 'https://172.70.257/', 'dns' => null),
            array('home' => 'https://192.31.50186/', 'dns' => null),
        )), $detail);
        cft_check("G(c) gethostbynamel real: respuesta en Cloudflare => 'cf'", cft_child_clean($json) && $json['has_dns_get_record'] === false
            && $json['cases'][0]['state'] === 'cf', $detail);
        cft_check("G(c) gethostbynamel real: respuesta fuera de Cloudflare => '' (nunca 'other')", cft_child_clean($json)
            && $json['cases'][1]['state'] === '', $detail);
    } else {
        echo "NOTE  G(c) gethostbynamel real no comprobado: el resolutor de esta imagen no acepta la forma numérica corta (" . json_encode($nss_real) . ")\n";
    }
    // dns_get_record() REAL con un host que no existe (.invalid, RFC 2606):
    // NXDOMAIN => [] o, sin red, false + reintento false => '' sin warnings.
    $json = cft_child(array('mode' => 'dns', 'home' => $home, 'cases' => array(array('home' => 'https://siem-wordpress-cft-nx.invalid/', 'dns' => null))), $detail);
    cft_check("G(c) dns_get_record real: host inexistente => '' sin warnings (depende del resolutor de la imagen)", cft_child_clean($json)
        && $json['has_dns_get_record'] === true && $json['cases'][0]['state'] === '', $detail);

    // chain_hop en CLI (fallback $_SERVER): crudo + wp_unslash, igual que header_input del bootstrap.
    /* wp_unslash presente => [etiqueta, XFF, primer salto no confiable esperado] */
    $hop_runs = array(
        'con wp_unslash' => array(true, array(
            array('salto escapado con barras', '192.31.196.1, \\"' . $EDGE . '\\"', $EDGE),
            array('comillas < 4096 en crudo', str_repeat('"192.31.196.1", ', 240) . '"' . $EDGE . '"', $EDGE),
            array('> 4096 en crudo', str_repeat('192.31.196.1, ', 410) . $EDGE, ''),
            array('justo 4096 en crudo', str_repeat(' ', 4096 - strlen($EDGE)) . $EDGE, $EDGE),
        )),
        'sin wp_unslash' => array(false, array(
            array('salto escapado con barras (sin unslash no es una IP)', '192.31.196.1, \\"' . $EDGE . '\\"', '192.31.196.1'),
            array('comillas < 4096 en crudo', str_repeat('"192.31.196.1", ', 240) . '"' . $EDGE . '"', $EDGE),
        )),
    );
    foreach ($hop_runs as $run_label => $run) {
        $json = cft_child(array('mode' => 'chainhop', 'unslash' => $run[0], 'cases' => array_map(function ($hc) { return $hc[1]; }, $run[1])), $detail);
        cft_check('G(c) chain_hop ' . $run_label . ': hijo sin fatal ni salida', cft_child_clean($json), $detail);
        if (!cft_child_clean($json)) { continue; }
        foreach ($run[1] as $i => $hc) {
            cft_check('G(c) chain_hop ' . $run_label . ', ' . $hc[0] . " => '" . $hc[2] . "'", $json['cases'][$i] === $hc[2], json_encode($json['cases'][$i]));
        }
    }
}
if (is_file($cft_child_file)) { @unlink($cft_child_file); }

/* ------------------------------------------------------------------ */
/* H. Paridad XFF en una SAPI real (servidor integrado de PHP)          */
/* ------------------------------------------------------------------ */
/*
 * En CLI filter_input(INPUT_SERVER) no ve $_SERVER modificado: ip-utils lee la
 * cabecera en crudo y las diferencias de saneado (comillas => entidades con
 * FILTER_SANITIZE_FULL_SPECIAL_CHARS) no se ven. Con php -S filter_input está
 * activo, como en FPM/mod_php. REMOTE_ADDR = 127.0.0.1 (proxy local).
 */
echo "\n== H. paridad XFF en SAPI real (php -S, filter_input activo) ==\n";
$cft_router_src = <<<'CFTROUTER'
<?php
define('ABSPATH', '/srv/wp/');
define('SIEMWP_FIREWALL_BYPASS', true);
function get_option($name, $default = false) { return $name === 'siemwp_trusted_proxies' ? array() : $default; }
function apply_filters($tag, $value) { return $tag === 'siemwp_trust_private_proxies' ? true : $value; }
$repo = (string) getenv('CFT_REPO');
require $repo . '/includes/ip-utils.php';
require $repo . '/firewall/bootstrap.php';
$state = array('trusted_proxies' => array(), 'trust_private_proxies' => true,
    'ip_trust' => array('mode' => 'auto', 'proxies' => array(), 'behind_cloudflare' => false));
header('Content-Type: application/json');
echo json_encode(array(
    'filter_input' => filter_input(INPUT_SERVER, 'HTTP_X_FORWARDED_FOR', FILTER_UNSAFE_RAW) !== null,
    'raw_len' => strlen((string) filter_input(INPUT_SERVER, 'HTTP_X_FORWARDED_FOR', FILTER_UNSAFE_RAW)),
    'sanitized_len' => strlen((string) filter_input(INPUT_SERVER, 'HTTP_X_FORWARDED_FOR', FILTER_SANITIZE_FULL_SPECIAL_CHARS)),
    'remote' => isset($_SERVER['REMOTE_ADDR']) ? $_SERVER['REMOTE_ADDR'] : '',
    'chain_hop' => siemwp_cloudflare_chain_hop(array(), true),
    'cf_branch' => siemwp_resolve_cloudflare_client_ip('127.0.0.1', array(), true, true),
    'fw_cf_branch' => siemwp_firewall_resolve_cloudflare_client_ip($state, '127.0.0.1', array(), true, true),
    'principal' => siemwp_resolve_client_ip(),
    'candidates' => siemwp_resolve_client_ip_candidates(),
    'fw_principal' => siemwp_firewall_resolve_client_ip($state),
    'fw_candidates' => siemwp_firewall_resolve_client_ip_candidates($state),
));
CFTROUTER;
function cft_http_get($port, array $headers) {
    $errno = 0;
    $errstr = '';
    $fp = @stream_socket_client('tcp://127.0.0.1:' . $port, $errno, $errstr, 3);
    if (!$fp) {
        return null;
    }
    stream_set_timeout($fp, 10);
    $request = "GET / HTTP/1.0\r\nHost: 127.0.0.1\r\n";
    foreach ($headers as $name => $value) { $request .= $name . ': ' . $value . "\r\n"; }
    fwrite($fp, $request . "Connection: close\r\n\r\n");
    $response = (string) stream_get_contents($fp);
    fclose($fp);
    $pos = strpos($response, "\r\n\r\n");
    return $pos === false ? null : json_decode(substr($response, $pos + 4), true);
}
if (DIRECTORY_SEPARATOR === '\\') {
    echo "NOTE  H omitido en Windows (usar la imagen docker)\n";
} else {
    $cft_sapi_dir = rtrim(sys_get_temp_dir(), '/\\') . '/siem-wordpress-cft-sapi-' . bin2hex(random_bytes(6));
    $cft_server = null;
    $cft_port = 0;
    if (@mkdir($cft_sapi_dir, 0700, true) && file_put_contents($cft_sapi_dir . '/router.php', $cft_router_src) !== false) {
        for ($attempt = 0; $attempt < 3 && $cft_server === null; $attempt++) {
            $port = mt_rand(20000, 45000);
            $pipes = array();
            $proc = proc_open('exec ' . escapeshellarg(PHP_BINARY) . ' -S 127.0.0.1:' . $port . ' -t ' . escapeshellarg($cft_sapi_dir) . ' ' . escapeshellarg($cft_sapi_dir . '/router.php'),
                array(0 => array('pipe', 'r'), 1 => array('file', '/dev/null', 'w'), 2 => array('file', '/dev/null', 'w')),
                $pipes, $cft_sapi_dir, array('CFT_REPO' => $cft_repo, 'PATH' => (string) getenv('PATH')));
            if (!is_resource($proc)) {
                continue;
            }
            for ($w = 0; $w < 50; $w++) {
                $fp = @stream_socket_client('tcp://127.0.0.1:' . $port, $errno, $errstr, 0.2);
                if ($fp) {
                    fclose($fp);
                    $cft_server = $proc;
                    $cft_port = $port;
                    break;
                }
                $status = proc_get_status($proc);
                if (!$status['running']) {
                    break;
                }
                usleep(100000);
            }
            if ($cft_server === null) {
                proc_terminate($proc);
                proc_close($proc);
            }
        }
    }
    cft_check('H servidor integrado arrancado', $cft_server !== null);
    if ($cft_server !== null) {
        /*
         * 'cands': true => se exige paridad de candidatas. Con XFF entre
         * comillas NO: el bucle de candidatas de ip-utils parsea la XFF con
         * siemwp_get_server_var() (saneada: comillas => entidades, entradas
         * inválidas) y el bootstrap la parsea en crudo. Divergencia conocida,
         * fuera de la rama CF: se documenta con NOTE.
         */
        $sapi_cases = array(
            'control: XFF corta' => array('xff' => '192.31.196.1, ' . $EDGE, 'principal' => $CLIENT, 'hop' => $EDGE, 'sanitized_over' => false, 'cands' => true),
            'XFF con comillas: < 4096 en crudo, > 4096 saneada' => array('xff' => str_repeat('"192.31.196.1", ', 240) . '"' . $EDGE . '"', 'principal' => $CLIENT, 'hop' => $EDGE, 'sanitized_over' => true, 'cands' => false),
            'XFF de más de 4096 bytes en crudo' => array('xff' => str_repeat('192.31.196.1, ', 410) . $EDGE, 'principal' => $EDGE, 'hop' => '', 'sanitized_over' => false, 'cands' => true),
        );
        foreach ($sapi_cases as $label => $c) {
            $r = cft_http_get($cft_port, array('X-Forwarded-For' => $c['xff'], 'CF-Connecting-IP' => $CLIENT));
            $served = is_array($r) && $r['filter_input'] === true && $r['raw_len'] === strlen($c['xff']) && $r['remote'] === '127.0.0.1'
                && (!$c['sanitized_over'] || ($r['raw_len'] <= 4096 && $r['sanitized_len'] > 4096));
            cft_check('H ' . $label . ': servida con filter_input activo (crudo ' . strlen($c['xff']) . ' bytes)', $served, json_encode($r));
            if (!$served) {
                continue;
            }
            $cf_on = $c['hop'] !== '';
            cft_check('H ' . $label . ': chain_hop en crudo => ' . var_export($c['hop'], true), $r['chain_hop'] === $c['hop'], json_encode($r['chain_hop']));
            cft_check('H ' . $label . ': rama CF ' . ($cf_on ? 'ACTIVA' : 'INACTIVA') . ' en ambos gemelos', $r['cf_branch'] === $r['fw_cf_branch']
                && $r['cf_branch'] === ($cf_on ? $CLIENT : ''), 'ip-utils=' . json_encode($r['cf_branch']) . ' bootstrap=' . json_encode($r['fw_cf_branch']));
            cft_check('H ' . $label . ': principal igual en ip-utils y bootstrap (' . $c['principal'] . ')', $r['principal'] === $r['fw_principal'] && $r['principal'] === $c['principal'],
                'ip-utils=' . $r['principal'] . ' bootstrap=' . $r['fw_principal']);
            if ($c['cands']) {
                cft_check('H ' . $label . ': candidatas iguales en ip-utils y bootstrap', cft_sorted($r['candidates']) === cft_sorted($r['fw_candidates']),
                    'ip-utils=' . json_encode($r['candidates']) . ' bootstrap=' . json_encode($r['fw_candidates']));
            } else {
                echo 'NOTE  H ' . $label . ': candidatas no comparadas (divergencia conocida: ip-utils parsea la XFF saneada, el bootstrap en crudo): ip-utils='
                    . json_encode($r['candidates']) . ' bootstrap=' . json_encode($r['fw_candidates']) . "\n";
            }
        }
        proc_terminate($cft_server);
        proc_close($cft_server);
    }
    cft_rmtree($cft_sapi_dir);
}

echo "\n$cft_checks checks, $cft_failures failures\n";
exit($cft_failures === 0 ? 0 : 1);
