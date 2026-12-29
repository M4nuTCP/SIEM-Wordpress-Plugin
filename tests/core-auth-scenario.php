<?php
/**
 * Autenticación Core → plugin de las rutas legacy y handoff de la conexión
 * asistida.
 *
 *   A1  método 1 (x-siemwp-token + x-site-id) sólo con credenciales NO vacías.
 *   A2  método 2 (x-signature HMAC + x-site-id) sólo en connection-health, y
 *       connection_health() rechaza un nonce ya usado (por punto de entrada).
 *   A5  el POST siemwp_link_handoff sólo se acepta desde el panel (Origin o,
 *       si falta, Referer): la opción siemwp_panel_origin, SIEMWP_PANEL_ORIGINS, el filtro
 *       siemwp_panel_origins, y localhost sólo en desarrollo.
 *   A4  las cabeceras entrantes se sanean antes de llegar al log.
 *
 * Harness autónomo (stubs propios, sin wp-stubs.php) para controlar cabeceras,
 * ruta, cuerpo y query params de WP_REST_Request y el code/data de WP_Error.
 *
 *   php tests/core-auth-scenario.php
 */

define('ABSPATH', sys_get_temp_dir() . '/siem-wordpress-core-auth/');
if (!defined('MINUTE_IN_SECONDS')) {
    define('MINUTE_IN_SECONDS', 60);
}
error_reporting(E_ALL);
set_error_handler(function ($severity, $message, $file, $line) {
    throw new ErrorException($message, 0, $severity, $file, $line);
});

/* ------------------------------ estado ------------------------------ */

$GLOBALS['ca_options']    = array();
$GLOBALS['ca_transients'] = array();
$GLOBALS['ca_log']        = array();
$GLOBALS['ca_filters']    = array();
$GLOBALS['ca_env_type']   = 'production';
$GLOBALS['ca_redirects']  = array();

/* ------------------------------ stubs WP ---------------------------- */

function get_option($key, $default = false) { return array_key_exists($key, $GLOBALS['ca_options']) ? $GLOBALS['ca_options'][$key] : $default; }
function update_option($key, $value, $autoload = null) { $GLOBALS['ca_options'][$key] = $value; return true; }
function delete_option($key) { unset($GLOBALS['ca_options'][$key]); return true; }
function get_transient($key) { return array_key_exists($key, $GLOBALS['ca_transients']) ? $GLOBALS['ca_transients'][$key]['value'] : false; }
function set_transient($key, $value, $ttl = 0) { $GLOBALS['ca_transients'][$key] = array('value' => $value, 'ttl' => (int) $ttl); return true; }
function delete_transient($key) { unset($GLOBALS['ca_transients'][$key]); return true; }
function siemwp_log($message) { $GLOBALS['ca_log'][] = (string) $message; }
function wp_unslash($value) { return $value; }
function sanitize_text_field($value) { return trim(preg_replace('/[\r\n\t ]+/', ' ', strip_tags((string) $value))); }
function sanitize_key($value) { return preg_replace('/[^a-z0-9_\-]/', '', strtolower((string) $value)); }
function wp_parse_url($url, $component = -1) { return parse_url((string) $url, $component); }
function __($text, $domain = 'default') { return $text; }
function admin_url($path = '') { return 'https://shop.example/wp-admin/' . ltrim((string) $path, '/'); }
function is_user_logged_in() { return true; }
function current_user_can($capability) { return true; }
function get_current_user_id() { return 7; }
function wp_doing_ajax() { return false; }
function wp_json_encode($value) { return json_encode($value); }
function add_filter($tag, $callback) { $GLOBALS['ca_filters'][$tag][] = $callback; return true; }
function apply_filters($tag, $value) {
    if (!empty($GLOBALS['ca_filters'][$tag])) {
        foreach ($GLOBALS['ca_filters'][$tag] as $callback) {
            $value = call_user_func($callback, $value);
        }
    }
    return $value;
}
function wp_get_environment_type() { return $GLOBALS['ca_env_type']; }

class CA_Redirected extends Exception {}
function wp_safe_redirect($location, $status = 302) {
    $GLOBALS['ca_redirects'][] = (string) $location;
    throw new CA_Redirected((string) $location);
}

class WP_Error {
    public $code;
    public $message;
    public $data;
    public function __construct($code = '', $message = '', $data = null) { $this->code = $code; $this->message = $message; $this->data = $data; }
    public function get_error_code() { return $this->code; }
    public function get_error_message() { return $this->message; }
}
function is_wp_error($thing) { return $thing instanceof WP_Error; }

class WP_REST_Response {
    public $data;
    public $status;
    public $headers = array();
    public function __construct($data = null, $status = 200) { $this->data = $data; $this->status = (int) $status; }
    public function header($key, $value) { $this->headers[$key] = $value; }
}
function rest_ensure_response($value) { return $value instanceof WP_REST_Response ? $value : new WP_REST_Response($value); }

class WP_REST_Request {
    private $method;
    private $route;
    private $headers;
    private $body;
    private $query;
    public function __construct($method = 'POST', $route = '', $headers = array(), $body = '', $query = array()) {
        $this->method  = $method;
        $this->route   = $route;
        $this->headers = array_change_key_case($headers, CASE_LOWER);
        $this->body    = $body;
        $this->query   = $query;
    }
    public function get_method() { return $this->method; }
    public function get_route() { return $this->route; }
    // Como WordPress: null si la cabecera no viene.
    public function get_header($key) { $key = strtolower($key); return isset($this->headers[$key]) ? $this->headers[$key] : null; }
    public function get_body() { return $this->body; }
    public function get_json_params() { $decoded = json_decode((string) $this->body, true); return is_array($decoded) ? $decoded : null; }
    public function get_query_params() { return $this->query; }
    public function get_param($key) { return isset($this->query[$key]) ? $this->query[$key] : null; }
}

require_once dirname(__DIR__) . '/includes/ip-utils.php';
require_once dirname(__DIR__) . '/includes/class-core.php';

/* ------------------------------ harness ----------------------------- */

$GLOBALS['ca_count'] = 0;
$GLOBALS['ca_fail']  = 0;
function ca_check($name, $condition, $detail = '') {
    $GLOBALS['ca_count']++;
    if ($condition) {
        echo "PASS  $name\n";
        return;
    }
    $GLOBALS['ca_fail']++;
    echo "FAIL  $name" . ($detail !== '' ? " — $detail" : '') . "\n";
}

function ca_private($object, $method, $args = array()) {
    $ref = new ReflectionMethod(get_class($object), $method);
    if (PHP_VERSION_ID < 80100) { $ref->setAccessible(true); }
    return $ref->invokeArgs($object, $args);
}

$ref  = new ReflectionClass('SIEMWP_Core');
$core = $ref->newInstanceWithoutConstructor();

define('CA_SITE_ID', '00000000-0000-4000-8000-000000000001');
define('CA_TOKEN', 'tok_' . str_repeat('A1', 20));
define('CA_SECRET', 'sec_' . str_repeat('Z9', 20));

function ca_reset($config = null) {
    // El panel autorizado no tiene valor por defecto: se configura como opcion.
    $GLOBALS['ca_options']    = array('siemwp_panel_origin' => 'https://example.com');
    $GLOBALS['ca_transients'] = array();
    $GLOBALS['ca_log']        = array();
    $GLOBALS['ca_redirects']  = array();
    $GLOBALS['ca_filters']    = array();
    $GLOBALS['ca_env_type']   = 'production';
    $_GET = array();
    $_POST = array();
    unset($_SERVER['HTTP_ORIGIN'], $_SERVER['HTTP_REFERER']);
    $GLOBALS['ca_options']['siemwp_config'] = $config === null ? array(
        'site_id'        => CA_SITE_ID,
        'token'          => CA_TOKEN,
        'signing_secret' => CA_SECRET,
        'status'         => 'active',
    ) : $config;
}

function ca_route($name) { return '/siem-wordpress/v1/' . $name; }

function ca_token_request($route, $headers = null, $method = 'POST', $body = '{}') {
    $headers = $headers === null ? array('x-siemwp-token' => CA_TOKEN, 'x-site-id' => CA_SITE_ID) : $headers;
    return new WP_REST_Request($method, $route, $headers, $body);
}

function ca_health_body($nonce = null, $timestamp = null) {
    return json_encode(array(
        'nonce'     => $nonce === null ? bin2hex(random_bytes(16)) : $nonce,
        'timestamp' => $timestamp === null ? time() : $timestamp,
    ));
}

/** Petición firmada exactamente como connection-probe.ts de Core. */
function ca_signed_request($route, $body, $secret = CA_SECRET, $site_id = CA_SITE_ID, $query = array()) {
    $signature = base64_encode(hash_hmac('sha256', $body, $secret, true));
    return new WP_REST_Request('POST', $route, array(
        'Content-Type' => 'application/json',
        'User-Agent'   => 'SIEMWP-Connection-Check/1.0',
        'x-site-id'    => $site_id,
        'x-signature'  => $signature,
    ), $body, $query);
}

function ca_expected_proof($nonce, $state = 'active') {
    return hash_hmac('sha256', 'health-v1|' . CA_SITE_ID . '|' . $nonce . '|' . $state, CA_SECRET);
}

function ca_status($result) {
    if ($result instanceof WP_Error) {
        return is_array($result->data) && isset($result->data['status']) ? (int) $result->data['status'] : 0;
    }
    return $result instanceof WP_REST_Response ? $result->status : -1;
}

/* ================================================================== */
echo "== método 1 (x-siemwp-token) exige credenciales no vacías ==\n";

ca_reset();
foreach (array('receive-mitigation', 'on-demand-sync', 'request-rules', 'organization-whitelist', 'connection-health') as $route) {
    ca_check("A1.1 método 1 válido en $route", $core->verify_siem_request(ca_token_request(ca_route($route))) === true);
}
ca_check('A1.2 método 1 válido en hardening-state (GET sin cuerpo)',
    $core->verify_siem_request(ca_token_request(ca_route('hardening-state'), null, 'GET', '')) === true);

ca_reset();
ca_check('A1.3 token incorrecto => rechazado',
    $core->verify_siem_request(ca_token_request(ca_route('receive-mitigation'), array('x-siemwp-token' => CA_TOKEN . 'x', 'x-site-id' => CA_SITE_ID))) === false);
ca_check('A1.4 site_id incorrecto => rechazado',
    $core->verify_siem_request(ca_token_request(ca_route('receive-mitigation'), array('x-siemwp-token' => CA_TOKEN, 'x-site-id' => 'otro-sitio'))) === false);
ca_check('A1.5 sin x-site-id => rechazado',
    $core->verify_siem_request(ca_token_request(ca_route('receive-mitigation'), array('x-siemwp-token' => CA_TOKEN))) === false);

ca_reset(array('site_id' => CA_SITE_ID, 'token' => '', 'signing_secret' => CA_SECRET, 'status' => 'active'));
ca_check('A1.6 token de config VACÍO + cabecera ausente => rechazado (hash_equals("", "") no basta)',
    $core->verify_siem_request(ca_token_request(ca_route('receive-mitigation'), array('x-site-id' => CA_SITE_ID))) === false);
ca_check('A1.7 token de config VACÍO + cabecera vacía => rechazado',
    $core->verify_siem_request(ca_token_request(ca_route('receive-mitigation'), array('x-siemwp-token' => '', 'x-site-id' => CA_SITE_ID))) === false);

ca_reset();
ca_check('A1.8 cabecera x-siemwp-token vacía con token de config válido => rechazado',
    $core->verify_siem_request(ca_token_request(ca_route('receive-mitigation'), array('x-siemwp-token' => '', 'x-site-id' => CA_SITE_ID))) === false);

ca_reset(array('site_id' => CA_SITE_ID, 'signing_secret' => CA_SECRET, 'status' => 'active'));
$threw = false;
try {
    $res = $core->verify_siem_request(ca_token_request(ca_route('receive-mitigation'), array('x-site-id' => CA_SITE_ID)));
} catch (Throwable $e) {
    $threw = true;
    $res = null;
}
ca_check('A1.9 config SIN clave token => rechazado sin TypeError', !$threw && $res === false);

ca_reset(array('site_id' => CA_SITE_ID, 'token' => 12345, 'signing_secret' => CA_SECRET, 'status' => 'active'));
$threw = false;
try {
    $res = $core->verify_siem_request(ca_token_request(ca_route('receive-mitigation'), array('x-siemwp-token' => '12345', 'x-site-id' => CA_SITE_ID)));
} catch (Throwable $e) {
    $threw = true;
    $res = null;
}
ca_check('A1.10 token de config no-string => rechazado sin TypeError', !$threw && $res === false);

ca_reset(array('site_id' => '', 'token' => '', 'signing_secret' => '', 'status' => 'inactive'));
ca_check('A1.11 config sin site_id ni secretos => rechazado (todo vacío)',
    $core->verify_siem_request(ca_token_request(ca_route('receive-mitigation'), array())) === false);

ca_reset();
$GLOBALS['ca_options']['siemwp_config'] = false;
ca_check('A1.12 sin siemwp_config => rechazado sin avisos', $core->verify_siem_request(ca_token_request(ca_route('receive-mitigation'))) === false);

ca_reset(array('site_id' => CA_SITE_ID, 'token' => CA_TOKEN, 'status' => 'inactive', 'unpaired_at' => '2026-10-01 00:00:00'));
ca_check('A1.13 soft-disconnect (inactive) conserva método 1 => remote_reactivate sigue autenticando',
    $core->verify_siem_request(ca_token_request(ca_route('receive-mitigation'))) === true);

/* ================================================================== */
echo "== método 2 (x-signature) sólo en connection-health ==\n";

ca_reset();
$body = ca_health_body();
ca_check('A2.1 método 2 en /wp-json connection-health => OK',
    $core->verify_siem_request(ca_signed_request(ca_route('connection-health'), $body)) === true);
ca_check('A2.2 método 2 por ?rest_route= (misma ruta) => OK',
    $core->verify_siem_request(ca_signed_request(ca_route('connection-health'), $body, CA_SECRET, CA_SITE_ID, array('rest_route' => '/siem-wordpress/v1/connection-health'))) === true);
ca_check('A2.3 ruta con mayúsculas y barra final (WP casa sin distinguir) => OK',
    $core->verify_siem_request(ca_signed_request('/siem-wordpress/v1/Connection-Health/', $body)) === true);

foreach (array('receive-mitigation', 'on-demand-sync', 'hardening-state', 'request-rules', 'organization-whitelist') as $route) {
    ca_reset();
    $mit_body = json_encode(array('action' => 'remote_disconnect'));
    ca_check("A2.4 método 2 bien firmado en $route => RECHAZADO",
        $core->verify_siem_request(ca_signed_request(ca_route($route), $mit_body)) === false);
}
ca_check('A2.5 y queda registrado por qué', in_array('[SIEM WordPress] verify_siem_request: HMAC signature not accepted on this route', $GLOBALS['ca_log'], true));

ca_reset();
ca_check('A2.6 ruta que sólo empieza por connection-health => rechazada',
    $core->verify_siem_request(ca_signed_request(ca_route('connection-health-evil'), $body)) === false);

ca_reset(array('site_id' => CA_SITE_ID, 'token' => CA_TOKEN, 'signing_secret' => '', 'status' => 'active'));
ca_check('A2.7 signing_secret VACÍO => método 2 rechazado (firma con clave vacía)',
    $core->verify_siem_request(ca_signed_request(ca_route('connection-health'), $body, '')) === false);

ca_reset();
ca_check('A2.8 firma con otro secreto => rechazado',
    $core->verify_siem_request(ca_signed_request(ca_route('connection-health'), $body, 'otro-secreto')) === false);
ca_check('A2.9 firma correcta pero site_id distinto => rechazado',
    $core->verify_siem_request(ca_signed_request(ca_route('connection-health'), $body, CA_SECRET, 'otro-sitio')) === false);
$tampered_body = new WP_REST_Request('POST', ca_route('connection-health'), array('x-site-id' => CA_SITE_ID, 'x-signature' => base64_encode(hash_hmac('sha256', $body, CA_SECRET, true))), ca_health_body());
ca_check('A2.10 cuerpo alterado tras firmar => rechazado', $core->verify_siem_request($tampered_body) === false);

/* ================================================================== */
echo "== connection_health() rechaza nonces reutilizados ==\n";

ca_reset();
$nonce = bin2hex(random_bytes(16));
$body  = ca_health_body($nonce);
$req   = ca_signed_request(ca_route('connection-health'), $body);
$auth  = $core->verify_siem_request($req);
$first = $core->connection_health($req);
ca_check('A3.1 primera llamada: autenticada y 200', $auth === true && $first instanceof WP_REST_Response && $first->status === 200);
ca_check('A3.2 cuerpo intacto: version/site_id/nonce/state y proof que Core valida',
    $first instanceof WP_REST_Response
    && $first->data === array('version' => 1, 'site_id' => CA_SITE_ID, 'nonce' => $nonce, 'state' => 'active', 'proof' => ca_expected_proof($nonce))
    && preg_match('/^[a-f0-9]{64}$/', $first->data['proof']) === 1);
ca_check('A3.3 cabecera Cache-Control intacta',
    $first instanceof WP_REST_Response && isset($first->headers['Cache-Control']) && $first->headers['Cache-Control'] === 'no-store, private');

$second = $core->connection_health($req);
ca_check('A3.4 MISMO nonce por el mismo punto de entrada => 409', $second instanceof WP_Error && ca_status($second) === 409 && $second->code === 'health_challenge_replayed');
ca_check('A3.5 el rechazo queda en el log', in_array('[SIEM WordPress] connection-health: replayed challenge rejected', $GLOBALS['ca_log'], true));

// Core reenvía el MISMO cuerpo firmado a /?rest_route=... si el intento por
// /wp-json/... no le valió (timeout, no-200…): ese fallback no debe romperse.
$fallback_req = ca_signed_request(ca_route('connection-health'), $body, CA_SECRET, CA_SITE_ID, array('rest_route' => '/siem-wordpress/v1/connection-health'));
$fallback     = $core->connection_health($fallback_req);
ca_check('A3.6 fallback de Core por ?rest_route= con el mismo nonce => 200 con proof correcto',
    $fallback instanceof WP_REST_Response && $fallback->status === 200 && $fallback->data['proof'] === ca_expected_proof($nonce));
$fallback_again = $core->connection_health($fallback_req);
ca_check('A3.7 pero un segundo replay por ?rest_route= => 409', ca_status($fallback_again) === 409);

ca_check('A3.8 el nonce se guarda como transient con TTL >= 240 s (ventana ±120)',
    isset($GLOBALS['ca_transients']['siemwp_ch_nonce_' . $nonce . '_p'])
    && $GLOBALS['ca_transients']['siemwp_ch_nonce_' . $nonce . '_p']['ttl'] >= 240
    && $GLOBALS['ca_transients']['siemwp_ch_nonce_' . $nonce . '_p']['ttl'] <= 600);

$other = $core->connection_health(ca_signed_request(ca_route('connection-health'), ca_health_body()));
ca_check('A3.9 un nonce nuevo vuelve a responder 200', $other instanceof WP_REST_Response && $other->status === 200);

ca_reset();
$expired_nonce = bin2hex(random_bytes(16));
$expired = $core->connection_health(ca_signed_request(ca_route('connection-health'), ca_health_body($expired_nonce, time() - 500)));
ca_check('A3.10 timestamp fuera de ventana => 400 y el nonce NO se consume',
    ca_status($expired) === 400 && $expired->code === 'invalid_health_challenge' && empty($GLOBALS['ca_transients']));
$bad_format = $core->connection_health(ca_signed_request(ca_route('connection-health'), ca_health_body('XYZ')));
ca_check('A3.11 nonce con formato inválido => 400', ca_status($bad_format) === 400);

ca_reset(array('site_id' => CA_SITE_ID, 'token' => CA_TOKEN, 'signing_secret' => CA_SECRET, 'status' => 'inactive'));
$inactive_nonce = bin2hex(random_bytes(16));
$inactive = $core->connection_health(ca_signed_request(ca_route('connection-health'), ca_health_body($inactive_nonce)));
ca_check('A3.12 sitio inactive => 200 con state=inactive y su proof (sin cambios)',
    $inactive instanceof WP_REST_Response && $inactive->data['state'] === 'inactive' && $inactive->data['proof'] === ca_expected_proof($inactive_nonce, 'inactive'));

/* ================================================================== */
echo "== cabeceras entrantes saneadas en el log ==\n";

ca_reset();
$evil_site_id = "abc-123\n[SIEM WordPress] FAKE: admin password reset <script>alert(1)</script>" . str_repeat('Z', 200);
$core->verify_siem_request(ca_token_request(ca_route('receive-mitigation'), array('x-siemwp-token' => 'x', 'x-site-id' => $evil_site_id)));
$attempt = '';
foreach ($GLOBALS['ca_log'] as $line) {
    if (strpos($line, 'SIEM auth attempt') !== false) {
        $attempt = $line;
    }
}
ca_check('A4.1 hay línea de diagnóstico', $attempt !== '', implode(' | ', $GLOBALS['ca_log']));
ca_check('A4.2 sin saltos de línea ni marcado', strpbrk($attempt, "\r\n<>") === false, $attempt);
preg_match('/incoming_site_id=(\S+) sig_present=/', $attempt, $m);
$logged = isset($m[1]) ? $m[1] : '';
$value  = preg_replace('/\[(filtered|truncated)\]/', '', $logged);
ca_check('A4.3 sólo [A-Za-z0-9-] y como mucho 64 caracteres', $value !== '' && preg_match('/^[A-Za-z0-9-]{1,64}$/', $value) === 1, $logged);
ca_check('A4.4 marca filtrado y truncado', strpos($logged, '[filtered]') !== false && strpos($logged, '[truncated]') !== false, $logged);
ca_check('A4.5 ningún secreto en el log', strpos(implode("\n", $GLOBALS['ca_log']), CA_TOKEN) === false && strpos(implode("\n", $GLOBALS['ca_log']), CA_SECRET) === false);

ca_reset();
$core->verify_siem_request(ca_token_request(ca_route('receive-mitigation')));
ca_check('A4.6 un site_id legítimo se registra tal cual',
    in_array('[SIEM WordPress] SIEM auth attempt: incoming_site_id=' . CA_SITE_ID . ' sig_present=no', $GLOBALS['ca_log'], true), implode(' | ', $GLOBALS['ca_log']));
ca_check('A4.7 helper: vacío => (none); no escalar => (invalid)',
    ca_private($core, 'sanitize_for_log', array('')) === '(none)' && ca_private($core, 'sanitize_for_log', array(array('x'))) === '(invalid)');

/* ================================================================== */
echo "== el handoff de la conexión asistida exige origen del panel ==\n";

define('CA_LINK_TOKEN', str_repeat('a', 20) . str_repeat('B', 19) . '-_9x');
define('CA_LINK_TOKEN_2', str_repeat('c', 20) . str_repeat('D', 19) . '-_7z');

/** @return string|false token pendiente guardado en el servidor */
function ca_pending() { return get_transient('siemwp_link_pending_7'); }
function ca_notice() { $n = get_transient('siemwp_link_notice_7'); return is_array($n) ? $n : null; }

function ca_handoff($core, $origin = null, $referer = null, $token = CA_LINK_TOKEN) {
    $GLOBALS['ca_log'] = array();
    unset($_SERVER['HTTP_ORIGIN'], $_SERVER['HTTP_REFERER']);
    if ($origin !== null) {
        $_SERVER['HTTP_ORIGIN'] = $origin;
    }
    if ($referer !== null) {
        $_SERVER['HTTP_REFERER'] = $referer;
    }
    $_GET  = array('page' => 'siem-wordpress');
    $_POST = array('siemwp_link_handoff' => '1', 'linking_token' => $token);
    try {
        $core->handle_assisted_link_requests();
    } catch (CA_Redirected $e) {
        return 'redirected';
    }
    return 'ignored';
}

function ca_log_has($needle) {
    foreach ($GLOBALS['ca_log'] as $line) {
        if (strpos($line, $needle) !== false) {
            return true;
        }
    }
    return false;
}

ca_reset();
$out = ca_handoff($core, 'https://example.com');
ca_check('A5.1 Origin https://example.com => token guardado y redirect', $out === 'redirected' && ca_pending() === CA_LINK_TOKEN && ca_notice() === null);
ca_check('A5.2 el redirect sigue siendo la pantalla de SIEM WordPress sin el token',
    end($GLOBALS['ca_redirects']) === 'https://shop.example/wp-admin/admin.php?page=siem-wordpress');

ca_reset();
ca_handoff($core, 'HTTPS://example.com:443');
ca_check('A5.3 Origin con mayúsculas y puerto por defecto => normalizado y aceptado', ca_pending() === CA_LINK_TOKEN);

ca_reset();
ca_handoff($core, 'https://www.example.com');
ca_check('A5.4 Origin https://www.example.com (no configurado) => rechazado', ca_pending() === false);

ca_reset();
$GLOBALS['ca_options'] = array();
ca_handoff($core, 'https://example.com');
ca_check('A5.4b sin panel configurado (sin valor por defecto) => handoff rechazado', ca_pending() === false);

ca_reset();
$out = ca_handoff($core, 'https://evil.example');
$notice = ca_notice();
ca_check('A5.5 Origin https://evil.example => NO guardado', $out === 'redirected' && ca_pending() === false);
ca_check('A5.6 aviso de enlace no válido por origen', is_array($notice) && $notice['type'] === 'error' && strpos($notice['message'], 'did not come from the SIEM WordPress panel') !== false);
ca_check('A5.7 origen rechazado registrado y saneado', ca_log_has('[SIEM WordPress] Assisted-link handoff rejected: unrecognized origin=https://evil.example'), implode(' | ', $GLOBALS['ca_log']));

ca_reset();
ca_handoff($core, null, null);
ca_check('A5.8 sin Origin ni Referer => NO guardado', ca_pending() === false && ca_notice() !== null);
ca_check('A5.9 y se registra', ca_log_has('no Origin or Referer header'));

ca_reset();
ca_handoff($core, null, 'https://example.com/dashboard/domains?step=connect&x=1');
ca_check('A5.10 Referer válido sin Origin => aceptado', ca_pending() === CA_LINK_TOKEN);

ca_reset();
ca_handoff($core, null, 'https://evil.example/?u=https://example.com/');
ca_check('A5.11 Referer de otro sitio sin Origin => NO guardado', ca_pending() === false);
ca_check('A5.12 registrado como referer', ca_log_has('unrecognized referer=https://evil.example'), implode(' | ', $GLOBALS['ca_log']));

ca_reset();
ca_handoff($core, 'null', 'https://example.com/dashboard');
ca_check('A5.13 Origin opaco "null" manda sobre el Referer => NO guardado', ca_pending() === false);

$bad_origins = array(
    'http://example.com',                                      // esquema distinto
    'https://example.com.evil.example',                        // sufijo
    'https://example.com:8443',                                // puerto distinto
    'https://user@example.com',                                // credenciales
    'https://evil.hosting.example',                            // subdominio de un hosting compartido
    'https://preview-a.example.net',                           // preview sin configurar
    'javascript://example.com',                                // esquema raro
);
foreach ($bad_origins as $bad) {
    ca_reset();
    ca_handoff($core, $bad);
    ca_check("A5.14 Origin $bad => NO guardado", ca_pending() === false);
}

ca_reset();
$GLOBALS['ca_options']['siemwp_panel_origin'] = 'https://panel.example';
ca_handoff($core, 'https://evilpanel.example');
ca_check('A5.14b Origin con prefijo añadido al host del panel => NO guardado', ca_pending() === false);

ca_reset();
set_transient('siemwp_link_pending_7', CA_LINK_TOKEN, 900);
ca_handoff($core, 'https://evil.example', null, CA_LINK_TOKEN_2);
ca_check('A5.15 un POST de otro origen no pisa el token pendiente del admin', ca_pending() === CA_LINK_TOKEN);

ca_reset();
ca_handoff($core, "https://evil.example\n[SIEM WordPress] Plugin paired <b>x</b>");
$rejected = '';
foreach ($GLOBALS['ca_log'] as $line) {
    if (strpos($line, 'handoff rejected') !== false) {
        $rejected = $line;
    }
}
ca_check('A5.16 log del origen rechazado sin saltos ni marcado', $rejected !== '' && strpbrk($rejected, "\r\n<>") === false, $rejected);

ca_reset();
ca_handoff($core, 'https://example.com', null, 'malformado++//');
ca_check('A5.17 origen válido + token malformado => aviso existente, nada guardado',
    ca_pending() === false && is_array(ca_notice()) && strpos(ca_notice()['message'], 'The connection link is not valid. Generate') === 0);

echo "== localhost sólo en desarrollo ==\n";

ca_reset();
$GLOBALS['ca_env_type'] = 'production';
ca_handoff($core, 'http://localhost:8080');
ca_check('A6.1 http://localhost:8080 en producción => NO guardado', ca_pending() === false);

ca_reset();
$GLOBALS['ca_env_type'] = 'staging';
ca_handoff($core, 'http://127.0.0.1:8080');
ca_check('A6.2 http://127.0.0.1:8080 en staging => NO guardado', ca_pending() === false);

foreach (array('local', 'development') as $env) {
    ca_reset();
    $GLOBALS['ca_env_type'] = $env;
    ca_handoff($core, 'http://localhost:8080');
    ca_check("A6.3 http://localhost:8080 con entorno $env => aceptado", ca_pending() === CA_LINK_TOKEN);
    ca_reset();
    $GLOBALS['ca_env_type'] = $env;
    ca_handoff($core, null, 'http://127.0.0.1:5173/dashboard');
    ca_check("A6.4 Referer http://127.0.0.1:5173 con entorno $env => aceptado", ca_pending() === CA_LINK_TOKEN);
    ca_reset();
    $GLOBALS['ca_env_type'] = $env;
    ca_handoff($core, 'https://localhost:8080');
    ca_check("A6.5 https://localhost (no http) con entorno $env => NO guardado", ca_pending() === false);
    ca_reset();
    $GLOBALS['ca_env_type'] = $env;
    ca_handoff($core, 'http://localhost.evil.example');
    ca_check("A6.6 http://localhost.evil.example con entorno $env => NO guardado", ca_pending() === false);
}

echo "== orígenes extra por filtro y por SIEMWP_PANEL_ORIGINS ==\n";

ca_reset();
add_filter('siemwp_panel_origins', function ($origins) { $origins[] = 'https://panel-extra.example/'; return $origins; });
ca_handoff($core, 'https://panel-extra.example');
ca_check('A7.1 origen añadido por el filtro siemwp_panel_origins => aceptado', ca_pending() === CA_LINK_TOKEN);

ca_reset();
add_filter('siemwp_panel_origins', function ($origins) { return 'no-es-un-array'; });
ca_handoff($core, 'https://example.com');
ca_check('A7.2 un filtro que devuelve basura no rompe el origen de producción', ca_pending() === CA_LINK_TOKEN);

define('SIEMWP_PANEL_ORIGINS', ' https://preview-a.example.net/ ,https://panel2.example:8443, basura, ');
ca_reset();
ca_handoff($core, 'https://preview-a.example.net');
ca_check('A7.3 preview configurada en SIEMWP_PANEL_ORIGINS => aceptada', ca_pending() === CA_LINK_TOKEN);
ca_reset();
ca_handoff($core, 'https://panel2.example:8443');
ca_check('A7.4 segunda entrada con puerto => aceptada', ca_pending() === CA_LINK_TOKEN);
ca_reset();
ca_handoff($core, 'https://preview-b.example.net');
ca_check('A7.5 otra preview NO listada => rechazada', ca_pending() === false);
ca_reset();
ca_handoff($core, 'https://example.com');
ca_check('A7.6 con la constante definida, producción sigue aceptada', ca_pending() === CA_LINK_TOKEN);

/* ================================================================== */
printf("\n%d/%d checks OK\n", $GLOBALS['ca_count'] - $GLOBALS['ca_fail'], $GLOBALS['ca_count']);
if ($GLOBALS['ca_fail'] > 0) {
    echo "SUITE: FAIL\n";
    exit(1);
}
echo "SUITE: OK\n";
