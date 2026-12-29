<?php
/**
 * Rotación de credenciales ordenada por Core.
 *
 * Core sustituye token y signing_secret de un sitio sin intervención en
 * WordPress. La orden llega por el canal de control autenticado y además debe
 * ir firmada (Ed25519) con la clave privada de Core: tener una copia de las
 * credenciales actuales no basta para rotarlas a otros valores.
 *
 *   R1  rotación válida: aplica, guarda el backup y devuelve la prueba (HMAC con el secreto nuevo)
 *   R2  la misma rotación otra vez (Core perdió la respuesta): mismo acuse, sin cambios
 *   R3  firmada con otra clave: rechazada, credenciales intactas
 *   R4  credencial cambiada después de firmar: rechazada
 *   R5  orden caducada (más de 10 min): rechazada
 *   R6  otro site_id: rechazada
 *   R7  reenviar una rotación antigua ya superada: rechazada
 *   R8  fallo al persistir: error y se conservan las credenciales anteriores
 *   R9  sin emparejamiento: rechazada
 *   R10 credenciales iguales a las actuales: rechazada
 *   R11 a través de receive-mitigation (action=rotate_credentials) con su código HTTP
 *
 *   php tests/credential-rotation-scenario.php
 */

define('ABSPATH', sys_get_temp_dir() . '/siem-wordpress-credential-rotation/');
error_reporting(E_ALL);
set_error_handler(function ($severity, $message, $file, $line) {
    throw new ErrorException($message, 0, $severity, $file, $line);
});

/* ------------------------------ estado ------------------------------ */

$GLOBALS['cr_options']       = array();
$GLOBALS['cr_log']           = array();
$GLOBALS['cr_backups']       = array();
$GLOBALS['cr_persist_fails'] = false;

/* ------------------------------ stubs WP ---------------------------- */

function get_option($key, $default = false) { return array_key_exists($key, $GLOBALS['cr_options']) ? $GLOBALS['cr_options'][$key] : $default; }
function update_option($key, $value, $autoload = null) {
    if ($GLOBALS['cr_persist_fails'] && $key === 'siemwp_config') {
        return false; // la base de datos no guarda el cambio
    }
    $GLOBALS['cr_options'][$key] = $value;
    return true;
}
function delete_option($key) { unset($GLOBALS['cr_options'][$key]); return true; }
function wp_cache_delete($key, $group = '') { return true; }
function current_time($type, $gmt = 0) { return gmdate('Y-m-d H:i:s'); }
function get_site_url() { return 'https://shop.example'; }
function siemwp_log($message) { $GLOBALS['cr_log'][] = (string) $message; }
function sanitize_text_field($value) { return trim(preg_replace('/[\r\n\t ]+/', ' ', strip_tags((string) $value))); }

class SIEMWP_Storage {
    public static function write_persistent($key, $payload) { $GLOBALS['cr_backups'][] = array($key, $payload); return 'db'; }
    public static function read_persistent($key) { return null; }
}

class WP_REST_Response {
    public $data;
    public $status;
    public function __construct($data = null, $status = 200) { $this->data = $data; $this->status = (int) $status; }
}
class WP_REST_Request {
    private $json;
    public function __construct($json) { $this->json = $json; }
    public function get_json_params() { return $this->json; }
}

/* --------------------------- clave de Core --------------------------- */

$core_keypair  = sodium_crypto_sign_keypair();
$core_secret   = sodium_crypto_sign_secretkey($core_keypair);
define('SIEMWP_ROTATION_PUBLIC_KEY', base64_encode(sodium_crypto_sign_publickey($core_keypair)));

$attacker_keypair = sodium_crypto_sign_keypair();
$attacker_secret  = sodium_crypto_sign_secretkey($attacker_keypair);

require_once dirname(__DIR__) . '/includes/ip-utils.php';
require_once dirname(__DIR__) . '/includes/backend-config.php';
require_once dirname(__DIR__) . '/includes/class-core.php';

$ref  = new ReflectionClass('SIEMWP_Core');
$core = $ref->newInstanceWithoutConstructor();

/* ------------------------------ helpers ----------------------------- */

const CR_SITE = '11111111-1111-4111-8111-111111111111';
$GLOBALS['cr_count'] = 0;
$GLOBALS['cr_fail']  = 0;

function cr_check($label, $ok) {
    $GLOBALS['cr_count']++;
    if (!$ok) {
        $GLOBALS['cr_fail']++;
        echo "FAIL  {$label}\n";
        return;
    }
    echo "PASS  {$label}\n";
}

function cr_pair($token = 'TOKEN-ANTIGUO-0000000000000000000000000000', $secret = 'SECRET-ANTIGUO-000000000000000000000000000') {
    $GLOBALS['cr_options'] = array('siemwp_config' => array(
        'site_id' => CR_SITE, 'token' => $token, 'signing_secret' => $secret,
        'paired_at' => '2026-03-01 10:00:00', 'status' => 'active',
    ));
    $GLOBALS['cr_backups']       = array();
    $GLOBALS['cr_persist_fails'] = false;
}

function cr_uuid() {
    $b = random_bytes(16);
    $b[6] = chr((ord($b[6]) & 0x0f) | 0x40);
    $b[8] = chr((ord($b[8]) & 0x3f) | 0x80);
    return vsprintf('%s%s-%s-%s-%s-%s%s%s', str_split(bin2hex($b), 4));
}

function cr_order($signing_key, array $over = array()) {
    $o = array_merge(array(
        'action'             => 'rotate_credentials',
        'rotation_id'        => cr_uuid(),
        'site_id'            => CR_SITE,
        'new_token'          => base64_encode(random_bytes(32)),
        'new_signing_secret' => base64_encode(random_bytes(32)),
        'issued_at'          => time(),
    ), $over);
    $message = implode("\n", array('siem-wordpress-rotate-v1', $o['rotation_id'], $o['site_id'], $o['new_token'], $o['new_signing_secret'], (string) $o['issued_at']));
    $o['signature'] = base64_encode(sodium_crypto_sign_detached($message, $signing_key));
    return $o;
}

function cr_creds() {
    $c = get_option('siemwp_config');
    return array($c['token'], $c['signing_secret']);
}

/* ------------------------------ casos ------------------------------- */

cr_pair();
$order = cr_order($core_secret);
$r = $core->perform_credential_rotation($order);
$expected_proof = base64_encode(hash_hmac('sha256', 'siem-wordpress-rotate-ack-v1|' . $order['rotation_id'] . '|' . CR_SITE, $order['new_signing_secret'], true));
cr_check('R1.1 rotación válida => success y 200', !empty($r['success']) && $r['http_status'] === 200);
cr_check('R1.2 credenciales nuevas en siemwp_config', cr_creds() === array($order['new_token'], $order['new_signing_secret']));
cr_check('R1.3 site_id y paired_at se conservan', get_option('siemwp_config')['site_id'] === CR_SITE && get_option('siemwp_config')['paired_at'] === '2026-03-01 10:00:00');
cr_check('R1.4 la prueba es el HMAC con el secreto nuevo', isset($r['proof']) && hash_equals($expected_proof, $r['proof']));
cr_check('R1.5 backup del pairing actualizado', count($GLOBALS['cr_backups']) === 1 && $GLOBALS['cr_backups'][0][1]['token'] === $order['new_token'] && $GLOBALS['cr_backups'][0][1]['signing_secret'] === $order['new_signing_secret']);
cr_check('R1.6 el log no contiene credenciales', strpos(implode("\n", $GLOBALS['cr_log']), $order['new_token']) === false && strpos(implode("\n", $GLOBALS['cr_log']), $order['new_signing_secret']) === false);

$r2 = $core->perform_credential_rotation($order);
cr_check('R2.1 misma rotación otra vez => mismo acuse', !empty($r2['success']) && isset($r2['proof']) && hash_equals($expected_proof, $r2['proof']));
cr_check('R2.2 sin escrituras adicionales del backup', count($GLOBALS['cr_backups']) === 1);

cr_pair();
$before = cr_creds();
$r = $core->perform_credential_rotation(cr_order($attacker_secret));
cr_check('R3.1 firmada con otra clave => bad_signature 403', empty($r['success']) && $r['error'] === 'bad_signature' && $r['http_status'] === 403);
cr_check('R3.2 credenciales intactas', cr_creds() === $before);

$order = cr_order($core_secret);
$order['new_token'] = base64_encode(random_bytes(32));
$r = $core->perform_credential_rotation($order);
cr_check('R4 token cambiado tras firmar => bad_signature', empty($r['success']) && $r['error'] === 'bad_signature' && cr_creds() === $before);

$r = $core->perform_credential_rotation(cr_order($core_secret, array('issued_at' => time() - 1000)));
cr_check('R5 orden caducada => stale_request 409', empty($r['success']) && $r['error'] === 'stale_request' && $r['http_status'] === 409 && cr_creds() === $before);

$r = $core->perform_credential_rotation(cr_order($core_secret, array('site_id' => '22222222-2222-4222-8222-222222222222')));
cr_check('R6 otro site_id => site_mismatch 403', empty($r['success']) && $r['error'] === 'site_mismatch' && cr_creds() === $before);

cr_pair();
$first  = cr_order($core_secret);
$second = cr_order($core_secret);
$core->perform_credential_rotation($first);
$core->perform_credential_rotation($second);
$after_second = cr_creds();
$r = $core->perform_credential_rotation($first);
cr_check('R7.1 reenviar una rotación ya superada => rotation_already_used 409', empty($r['success']) && $r['error'] === 'rotation_already_used' && $r['http_status'] === 409);
cr_check('R7.2 siguen las credenciales de la última rotación', $after_second === array($second['new_token'], $second['new_signing_secret']) && cr_creds() === $after_second);

cr_pair();
$before = cr_creds();
$GLOBALS['cr_persist_fails'] = true;
$r = $core->perform_credential_rotation(cr_order($core_secret));
$GLOBALS['cr_persist_fails'] = false;
cr_check('R8.1 fallo al persistir => persist_failed 500', empty($r['success']) && $r['error'] === 'persist_failed' && $r['http_status'] === 500);
cr_check('R8.2 se conservan las credenciales anteriores y no hay backup nuevo', cr_creds() === $before && count($GLOBALS['cr_backups']) === 0);

$GLOBALS['cr_options'] = array();
$r = $core->perform_credential_rotation(cr_order($core_secret));
cr_check('R9 sin emparejamiento => no_pairing 409', empty($r['success']) && $r['error'] === 'no_pairing' && $r['http_status'] === 409);

cr_pair();
list($tok, $sec) = cr_creds();
$r = $core->perform_credential_rotation(cr_order($core_secret, array('new_token' => $tok)));
cr_check('R10 token igual al actual => credentials_not_new 409', empty($r['success']) && $r['error'] === 'credentials_not_new');

cr_pair();
$mm = $ref->getProperty('mitigation_manager');
if (PHP_VERSION_ID < 80100) { $mm->setAccessible(true); }
$mm->setValue($core, null);
$order = cr_order($core_secret);
$resp = $core->handle_receive_mitigation(new WP_REST_Request($order));
cr_check('R11.1 receive-mitigation rotate_credentials => 200 sin http_status en el cuerpo', $resp instanceof WP_REST_Response && $resp->status === 200 && !empty($resp->data['rotated']) && !isset($resp->data['http_status']));
$resp = $core->handle_receive_mitigation(new WP_REST_Request(cr_order($attacker_secret)));
cr_check('R11.2 receive-mitigation con firma ajena => 403', $resp->status === 403 && $resp->data['error'] === 'bad_signature');

/* ================================================================== */
printf("\n%d/%d checks OK\n", $GLOBALS['cr_count'] - $GLOBALS['cr_fail'], $GLOBALS['cr_count']);
if ($GLOBALS['cr_fail'] > 0) {
    echo "SUITE: FAIL\n";
    exit(1);
}
echo "SUITE: OK\n";
