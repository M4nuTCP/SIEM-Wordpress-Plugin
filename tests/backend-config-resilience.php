<?php
/**
 * Backend configuration (URL, rotation key) and resilience helpers: no default
 * backend, no remote call when unconfigured, circuit breaker and backoff.
 * Uso: php tests/backend-config-resilience.php
 */
define('ABSPATH', dirname(__DIR__) . '/');
$GLOBALS['opts'] = array();
class WP_Error { public $code; public $msg; public function __construct($c = '', $m = '') { $this->code = $c; $this->msg = $m; } }
function get_option($k, $d = false) { return array_key_exists($k, $GLOBALS['opts']) ? $GLOBALS['opts'][$k] : $d; }
function update_option($k, $v, $a = null) { $GLOBALS['opts'][$k] = $v; return true; }
function delete_option($k) { unset($GLOBALS['opts'][$k]); return true; }
function siemwp_log($m) {}

require dirname(__DIR__) . '/includes/backend-config.php';

$fails = 0; $n = 0;
function t($name, $cond) { global $fails, $n; $n++; if ($cond) { echo "PASS  $name\n"; } else { $fails++; echo "FAIL  $name\n"; } }

// 1. No default backend.
t('B1 sin configurar => URL vacia y backend no configurado', siemwp_base_url() === '' && !siemwp_backend_configured());
t('B2 sin configurar => URL relativa bloqueada (ninguna llamada remota)',
    siemwp_http_gate(false, array(), '/heartbeat') instanceof WP_Error);
t('B3 sin configurar => siemwp_remote_allowed() es false', !siemwp_remote_allowed());

// 2. Option.
$GLOBALS['opts']['siemwp_base_url'] = 'https://core.example.com/functions/v1/';
t('B4 opcion valida => URL sin barra final', siemwp_base_url() === 'https://core.example.com/functions/v1');
$GLOBALS['opts']['siemwp_base_url'] = 'javascript:alert(1)';
t('B5 esquema no http(s) => ignorado', siemwp_base_url() === '');
$GLOBALS['opts']['siemwp_base_url'] = 'https://user:pw@core.example.com';
t('B6 credenciales en la URL => ignorada', siemwp_base_url() === '');
$GLOBALS['opts']['siemwp_base_url'] = 'https://core.example.com/functions/v1';
t('B7 backend configurado => remote_allowed', siemwp_remote_allowed());

// 3. Rotation key.
t('K1 sin clave => vacia (comandos firmados desactivados)', siemwp_rotation_public_key() === '');
$GLOBALS['opts']['siemwp_rotation_public_key'] = 'no-es-base64!!';
t('K2 clave invalida => vacia', siemwp_rotation_public_key() === '');
$good = base64_encode(str_repeat("\x01", 32));
$GLOBALS['opts']['siemwp_rotation_public_key'] = $good;
t('K3 clave valida (32 bytes) por opcion', siemwp_rotation_public_key() === $good);
$GLOBALS['opts']['siemwp_rotation_public_key'] = base64_encode('corta');
t('K4 clave de longitud incorrecta => vacia', siemwp_rotation_public_key() === '');

// 4. Circuit breaker.
$url = 'https://core.example.com/functions/v1/heartbeat';
t('C1 cerrado al inicio', !siemwp_circuit_is_open() && siemwp_http_gate(false, array(), $url) === false);
for ($i = 0; $i < SIEMWP_BREAKER_THRESHOLD - 1; $i++) { siemwp_circuit_record(false); }
t('C2 por debajo del umbral sigue cerrado', !siemwp_circuit_is_open());
siemwp_circuit_record(false);
t('C3 al llegar al umbral se abre', siemwp_circuit_is_open());
t('C4 abierto => la peticion al backend se corta', siemwp_http_gate(false, array(), $url) instanceof WP_Error);
t('C5 abierto => no afecta a otros hosts', siemwp_http_gate(false, array(), 'https://other.example.org/') === false);
t('C6 abierto => remote_allowed es false', !siemwp_remote_allowed());
$GLOBALS['opts']['siemwp_circuit_breaker']['open_until'] = time() - 1; // cool-down terminado
t('C7 tras el cool-down se permite una sonda', !siemwp_circuit_is_open());
siemwp_circuit_record(false);
t('C8 la sonda fallida reabre de inmediato', siemwp_circuit_is_open());
$GLOBALS['opts']['siemwp_circuit_breaker']['open_until'] = time() - 1;
siemwp_circuit_record(true);
t('C9 un exito lo resetea', !siemwp_circuit_is_open() && siemwp_circuit_state()['failures'] === 0);

// Observer: 5xx/WP_Error cuentan como fallo; 4xx no.
siemwp_http_observe(array('response' => array('code' => 503)), 'response', 'Curl', array(), $url);
t('C10 5xx cuenta como fallo', siemwp_circuit_state()['failures'] === 1);
siemwp_http_observe(array('response' => array('code' => 401)), 'response', 'Curl', array(), $url);
t('C11 4xx (servidor alcanzable) resetea', siemwp_circuit_state()['failures'] === 0);
siemwp_http_observe(new WP_Error('x'), 'response', 'Curl', array(), $url);
t('C12 WP_Error cuenta como fallo', siemwp_circuit_state()['failures'] === 1);
siemwp_http_observe(new WP_Error('x'), 'response', 'Curl', array('blocking' => false), $url);
t('C13 peticion no bloqueante no cuenta', siemwp_circuit_state()['failures'] === 1);

// 5. Backoff exponencial con tope.
t('R1 backoff crece exponencialmente', siemwp_retry_backoff(1) === 300 && siemwp_retry_backoff(2) === 600 && siemwp_retry_backoff(3) === 1200);
t('R2 backoff con tope de 6 h', siemwp_retry_backoff(30) === 21600);
t('R3 tope duro de intentos = 10 y cola <= 50', SIEMWP_RETRY_MAX_ATTEMPTS === 10 && SIEMWP_RETRY_QUEUE_MAX === 50);

echo "\n$n comprobaciones, $fails fallos\n";
exit($fails > 0 ? 1 : 0);
