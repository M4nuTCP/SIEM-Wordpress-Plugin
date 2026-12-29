<?php
/**
 * Suite de seguridad del login delegado y del runtime del plugin.
 *
 * Uso (Linux/Docker, sin dependencias):
 *   php tests/run-tests.php
 *   docker run --rm -v "$PWD:/app" -w /app php:7.4-cli php tests/run-tests.php
 *   docker run --rm -v "$PWD:/app" -w /app php:8.3-cli php tests/run-tests.php
 *
 * Parte A — unitaria (en proceso): HTTPS por salto confiable, resolución
 * de IP real, buckets atómicos de rate limit, barridos y cola de callbacks.
 * Parte B — escenarios: cada GET /sso corre en un subproceso (handle_sso hace
 * exit) compartiendo wp_options vía fichero de estado, y se asertan los
 * marcadores STATUS/REDIRECT/COOKIE/CALLBACK.
 *
 * Nota: el contrato de cookies Secure (secure=true explícito + filtro
 * secure_logged_in_cookie + shim HTTPS por proxy confiable) se asevera aquí
 * contra el stub de wp_set_auth_cookie, no contra un Set-Cookie real.
 */

require __DIR__ . '/wp-stubs.php';

$GLOBALS['siemwp_test_failures'] = 0;
$GLOBALS['siemwp_test_count']    = 0;

function check($name, $condition, $detail = '') {
    $GLOBALS['siemwp_test_count']++;
    if ($condition) {
        echo "PASS  $name\n";
        return;
    }
    $GLOBALS['siemwp_test_failures']++;
    echo "FAIL  $name" . ($detail !== '' ? " — $detail" : '') . "\n";
}

function call_private($object, $method, $args = array()) {
    $ref = new ReflectionMethod(get_class($object), $method);
    if (PHP_VERSION_ID < 80100) { $ref->setAccessible(true); }
    return $ref->invokeArgs($object, $args);
}

function reset_server() {
    foreach (array('REMOTE_ADDR', 'HTTPS', 'HTTP_X_FORWARDED_PROTO', 'HTTP_X_FORWARDED_SSL', 'HTTP_X_FORWARDED_FOR', 'HTTP_X_FORWARDED', 'HTTP_X_CLUSTER_CLIENT_IP', 'HTTP_FORWARDED_FOR', 'HTTP_FORWARDED', 'HTTP_CF_CONNECTING_IP', 'HTTP_X_REAL_IP') as $key) {
        unset($_SERVER[$key]);
    }
}

function reset_store() {
    global $wpdb;
    $wpdb->store = array(
        // Config fija de proxies para toda la parte unitaria: la lista se
        // cachea en un static de siemwp_get_trusted_proxy_entries(), así que
        // las variantes de configuración se cubren en los escenarios (cada
        // subproceso arranca limpio).
        'siemwp_trusted_proxies' => json_encode(array('203.0.113.10')),
    );
    $wpdb->queries = array();
}

/** Entradas de la cola de callbacks (una fila option por callback pendiente). */
function cbq_rows() {
    global $wpdb;
    $out = array();
    foreach ($wpdb->store as $name => $value) {
        if (strpos($name, SIEMWP_Delegated_Login::CALLBACK_ROW_PREFIX) === 0) {
            $out[] = json_decode((string) $value, true);
        }
    }
    return array_values($out);
}

$dl = SIEMWP_Delegated_Login::get_instance();

echo "== Parte A: unitaria ==\n";

/* ------------------------------------------------------------------ */
/* U1. is_https_request: confianza del salto inmediato                 */
/* ------------------------------------------------------------------ */

reset_store();
reset_server();

$GLOBALS['siemwp_test_is_ssl'] = true;
check('U1.1 is_ssl() directo => HTTPS ok', call_private($dl, 'is_https_request') === true);
$GLOBALS['siemwp_test_is_ssl'] = false;

$_SERVER['REMOTE_ADDR'] = '198.51.100.20'; // pública, NO confiable
$_SERVER['HTTP_X_FORWARDED_PROTO'] = 'https';
check('U1.2 XFP:https desde IP publica no confiable => rechazado (cabecera forjada)', call_private($dl, 'is_https_request') === false);

unset($_SERVER['HTTP_X_FORWARDED_PROTO']);
$_SERVER['HTTP_X_FORWARDED_SSL'] = 'on';
check('U1.3 X-Forwarded-SSL:on desde IP publica no confiable => rechazado', call_private($dl, 'is_https_request') === false);

reset_server();
$_SERVER['REMOTE_ADDR'] = '203.0.113.10'; // proxy configurado
$_SERVER['HTTP_X_FORWARDED_PROTO'] = 'https';
check('U1.4 XFP:https desde proxy configurado => HTTPS ok', call_private($dl, 'is_https_request') === true);

$_SERVER['HTTP_X_FORWARDED_PROTO'] = 'http';
check('U1.5 XFP:http desde proxy configurado => rechazado', call_private($dl, 'is_https_request') === false);

$_SERVER['HTTP_X_FORWARDED_PROTO'] = 'https, https';
check('U1.6 cadena XFP toda https => HTTPS ok', call_private($dl, 'is_https_request') === true);

$_SERVER['HTTP_X_FORWARDED_PROTO'] = 'https, http';
check('U1.7 cadena XFP mixta => rechazado (fail closed)', call_private($dl, 'is_https_request') === false);

reset_server();
$_SERVER['REMOTE_ADDR'] = '10.0.0.5'; // privado: proxy local sin configurar
$_SERVER['HTTP_X_FORWARDED_PROTO'] = 'https';
check('U1.8 XFP:https desde salto privado/reservado => HTTPS ok', call_private($dl, 'is_https_request') === true);

reset_server();
$_SERVER['REMOTE_ADDR'] = '203.0.113.10';
$_SERVER['HTTP_X_FORWARDED_SSL'] = 'on';
check('U1.9 X-Forwarded-SSL:on desde proxy confiable => HTTPS ok', call_private($dl, 'is_https_request') === true);

reset_server();
check('U1.10 sin REMOTE_ADDR ni is_ssl => rechazado', call_private($dl, 'is_https_request') === false);

/* ------------------------------------------------------------------ */
/* U2. resolve_client_ip: cadena confiable, spoofing fuera             */
/* ------------------------------------------------------------------ */

reset_server();
$_SERVER['REMOTE_ADDR'] = '198.51.100.20';
$_SERVER['HTTP_X_FORWARDED_FOR'] = '192.0.2.4';
check('U2.1 REMOTE_ADDR no confiable => se ignora XFF', call_private($dl, 'resolve_client_ip') === '198.51.100.20');

reset_server();
$_SERVER['REMOTE_ADDR'] = '203.0.113.10';
$_SERVER['HTTP_X_FORWARDED_FOR'] = '192.0.2.4, 198.51.100.7';
check('U2.2 tras proxy confiable => primer salto NO confiable de derecha a izquierda', call_private($dl, 'resolve_client_ip') === '198.51.100.7', 'la IP forjada por el cliente (192.0.2.4) no debe prevalecer');

reset_server();
$_SERVER['REMOTE_ADDR'] = '203.0.113.10';
check('U2.3 proxy confiable sin XFF => REMOTE_ADDR', call_private($dl, 'resolve_client_ip') === '203.0.113.10');

/* ------------------------------------------------------------------ */
/* U3. Rate limit: buckets por IP resuelta, incremento atómico         */
/* ------------------------------------------------------------------ */

global $wpdb;

$attempts = 0;
do {
    $attempts++;
    reset_store();
    $window_before = (int) floor(time() / SIEMWP_Delegated_Login::SSO_RATE_WINDOW);

    $key = call_private($dl, 'rate_limit_bucket_key', array('198.51.100.7'));
    $key_ok = strpos($key, SIEMWP_Delegated_Login::RL_OPTION_PREFIX . $window_before . '_') === 0;

    $limited_early = call_private($dl, 'is_rate_limited', array('198.51.100.7'));
    for ($i = 0; $i < SIEMWP_Delegated_Login::SSO_RATE_LIMIT; $i++) {
        call_private($dl, 'record_failed_attempt', array('198.51.100.7'));
    }
    $limited_after = call_private($dl, 'is_rate_limited', array('198.51.100.7'));
    $other_free    = call_private($dl, 'is_rate_limited', array('198.51.100.8'));

    $window_after = (int) floor(time() / SIEMWP_Delegated_Login::SSO_RATE_WINDOW);
    // Si la ventana fija rotó a mitad de la secuencia, el conteo se partió en
    // dos buckets: repetir una vez (riesgo real ~ms cada 300 s).
} while ($window_before !== $window_after && $attempts < 2);

check('U3.1 nombre de bucket = prefijo + ventana + md5(ip)', $key_ok, $key);
check('U3.2 sin fallos previos no hay bloqueo', $limited_early === false);
check('U3.3 con SSO_RATE_LIMIT fallos la IP queda bloqueada', $limited_after === true);
check('U3.4 otra IP real tras el mismo proxy NO queda bloqueada', $other_free === false);

$atomic = false;
foreach ($wpdb->queries as $sql) {
    if (strpos($sql, 'ON DUPLICATE KEY UPDATE') !== false && strpos($sql, "VALUES ('" . SIEMWP_Delegated_Login::RL_OPTION_PREFIX) !== false) {
        $atomic = true;
        break;
    }
}
check('U3.5 el incremento es un unico INSERT..ON DUPLICATE KEY UPDATE (atomico)', $atomic);

check('U3.6 el contador acumulado coincide (sin carrera leer-escribir)', (int) $wpdb->store[$key] === SIEMWP_Delegated_Login::SSO_RATE_LIMIT, 'valor: ' . (isset($wpdb->store[$key]) ? $wpdb->store[$key] : 'ausente'));

reset_store();
call_private($dl, 'record_failed_attempt', array(''));
$unknown_key = call_private($dl, 'rate_limit_bucket_key', array(''));
check('U3.7 IP vacia usa bucket unknown y cuenta igualmente', (int) $wpdb->store[$unknown_key] === 1);

/* ------------------------------------------------------------------ */
/* U4. Barrido de buckets de ventanas cerradas                         */
/* ------------------------------------------------------------------ */

reset_store();
$window  = (int) floor(time() / SIEMWP_Delegated_Login::SSO_RATE_WINDOW);
$stale   = SIEMWP_Delegated_Login::RL_OPTION_PREFIX . ($window - 3) . '_' . md5('192.0.2.1');
$current = SIEMWP_Delegated_Login::RL_OPTION_PREFIX . $window . '_' . md5('192.0.2.2');
$wpdb->store[$stale]   = '7';
$wpdb->store[$current] = '3';
call_private($dl, 'sweep_stale_rate_limit_buckets');
check('U4.1 bucket de ventana cerrada eliminado', !array_key_exists($stale, $wpdb->store));
check('U4.2 bucket de la ventana actual conservado', array_key_exists($current, $wpdb->store));

/* ------------------------------------------------------------------ */
/* U5. Callback a Core: 2xx obligatorio + cola de reintentos por fila   */
/* ------------------------------------------------------------------ */

$config = array('site_id' => 'site-1', 'token' => 'bearer-1', 'signing_secret' => 'secret-1');

reset_store();
$wpdb->store['siemwp_config'] = json_encode($config); // para process_callback_retry_queue
$GLOBALS['siemwp_test_http'] = array('mode' => 'code', 'code' => 500);
call_private($dl, 'send_callback', array($config, 'delegated_login_redeem', 7, 'admin7', '198.51.100.7', 'corr-500'));
$rows = cbq_rows();
check('U5.1 HTTP 500 de Core encola el callback', count($rows) === 1 && $rows[0]['correlation_id'] === 'corr-500');

$GLOBALS['siemwp_test_http'] = array('mode' => 'wp_error');
call_private($dl, 'send_callback', array($config, 'expired', 0, '', '198.51.100.7', 'corr-neterr'));
check('U5.2 WP_Error de red encola el callback', count(cbq_rows()) === 2);

// U5.3 — un callback de auditoría sin correlation_id no se puede perder en
// silencio: send_callback acuña una identidad estable wp-<uuid> antes del
// primer intento y el evento se encola con ella.
$GLOBALS['siemwp_test_http'] = array('mode' => 'code', 'code' => 401);
call_private($dl, 'send_callback', array($config, 'replay_detected', 0, '', '198.51.100.7', ''));
$rows_u53 = cbq_rows();
$gen_u53  = null;
foreach ($rows_u53 as $row_u53) {
    if (isset($row_u53['outcome']) && $row_u53['outcome'] === 'replay_detected') {
        $gen_u53 = $row_u53;
    }
}
check('U5.3 sin correlation_id se acuna identidad wp-* y el evento SI se encola',
    count($rows_u53) === 3 && is_array($gen_u53) && strpos((string) $gen_u53['correlation_id'], 'wp-') === 0);
// Se retira la fila generada para no alterar los conteos de U5.4/U5.4b.
$names_u53 = array();
foreach ($wpdb->store as $name_u53 => $value_u53) {
    if (strpos($name_u53, SIEMWP_Delegated_Login::CALLBACK_ROW_PREFIX) === 0) {
        $decoded_u53 = json_decode((string) $value_u53, true);
        if (is_array($decoded_u53) && isset($decoded_u53['outcome']) && $decoded_u53['outcome'] === 'replay_detected') {
            $names_u53[] = $name_u53;
        }
    }
}
foreach ($names_u53 as $name_u53) {
    delete_option($name_u53);
}

$GLOBALS['siemwp_test_http'] = array('mode' => 'code', 'code' => 200);
call_private($dl, 'send_callback', array($config, 'delegated_login_redeem', 7, 'admin7', '198.51.100.7', 'corr-ok'));
check('U5.4 2xx no encola nada', count(cbq_rows()) === 2);

// Cada entrada es su propia fila de opcion, con clave md5(correlation_id|outcome).
$cbq_names = array();
foreach ($wpdb->store as $name => $value) {
    if (strpos($name, SIEMWP_Delegated_Login::CALLBACK_ROW_PREFIX) === 0) {
        $cbq_names[] = $name;
    }
}
check('U5.4b cada callback es una fila option independiente (patron atomico anti lost-update)',
    count($cbq_names) === 2
    && in_array(SIEMWP_Delegated_Login::CALLBACK_ROW_PREFIX . md5('corr-500|delegated_login_redeem'), $cbq_names, true)
    && in_array(SIEMWP_Delegated_Login::CALLBACK_ROW_PREFIX . md5('corr-neterr|expired'), $cbq_names, true));

$GLOBALS['siemwp_test_http'] = array('mode' => 'code', 'code' => 200);
$dl->process_callback_retry_queue();
check('U5.5 el reintento con Core sano vacia la cola', count(cbq_rows()) === 0);

// Idempotencia: reencolar el MISMO (correlation_id, outcome) no duplica fila.
reset_store();
$wpdb->store['siemwp_config'] = json_encode($config);
$GLOBALS['siemwp_test_http'] = array('mode' => 'code', 'code' => 500);
call_private($dl, 'send_callback', array($config, 'delegated_login_redeem', 7, 'admin7', '198.51.100.7', 'corr-dup'));
call_private($dl, 'send_callback', array($config, 'delegated_login_redeem', 7, 'admin7', '198.51.100.7', 'corr-dup'));
check('U5.5b reencolar el mismo (corr,outcome) no duplica ni reinicia intentos', count(cbq_rows()) === 1);

// Reintentos con Core caido: attempts crece y se descarta al llegar al tope.
reset_store();
$wpdb->store['siemwp_config'] = json_encode($config);
$GLOBALS['siemwp_test_http']  = array('mode' => 'code', 'code' => 503);
call_private($dl, 'send_callback', array($config, 'delegated_login_redeem', 7, 'admin7', '198.51.100.7', 'corr-drop'));
$rows = cbq_rows();
for ($i = 1; $i < SIEMWP_Delegated_Login::CALLBACK_MAX_ATTEMPTS; $i++) {
    $dl->process_callback_retry_queue();
    $rows = cbq_rows();
    if (!(count($rows) === 1 && (int) $rows[0]['attempts'] === $i)) {
        break;
    }
}
check('U5.6 cada pasada fallida incrementa attempts', count($rows) === 1 && (int) $rows[0]['attempts'] === SIEMWP_Delegated_Login::CALLBACK_MAX_ATTEMPTS - 1);
$dl->process_callback_retry_queue();
check('U5.7 al alcanzar CALLBACK_MAX_ATTEMPTS se descarta y la cola queda vacia', count(cbq_rows()) === 0);

// Cap de la cola: al llegar al tope se expulsa el MAS ANTIGUO (drop-oldest),
// conservando los canjes mas recientes (mayor interes forense).
reset_store();
$GLOBALS['siemwp_test_http'] = array('mode' => 'code', 'code' => 500);
for ($i = 1; $i <= SIEMWP_Delegated_Login::CALLBACK_QUEUE_MAX + 5; $i++) {
    call_private($dl, 'send_callback', array($config, 'delegated_login_redeem', 7, 'admin7', '198.51.100.7', 'corr-' . $i));
}
$cbq_corrs = array_map(function ($e) { return $e['correlation_id']; }, cbq_rows());
check('U5.8 la cola respeta el cap conservando los MAS RECIENTES (drop-oldest, no drop-newest)',
    count($cbq_corrs) === SIEMWP_Delegated_Login::CALLBACK_QUEUE_MAX
    && in_array('corr-' . (SIEMWP_Delegated_Login::CALLBACK_QUEUE_MAX + 5), $cbq_corrs, true)
    && !in_array('corr-1', $cbq_corrs, true));
$GLOBALS['siemwp_test_http'] = array('mode' => 'code', 'code' => 200);

/* ------------------------------------------------------------------ */
/* U6. Lapidas: barrido de caducados y revocacion al desactivar        */
/* ------------------------------------------------------------------ */

reset_store();
$expired_hash = hash('sha256', 'expired-token');
$fresh_hash   = hash('sha256', 'fresh-token');
$wpdb->store[SIEMWP_Delegated_Login::TOKEN_OPTION_PREFIX . $expired_hash] = json_encode(array(
    'expires_at' => time() - 60, 'target_user_id' => 7, 'correlation_id' => 'corr-exp', 'created_at' => time() - 200,
));
$wpdb->store[SIEMWP_Delegated_Login::TOKEN_OPTION_PREFIX . $fresh_hash] = json_encode(array(
    'expires_at' => time() + 90, 'target_user_id' => 7, 'correlation_id' => 'corr-fresh', 'created_at' => time(),
));
call_private($dl, 'sweep_expired_tokens');
$tomb = json_decode((string) (isset($wpdb->store[SIEMWP_Delegated_Login::USED_OPTION_PREFIX . $expired_hash]) ? $wpdb->store[SIEMWP_Delegated_Login::USED_OPTION_PREFIX . $expired_hash] : ''), true);
check('U6.1 el barrido de un token caducado deja lapida expired con su correlation_id',
    is_array($tomb) && $tomb['outcome'] === 'expired' && $tomb['correlation_id'] === 'corr-exp');
check('U6.2 el token caducado desaparece', !array_key_exists(SIEMWP_Delegated_Login::TOKEN_OPTION_PREFIX . $expired_hash, $wpdb->store));
check('U6.3 el token vigente sobrevive al barrido sin lapida',
    array_key_exists(SIEMWP_Delegated_Login::TOKEN_OPTION_PREFIX . $fresh_hash, $wpdb->store)
    && !array_key_exists(SIEMWP_Delegated_Login::USED_OPTION_PREFIX . $fresh_hash, $wpdb->store));

$dl->revoke_pending_tokens();
$tomb = json_decode((string) (isset($wpdb->store[SIEMWP_Delegated_Login::USED_OPTION_PREFIX . $fresh_hash]) ? $wpdb->store[SIEMWP_Delegated_Login::USED_OPTION_PREFIX . $fresh_hash] : ''), true);
check('U6.4 revoke_pending_tokens deja lapida revoked y elimina el token',
    is_array($tomb) && $tomb['outcome'] === 'revoked' && $tomb['correlation_id'] === 'corr-fresh'
    && !array_key_exists(SIEMWP_Delegated_Login::TOKEN_OPTION_PREFIX . $fresh_hash, $wpdb->store));

/* ------------------------------------------------------------------ */
/* U7. Cabeceras contradictorias, buckets IPv6 y mantenimiento         */
/* ------------------------------------------------------------------ */

// X-Forwarded-Proto es autoritativo; X-Forwarded-SSL NO puede contradecirlo.
reset_store();
reset_server();
$_SERVER['REMOTE_ADDR'] = '203.0.113.10'; // proxy confiable
$_SERVER['HTTP_X_FORWARDED_PROTO'] = 'http';
$_SERVER['HTTP_X_FORWARDED_SSL']   = 'on';
check('U7.1 XFP:http + XFSSL:on desde proxy confiable => rechazado (XFSSL no anula XFP)', call_private($dl, 'is_https_request') === false);

$_SERVER['HTTP_X_FORWARDED_PROTO'] = 'https, http';
check('U7.2 cadena XFP mixta + XFSSL:on => rechazado (fail closed)', call_private($dl, 'is_https_request') === false);

reset_server();
$_SERVER['REMOTE_ADDR'] = '203.0.113.10';
$_SERVER['HTTP_X_FORWARDED_SSL'] = 'on'; // XFP ausente
check('U7.3 XFSSL:on con XFP ausente desde proxy confiable => HTTPS ok (compat preservada)', call_private($dl, 'is_https_request') === true);

reset_server();
$_SERVER['REMOTE_ADDR'] = '203.0.113.10';
$_SERVER['HTTP_X_FORWARDED_PROTO'] = 'https';
check('U7.4 XFP:https solo desde proxy confiable => HTTPS ok', call_private($dl, 'is_https_request') === true);

// Enmascarado IPv6 a /64 en el bucket de rate limit.
reset_store();
$k_a = call_private($dl, 'rate_limit_bucket_key', array('2001:db8:abcd:1234::1'));
$k_b = call_private($dl, 'rate_limit_bucket_key', array('2001:db8:abcd:1234:ffff:ffff:ffff:ffff'));
$k_c = call_private($dl, 'rate_limit_bucket_key', array('2001:db8:abcd:9999::1'));
check('U7.5 dos IPv6 del mismo /64 comparten bucket', $k_a === $k_b);
check('U7.6 IPv6 de /64 distinto usan buckets distintos', $k_a !== $k_c);

// Rotacion de direcciones: varias IPv6 distintas del mismo /64 => colapsan y el /64 se bloquea.
reset_store();
for ($i = 0; $i < SIEMWP_Delegated_Login::SSO_RATE_LIMIT; $i++) {
    call_private($dl, 'record_failed_attempt', array('2001:db8:abcd:1234::' . dechex($i + 1)));
}
$rotated_blocked = call_private($dl, 'is_rate_limited', array('2001:db8:abcd:1234::dead'));
check('U7.7 rotar IPv6 dentro del /64 no evade el limite (el bloque queda bloqueado)', $rotated_blocked === true);
// IPv4 se mantiene por host: dos IPv4 distintas NO comparten bucket.
check('U7.8 dos IPv4 distintas usan buckets distintos (sin sobre-agrupar CGNAT)',
    call_private($dl, 'rate_limit_bucket_key', array('198.51.100.7')) !== call_private($dl, 'rate_limit_bucket_key', array('198.51.100.8')));

// process_scheduled_maintenance barre buckets cerrados y lapidas viejas.
reset_store();
$win     = (int) floor(time() / SIEMWP_Delegated_Login::SSO_RATE_WINDOW);
$stale_b = SIEMWP_Delegated_Login::RL_OPTION_PREFIX . ($win - 2) . '_' . md5('v4/192.0.2.9');
$cur_b   = SIEMWP_Delegated_Login::RL_OPTION_PREFIX . $win . '_' . md5('v4/192.0.2.8');
$old_tmb = SIEMWP_Delegated_Login::USED_OPTION_PREFIX . str_repeat('a', 64);
$wpdb->store[$stale_b] = '5';
$wpdb->store[$cur_b]   = '2';
$wpdb->store[$old_tmb] = json_encode(array('outcome' => 'redeemed', 'correlation_id' => 'x', 'used_at' => time() - SIEMWP_Delegated_Login::USED_TOMBSTONE_TTL - 10));
$dl->process_scheduled_maintenance();
check('U7.9 el mantenimiento del cron barre buckets de ventanas cerradas', !array_key_exists($stale_b, $wpdb->store));
check('U7.10 conserva el bucket de la ventana activa', array_key_exists($cur_b, $wpdb->store));
check('U7.11 barre lapidas mas viejas que su retencion', !array_key_exists($old_tmb, $wpdb->store));

// Independencia de filas. Encolar A y B; procesar con Core caido no borra
// la fila del otro (no hay reescritura de lista => sin lost-update).
reset_store();
$wpdb->store['siemwp_config'] = json_encode(array('site_id' => 'site-1', 'token' => 'bearer-1', 'signing_secret' => 'secret-1'));
$GLOBALS['siemwp_test_http'] = array('mode' => 'code', 'code' => 500);
call_private($dl, 'send_callback', array($config, 'delegated_login_redeem', 7, 'admin7', '198.51.100.7', 'corr-A'));
call_private($dl, 'send_callback', array($config, 'expired', 0, '', '198.51.100.7', 'corr-B'));
$names_before = array();
foreach ($wpdb->store as $n => $v) { if (strpos($n, SIEMWP_Delegated_Login::CALLBACK_ROW_PREFIX) === 0) { $names_before[] = $n; } }
$dl->process_callback_retry_queue(); // Core sigue caido: ambas incrementan attempts, ninguna se pierde
$rows = cbq_rows();
$attempts_ok = count($rows) === 2 && (int) $rows[0]['attempts'] === 1 && (int) $rows[1]['attempts'] === 1;
check('U7.12 dos callbacks son filas independientes que sobreviven a una pasada fallida sin perderse', $attempts_ok, 'rows=' . count($rows));
$GLOBALS['siemwp_test_http'] = array('mode' => 'code', 'code' => 200);

// IPv4-mapped IPv6 (::ffff:a.b.c.d) NO debe
// colapsar en un unico bucket /64 global. Se desenvuelve y se agrupa por host.
reset_store();
check('U7.13 ::ffff:IPv4 comparte bucket con la IPv4 nativa (desenvuelto)',
    call_private($dl, 'rate_limit_bucket_key', array('::ffff:198.51.100.7')) === call_private($dl, 'rate_limit_bucket_key', array('198.51.100.7')));
check('U7.14 dos ::ffff:IPv4 distintas usan buckets distintos (sin colapso global)',
    call_private($dl, 'rate_limit_bucket_key', array('::ffff:192.0.2.1')) !== call_private($dl, 'rate_limit_bucket_key', array('::ffff:192.0.2.2')));
// Sin DoS por bucket compartido: 10 clientes IPv4-mapped distintos NO deben
// bloquear a un 11o (cada uno con su propio bucket, no uno compartido).
reset_store();
for ($i = 1; $i <= SIEMWP_Delegated_Login::SSO_RATE_LIMIT; $i++) {
    call_private($dl, 'record_failed_attempt', array('::ffff:203.0.113.' . $i));
}
check('U7.15 10 clientes IPv4-mapped distintos NO bloquean a un 11o (sin bucket global compartido)',
    call_private($dl, 'is_rate_limited', array('::ffff:203.0.113.200')) === false);
// Pero el MISMO cliente IPv4-mapped repetido si acumula y se bloquea.
reset_store();
for ($i = 0; $i < SIEMWP_Delegated_Login::SSO_RATE_LIMIT; $i++) {
    call_private($dl, 'record_failed_attempt', array('::ffff:203.0.113.55'));
}
check('U7.16 el mismo cliente IPv4-mapped repetido acumula y se bloquea',
    call_private($dl, 'is_rate_limited', array('::ffff:203.0.113.55')) === true);
// IPv6 nativa distinta de un /64 mapeado: no colapsan entre si.
check('U7.17 IPv6 nativa y ::ffff:IPv4 no comparten bucket',
    call_private($dl, 'rate_limit_bucket_key', array('2001:db8:abcd:1234::1')) !== call_private($dl, 'rate_limit_bucket_key', array('::ffff:203.0.113.1')));

/* ------------------------------------------------------------------ */
/* U8. Shim HTTPS por proxy confiable                                  */
/* ------------------------------------------------------------------ */

reset_store();
reset_server();
$GLOBALS['siemwp_test_is_ssl'] = false;

$_SERVER['REMOTE_ADDR'] = '203.0.113.10';
$_SERVER['HTTP_X_FORWARDED_PROTO'] = 'https';
$shim_on = siemwp_maybe_enable_https_proxy_shim();
check('U8.1 shim: salto confiable + XFP:https => HTTPS=on e is_ssl() true',
    $shim_on === true && isset($_SERVER['HTTPS']) && $_SERVER['HTTPS'] === 'on' && is_ssl() === true);

reset_server();
$_SERVER['REMOTE_ADDR'] = '203.0.113.10';
$_SERVER['HTTP_X_FORWARDED_PROTO'] = 'http';
check('U8.2 shim: XFP:http desde proxy confiable => NO activa (fail closed)',
    siemwp_maybe_enable_https_proxy_shim() === false && !isset($_SERVER['HTTPS']));

reset_server();
$_SERVER['REMOTE_ADDR'] = '198.51.100.20';
$_SERVER['HTTP_X_FORWARDED_PROTO'] = 'https';
check('U8.3 shim: XFP:https forjado desde IP publica no confiable => NO activa',
    siemwp_maybe_enable_https_proxy_shim() === false && !isset($_SERVER['HTTPS']));

reset_server();
$_SERVER['REMOTE_ADDR'] = '203.0.113.10';
$_SERVER['HTTP_X_FORWARDED_PROTO'] = 'https';
update_option('siemwp_https_proxy_shim', '0');
$off_by_option = siemwp_maybe_enable_https_proxy_shim();
delete_option('siemwp_https_proxy_shim');
$siemwp_force_shim_off = function ($enabled) { return false; };
add_filter('siemwp_https_proxy_shim', $siemwp_force_shim_off);
$off_by_filter = siemwp_maybe_enable_https_proxy_shim();
remove_filter('siemwp_https_proxy_shim', $siemwp_force_shim_off);
check('U8.4 shim: la opcion a 0 o el filtro a false lo desactivan',
    $off_by_option === false && $off_by_filter === false && !isset($_SERVER['HTTPS']));

reset_server();
$GLOBALS['siemwp_test_is_ssl'] = true;
$_SERVER['REMOTE_ADDR'] = '203.0.113.10';
$_SERVER['HTTP_X_FORWARDED_PROTO'] = 'https';
check('U8.5 shim: con TLS nativo no toca $_SERVER',
    siemwp_maybe_enable_https_proxy_shim() === false && !isset($_SERVER['HTTPS']));
$GLOBALS['siemwp_test_is_ssl'] = false;

reset_server();
$_SERVER['REMOTE_ADDR'] = '203.0.113.10';
$_SERVER['HTTP_X_FORWARDED_PROTO'] = 'https, http';
check('U8.6 shim: cadena XFP mixta => NO activa (fail closed)',
    siemwp_maybe_enable_https_proxy_shim() === false && !isset($_SERVER['HTTPS']));

reset_server();
$_SERVER['REMOTE_ADDR'] = '203.0.113.10';
$_SERVER['HTTP_X_FORWARDED_SSL'] = 'on';
check('U8.7 shim: XFSSL:on con XFP ausente desde proxy confiable => activa (compat)',
    siemwp_maybe_enable_https_proxy_shim() === true && isset($_SERVER['HTTPS']) && $_SERVER['HTTPS'] === 'on');

// U8.8 — filtro siemwp_trust_private_proxies=false: el salto privado deja de
// ser proxy automático (shim NO activa, /sso rechazado, XFF ignorada), pero un
// proxy declarado en la lista explícita sigue funcionando.
reset_server();
$siemwp_no_private = function ($trusted) { return false; };
add_filter('siemwp_trust_private_proxies', $siemwp_no_private);
$_SERVER['REMOTE_ADDR'] = '10.0.0.5'; // privado: ya NO confiable
$_SERVER['HTTP_X_FORWARDED_PROTO'] = 'https';
$_SERVER['HTTP_X_FORWARDED_FOR'] = '192.0.2.4';
$private_shim  = siemwp_maybe_enable_https_proxy_shim();
$private_https = call_private($dl, 'is_https_request');
$private_ip    = call_private($dl, 'resolve_client_ip');
reset_server();
$_SERVER['REMOTE_ADDR'] = '203.0.113.10'; // en la lista explícita: sigue confiable
$_SERVER['HTTP_X_FORWARDED_PROTO'] = 'https';
$listed_shim = siemwp_maybe_enable_https_proxy_shim();
remove_filter('siemwp_trust_private_proxies', $siemwp_no_private);
check('U8.8 trust_private=false: salto privado fuera (sin shim, /sso rechazado, XFF ignorada); la lista explicita sigue viva',
    $private_shim === false && $private_https === false && $private_ip === '10.0.0.5' && $listed_shim === true);
reset_server();

// U8.9 — un edge de Cloudflare da la IP real (CF-Connecting-IP), pero
// NO es salto de confianza para HTTPS: XFP:https desde Cloudflare no activa el
// shim ni abre /sso, ni en modo 'on' ni con el edge declarado como proxy del
// panel (ip_trust.proxies solo cuenta para la IP del cliente).
$cf_u89 = array();
foreach (array(null, array('version' => 1, 'site_id' => '', 'revision' => 1, 'cloudflare' => 'on', 'proxies' => array('172.70.0.0/16'))) as $u89_trust) {
    if ($u89_trust === null) { delete_option('siemwp_ip_trust'); } else { update_option('siemwp_ip_trust', $u89_trust); }
    siemwp_reset_ip_trust_cache();
    reset_server();
    $_SERVER['REMOTE_ADDR'] = '172.70.1.1';
    $_SERVER['HTTP_CF_CONNECTING_IP'] = '192.31.196.10';
    $_SERVER['HTTP_X_FORWARDED_PROTO'] = 'https';
    $_SERVER['HTTP_X_FORWARDED_FOR'] = '192.31.196.10';
    $cf_u89[] = array(
        siemwp_maybe_enable_https_proxy_shim(),
        call_private($dl, 'is_https_request'),
        siemwp_immediate_hop_is_trusted_proxy(),
        siemwp_resolve_client_ip(),
        isset($_SERVER['HTTPS']),
    );
}
delete_option('siemwp_ip_trust');
siemwp_reset_ip_trust_cache();
check('U8.9 Cloudflare + XFP:https NO activa el shim ni /sso (auto y on+proxies del panel); la IP sale de CF-Connecting-IP',
    $cf_u89 === array(
        array(false, false, false, '192.31.196.10', false),
        array(false, false, false, '192.31.196.10', false),
    ), json_encode($cf_u89));
reset_server();

/* ------------------------------------------------------------------ */
/* U9. Cola de callbacks sin pérdidas bajo tope y concurrencia         */
/* ------------------------------------------------------------------ */

/** Siembra una fila de la cola tal y como la dejaría queue_callback_retry. */
function seed_cbq_row($corr, $outcome = 'delegated_login_redeem') {
    add_option(SIEMWP_Delegated_Login::CALLBACK_ROW_PREFIX . md5($corr . '|' . $outcome), json_encode(array(
        'outcome'        => $outcome,
        'wp_user_id'     => 7,
        'wp_user_login'  => 'admin7',
        'redeem_ip'      => '198.51.100.7',
        'user_agent'     => '',
        'correlation_id' => $corr,
        'redeemed_at'    => gmdate('c'),
        'attempts'       => 0,
        'queued_at'      => time(),
    )), '', 'no');
}

// U9.1 — cola LLENA + duplicado: no se expulsa ninguna fila ajena.
reset_store();
$GLOBALS['siemwp_test_http'] = array('mode' => 'code', 'code' => 500);
for ($i = 1; $i <= SIEMWP_Delegated_Login::CALLBACK_QUEUE_MAX; $i++) {
    call_private($dl, 'send_callback', array($config, 'delegated_login_redeem', 7, 'admin7', '198.51.100.7', 'corr-' . $i));
}
$before_dup = array_map(function ($e) { return $e['correlation_id']; }, cbq_rows());
call_private($dl, 'send_callback', array($config, 'delegated_login_redeem', 7, 'admin7', '198.51.100.7', 'corr-20'));
$after_dup = array_map(function ($e) { return $e['correlation_id']; }, cbq_rows());
check('U9.1 cola llena + duplicado => tamano y contenido INTACTOS (nada ajeno se borra)',
    count($before_dup) === SIEMWP_Delegated_Login::CALLBACK_QUEUE_MAX
    && $after_dup === $before_dup
    && in_array('corr-1', $after_dup, true),
    'before=' . count($before_dup) . ' after=' . count($after_dup));

// U9.2 — cola llena + evento NUEVO: drop-oldest exacto y logueado.
$GLOBALS['siemwp_test_log'] = array();
call_private($dl, 'send_callback', array($config, 'delegated_login_redeem', 7, 'admin7', '198.51.100.7', 'corr-21'));
$after_new = array_map(function ($e) { return $e['correlation_id']; }, cbq_rows());
$evict_logged = false;
foreach ($GLOBALS['siemwp_test_log'] as $line) {
    if (strpos($line, 'oldest pending retry dropped') !== false) {
        $evict_logged = true;
    }
}
check('U9.2 cola llena + evento nuevo => expulsa SOLO el mas antiguo y lo loguea',
    count($after_new) === SIEMWP_Delegated_Login::CALLBACK_QUEUE_MAX
    && !in_array('corr-1', $after_new, true)
    && in_array('corr-2', $after_new, true)
    && in_array('corr-21', $after_new, true)
    && $evict_logged);

// U9.3 — dos inserciones "concurrentes" con 19 filas: la de B aterriza entre el
// add_option de A y su trim; el resultado converge a <= cap sin perder lo nuevo.
reset_store();
$GLOBALS['siemwp_test_http'] = array('mode' => 'code', 'code' => 500);
for ($i = 1; $i <= SIEMWP_Delegated_Login::CALLBACK_QUEUE_MAX - 1; $i++) {
    seed_cbq_row('corr-' . $i);
}
$wpdb->race_hooks['before_cbq_trim_select'] = function ($db) {
    seed_cbq_row('corr-B'); // inserción del proceso B en plena ventana del trim de A
};
call_private($dl, 'send_callback', array($config, 'delegated_login_redeem', 7, 'admin7', '198.51.100.7', 'corr-A'));
$after_race = array_map(function ($e) { return $e['correlation_id']; }, cbq_rows());
check('U9.3 dos inserciones simultaneas a 19 => el cap no se supera y lo nuevo sobrevive',
    count($after_race) === SIEMWP_Delegated_Login::CALLBACK_QUEUE_MAX
    && in_array('corr-A', $after_race, true)
    && in_array('corr-B', $after_race, true)
    && !in_array('corr-1', $after_race, true),
    'rows=' . count($after_race));

// U9.4 — identidad estable: sin correlation_id se acuña wp-* y los reintentos
// REUTILIZAN la misma (no una nueva por pasada).
reset_store();
$wpdb->store['siemwp_config'] = json_encode($config);
$GLOBALS['siemwp_test_http'] = array('mode' => 'code', 'code' => 500);
call_private($dl, 'send_callback', array($config, 'expired', 0, '', '198.51.100.7', ''));
$rows = cbq_rows();
$gen_corr = count($rows) === 1 ? (string) $rows[0]['correlation_id'] : '';
$dl->process_callback_retry_queue();
$rows_after = cbq_rows();
check('U9.4 sin correlation_id => identidad wp-* estable que los reintentos reutilizan',
    strpos($gen_corr, 'wp-') === 0
    && count($rows_after) === 1
    && (string) $rows_after[0]['correlation_id'] === $gen_corr
    && (int) $rows_after[0]['attempts'] === 1);

// U9.5 — claim CAS: otro worker reclama la fila entre el SELECT y el UPDATE;
// este worker pierde el CAS, salta la fila y attempts avanza EXACTAMENTE 1.
reset_store();
$wpdb->store['siemwp_config'] = json_encode($config);
$GLOBALS['siemwp_test_http'] = array('mode' => 'code', 'code' => 503);
seed_cbq_row('corr-cas');
$cas_row_name = SIEMWP_Delegated_Login::CALLBACK_ROW_PREFIX . md5('corr-cas|delegated_login_redeem');
$wpdb->race_hooks['before_cas_update'] = function ($db) use ($cas_row_name) {
    $e = json_decode((string) $db->store[$cas_row_name], true);
    $e['attempts'] = 1; // el claim del worker B, tal cual lo persistiría él
    $db->store[$cas_row_name] = json_encode($e);
};
$http_calls_before = count($GLOBALS['siemwp_test_http_log']);
$dl->process_callback_retry_queue();
$row_cas = json_decode((string) $wpdb->store[$cas_row_name], true);
check('U9.5 claim CAS perdido => sin doble entrega y attempts avanza exactamente 1',
    is_array($row_cas)
    && (int) $row_cas['attempts'] === 1
    && count($GLOBALS['siemwp_test_http_log']) === $http_calls_before);

// U9.6 — matriz de resultados HTTP: solo 2xx es entrega.
$matrix_ok  = true;
$matrix_bad = '';
foreach (array(200, 204, 302, 400, 429, 500, 'wp_error') as $code) {
    reset_store();
    $wpdb->store['siemwp_config'] = json_encode($config);
    seed_cbq_row('corr-m-' . $code);
    $GLOBALS['siemwp_test_http'] = $code === 'wp_error'
        ? array('mode' => 'wp_error')
        : array('mode' => 'code', 'code' => (int) $code);
    $dl->process_callback_retry_queue();
    $left = count(cbq_rows());
    $expected_left = ($code === 200 || $code === 204) ? 0 : 1;
    if ($left !== $expected_left) {
        $matrix_ok  = false;
        $matrix_bad .= $code . '=>' . $left . ' ';
    }
}
check('U9.6 matriz HTTP: 200/204 entregan; 302/400/429/500/WP_Error quedan pendientes', $matrix_ok, $matrix_bad);

// U9.7 — el POST no sigue redirecciones (un 302 jamas puede "convertirse" en 200).
$last_http = end($GLOBALS['siemwp_test_http_log']);
check('U9.7 wp_remote_post lleva redirection=0',
    is_array($last_http) && isset($last_http['args']['redirection']) && $last_http['args']['redirection'] === 0);
$GLOBALS['siemwp_test_http'] = array('mode' => 'code', 'code' => 200);

/* ------------------------------------------------------------------ */
/* U10. Revocación masiva y barridos por lotes                         */
/* ------------------------------------------------------------------ */

/** Siembra $n tokens vivos (expiran en 90 s) con nombres deterministas. */
function seed_tokens($n, $prefix = 'tok-') {
    global $wpdb;
    for ($i = 1; $i <= $n; $i++) {
        $wpdb->store[SIEMWP_Delegated_Login::TOKEN_OPTION_PREFIX . hash('sha256', $prefix . $i)] = json_encode(array(
            'expires_at' => time() + 90, 'target_user_id' => 7, 'correlation_id' => 'corr-' . $prefix . $i, 'created_at' => time(),
        ));
    }
}
function count_prefix($prefix) {
    global $wpdb;
    $n = 0;
    foreach ($wpdb->store as $name => $value) {
        if (strpos($name, $prefix) === 0) {
            $n++;
        }
    }
    return $n;
}

// U10.1 — 501 tokens pendientes deben revocarse TODOS (el stub honra LIMIT 200:
// sin eso este test pasaría en falso con una implementación de un solo lote).
reset_store();
seed_tokens(501);
$dl->revoke_pending_tokens();
$tokens_left = count_prefix(SIEMWP_Delegated_Login::TOKEN_OPTION_PREFIX);
$tombs = 0;
foreach ($wpdb->store as $name => $value) {
    if (strpos($name, SIEMWP_Delegated_Login::USED_OPTION_PREFIX) === 0) {
        $decoded = json_decode((string) $value, true);
        if (is_array($decoded) && isset($decoded['outcome']) && $decoded['outcome'] === 'revoked') {
            $tombs++;
        }
    }
}
check('U10.1 revoke con 501 tokens => 0 vivos y 501 lapidas revoked',
    $tokens_left === 0 && $tombs === 501, 'vivos=' . $tokens_left . ' lapidas=' . $tombs);

// U10.2 — el barrido de caducados también itera: 250 caducados => 0 vivos.
reset_store();
global $wpdb;
for ($i = 1; $i <= 250; $i++) {
    $wpdb->store[SIEMWP_Delegated_Login::TOKEN_OPTION_PREFIX . hash('sha256', 'exp-' . $i)] = json_encode(array(
        'expires_at' => time() - 60, 'target_user_id' => 7, 'correlation_id' => 'corr-exp-' . $i, 'created_at' => time() - 200,
    ));
}
call_private($dl, 'sweep_expired_tokens');
check('U10.2 sweep de tokens caducados itera por lotes (>200 => todos barridos con lapida)',
    count_prefix(SIEMWP_Delegated_Login::TOKEN_OPTION_PREFIX) === 0
    && count_prefix(SIEMWP_Delegated_Login::USED_OPTION_PREFIX) === 250);

// U10.3 — guarda anti-bucle: con MÁS de un lote lleno de tokens vigentes
// (deleted===0), el barrido debe cortar tras UN solo SELECT sobre el prefijo
// de tokens. Se cuentan las queries: sin la guarda de progreso, el bucle
// repetiría el SELECT hasta SWEEP_MAX_BATCHES (mismo estado final, por eso hay
// que asertar sobre el nº de SELECTs, no sobre el store).
reset_store();
seed_tokens(1000, 'fresh-'); // > SWEEP_MAX_BATCHES*200: fuerza a la guarda a decidir
$wpdb->queries = array();
call_private($dl, 'sweep_expired_tokens');
$token_selects = 0;
foreach ($wpdb->queries as $q) {
    // 'dlt' aparece solo en el prefijo de tokens (no en dlused_ ni dl_rl_),
    // y sobrevive al doble escapado de esc_like+prepare en el LIKE.
    if (stripos($q, 'SELECT') !== false && strpos($q, 'dlt') !== false) {
        $token_selects++;
    }
}
check('U10.3 la guarda de progreso corta el barrido tras UN lote de tokens vigentes (1 SELECT, no ' . SIEMWP_Delegated_Login::SWEEP_MAX_BATCHES . ')',
    $token_selects === 1
    && count_prefix(SIEMWP_Delegated_Login::TOKEN_OPTION_PREFIX) === 1000
    && count_prefix(SIEMWP_Delegated_Login::USED_OPTION_PREFIX) === 0,
    'selects=' . $token_selects);

// U10.4 — lápidas y nonces >200 también se vacían por lotes.
reset_store();
for ($i = 1; $i <= 230; $i++) {
    $wpdb->store[SIEMWP_Delegated_Login::USED_OPTION_PREFIX . hash('sha256', 'old-' . $i)] = json_encode(array(
        'outcome' => 'redeemed', 'correlation_id' => 'x' . $i, 'used_at' => time() - SIEMWP_Delegated_Login::USED_TOMBSTONE_TTL - 10,
    ));
    $wpdb->store[SIEMWP_Delegated_Login::NONCE_OPTION_PREFIX . 'n' . $i] = (string) (time() - SIEMWP_Delegated_Login::V2_WINDOW * 3);
}
call_private($dl, 'sweep_old_tombstones');
call_private($dl, 'sweep_expired_nonces');
check('U10.4 lapidas y nonces caducados >200 se vacian por lotes',
    count_prefix(SIEMWP_Delegated_Login::USED_OPTION_PREFIX) === 0
    && count_prefix(SIEMWP_Delegated_Login::NONCE_OPTION_PREFIX) === 0);

/* ------------------------------------------------------------------ */
/* U11. Cap de buckets activos del rate limit                          */
/* ------------------------------------------------------------------ */

$rl_window = (int) floor(time() / SIEMWP_Delegated_Login::SSO_RATE_WINDOW);
function seed_rl_buckets($n, $window, $value = '3') {
    global $wpdb;
    for ($i = 1; $i <= $n; $i++) {
        $wpdb->store[SIEMWP_Delegated_Login::RL_OPTION_PREFIX . $window . '_' . md5('v4/10.0.' . intdiv($i, 250) . '.' . ($i % 250))] = $value;
    }
}

// U11.1 — al NACER un bucket por encima del cap, el total se recorta a <= cap
// y el recien creado (id maximo) sobrevive.
reset_store();
seed_rl_buckets(510, $rl_window);
call_private($dl, 'record_failed_attempt', array('198.51.100.77'));
$new_bucket_key = call_private($dl, 'rate_limit_bucket_key', array('198.51.100.77'));
$rl_total = count_prefix(SIEMWP_Delegated_Login::RL_OPTION_PREFIX);
check('U11.1 nace un bucket con >cap activos => total recortado a <= cap y el nuevo sobrevive',
    $rl_total === SIEMWP_Delegated_Login::RL_MAX_ACTIVE_BUCKETS
    && array_key_exists($new_bucket_key, $wpdb->store),
    'total=' . $rl_total);

// U11.2 — la politica es drop-oldest determinista: se fueron EXACTAMENTE los
// mas antiguos (los 11 primeros sembrados) y el 12 sigue vivo.
$oldest_gone = !array_key_exists(SIEMWP_Delegated_Login::RL_OPTION_PREFIX . $rl_window . '_' . md5('v4/10.0.0.1'), $wpdb->store)
    && !array_key_exists(SIEMWP_Delegated_Login::RL_OPTION_PREFIX . $rl_window . '_' . md5('v4/10.0.0.11'), $wpdb->store);
$survivor = array_key_exists(SIEMWP_Delegated_Login::RL_OPTION_PREFIX . $rl_window . '_' . md5('v4/10.0.0.12'), $wpdb->store);
check('U11.2 drop-oldest exacto: expulsados los 11 mas antiguos, el 12 sobrevive', $oldest_gone && $survivor);

// U11.3 — la expulsion no toca los contadores de los supervivientes
// (aislamiento intacto, sin bucket global compartido).
check('U11.3 los buckets supervivientes conservan su contador',
    (string) $wpdb->store[SIEMWP_Delegated_Login::RL_OPTION_PREFIX . $rl_window . '_' . md5('v4/10.0.0.12')] === '3'
    && (string) $wpdb->store[$new_bucket_key] === '1');

// U11.4 — el mantenimiento horario tambien aplica el cap sobre la ventana activa.
reset_store();
seed_rl_buckets(510, $rl_window);
call_private($dl, 'sweep_stale_rate_limit_buckets');
check('U11.4 el sweep horario recorta la ventana activa a <= cap',
    count_prefix(SIEMWP_Delegated_Login::RL_OPTION_PREFIX) === SIEMWP_Delegated_Login::RL_MAX_ACTIVE_BUCKETS);

// U11.5 — tras la presion del cap, dos identidades siguen en buckets separados.
call_private($dl, 'record_failed_attempt', array('198.51.100.91'));
call_private($dl, 'record_failed_attempt', array('198.51.100.92'));
$k91 = call_private($dl, 'rate_limit_bucket_key', array('198.51.100.91'));
$k92 = call_private($dl, 'rate_limit_bucket_key', array('198.51.100.92'));
check('U11.5 sin colapso: identidades distintas conservan buckets distintos bajo presion',
    $k91 !== $k92 && array_key_exists($k91, $wpdb->store) && array_key_exists($k92, $wpdb->store));

/* ------------------------------------------------------------------ */
/* U12. Admisión reservar-y-reembolsar                                 */
/* ------------------------------------------------------------------ */

// U12.1 — ráfaga con el contador en limit-1: admitido EXACTAMENTE 1 de 5.
reset_store();
$burst_key = call_private($dl, 'rate_limit_bucket_key', array('198.51.100.7'));
$wpdb->store[$burst_key] = (string) (SIEMWP_Delegated_Login::SSO_RATE_LIMIT - 1);
$admitted = 0;
for ($i = 0; $i < 5; $i++) {
    if (call_private($dl, 'reserve_rate_limit_slot', array($burst_key))) {
        $admitted++;
    }
}
check('U12.1 rafaga en limit-1 => admitido exactamente 1, jamas la rafaga entera',
    $admitted === 1 && (int) $wpdb->store[$burst_key] === SIEMWP_Delegated_Login::SSO_RATE_LIMIT - 1 + 5,
    'admitidos=' . $admitted);

// U12.2 — interleaving adverso: 3 reservas ajenas aterrizan entre el upsert y
// la lectura => sobre-rechazo (nunca sobre-admision).
reset_store();
$race_key = call_private($dl, 'rate_limit_bucket_key', array('198.51.100.7'));
$wpdb->store[$race_key] = (string) (SIEMWP_Delegated_Login::SSO_RATE_LIMIT - 2);
$wpdb->race_hooks['after_rl_upsert'] = function ($db) use ($race_key) {
    $db->store[$race_key] = (string) ((int) $db->store[$race_key] + 3);
};
$raced = call_private($dl, 'reserve_rate_limit_slot', array($race_key));
check('U12.2 incrementos ajenos entre upsert y lectura => sobre-rechaza, nunca sobre-admite',
    $raced === false);

// U12.3 — reembolso limpio: reserva unica => la fila desaparece (el canje
// valido no deja rastro, ver S3c).
reset_store();
$refund_key = call_private($dl, 'rate_limit_bucket_key', array('198.51.100.7'));
call_private($dl, 'reserve_rate_limit_slot', array($refund_key));
call_private($dl, 'refund_rate_limit_slot', array($refund_key));
check('U12.3 reserva + reembolso => sin fila residual', !array_key_exists($refund_key, $wpdb->store));

// U12.4 — reembolso con fallos ajenos: 3 => 2; y con 0 no baja de 0.
$wpdb->store[$refund_key] = '3';
call_private($dl, 'refund_rate_limit_slot', array($refund_key));
$after_three = (string) $wpdb->store[$refund_key];
$wpdb->store[$refund_key] = '0';
call_private($dl, 'refund_rate_limit_slot', array($refund_key));
$after_zero = (string) $wpdb->store[$refund_key];
check('U12.4 reembolso decrementa con suelo: 3=>2 y 0=>0 (jamas negativo)',
    $after_three === '2' && $after_zero === '0', '3->' . $after_three . ' 0->' . $after_zero);

// U12.5 — clave de ventana rotada (ya inexistente): el reembolso es no-op y no
// crea filas nuevas.
reset_store();
$rotated_key = SIEMWP_Delegated_Login::RL_OPTION_PREFIX . ($rl_window - 1) . '_' . md5('v4/198.51.100.7');
call_private($dl, 'refund_rate_limit_slot', array($rotated_key));
check('U12.5 reembolso sobre ventana rotada => no-op sin crear filas',
    count_prefix(SIEMWP_Delegated_Login::RL_OPTION_PREFIX) === 0);

/* ------------------------------------------------------------------ */
/* Parte B: escenarios GET /sso en subprocesos                         */
/* ------------------------------------------------------------------ */

echo "== Parte B: escenarios /sso ==\n";

define('SSO_TOKEN_VALID', 'testtokenAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA'); // 43 chars base64url
define('SSO_TOKEN_GARBAGE', 'garbagetokenBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB');

function base_seed($extra = array()) {
    $seed = array(
        'siemwp_config' => array('site_id' => 'site-1', 'token' => 'bearer-1', 'signing_secret' => 'secret-1'),
        'siemwp_trusted_proxies' => array('203.0.113.10'),
        SIEMWP_Delegated_Login::TOKEN_OPTION_PREFIX . hash('sha256', SSO_TOKEN_VALID) => json_encode(array(
            'expires_at'     => time() + 90,
            'target_user_id' => 7,
            'panel_email'    => 'op@example.com',
            'correlation_id' => 'corr-e2e',
            'created_at'     => time(),
        )),
    );
    foreach ($extra as $k => $v) {
        $seed[$k] = $v;
    }
    return $seed;
}

function run_sso($env) {
    $defaults = array(
        'SIEMWP_TEST_SEED'   => json_encode(base_seed()),
        'SIEMWP_TEST_SSO_TOKEN'     => SSO_TOKEN_VALID,
        'SIEMWP_TEST_IS_SSL' => '0',
    );
    $env  = array_merge($defaults, $env);
    $cmd  = '';
    foreach ($env as $key => $value) {
        $cmd .= $key . '=' . escapeshellarg((string) $value) . ' ';
    }
    $cmd .= escapeshellarg(PHP_BINARY) . ' ' . escapeshellarg(__DIR__ . '/sso-scenario.php') . ' 2>&1';
    $out = (string) shell_exec($cmd);

    $result = array('status' => null, 'redirect' => null, 'cookie' => null, 'cookie_secure' => null, 'cookie_logged_in_secure' => null, 'callbacks' => array(), 'raw' => $out);
    if (preg_match_all('/^(STATUS|REDIRECT|COOKIE|CALLBACK|SCENARIO-ERROR):(.*)$/m', $out, $m, PREG_SET_ORDER)) {
        foreach ($m as $match) {
            switch ($match[1]) {
                case 'STATUS':
                    if ($result['status'] === null) {
                        $result['status'] = (int) trim($match[2]);
                    }
                    break;
                case 'REDIRECT':
                    $result['redirect'] = trim($match[2]);
                    break;
                case 'COOKIE':
                    // Formato: <uid>:secure=<0|1>:logged_in_secure=<0|1>
                    $parts = explode(':', trim($match[2]));
                    $result['cookie'] = (int) $parts[0];
                    foreach (array_slice($parts, 1) as $part) {
                        if (strpos($part, 'secure=') === 0) {
                            $result['cookie_secure'] = ($part === 'secure=1');
                        } elseif (strpos($part, 'logged_in_secure=') === 0) {
                            $result['cookie_logged_in_secure'] = ($part === 'logged_in_secure=1');
                        }
                    }
                    break;
                case 'CALLBACK':
                    $result['callbacks'][] = trim($match[2]);
                    break;
                case 'SCENARIO-ERROR':
                    $result['status'] = -1;
                    break;
            }
        }
    }
    return $result;
}

function fresh_state_file($name) {
    $file = sys_get_temp_dir() . '/siem-wordpress-sso-test-' . $name . '-' . getmypid() . '.json';
    if (file_exists($file)) {
        unlink($file);
    }
    return $file;
}

/** Mapa de options del fichero de estado (formato {options,ids,next_id} o legacy plano). */
function read_state_options($file) {
    $decoded = json_decode((string) file_get_contents($file), true);
    if (is_array($decoded) && isset($decoded['options']) && is_array($decoded['options'])) {
        return $decoded['options'];
    }
    return is_array($decoded) ? $decoded : array();
}

// S1: HTTP directo desde Internet, sin cabeceras => 400.
$r = run_sso(array('SIEMWP_TEST_SERVER' => json_encode(array('REMOTE_ADDR' => '198.51.100.20'))));
check('S1 HTTP directo sin TLS => 400', $r['status'] === 400, $r['raw']);

// S2: XFP:https forjado desde IP publica no confiable => 400.
$r = run_sso(array('SIEMWP_TEST_SERVER' => json_encode(array('REMOTE_ADDR' => '198.51.100.20', 'HTTP_X_FORWARDED_PROTO' => 'https'))));
check('S2 XFP:https forjado desde IP no confiable => 400 y sin cookie', $r['status'] === 400 && $r['cookie'] === null, $r['raw']);

// S3: canje legitimo tras proxy configurado; ademas el exito NO consume rate limit.
$state = fresh_state_file('s3');
$r = run_sso(array(
    'SIEMWP_TEST_STATE_FILE' => $state,
    'SIEMWP_TEST_SERVER'     => json_encode(array('REMOTE_ADDR' => '203.0.113.10', 'HTTP_X_FORWARDED_PROTO' => 'https', 'HTTP_X_FORWARDED_FOR' => '198.51.100.7')),
));
check('S3a canje valido tras proxy confiable => cookie + callback + 302', $r['cookie'] === 7 && in_array('delegated_login_redeem', $r['callbacks'], true) && $r['status'] === 302, $r['raw']);
check('S3b redirect a https', is_string($r['redirect']) && strpos($r['redirect'], 'https://') === 0, (string) $r['redirect']);
$final_state = read_state_options($state);
$rl_buckets = 0;
foreach ((array) $final_state as $name => $value) {
    if (strpos($name, SIEMWP_Delegated_Login::RL_OPTION_PREFIX) === 0) {
        $rl_buckets++;
    }
}
check('S3c el canje valido no consume presupuesto de rate limit', $rl_buckets === 0);
check('S3d el consumo deja lapida redeemed', isset($final_state[SIEMWP_Delegated_Login::USED_OPTION_PREFIX . hash('sha256', SSO_TOKEN_VALID)]));

// S4: proxy local privado sin configurar; con lista vacia HTTPS se acepta igualmente.
$seed = base_seed(array('siemwp_trusted_proxies' => array()));
$r = run_sso(array(
    'SIEMWP_TEST_SEED'   => json_encode($seed),
    'SIEMWP_TEST_SSO_TOKEN'     => SSO_TOKEN_GARBAGE,
    'SIEMWP_TEST_SERVER' => json_encode(array('REMOTE_ADDR' => '127.0.0.1', 'HTTP_X_FORWARDED_PROTO' => 'https')),
));
check('S4 salto privado sin configurar cuenta como HTTPS (token desconocido => 404, no 400)', $r['status'] === 404, $r['raw']);

// S5: X-Forwarded-SSL forjado desde IP publica => 400.
$r = run_sso(array('SIEMWP_TEST_SERVER' => json_encode(array('REMOTE_ADDR' => '198.51.100.20', 'HTTP_X_FORWARDED_SSL' => 'on'))));
check('S5 X-Forwarded-SSL forjado desde IP no confiable => 400', $r['status'] === 400, $r['raw']);

// S6: is_ssl() directo con siteurl http => canje ok y redirect forzado a https.
$r = run_sso(array(
    'SIEMWP_TEST_IS_SSL'    => '1',
    'SIEMWP_TEST_ADMIN_URL' => 'http://blog.example/wp-admin/',
    'SIEMWP_TEST_SERVER'    => json_encode(array('REMOTE_ADDR' => '198.51.100.20')),
));
check('S6 is_ssl directo => canje ok con redirect https aunque siteurl sea http',
    $r['cookie'] === 7 && is_string($r['redirect']) && strpos($r['redirect'], 'https://blog.example/wp-admin/') === 0, $r['raw']);

// S7: rate limit tras proxy, por IP real. 10 basuras desde la IP real .7
// la bloquean a ella sola; otro cliente tras el MISMO proxy sigue operativo.
// Si la ventana fija esta a punto de rotar, esperar: la secuencia de ~14
// requests debe caer entera en la misma ventana para que el conteo sea valido.
$until_next_window = SIEMWP_Delegated_Login::SSO_RATE_WINDOW - (time() % SIEMWP_Delegated_Login::SSO_RATE_WINDOW);
if ($until_next_window < 30) {
    sleep($until_next_window + 1);
}
$state = fresh_state_file('s7');
$server_attacker = json_encode(array('REMOTE_ADDR' => '203.0.113.10', 'HTTP_X_FORWARDED_PROTO' => 'https', 'HTTP_X_FORWARDED_FOR' => '198.51.100.7'));
$server_victim   = json_encode(array('REMOTE_ADDR' => '203.0.113.10', 'HTTP_X_FORWARDED_PROTO' => 'https', 'HTTP_X_FORWARDED_FOR' => '198.51.100.8'));
$garbage_ok = true;
for ($i = 0; $i < SIEMWP_Delegated_Login::SSO_RATE_LIMIT; $i++) {
    $r = run_sso(array('SIEMWP_TEST_STATE_FILE' => $state, 'SIEMWP_TEST_SSO_TOKEN' => SSO_TOKEN_GARBAGE, 'SIEMWP_TEST_SERVER' => $server_attacker));
    if ($r['status'] !== 404) {
        $garbage_ok = false;
        break;
    }
}
check('S7a las 10 primeras basuras del atacante responden 404', $garbage_ok, isset($r['raw']) ? $r['raw'] : '');
$r = run_sso(array('SIEMWP_TEST_STATE_FILE' => $state, 'SIEMWP_TEST_SSO_TOKEN' => SSO_TOKEN_GARBAGE, 'SIEMWP_TEST_SERVER' => $server_attacker));
check('S7b la peticion 11 del atacante => 429', $r['status'] === 429, $r['raw']);
$r = run_sso(array('SIEMWP_TEST_STATE_FILE' => $state, 'SIEMWP_TEST_SSO_TOKEN' => SSO_TOKEN_GARBAGE, 'SIEMWP_TEST_SERVER' => $server_victim));
check('S7c otro cliente tras el MISMO proxy no queda bloqueado (sin bloqueo compartido)', $r['status'] === 404, $r['raw']);
$r = run_sso(array('SIEMWP_TEST_STATE_FILE' => $state, 'SIEMWP_TEST_SERVER' => $server_attacker));
check('S7d un token valido desde la IP bloqueada tambien recibe 429', $r['status'] === 429, $r['raw']);

// S8: replay — canje valido y re-canje del mismo enlace => 409 + alerta replay.
$state = fresh_state_file('s8');
$server_ok = json_encode(array('REMOTE_ADDR' => '203.0.113.10', 'HTTP_X_FORWARDED_PROTO' => 'https', 'HTTP_X_FORWARDED_FOR' => '198.51.100.7'));
$r = run_sso(array('SIEMWP_TEST_STATE_FILE' => $state, 'SIEMWP_TEST_SERVER' => $server_ok));
check('S8a primer canje => 302', $r['status'] === 302, $r['raw']);
$r = run_sso(array('SIEMWP_TEST_STATE_FILE' => $state, 'SIEMWP_TEST_SERVER' => $server_ok));
check('S8b re-canje => 409 con replay_detected', $r['status'] === 409 && in_array('replay_detected', $r['callbacks'], true), $r['raw']);

// S9: token caducado => 410 tanto en el canje como despues del barrido.
$state = fresh_state_file('s9');
$seed = base_seed();
$seed[SIEMWP_Delegated_Login::TOKEN_OPTION_PREFIX . hash('sha256', SSO_TOKEN_VALID)] = json_encode(array(
    'expires_at' => time() - 30, 'target_user_id' => 7, 'correlation_id' => 'corr-exp-e2e', 'created_at' => time() - 200,
));
$r = run_sso(array('SIEMWP_TEST_STATE_FILE' => $state, 'SIEMWP_TEST_SEED' => json_encode($seed), 'SIEMWP_TEST_SERVER' => $server_ok));
check('S9a canje de token caducado => 410', $r['status'] === 410, $r['raw']);
$r = run_sso(array('SIEMWP_TEST_STATE_FILE' => $state, 'SIEMWP_TEST_SERVER' => $server_ok));
check('S9b re-canje tras la lapida expired => 410 estable (no 404) y sin alerta replay', $r['status'] === 410 && !in_array('replay_detected', $r['callbacks'], true), $r['raw']);

// S10: token revocado en la desactivacion => 410 sin falsa alerta de replay.
$seed = base_seed();
unset($seed[SIEMWP_Delegated_Login::TOKEN_OPTION_PREFIX . hash('sha256', SSO_TOKEN_VALID)]);
$seed[SIEMWP_Delegated_Login::USED_OPTION_PREFIX . hash('sha256', SSO_TOKEN_VALID)] = json_encode(array(
    'outcome' => 'revoked', 'correlation_id' => 'corr-rev', 'used_at' => time(),
));
$r = run_sso(array('SIEMWP_TEST_SEED' => json_encode($seed), 'SIEMWP_TEST_SERVER' => $server_ok));
check('S10 enlace revocado al desactivar => 410 sin replay', $r['status'] === 410 && count($r['callbacks']) === 0, $r['raw']);

// S11: carrera revoke-vs-canje. El token existe al SELECT pero revoke lo
// borra+lapida ('revoked') antes del DELETE => DELETE afecta 0 filas. Debe
// responder 410 releyendo la lapida, NO 409 con falsa alerta HIGH de replay.
$r = run_sso(array(
    'SIEMWP_TEST_RACE_REVOKE' => '1',
    'SIEMWP_TEST_SERVER'      => $server_ok,
));
check('S11 carrera revoke/DELETE => 410 sin falsa alerta replay_detected',
    $r['status'] === 410 && !in_array('replay_detected', $r['callbacks'], true), $r['raw']);

// S12: tras proxy confiable con el shim por defecto, la sesión se abre
// con cookies Secure — la auth Y la logged_in.
$r = run_sso(array('SIEMWP_TEST_SERVER' => json_encode(array('REMOTE_ADDR' => '203.0.113.10', 'HTTP_X_FORWARDED_PROTO' => 'https', 'HTTP_X_FORWARDED_FOR' => '198.51.100.7'))));
check('S12 proxy confiable + shim default => 302 con cookie Secure y logged_in Secure',
    $r['status'] === 302 && $r['cookie'] === 7 && $r['cookie_secure'] === true && $r['cookie_logged_in_secure'] === true, $r['raw']);

// S13: shim desactivado por el operador y TLS solo en el proxy => 400
// fail-closed SIN cookie (jamás una cookie insegura de fallback).
$r = run_sso(array(
    'SIEMWP_TEST_SHIM_OPTION' => '0',
    'SIEMWP_TEST_SERVER'      => json_encode(array('REMOTE_ADDR' => '203.0.113.10', 'HTTP_X_FORWARDED_PROTO' => 'https')),
));
check('S13 shim off + forwarded https => 400 sin cookie (sin cookie insegura de fallback)',
    $r['status'] === 400 && $r['cookie'] === null, $r['raw']);

// S14: XFP:http tras proxy confiable sigue rechazado extremo a extremo
// (el shim usa la MISMA tabla de verdad: XFSSL no puede anular XFP).
$r = run_sso(array('SIEMWP_TEST_SERVER' => json_encode(array('REMOTE_ADDR' => '203.0.113.10', 'HTTP_X_FORWARDED_PROTO' => 'http', 'HTTP_X_FORWARDED_SSL' => 'on'))));
check('S14 XFP:http + XFSSL:on tras proxy confiable => 400 sin cookie',
    $r['status'] === 400 && $r['cookie'] === null, $r['raw']);

// S15: revocación masiva end-to-end — 501 tokens pendientes, se revoca
// (como al desactivar/reactivar) y se canjean el PRIMERO, el del MEDIO y el
// ÚLTIMO: los tres deben responder 410, jamás 302/404/409.
$state = fresh_state_file('s15');
$s15_options = array(
    'siemwp_config'          => json_encode(array('site_id' => 'site-1', 'token' => 'bearer-1', 'signing_secret' => 'secret-1')),
    'siemwp_trusted_proxies' => json_encode(array('203.0.113.10')),
);
$s15_token = function ($i) {
    return 'revmass' . str_pad((string) $i, 3, '0', STR_PAD_LEFT) . str_repeat('X', 24); // 34 chars base64url
};
for ($i = 1; $i <= 501; $i++) {
    $s15_options[SIEMWP_Delegated_Login::TOKEN_OPTION_PREFIX . hash('sha256', $s15_token($i))] = json_encode(array(
        'expires_at' => time() + 3600, 'target_user_id' => 7, 'correlation_id' => 'corr-s15-' . $i, 'created_at' => time(),
    ));
}
file_put_contents($state, json_encode($s15_options)); // formato legacy: solo options
$r1 = run_sso(array(
    'SIEMWP_TEST_STATE_FILE'   => $state,
    'SIEMWP_TEST_REVOKE_FIRST' => '1',
    'SIEMWP_TEST_SSO_TOKEN'           => $s15_token(1),
    'SIEMWP_TEST_SERVER'       => $server_ok,
));
$r2 = run_sso(array('SIEMWP_TEST_STATE_FILE' => $state, 'SIEMWP_TEST_SSO_TOKEN' => $s15_token(250), 'SIEMWP_TEST_SERVER' => $server_ok));
$r3 = run_sso(array('SIEMWP_TEST_STATE_FILE' => $state, 'SIEMWP_TEST_SSO_TOKEN' => $s15_token(501), 'SIEMWP_TEST_SERVER' => $server_ok));
check('S15a tras revocar 501 tokens, el PRIMERO responde 410', $r1['status'] === 410 && $r1['cookie'] === null, $r1['raw']);
check('S15b el token 250 (mas alla del lote 1) responde 410', $r2['status'] === 410 && $r2['cookie'] === null, $r2['raw']);
check('S15c el token 501 (mas alla del lote 2) responde 410 sin falsa alerta replay',
    $r3['status'] === 410 && $r3['cookie'] === null && !in_array('replay_detected', $r3['callbacks'], true), $r3['raw']);

// S16: la carrera lápida-escrita-pero-fila-viva — el canje GANA el DELETE
// a un revoke que ya había lapidado. El re-check posterior al DELETE impide
// completar el login de un token revocado.
$r = run_sso(array(
    'SIEMWP_TEST_RACE_TOMBSTONE_ONLY' => '1',
    'SIEMWP_TEST_SERVER'              => $server_ok,
));
check('S16 canje gana el DELETE con lapida revoked previa => 410 sin cookie ni redirect ni replay',
    $r['status'] === 410 && $r['cookie'] === null && $r['redirect'] === null && !in_array('replay_detected', $r['callbacks'], true), $r['raw']);

// S19: la lapida 'revoked' aparece DESPUES del recheck post-DELETE
// (el recheck no la ve; hide_tombstone_once). mark_token_used('redeemed') falla
// contra ella y el guard debe abortar: 410 sin cookie, sin abrir sesion — jamas
// un login sobre un token que un revoke acaba de lapidar.
$s19_seed = base_seed();
$s19_seed[SIEMWP_Delegated_Login::USED_OPTION_PREFIX . hash('sha256', SSO_TOKEN_VALID)] = json_encode(array(
    'outcome' => 'revoked', 'correlation_id' => 'corr-s19', 'used_at' => time(),
));
$r = run_sso(array(
    'SIEMWP_TEST_SEED'                => json_encode($s19_seed),
    'SIEMWP_TEST_HIDE_TOMBSTONE_ONCE' => '1',
    'SIEMWP_TEST_SERVER'              => $server_ok,
));
check('S19 lapida revoked tras el recheck => guard aborta el login: 410 sin cookie',
    $r['status'] === 410 && $r['cookie'] === null && $r['redirect'] === null, $r['raw']);

// S17: la semántica neta — 9 fallos + canje VÁLIDO => 302 (el décimo slot
// se admite y se reembolsa); después una basura más => 404 (slot 10 de nuevo
// libre para el fallo) y la siguiente => 429. Igual que S7, la secuencia debe
// caer entera en la misma ventana fija.
$until_next_window = SIEMWP_Delegated_Login::SSO_RATE_WINDOW - (time() % SIEMWP_Delegated_Login::SSO_RATE_WINDOW);
if ($until_next_window < 40) {
    sleep($until_next_window + 1);
}
$state = fresh_state_file('s17');
$s17_ok = true;
for ($i = 0; $i < SIEMWP_Delegated_Login::SSO_RATE_LIMIT - 1; $i++) {
    $r = run_sso(array('SIEMWP_TEST_STATE_FILE' => $state, 'SIEMWP_TEST_SSO_TOKEN' => SSO_TOKEN_GARBAGE, 'SIEMWP_TEST_SERVER' => $server_attacker));
    if ($r['status'] !== 404) {
        $s17_ok = false;
        break;
    }
}
$r_valid = run_sso(array('SIEMWP_TEST_STATE_FILE' => $state, 'SIEMWP_TEST_SERVER' => $server_attacker));
check('S17a con 9 fallos previos el canje VALIDO entra => 302 (el exito no se penaliza)',
    $s17_ok && $r_valid['status'] === 302 && $r_valid['cookie'] === 7, $r_valid['raw']);
$r_g = run_sso(array('SIEMWP_TEST_STATE_FILE' => $state, 'SIEMWP_TEST_SSO_TOKEN' => SSO_TOKEN_GARBAGE, 'SIEMWP_TEST_SERVER' => $server_attacker));
check('S17b el 302 reembolso su slot: el 10o fallo aun responde 404', $r_g['status'] === 404, $r_g['raw']);
$r_g = run_sso(array('SIEMWP_TEST_STATE_FILE' => $state, 'SIEMWP_TEST_SSO_TOKEN' => SSO_TOKEN_GARBAGE, 'SIEMWP_TEST_SERVER' => $server_attacker));
check('S17c el 11o intento => 429 (la reserva acota la admision)', $r_g['status'] === 429, $r_g['raw']);

// S18: los caminos PRE-reserva no consumen presupuesto de rate limit.
$state = fresh_state_file('s18a');
$r = run_sso(array(
    'SIEMWP_TEST_STATE_FILE' => $state,
    'SIEMWP_TEST_SEED'       => json_encode(base_seed(array(SIEMWP_Delegated_Login::ENABLED_OPTION => '0'))),
    'SIEMWP_TEST_SSO_TOKEN'         => SSO_TOKEN_GARBAGE,
    'SIEMWP_TEST_SERVER'     => $server_ok,
));
$s18a_state = read_state_options($state);
$s18a_rl = 0;
foreach ($s18a_state as $name => $value) {
    if (strpos($name, SIEMWP_Delegated_Login::RL_OPTION_PREFIX) === 0) {
        $s18a_rl++;
    }
}
check('S18a kill switch => 403 sin consumir rate limit', $r['status'] === 403 && $s18a_rl === 0, $r['raw']);
$state = fresh_state_file('s18b');
$r = run_sso(array(
    'SIEMWP_TEST_STATE_FILE' => $state,
    'SIEMWP_TEST_SEED'       => json_encode(base_seed(array('siemwp_config' => array('site_id' => '', 'token' => '')))),
    'SIEMWP_TEST_SSO_TOKEN'         => SSO_TOKEN_GARBAGE,
    'SIEMWP_TEST_SERVER'     => $server_ok,
));
$s18b_state = read_state_options($state);
$s18b_rl = 0;
foreach ($s18b_state as $name => $value) {
    if (strpos($name, SIEMWP_Delegated_Login::RL_OPTION_PREFIX) === 0) {
        $s18b_rl++;
    }
}
check('S18b sin pairing => 403 sin consumir rate limit', $r['status'] === 403 && $s18b_rl === 0, $r['raw']);

/* ------------------------------------------------------------------ */
/* Escenarios de la conexión asistida por linking token. Comparten     */
/* este runner y su harness (check/call_private/contador global) con   */
/* la suite SSO.                                                       */
require __DIR__ . '/linking-scenario.php';

/* ------------------------------------------------------------------ */
/* Escenarios del monitor de heartbeat (auto-curación del fallback).   */
/* Deben ir DESPUÉS de las suites SSO/linking: definen el stub de      */
/* SIEMWP_SIEM_Connector y esas suites dependen de que la clase no     */
/* exista mientras corren.                                             */
require __DIR__ . '/heartbeat-scenario.php';

/* ------------------------------------------------------------------ */
/* Escenarios del registry de health warnings (telemetría al SIEM).    */
/* Después de heartbeat-scenario: reutiliza sus helpers y define fakes */
/* propios (firewall manager, log refresh).                            */
require __DIR__ . '/health-warnings-scenario.php';

/* ------------------------------------------------------------------ */
/* Regresión del firewall temprano como auto_prepend_file. Se ejecuta  */
/* en subproceso para reproducir el contrato de wp-cron.php: ABSPATH   */
/* sólo puede significar que WordPress ya cargó wp-load.php.            */
require __DIR__ . '/firewall-bootstrap-scenario.php';

/* ------------------------------------------------------------------ */
/* Escenarios del ciclo de vida y la desconexión:                      */
/* botón Desconectar con Core caído, auto-updates propias, guarda de   */
/* self-update, auto-exclusión de alertas y exención del canal SIEM    */
/* en el firewall.                                                     */
/* ------------------------------------------------------------------ */
require __DIR__ . '/lifecycle-scenario.php';

/* ------------------------------------------------------------------ */

echo "\n" . ($GLOBALS['siemwp_test_count'] - $GLOBALS['siemwp_test_failures']) . '/' . $GLOBALS['siemwp_test_count'] . " checks OK\n";
if ($GLOBALS['siemwp_test_failures'] > 0) {
    echo "SUITE: FAIL\n";
    exit(1);
}
echo "SUITE: PASS\n";
exit(0);
