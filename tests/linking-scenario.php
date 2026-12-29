<?php
/**
 * Escenarios del modo "conexión asistida" (linking token).
 *
 * Cubre el contrato del servidor /pair-plugin en modo asistido: el plugin no
 * conoce el site_id de antemano (viene en la respuesta), el token es de un
 * solo uso con formato base64url de 40-64 chars, y el error
 * linking_token_invalid se traduce a un mensaje accionable. También cubre el
 * control de acceso del intercambio (nonce + manage_options), el gating de
 * storage (disco/db) heredado de ajax_pair y los validadores del prefill del
 * formulario manual (siemwp_site_id / siemwp_pair_code).
 *
 * Requerido desde run-tests.php, que aporta check() y call_private().
 */

// 43 chars base64url (formato típico del linking token).
define('LT_VALID', str_repeat('a', 20) . str_repeat('B', 19) . '-_9x');
define('LT_SITE_ID', '00000000-0000-4000-8000-000000000001');

function linking_reset() {
    // El store de wp_options vive en el fake wpdb de los stubs compartidos.
    global $wpdb;
    $wpdb->store   = array();
    $wpdb->ids     = array();
    $wpdb->next_id = 1;
    $GLOBALS['siemwp_test_json']       = array();
    $GLOBALS['siemwp_test_http_log']   = array();
    $GLOBALS['siemwp_test_log']        = array();
    $GLOBALS['siemwp_test_nonce_ok']   = true;
    $GLOBALS['siemwp_test_can_manage'] = true;
    $GLOBALS['siemwp_test_http']       = array('mode' => 'code', 'code' => 200, 'body' => '');
    $GLOBALS['siemwp_test_readonly_options'] = array();
    SIEMWP_Storage::$disk_writable = true;
    SIEMWP_Storage::$mode          = null;
    SIEMWP_Storage::$persistent    = array();
    $_POST = array();
    $_GET  = array();
    unset($_SERVER['HTTP_ORIGIN'], $_SERVER['HTTP_REFERER']);
    // Estado del intercambio server-side.
    $GLOBALS['siemwp_test_transients']      = array();
    $GLOBALS['siemwp_test_redirects']       = array();
    $GLOBALS['siemwp_test_died']            = array();
    $GLOBALS['siemwp_test_logged_in']       = true;
    $GLOBALS['siemwp_test_user_id']         = 7;
    $GLOBALS['siemwp_test_referer_ok']      = true;
    $GLOBALS['siemwp_test_doing_ajax']      = false;
    $GLOBALS['siemwp_test_redirect_throws'] = true;
    // Reautenticación explícita: contraseña real del operador.
    $GLOBALS['siemwp_test_valid_password']  = 'correcta-123';
}

/**
 * Instancia SIEMWP_Core sin constructor (el real engancha hooks y servicios
 * vivos irrelevantes aquí) e inyecta fakes de los colaboradores post-pairing.
 *
 * @return array{0: SIEMWP_Core, 1: SIEMWP_Fake_Inventory_Sync, 2: SIEMWP_Fake_SIEM_Connector}
 */
function linking_core() {
    $ref  = new ReflectionClass('SIEMWP_Core');
    $core = $ref->newInstanceWithoutConstructor();
    $inv  = new SIEMWP_Fake_Inventory_Sync();
    $siem = new SIEMWP_Fake_SIEM_Connector();
    foreach (array('inventory_sync' => $inv, 'siem_connector' => $siem) as $prop_name => $fake) {
        $prop = $ref->getProperty($prop_name);
        if (PHP_VERSION_ID < 80100) { $prop->setAccessible(true); }
        $prop->setValue($core, $fake);
    }
    return array($core, $inv, $siem);
}

/* ─────────── Intercambio server-side del linking token ───────────
   handle_assisted_link_requests() termina siempre en wp_safe_redirect + exit, o
   en wp_die si el nonce no cuadra. Los stubs modelan ambos con excepciones para
   poder ejercitarlo EN PROCESO; estos helpers las traducen a un resultado. */

/** @return string 'redirected' | 'died' | 'ignored' */
function linking_run($core) {
    $GLOBALS['siemwp_test_redirect_throws'] = true;
    try {
        $core->handle_assisted_link_requests();
    } catch (SIEMWP_Test_Redirected $e) {
        return 'redirected';
    } catch (SIEMWP_Test_Died $e) {
        return 'died';
    }
    return 'ignored';
}

/** POST del panel: el token viaja en el CUERPO, nunca en la URL. */
function linking_handoff($core, $token, $get = null) {
    $_GET  = $get === null ? array('page' => 'siem-wordpress') : $get;
    $_POST = array('siemwp_link_handoff' => '1', 'linking_token' => $token);
    // El POST real llega desde el panel: el handoff exige que Origin (o
    // Referer) sea el panel configurado.
    $_SERVER['HTTP_ORIGIN'] = 'https://example.com';
    if (!defined('SIEMWP_PANEL_ORIGINS')) { define('SIEMWP_PANEL_ORIGINS', 'https://example.com'); }
    return linking_run($core);
}

/**
 * POST de confirmación del operador (nonce de WordPress + contraseña, sin
 * token). Por defecto modela al operador legítimo: contraseña correcta. Para
 * un envío programático (sin contraseña) se pasa 'password' => null; para una
 * contraseña equivocada, 'password' => 'lo-que-sea'.
 */
function linking_confirm($core, $overrides = array()) {
    $_GET  = array('page' => 'siem-wordpress');
    $_POST = array(
        'siemwp_link_confirm' => '1',
        'siemwp_link_nonce'   => isset($overrides['nonce']) ? $overrides['nonce'] : wp_create_nonce('siemwp_link_confirm'),
    );
    if (!array_key_exists('password', $overrides)) {
        $_POST['siemwp_link_password'] = $GLOBALS['siemwp_test_valid_password'];
    } elseif ($overrides['password'] !== null) {
        $_POST['siemwp_link_password'] = $overrides['password'];
    }
    if (isset($overrides['storage_mode'])) {
        $_POST['storage_mode'] = $overrides['storage_mode'];
    }
    return linking_run($core);
}

/** Contador de reautenticaciones fallidas guardado en el servidor. */
function linking_reauth_failures() {
    return get_transient('siemwp_link_reauth_fails_' . get_current_user_id());
}

function linking_cancel($core, $nonce = null) {
    $_POST = array();
    $_GET  = array(
        'page'                => 'siem-wordpress',
        'siemwp_link_cancel' => '1',
        '_wpnonce'            => $nonce === null ? wp_create_nonce('siemwp_link_cancel') : $nonce,
    );
    return linking_run($core);
}

/** Token que el SERVIDOR tiene guardado para el usuario actual. */
function linking_pending() {
    return get_transient('siemwp_link_pending_' . get_current_user_id());
}

function linking_store_pending($core, $token) {
    call_private($core, 'store_pending_linking_token', array($token));
}

/** $needle vacío = basta con que el aviso sea del tipo pedido. */
function linking_notice_is($type, $needle) {
    $notice = get_transient('siemwp_link_notice_' . get_current_user_id());
    if (!is_array($notice) || $notice['type'] !== $type) {
        return false;
    }
    return $needle === '' || strpos((string) $notice['message'], (string) $needle) !== false;
}

/**
 * Renderiza de verdad la pantalla de setup con el estado que resolvería
 * admin_page(), y devuelve su HTML. Es lo que permite afirmar que el bearer no
 * aparece en la página.
 */
function linking_render_setup($core) {
    $status  = 'not_configured';
    $pending = call_private($core, 'get_pending_linking_token', array());

    $siemwp_link_preview = null;
    $siemwp_link_error   = '';
    if ($pending !== '') {
        $result = call_private($core, 'preview_plugin_linking', array($pending));
        if (!empty($result['success'])) {
            $siemwp_link_preview = $result;
        } else {
            $siemwp_link_error = isset($result['message']) ? $result['message'] : 'preview failed';
        }
    }
    $siemwp_link_notice       = call_private($core, 'consume_assisted_link_notice', array());
    $siemwp_prefill_site_id   = '';
    $siemwp_prefill_pair_code = '';

    ob_start();
    include dirname(__DIR__) . '/views/admin-setup.php';
    return (string) ob_get_clean();
}

/** Última respuesta wp_send_json_* registrada por los stubs. */
function linking_last_json() {
    $log = $GLOBALS['siemwp_test_json'];
    return count($log) ? $log[count($log) - 1] : null;
}

/** Body 200 OK del contrato asistido: el site_id viaja EN LA RESPUESTA. */
function linking_ok_body($overrides = array()) {
    $body = array(
        'success'           => true,
        'site_id'           => LT_SITE_ID,
        'token'             => '  tok-123  ', // con padding para verificar trim
        'signing_secret'    => 'sec-456',
        'anon_key'          => 'anon-789',
        'whitelist_applied' => true,
        'whitelist_ips'     => array('127.0.0.1', '::1'),
        'config'            => array(),
    );
    foreach ($overrides as $key => $value) {
        if ($value === null) {
            unset($body[$key]);
        } else {
            $body[$key] = $value;
        }
    }
    return json_encode($body);
}

list($core, $inv, $siem) = linking_core();

echo "== L1: control de acceso del intercambio server-side ==\n";

linking_reset();
$GLOBALS['siemwp_test_can_manage'] = false;
$out = linking_handoff($core, LT_VALID);
check('L1.1 handoff sin manage_options => ni se guarda el token ni se redirige',
    $out === 'ignored' && linking_pending() === false
    && count($GLOBALS['siemwp_test_http_log']) === 0);

linking_reset();
$GLOBALS['siemwp_test_logged_in'] = false;
$out = linking_handoff($core, LT_VALID);
check('L1.2 handoff sin sesion => ignorado',
    $out === 'ignored' && linking_pending() === false);

linking_reset();
$out = linking_handoff($core, LT_VALID, array('page' => 'otra-pagina'));
check('L1.3 handoff fuera de la pantalla de SIEM WordPress => ignorado',
    $out === 'ignored' && linking_pending() === false);

linking_reset();
linking_store_pending($core, LT_VALID);
$out = linking_confirm($core, array('nonce' => 'nonce-falso'));
check('L1.4 confirmacion con nonce invalido => muere y NO canjea',
    $out === 'died' && count($GLOBALS['siemwp_test_http_log']) === 0
    && linking_pending() === LT_VALID);

linking_reset();
linking_store_pending($core, LT_VALID);
$GLOBALS['siemwp_test_can_manage'] = false;
$out = linking_confirm($core);
check('L1.5 confirmacion sin manage_options => ignorada y sin canje',
    $out === 'ignored' && count($GLOBALS['siemwp_test_http_log']) === 0);

linking_reset();
$out = linking_confirm($core);
check('L1.6 confirmacion sin token pendiente => aviso de caducidad y cero requests',
    $out === 'redirected'
    && count($GLOBALS['siemwp_test_http_log']) === 0
    && linking_notice_is('error', 'The connection request expired'));

echo "== L1b: el bearer no llega al navegador ==\n";

linking_reset();
$GLOBALS['siemwp_test_http'] = array('mode' => 'code', 'code' => 200, 'body' => json_encode(array(
    'success' => true, 'org_name' => 'Acme SL', 'registered_domain' => 'shop.example',
)));
linking_handoff($core, LT_VALID);
$html = linking_render_setup($core);
check('L1b.1 el HTML de la pantalla de setup NO contiene el linking token',
    strpos($html, LT_VALID) === false);
check('L1b.2 pero si la identidad verificada de la peticion',
    strpos($html, 'Acme SL') !== false && strpos($html, 'shop.example') !== false);
check('L1b.3 la confirmacion es un POST con nonce, no un enlace con el token',
    strpos($html, 'name="siemwp_link_confirm"') !== false
    && strpos($html, 'name="siemwp_link_nonce"') !== false
    && strpos($html, 'linking_token') === false);
check('L1b.4 no queda ningun endpoint AJAX de linking registrado',
    !method_exists('SIEMWP_Core', 'ajax_link') && !method_exists('SIEMWP_Core', 'ajax_link_preview')
    && !method_exists('SIEMWP_Core', 'print_link_bootstrap'));

linking_reset();
$GLOBALS['siemwp_test_http'] = array('mode' => 'code', 'code' => 200, 'body' => json_encode(array(
    'success' => true, 'org_name' => 'Acme SL', 'registered_domain' => 'shop.example',
)));
linking_handoff($core, LT_VALID);
$redirect = end($GLOBALS['siemwp_test_redirects']);
check('L1b.5 el handoff responde con un redirect que NO lleva el token',
    is_array($redirect) && strpos($redirect['location'], LT_VALID) === false
    && strpos($redirect['location'], 'page=siem-wordpress') !== false,
    is_array($redirect) ? $redirect['location'] : 'sin redirect');
check('L1b.6 el token queda guardado SOLO en el servidor', linking_pending() === LT_VALID);

linking_reset();
$out = linking_handoff($core, 'malformado++//');
check('L1b.7 un token con formato invalido no se guarda',
    $out === 'redirected' && linking_pending() === false
    && linking_notice_is('error', 'The connection link is not valid'));

echo "== L1c: cancelar descarta el token guardado ==\n";

linking_reset();
linking_store_pending($core, LT_VALID);
$out = linking_cancel($core);
check('L1c.1 cancelar con nonce valido borra el token pendiente',
    $out === 'redirected' && linking_pending() === false);

linking_reset();
linking_store_pending($core, LT_VALID);
$out = linking_cancel($core, 'nonce-falso');
check('L1c.2 cancelar sin nonce valido muere y NO borra nada',
    $out === 'died' && linking_pending() === LT_VALID);

echo "== L2: formato del linking token ==\n";

linking_reset();
check('L2.1 token corto (39 chars) rechazado', call_private($core, 'sanitize_linking_token', array(str_repeat('a', 39))) === '');
check('L2.2 token con "+" rechazado', call_private($core, 'sanitize_linking_token', array(str_repeat('a', 42) . '+')) === '');
check('L2.3 token con "/" rechazado', call_private($core, 'sanitize_linking_token', array(str_repeat('a', 42) . '/')) === '');
check('L2.4 token vacio rechazado', call_private($core, 'sanitize_linking_token', array('')) === '');
check('L2.5 token de 65 chars rechazado', call_private($core, 'sanitize_linking_token', array(str_repeat('a', 65))) === '');
check('L2.6 valor no-string rechazado', call_private($core, 'sanitize_linking_token', array(null)) === '');
check('L2.7 token base64url valido (43 chars) aceptado', call_private($core, 'sanitize_linking_token', array(LT_VALID)) === LT_VALID);
check('L2.8 los 64 chars exactos se aceptan', call_private($core, 'sanitize_linking_token', array(str_repeat('Z', 64))) === str_repeat('Z', 64));

linking_reset();
$out = linking_handoff($core, 'malformado++//');
check('L2.9 el handoff con token malformado no toca la red ni guarda nada',
    $out === 'redirected' && linking_pending() === false
    && count($GLOBALS['siemwp_test_http_log']) === 0);

echo "== L3: gating de storage (clonado de ajax_pair) ==\n";

linking_reset();
SIEMWP_Storage::$disk_writable = false;
linking_store_pending($core, LT_VALID);
$out = linking_confirm($core);
check('L3.1 disco no escribible sin eleccion => pide elegir storage y no hay request',
    $out === 'redirected'
    && linking_notice_is('error', 'Choose a storage option')
    && count($GLOBALS['siemwp_test_http_log']) === 0);
check('L3.1b y el token pendiente se conserva para reintentar', linking_pending() === LT_VALID);

linking_reset();
SIEMWP_Storage::$disk_writable = false;
linking_store_pending($core, LT_VALID);
$out = linking_confirm($core, array('storage_mode' => SIEMWP_Storage::MODE_DISK));
check('L3.2 disco elegido pero probe sigue KO => pide re-check y no hay request',
    $out === 'redirected'
    && linking_notice_is('error', 'Permission check failed')
    && count($GLOBALS['siemwp_test_http_log']) === 0);

linking_reset();
SIEMWP_Storage::$disk_writable = false;
$GLOBALS['siemwp_test_http'] = array('mode' => 'code', 'code' => 200, 'body' => linking_ok_body());
linking_store_pending($core, LT_VALID);
$out = linking_confirm($core, array('storage_mode' => SIEMWP_Storage::MODE_DB));
check('L3.3 fallback db elegido => exito y modo db_forced aplicado',
    $out === 'redirected' && SIEMWP_Storage::$mode === SIEMWP_Storage::MODE_DB
    && linking_notice_is('success', ''));

linking_reset();
list($core2, $inv2, $siem2) = linking_core();
$GLOBALS['siemwp_test_http'] = array('mode' => 'code', 'code' => 200, 'body' => linking_ok_body());
linking_store_pending($core2, LT_VALID);
$out = linking_confirm($core2);
check('L3.4 disco escribible => exito con modo disk_required forzado',
    $out === 'redirected' && SIEMWP_Storage::$mode === SIEMWP_Storage::MODE_DISK);
check('L3.5 el exito dispara el sync inicial de inventario', $inv2->calls === array('initial'));
check('L3.6 el exito envia heartbeat online', $siem2->heartbeats === array('online'));
check('L3.7 el token consumido se borra del servidor', linking_pending() === false);
check('L3.8 el canje uso el token guardado, no uno del navegador',
    count($GLOBALS['siemwp_test_http_log']) === 1
    && strpos((string) $GLOBALS['siemwp_test_http_log'][0]['args']['body'], LT_VALID) !== false);

linking_reset();
list($core3, , ) = linking_core();
$GLOBALS['siemwp_test_http'] = array('mode' => 'wp_error');
linking_store_pending($core3, LT_VALID);
$out = linking_confirm($core3);
check('L3.9 un fallo de red CONSERVA el token para poder reintentar',
    $out === 'redirected' && linking_pending() === LT_VALID
    && linking_notice_is('error', 'simulated network failure'));

echo "== L4: pair_plugin_linking contra /pair-plugin ==\n";

linking_reset();
$GLOBALS['siemwp_test_http'] = array('mode' => 'code', 'code' => 200, 'body' => linking_ok_body());
$result = call_private($core, 'pair_plugin_linking', array(LT_VALID));
$req  = $GLOBALS['siemwp_test_http_log'][0];
$body = json_decode($req['args']['body'], true);
check('L4.1 la request va al endpoint /pair-plugin', substr($req['url'], -12) === '/pair-plugin', $req['url']);
check('L4.2 el body lleva el contrato asistido completo (site_url + home_url)',
    is_array($body)
    && $body['linking_token'] === LT_VALID
    && $body['site_url'] === 'https://shop.example'
    && $body['home_url'] === 'https://shop.example'
    && $body['plugin_version'] === SIEMWP_VERSION
    && $body['wordpress_version'] === '6.5-test'
    && $body['php_version'] === PHP_VERSION,
    (string) $req['args']['body']);
check('L4.2b la request de canje NO sigue redirecciones (redirection=0)',
    isset($req['args']['redirection']) && $req['args']['redirection'] === 0);
check('L4.3 whitelist_ips por defecto incluye loopback v4 y v6',
    in_array('127.0.0.1', $body['whitelist_ips'], true) && in_array('::1', $body['whitelist_ips'], true));
check('L4.4 exito => success true', is_array($result) && $result['success'] === true, isset($result['message']) ? $result['message'] : '');
$config = get_option('siemwp_config');
check('L4.5 la config persiste el site_id DE LA RESPUESTA (el plugin no lo conocia)',
    is_array($config) && $config['site_id'] === LT_SITE_ID && $config['status'] === 'active');
check('L4.6 las credenciales se guardan con trim', is_array($config) && $config['token'] === 'tok-123' && $config['signing_secret'] === 'sec-456');
$lock = SIEMWP_Storage::read_persistent('pairing_lock');
check('L4.7 el lock file de pairing se escribe con las mismas credenciales',
    is_array($lock) && $lock['site_id'] === LT_SITE_ID && $lock['token'] === 'tok-123' && $lock['signing_secret'] === 'sec-456');

linking_reset();
$GLOBALS['siemwp_test_http'] = array('mode' => 'code', 'code' => 200, 'body' => linking_ok_body());
$result = call_private($core, 'pair_plugin_linking', array(LT_VALID, '203.0.113.9'));
$body = json_decode($GLOBALS['siemwp_test_http_log'][0]['args']['body'], true);
check('L4.8 la IP de whitelist opcional viaja en whitelist_ips', in_array('203.0.113.9', $body['whitelist_ips'], true));
check('L4.9 y se refleja en el mensaje de exito',
    $result['success'] === true && strpos($result['message'], 'Public IP added to whitelist') !== false, $result['message']);

linking_reset();
$GLOBALS['siemwp_test_http'] = array(
    'mode' => 'code',
    'code' => 401,
    'body' => json_encode(array('success' => false, 'error' => 'linking_token_invalid', 'message' => 'El enlace de conexión ha caducado o ya fue usado.')),
);
$result = call_private($core, 'pair_plugin_linking', array(LT_VALID));
check('L4.10 linking_token_invalid (401) => mensaje traducido accionable',
    $result['success'] === false
    && strpos($result['message'], 'The connection link expired or was already used') !== false,
    $result['message']);
check('L4.11 el fallo no persiste config ni lock',
    get_option('siemwp_config') === false && SIEMWP_Storage::read_persistent('pairing_lock') === null);

linking_reset();
$GLOBALS['siemwp_test_http'] = array('mode' => 'code', 'code' => 200, 'body' => linking_ok_body(array('token' => null, 'signing_secret' => null)));
$result = call_private($core, 'pair_plugin_linking', array(LT_VALID));
check('L4.12 200 sin credenciales => falla limpio sin persistir nada',
    $result['success'] === false
    && strpos($result['message'], 'missing credentials') !== false
    && get_option('siemwp_config') === false
    && SIEMWP_Storage::read_persistent('pairing_lock') === null,
    $result['message']);

linking_reset();
$GLOBALS['siemwp_test_http'] = array('mode' => 'code', 'code' => 200, 'body' => linking_ok_body(array('site_id' => null)));
$result = call_private($core, 'pair_plugin_linking', array(LT_VALID));
check('L4.13 200 sin site_id => falla limpio (en modo asistido es obligatorio en la respuesta)',
    $result['success'] === false
    && strpos($result['message'], 'missing site_id') !== false
    && get_option('siemwp_config') === false,
    $result['message']);

linking_reset();
$GLOBALS['siemwp_test_http'] = array('mode' => 'wp_error');
$result = call_private($core, 'pair_plugin_linking', array(LT_VALID));
check('L4.14 error de red => falla con el mensaje del WP_Error',
    $result['success'] === false && $result['message'] === 'simulated network failure');

linking_reset();
$GLOBALS['siemwp_test_http'] = array('mode' => 'code', 'code' => 409, 'body' => json_encode(array('error' => 'missing_home_url', 'registered_domain' => 'otro.example', 'plugin_home_url' => 'https://shop.example')));
$result = call_private($core, 'pair_plugin_linking', array(LT_VALID));
check('L4.15 409 missing_home_url => mensaje traducido de dominio no coincidente',
    $result['success'] === false && strpos($result['message'], 'does not match the one registered in the panel') !== false,
    $result['message']);

// --- Canje idempotente: retry ante respuesta perdida ---
linking_reset();
$GLOBALS['siemwp_test_http'] = array('mode' => 'sequence', 'responses' => array(
    array('mode' => 'wp_error'),
    array('mode' => 'code', 'code' => 200, 'body' => linking_ok_body()),
));
$result = call_private($core, 'pair_plugin_linking', array(LT_VALID));
check('L4.16 error de red en el 1er intento => reintenta una vez y empareja (idempotencia)',
    is_array($result) && $result['success'] === true
    && count($GLOBALS['siemwp_test_http_log']) === 2
    && is_array(get_option('siemwp_config')),
    isset($result['message']) ? $result['message'] : '');

linking_reset();
$GLOBALS['siemwp_test_http'] = array('mode' => 'sequence', 'responses' => array(
    array('mode' => 'wp_error'),
    array('mode' => 'wp_error'),
));
$result = call_private($core, 'pair_plugin_linking', array(LT_VALID));
check('L4.17 dos errores de red seguidos => falla tras un único retry (no bucle)',
    is_array($result) && $result['success'] === false
    && count($GLOBALS['siemwp_test_http_log']) === 2
    && get_option('siemwp_config') === false);

// --- Redirect no seguido: 3xx se trata como fallo, sin persistir ---
linking_reset();
$GLOBALS['siemwp_test_http'] = array('mode' => 'code', 'code' => 302, 'body' => '');
$result = call_private($core, 'pair_plugin_linking', array(LT_VALID));
check('L4.18 un 3xx (redirect) => fallo seguro sin persistir nada',
    is_array($result) && $result['success'] === false
    && strpos($result['message'], 'redirect') !== false
    && get_option('siemwp_config') === false
    && SIEMWP_Storage::read_persistent('pairing_lock') === null,
    $result['message']);

// --- Persistencia verificada: si siemwp_config no llega a la BD, NO hay éxito ---
linking_reset();
$GLOBALS['siemwp_test_http'] = array('mode' => 'code', 'code' => 200, 'body' => linking_ok_body());
$GLOBALS['siemwp_test_readonly_options'] = array('siemwp_config');
$result = call_private($core, 'pair_plugin_linking', array(LT_VALID));
check('L4.19 200 OK pero el config no persiste (storage RO) => success false, sin lock',
    is_array($result) && $result['success'] === false
    && strpos($result['message'], 'could not be saved') !== false
    && SIEMWP_Storage::read_persistent('pairing_lock') === null,
    $result['message']);

// --- Validación estricta de credenciales no-string en la respuesta ---
linking_reset();
$GLOBALS['siemwp_test_http'] = array('mode' => 'code', 'code' => 200, 'body' => linking_ok_body(array('token' => array('x'))));
$result = call_private($core, 'pair_plugin_linking', array(LT_VALID));
check('L4.20 token como array => rechazado como credencial ausente, sin persistir',
    is_array($result) && $result['success'] === false
    && strpos($result['message'], 'missing credentials') !== false
    && get_option('siemwp_config') === false);

linking_reset();
$GLOBALS['siemwp_test_http'] = array('mode' => 'code', 'code' => 200, 'body' => linking_ok_body(array('signing_secret' => true)));
$result = call_private($core, 'pair_plugin_linking', array(LT_VALID));
check('L4.21 signing_secret como booleano => rechazado, sin persistir',
    is_array($result) && $result['success'] === false
    && strpos($result['message'], 'missing credentials') !== false
    && get_option('siemwp_config') === false);

linking_reset();
$GLOBALS['siemwp_test_http'] = array('mode' => 'code', 'code' => 200, 'body' => linking_ok_body(array('site_id' => 'no-es-uuid')));
$result = call_private($core, 'pair_plugin_linking', array(LT_VALID));
check('L4.22 site_id malformado (no-UUID) => rechazado antes de persistir',
    is_array($result) && $result['success'] === false
    && get_option('siemwp_config') === false);

check('L4.23 sanitize_credential_string rechaza array/objeto/bool/null y acepta string válida',
    call_private($core, 'sanitize_credential_string', array(array('x'))) === ''
    && call_private($core, 'sanitize_credential_string', array(true)) === ''
    && call_private($core, 'sanitize_credential_string', array(null)) === ''
    && call_private($core, 'sanitize_credential_string', array("  tok-1234  ")) === 'tok-1234'
    && call_private($core, 'sanitize_credential_string', array("bad\x00null")) === '');

// --- Códigos de error del canje atómico ---
linking_reset();
$GLOBALS['siemwp_test_http'] = array('mode' => 'code', 'code' => 409, 'body' => json_encode(array(
    'success' => false, 'error' => 'domain_mismatch',
    'message' => 'Este enlace de conexión no corresponde a este sitio de WordPress.',
)));
$result = call_private($core, 'pair_plugin_linking', array(LT_VALID));
check('L4.24 409 domain_mismatch => mensaje traducido genérico, sin persistir',
    is_array($result) && $result['success'] === false
    && strpos($result['message'], 'not for this WordPress site') !== false
    && get_option('siemwp_config') === false,
    $result['message']);

linking_reset();
$GLOBALS['siemwp_test_http'] = array('mode' => 'code', 'code' => 409, 'body' => json_encode(array(
    'success' => false, 'error' => 'site_disconnected',
    'message' => 'Este sitio fue desconectado en el panel.',
)));
$result = call_private($core, 'pair_plugin_linking', array(LT_VALID));
check('L4.25 409 site_disconnected (retry de un sitio desconectado) => mensaje traducido, sin persistir',
    is_array($result) && $result['success'] === false
    && strpos($result['message'], 'disconnected in the panel') !== false
    && get_option('siemwp_config') === false,
    $result['message']);

echo "== L7: preview de identidad de la conexión asistida ==\n";

linking_reset();
$GLOBALS['siemwp_test_http'] = array('mode' => 'code', 'code' => 200, 'body' => json_encode(array(
    'success' => true, 'preview' => true, 'org_name' => 'Acme SL', 'registered_domain' => 'shop.example', 'site_name' => 'Cliente', 'in_progress' => false,
)));
$result = call_private($core, 'preview_plugin_linking', array(LT_VALID));
$req = $GLOBALS['siemwp_test_http_log'][0];
$body = json_decode($req['args']['body'], true);
check('L7.1 preview manda preview:true + site_url + home_url y no consume token',
    is_array($body) && $body['preview'] === true
    && $body['linking_token'] === LT_VALID
    && $body['site_url'] === 'https://shop.example'
    && $body['home_url'] === 'https://shop.example');
check('L7.2 preview OK => devuelve identidad (org + dominio)',
    is_array($result) && $result['success'] === true
    && $result['org_name'] === 'Acme SL' && $result['registered_domain'] === 'shop.example');
check('L7.3 preview usa redirection=0', isset($req['args']['redirection']) && $req['args']['redirection'] === 0);

linking_reset();
$GLOBALS['siemwp_test_http'] = array('mode' => 'code', 'code' => 409, 'body' => json_encode(array('error' => 'missing_home_url', 'registered_domain' => 'otro.example')));
$result = call_private($core, 'preview_plugin_linking', array(LT_VALID));
check('L7.4 preview con dominio no coincidente => success false (anti-oráculo/anti-phishing)',
    is_array($result) && $result['success'] === false);

linking_reset();
$GLOBALS['siemwp_test_http'] = array('mode' => 'code', 'code' => 409, 'body' => json_encode(array(
    'success' => false, 'error' => 'domain_mismatch',
    'message' => 'Este enlace de conexión no corresponde a este sitio de WordPress.',
)));
$result = call_private($core, 'preview_plugin_linking', array(LT_VALID));
check('L7.4b preview 409 domain_mismatch => success false y sin filtrar identidad (org/dominio vacíos)',
    is_array($result) && $result['success'] === false
    && (!isset($result['org_name']) || $result['org_name'] === '')
    && (!isset($result['registered_domain']) || $result['registered_domain'] === ''));

// La previsualización no es un endpoint AJAX: la lanza el servidor al
// renderizar la pantalla, y por tanto no hay superficie que un script pueda
// invocar con un token robado. Lo que se comprueba es que un preview fallido
// NO pinta la tarjeta de confirmación (fail closed) y deja el formulario manual.
linking_reset();
$GLOBALS['siemwp_test_http'] = array('mode' => 'code', 'code' => 409, 'body' => json_encode(array(
    'success' => false, 'error' => 'domain_mismatch',
)));
linking_handoff($core, LT_VALID);
$html = linking_render_setup($core);
check('L7.5 un preview fallido NO pinta la tarjeta asistida (fail closed)',
    strpos($html, 'siem-wordpress-link-confirm') === false
    && strpos($html, 'id="siem-wordpress-link-card"') === false);
check('L7.6 y el formulario manual sigue disponible como alternativa',
    strpos($html, 'id="siem-wordpress-form"') !== false
    && strpos($html, LT_VALID) === false);

echo "== L5: prefill retrocompatible del formulario manual ==\n";

linking_reset();
check('L5.1 UUID valido aceptado para el prefill de Site ID',
    call_private($core, 'sanitize_prefill_site_id', array(LT_SITE_ID)) === LT_SITE_ID);
check('L5.2 basura/XSS rechazada en el prefill de Site ID',
    call_private($core, 'sanitize_prefill_site_id', array('"><script>alert(1)</script>')) === '');
check('L5.3 un no-UUID se rechaza en el prefill de Site ID',
    call_private($core, 'sanitize_prefill_site_id', array('not-a-uuid')) === '');
check('L5.4 valor no-string rechazado en el prefill de Site ID',
    call_private($core, 'sanitize_prefill_site_id', array(null)) === '');
check('L5.5 pair code de 8 chars base64 aceptado',
    call_private($core, 'sanitize_prefill_pair_code', array('AbC123+=')) === 'AbC123+=');
check('L5.6 pair code de 7 chars rechazado', call_private($core, 'sanitize_prefill_pair_code', array('AbC123+')) === '');
check('L5.7 pair code de 9 chars rechazado', call_private($core, 'sanitize_prefill_pair_code', array('AbC123+==')) === '');
check('L5.8 pair code con chars fuera de base64 rechazado', call_private($core, 'sanitize_prefill_pair_code', array('AbC12<a>')) === '');
check('L5.9 pair code vacio rechazado', call_private($core, 'sanitize_prefill_pair_code', array('')) === '');

echo "== L6: traduccion de errores de pairing ==\n";

linking_reset();
check('L6.1 linking_token_invalid esta mapeado y sugiere el fallback manual',
    strpos((string) call_private($core, 'translate_pairing_error', array('linking_token_invalid')), 'pair manually below') !== false);
check('L6.2 los codigos desconocidos se devuelven tal cual (sin romper)',
    call_private($core, 'translate_pairing_error', array('otro_codigo')) === 'otro_codigo');
check('L6.3 subscription_limit_reached e invalid_request estan mapeados a mensajes amigables',
    strpos((string) call_private($core, 'translate_pairing_error', array('subscription_limit_reached')), 'domain limit') !== false
    && strpos((string) call_private($core, 'translate_pairing_error', array('invalid_request')), 'pairing request was rejected') !== false);
check('L6.4 un error_code no-string (array) no rompe: devuelve unknown_error sin warning',
    call_private($core, 'translate_pairing_error', array(array('code' => 'x'))) === 'unknown_error');
check('L6.5 domain_mismatch y site_disconnected están mapeados a mensajes accionables',
    strpos((string) call_private($core, 'translate_pairing_error', array('domain_mismatch')), 'not for this WordPress site') !== false
    && strpos((string) call_private($core, 'translate_pairing_error', array('site_disconnected')), 'disconnected in the panel') !== false
    && strpos((string) call_private($core, 'translate_pairing_error', array('site_not_found')), 'no longer exists') !== false);

echo "== L8: ceremonia de reautenticación ==\n";

/* Envío programático: form.submit() nativo / HTMLFormElement.prototype.submit
   .call(form) / requestSubmit() producen TODOS el mismo POST server-side — los
   campos que hay en el DOM (nonce incluido) y NADA más. La contraseña del
   operador no está en el DOM, así que el POST programático llega sin ella.
   Estos escenarios ejercitan el contrato del SERVIDOR contra ese POST. */

linking_reset();
$GLOBALS['siemwp_test_http'] = array('mode' => 'code', 'code' => 200, 'body' => linking_ok_body());
linking_store_pending($core, LT_VALID);
$out = linking_confirm($core, array('password' => null));
check('L8.1 POST programático (nonce OK, SIN contraseña) => cero canjes y token intacto',
    $out === 'redirected'
    && count($GLOBALS['siemwp_test_http_log']) === 0
    && linking_pending() === LT_VALID
    && linking_notice_is('error', 'password is required'));

linking_reset();
$GLOBALS['siemwp_test_http'] = array('mode' => 'code', 'code' => 200, 'body' => linking_ok_body());
linking_store_pending($core, LT_VALID);
$out = linking_confirm($core, array('password' => 'adivinada-mal'));
check('L8.2 contraseña equivocada => cero canjes, token intacto y aviso claro',
    $out === 'redirected'
    && count($GLOBALS['siemwp_test_http_log']) === 0
    && linking_pending() === LT_VALID
    && linking_notice_is('error', 'does not match'));
check('L8.2b y el fallo queda contabilizado', (int) linking_reauth_failures() === 1);

linking_reset();
$GLOBALS['siemwp_test_http'] = array('mode' => 'code', 'code' => 200, 'body' => linking_ok_body());
linking_store_pending($core, LT_VALID);
linking_confirm($core, array('password' => 'intento-1'));
linking_confirm($core, array('password' => 'intento-2'));
$out = linking_confirm($core, array('password' => 'intento-3'));
check('L8.3 tres fallos de contraseña => el token pendiente se DESTRUYE (fail-closed)',
    $out === 'redirected'
    && linking_pending() === false
    && count($GLOBALS['siemwp_test_http_log']) === 0
    && linking_notice_is('error', 'Too many failed confirmation attempts'));
$out = linking_confirm($core);
check('L8.3b y ni siquiera la contraseña CORRECTA canjea ya nada (hace falta handoff nuevo)',
    $out === 'redirected'
    && count($GLOBALS['siemwp_test_http_log']) === 0
    && linking_notice_is('error', 'The connection request expired'));

linking_reset();
list($core8, $inv8, $siem8) = linking_core();
$GLOBALS['siemwp_test_http'] = array('mode' => 'code', 'code' => 200, 'body' => linking_ok_body());
linking_store_pending($core8, LT_VALID);
$out = linking_confirm($core8);
check('L8.4 la ceremonia legítima (nonce + contraseña correcta) canjea UNA vez',
    $out === 'redirected'
    && count($GLOBALS['siemwp_test_http_log']) === 1
    && linking_pending() === false
    && linking_notice_is('success', ''));
check('L8.4b el contador de fallos queda limpio tras el éxito', linking_reauth_failures() === false);
$before = count($GLOBALS['siemwp_test_http_log']);
$out = linking_confirm($core8);
check('L8.5 el REPLAY exacto del mismo POST tras el éxito se rechaza sin canje',
    $out === 'redirected'
    && count($GLOBALS['siemwp_test_http_log']) === $before
    && linking_notice_is('error', 'The connection request expired'));

linking_reset();
list($core9, , ) = linking_core();
$GLOBALS['siemwp_test_http'] = array('mode' => 'wp_error');
linking_store_pending($core9, LT_VALID);
$out = linking_confirm($core9);
check('L8.6 un fallo de red tras la ceremonia RESTAURA el token para reintentar',
    $out === 'redirected'
    && linking_pending() === LT_VALID
    && linking_notice_is('error', 'simulated network failure'));

linking_reset();
$GLOBALS['siemwp_test_http'] = array('mode' => 'code', 'code' => 200, 'body' => linking_ok_body());
linking_confirm($core, array('password' => 'da-igual'));
check('L8.7 sin token pendiente el endpoint no es un oráculo de contraseñas: responde expired y no cuenta intentos',
    linking_notice_is('error', 'The connection request expired')
    && linking_reauth_failures() === false);

linking_reset();
$GLOBALS['siemwp_test_http'] = array('mode' => 'code', 'code' => 200, 'body' => json_encode(array(
    'success' => true, 'org_name' => 'Acme SL', 'registered_domain' => 'shop.example',
)));
linking_handoff($core, LT_VALID);
$html = linking_render_setup($core);
check('L8.8 la tarjeta pinta el campo de contraseña VACÍO (type=password, autocomplete=current-password, sin value)',
    strpos($html, 'name="siemwp_link_password"') !== false
    && strpos($html, 'autocomplete="current-password"') !== false
    && preg_match('/<input[^>]*name="siemwp_link_password"[^>]*>/', $html, $m) === 1
    && strpos($m[0], 'value=') === false
    && strpos($m[0], 'type="password"') !== false);
check('L8.8b y en el HTML no aparece ni la contraseña ni ningún hash',
    strpos($html, (string) $GLOBALS['siemwp_test_valid_password']) === false
    && strpos($html, 'stub-phpass-hash') === false
    && strpos($html, LT_VALID) === false);

// Ciclo de vida del contador de intentos: no debe arrastrarse entre ceremonias
// (un strike de una conexión abandonada no puede quemar el primer intento de la
// siguiente).
linking_reset();
$GLOBALS['siemwp_test_http'] = array('mode' => 'code', 'code' => 200, 'body' => linking_ok_body());
linking_store_pending($core, LT_VALID);
linking_confirm($core, array('password' => 'fallo-1'));
linking_confirm($core, array('password' => 'fallo-2'));
check('L8.9 precondición: dos fallos dejan el contador en 2', (int) linking_reauth_failures() === 2);
// Un handoff NUEVO (nueva ceremonia) resetea los strikes.
linking_handoff($core, str_repeat('c', 20) . str_repeat('D', 19) . '-_7z');
check('L8.9b un handoff nuevo resetea el contador de intentos', linking_reauth_failures() === false);

linking_reset();
$GLOBALS['siemwp_test_http'] = array('mode' => 'code', 'code' => 200, 'body' => linking_ok_body());
linking_store_pending($core, LT_VALID);
linking_confirm($core, array('password' => 'fallo-a'));
linking_confirm($core, array('password' => 'fallo-b'));
check('L8.10 precondición: dos fallos antes de cancelar', (int) linking_reauth_failures() === 2);
linking_cancel($core);
check('L8.10b cancelar la conexión resetea también el contador de intentos',
    linking_reauth_failures() === false && linking_pending() === false);
// Y tras cancelar, una ceremonia nueva legítima canjea a la primera (el strike
// viejo no la penaliza).
$GLOBALS['siemwp_test_http'] = array('mode' => 'code', 'code' => 200, 'body' => linking_ok_body());
linking_store_pending($core, LT_VALID);
$out = linking_confirm($core);
check('L8.10c una ceremonia nueva canjea a la primera pese a los strikes previos ya reseteados',
    $out === 'redirected' && count($GLOBALS['siemwp_test_http_log']) === 1
    && linking_notice_is('success', ''));
