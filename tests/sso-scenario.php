<?php
/**
 * Ejecuta UNA request GET /sso contra el código real, configurada por entorno.
 *
 * handle_sso() termina siempre en exit (vía sso_error o tras el redirect), así
 * que cada request de un escenario vive en su propio subproceso; el estado de
 * wp_options se comparte entre requests mediante SIEMWP_TEST_STATE_FILE. Los
 * stubs imprimen marcadores (STATUS:, REDIRECT:, COOKIE:, CALLBACK:) que
 * run-tests.php analiza.
 *
 * Entorno:
 *  - SIEMWP_TEST_SERVER      JSON con claves a inyectar en $_SERVER.
 *  - SIEMWP_TEST_SEED        JSON option_name => valor (arrays como JSON).
 *                             Solo se aplica si el fichero de estado no existía.
 *  - SIEMWP_TEST_STATE_FILE  Fichero JSON de estado compartido (opcional).
 *  - SIEMWP_TEST_IS_SSL      '1' para simular is_ssl() === true.
 *  - SIEMWP_TEST_SSO_TOKEN   Parámetro token del canje.
 *  - SIEMWP_TEST_HTTP_CODE   Código HTTP que devuelve Core al callback (def. 200).
 *  - SIEMWP_TEST_ADMIN_URL   Base de admin_url() (def. http://blog.example/wp-admin/).
 *  - SIEMWP_TEST_SHIM_OPTION Valor de la opción siemwp_https_proxy_shim ('0' la desactiva).
 *  - SIEMWP_TEST_RACE_REVOKE '1' => el DELETE del canje pierde contra un revoke completo.
 *  - SIEMWP_TEST_RACE_TOMBSTONE_ONLY '1' => revoke lapidó pero el canje gana el DELETE.
 */

$state_file      = (string) getenv('SIEMWP_TEST_STATE_FILE');
$state_preexists = $state_file !== '' && file_exists($state_file);

require __DIR__ . '/wp-stubs.php';

$GLOBALS['siemwp_test_markers'] = true;
$GLOBALS['siemwp_test_is_ssl']  = getenv('SIEMWP_TEST_IS_SSL') === '1';

if (getenv('SIEMWP_TEST_ADMIN_URL') !== false && getenv('SIEMWP_TEST_ADMIN_URL') !== '') {
    $GLOBALS['siemwp_test_admin_url'] = (string) getenv('SIEMWP_TEST_ADMIN_URL');
}

$http_code = getenv('SIEMWP_TEST_HTTP_CODE');
$GLOBALS['siemwp_test_http'] = array('mode' => 'code', 'code' => $http_code === false || $http_code === '' ? 200 : (int) $http_code);

$server = json_decode((string) getenv('SIEMWP_TEST_SERVER'), true);
if (is_array($server)) {
    foreach ($server as $key => $value) {
        $_SERVER[$key] = $value;
    }
}

if (!$state_preexists) {
    $seed = json_decode((string) getenv('SIEMWP_TEST_SEED'), true);
    if (is_array($seed)) {
        global $wpdb;
        foreach ($seed as $name => $value) {
            $wpdb->store[$name] = is_array($value) ? json_encode($value) : (string) $value;
        }
    }
}

// Simula que revoke/sweep gana la carrera entre el SELECT y el DELETE.
if (getenv('SIEMWP_TEST_RACE_REVOKE') === '1') {
    global $wpdb;
    $wpdb->race_revoke_next = true;
}

// Simula la ventana lápida-escrita-pero-fila-viva (el canje gana el DELETE
// a un revoke que ya había lapidado el token).
if (getenv('SIEMWP_TEST_RACE_TOMBSTONE_ONLY') === '1') {
    global $wpdb;
    $wpdb->race_revoke_tombstone_only = true;
}

// La lápida aparece TRAS el recheck post-DELETE. El recheck no la
// ve (hide_tombstone_once), pero el add_option de mark_token_used('redeemed')
// falla contra ella y el guard debe abortar el login.
if (getenv('SIEMWP_TEST_HIDE_TOMBSTONE_ONCE') === '1') {
    global $wpdb;
    $wpdb->hide_tombstone_once = true;
}

// Opción del shim HTTPS ('0' lo desactiva; por defecto no se siembra => default del código).
$shim_option = getenv('SIEMWP_TEST_SHIM_OPTION');
if ($shim_option !== false && $shim_option !== '') {
    global $wpdb;
    $wpdb->store['siemwp_https_proxy_shim'] = (string) $shim_option;
}

// Réplica del bootstrap de siem-wordpress.php: el shim HTTPS corre al cargar el
// plugin, antes de que WordPress despache nada.
if (function_exists('siemwp_maybe_enable_https_proxy_shim')) {
    siemwp_maybe_enable_https_proxy_shim();
}

// Ejecuta la revocación (como en deactivate/activate) ANTES del canje,
// sobre el estado compartido — para escenarios de revocación masiva.
if (getenv('SIEMWP_TEST_REVOKE_FIRST') === '1') {
    SIEMWP_Delegated_Login::get_instance()->revoke_pending_tokens();
}

// Usuario destino: el 7 es administrador salvo que se indique lo contrario.
$user = new stdClass();
$user->ID         = 7;
$user->user_login = 'admin7';
$GLOBALS['siemwp_test_users']  = array(7 => $user);
$GLOBALS['siemwp_test_admins'] = array(7);

$request = new WP_REST_Request(array('token' => (string) getenv('SIEMWP_TEST_SSO_TOKEN')));
SIEMWP_Delegated_Login::get_instance()->handle_sso($request);

// handle_sso siempre debería haber hecho exit; llegar aquí es un fallo.
echo "SCENARIO-ERROR:handle_sso-returned\n";
exit(2);
