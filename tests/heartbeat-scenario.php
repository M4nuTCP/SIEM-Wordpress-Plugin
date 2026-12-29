<?php
/**
 * Escenarios del monitor de heartbeat (auto-curación del fallback).
 *
 * Cubre SIEMWP_Heartbeat_Monitor: gates del dispatcher por tráfico
 * (paired/lock/staleness), preferencia spawn_cron → runner propio, el runner
 * con token de un solo uso (validación, replay, staleness interna
 * anti-deadlock), y la política del notice (badge a las 12h, notice sitewide
 * solo tras 24h sin last_success confirmado).
 *
 * Requerido desde run-tests.php, que aporta check() y los stubs compartidos.
 * Debe cargarse DESPUÉS de las suites SSO/linking: define aquí el stub de
 * SIEMWP_SIEM_Connector (el monitor lo invoca estáticamente por nombre) y
 * las suites anteriores dependen de que esa clase NO exista.
 */

class SIEMWP_SIEM_Connector {
    private static $instance = null;
    public $heartbeats = array();

    public static function get_instance() {
        if (self::$instance === null) {
            self::$instance = new self();
        }
        return self::$instance;
    }

    public function send_heartbeat($status = 'online') {
        $this->heartbeats[] = (string) $status;
        return array('success' => true);
    }
}

/** Timestamp estilo current_time('mysql') de hace N segundos (stub = gmdate). */
function hb_ago($seconds) {
    return gmdate('Y-m-d H:i:s', time() - (int) $seconds);
}

function hb_state($state) {
    update_option('siemwp_heartbeat_status', $state);
}

function hb_get_state() {
    $state = get_option('siemwp_heartbeat_status', array());
    return is_array($state) ? $state : array();
}

/** POSTs del runner propio registrados por el stub de wp_remote_post. */
function hb_runner_posts() {
    $posts = array();
    foreach ($GLOBALS['siemwp_test_http_log'] as $entry) {
        if (strpos($entry['url'], SIEMWP_Heartbeat_Monitor::QUERY_VAR . '=1') !== false) {
            $posts[] = $entry;
        }
    }
    return $posts;
}

function hb_reset() {
    global $wpdb;
    $wpdb->store   = array();
    $wpdb->ids     = array();
    $wpdb->next_id = 1;
    $GLOBALS['siemwp_test_transients']   = array();
    $GLOBALS['siemwp_test_cron_events']  = array();
    $GLOBALS['siemwp_test_spawn_calls']  = 0;
    $GLOBALS['siemwp_test_spawn_result'] = false;
    $GLOBALS['siemwp_test_http_log']     = array();
    $GLOBALS['siemwp_test_log']          = array();
    $GLOBALS['siemwp_test_http']         = array('mode' => 'code', 'code' => 200, 'body' => '');
    $GLOBALS['hb_runner_calls']           = 0;
    $GLOBALS['hb_runner_result']          = true;
    $GLOBALS['siemwp_test_gmt_offset']   = 0;
    $_POST = array();
    $_GET  = array();
    SIEMWP_SIEM_Connector::get_instance()->heartbeats = array();
    // Sitio pareado y activo, con el heartbeat de 6h programado (los
    // escenarios que quieran otra cosa lo pisan explícitamente).
    update_option('siemwp_config', array('site_id' => 'site-1', 'token' => 'tok-1', 'status' => 'active'));
    $GLOBALS['siemwp_test_cron_events']['siemwp_check_heartbeat'] = time() + 3600;
}

$hb_monitor = SIEMWP_Heartbeat_Monitor::get_instance();
// Runner fake: replica el contrato de éxito de SIEMWP::check_heartbeat()
// (escribe last_success y limpia runtime_fallback_reason).
$hb_monitor->set_check_runner(function () {
    $GLOBALS['hb_runner_calls']++;
    if (empty($GLOBALS['hb_runner_result'])) {
        return false;
    }
    $state = get_option('siemwp_heartbeat_status', array());
    if (!is_array($state)) {
        $state = array();
    }
    $state['last_success'] = current_time('mysql');
    unset($state['runtime_fallback_reason']);
    update_option('siemwp_heartbeat_status', $state);
    return true;
});

/* ------------------------------------------------------------------ */
/* HB1 — gates del dispatcher                                          */
/* ------------------------------------------------------------------ */

hb_reset();
delete_option('siemwp_config');
$hb_monitor->maybe_dispatch_runtime_heartbeat();
check('HB1.1 sin pairing => el dispatcher no hace nada',
    hb_get_state() === array()
    && SIEMWP_SIEM_Connector::get_instance()->heartbeats === array()
    && $GLOBALS['siemwp_test_spawn_calls'] === 0);

hb_reset();
hb_state(array('last_success' => hb_ago(7 * 3600)));
set_transient(SIEMWP_Heartbeat_Monitor::LOCK_TRANSIENT, 1, 900);
$hb_monitor->maybe_dispatch_runtime_heartbeat();
$hb1_state = hb_get_state();
check('HB1.2 lock de 15 min activo => no re-dispara',
    !isset($hb1_state['last_runtime_fallback_dispatch'])
    && SIEMWP_SIEM_Connector::get_instance()->heartbeats === array());

hb_reset();
hb_state(array('last_success' => hb_ago(3600)));
$hb_monitor->maybe_dispatch_runtime_heartbeat();
$hb1_state = hb_get_state();
check('HB1.3 referencia <6h => no dispara',
    !isset($hb1_state['last_runtime_fallback_dispatch'])
    && SIEMWP_SIEM_Connector::get_instance()->heartbeats === array());

hb_reset();
hb_state(array('last_success' => hb_ago(7 * 3600)));
$hb_monitor->maybe_dispatch_runtime_heartbeat();
$hb1_state = hb_get_state();
check('HB1.4 referencia >6h => escribe marcador + reason + lock y manda el fire-and-forget',
    isset($hb1_state['last_runtime_fallback_dispatch'])
    && $hb1_state['runtime_fallback_reason'] === 'heartbeat_stale'
    && get_transient(SIEMWP_Heartbeat_Monitor::LOCK_TRANSIENT) !== false
    && SIEMWP_SIEM_Connector::get_instance()->heartbeats === array('online'));

hb_reset();
$hb_monitor->maybe_dispatch_runtime_heartbeat();
$hb1_state = hb_get_state();
check('HB1.5 sin referencia previa => reason heartbeat_never_confirmed',
    isset($hb1_state['runtime_fallback_reason'])
    && $hb1_state['runtime_fallback_reason'] === 'heartbeat_never_confirmed');

/* ------------------------------------------------------------------ */
/* HB2 — confirmación: spawn_cron primero                              */
/* ------------------------------------------------------------------ */

hb_reset();
$GLOBALS['siemwp_test_spawn_result'] = true;
hb_state(array('last_success' => hb_ago(7 * 3600)));
$hb_monitor->maybe_dispatch_runtime_heartbeat();
check('HB2.1 spawn OK => single-event programado + spawn llamado + runner NO despachado',
    wp_next_scheduled(SIEMWP_Heartbeat_Monitor::CRON_HOOK) !== false
    && $GLOBALS['siemwp_test_spawn_calls'] === 1
    && hb_runner_posts() === array()
    && get_transient(SIEMWP_Heartbeat_Monitor::TOKEN_TRANSIENT) === false
    && SIEMWP_SIEM_Connector::get_instance()->heartbeats === array('online'));

/* ------------------------------------------------------------------ */
/* HB3 — confirmación: runner propio cuando spawn falla                */
/* ------------------------------------------------------------------ */

hb_reset();
hb_state(array('last_success' => hb_ago(7 * 3600)));
$hb_monitor->maybe_dispatch_runtime_heartbeat();
$hb3_posts = hb_runner_posts();
$hb3_token = get_transient(SIEMWP_Heartbeat_Monitor::TOKEN_TRANSIENT);
check('HB3.1 spawn falla => token single-use emitido y POST no bloqueante al runner propio',
    $GLOBALS['siemwp_test_spawn_calls'] === 1
    && is_string($hb3_token) && strlen($hb3_token) === 32
    && count($hb3_posts) === 1
    && $hb3_posts[0]['args']['blocking'] === false
    && $hb3_posts[0]['args']['body']['token'] === $hb3_token,
    json_encode($hb3_posts));
check('HB3.2 el token viaja en el body, nunca en la URL',
    count($hb3_posts) === 1 && strpos($hb3_posts[0]['url'], $hb3_token) === false,
    isset($hb3_posts[0]['url']) ? $hb3_posts[0]['url'] : 'sin POST');

/* ------------------------------------------------------------------ */
/* HB4 — ciclo completo auto-limpiante                                 */
/* ------------------------------------------------------------------ */

hb_reset();
hb_state(array('last_success' => hb_ago(7 * 3600)));
$hb_monitor->maybe_dispatch_runtime_heartbeat();
$hb4_health_before = $hb_monitor->get_heartbeat_cron_health();
check('HB4.1 fallback recién disparado con success <12h => badge ok sin notice (cubierto)',
    $hb4_health_before['status'] === 'fallback_active'
    && $hb4_health_before['severity'] === 'ok'
    && $hb4_health_before['show_notice'] === false);

$_POST['token'] = get_transient(SIEMWP_Heartbeat_Monitor::TOKEN_TRANSIENT);
$hb4_result = $hb_monitor->process_runner_request();
$hb4_state  = hb_get_state();
$hb4_health = $hb_monitor->get_heartbeat_cron_health();
check('HB4.2 runner con token valido => ran_ok y el check confirmatorio corre',
    $hb4_result === 'ran_ok' && $GLOBALS['hb_runner_calls'] === 1);
check('HB4.3 el exito confirma last_success y limpia runtime_fallback_reason',
    isset($hb4_state['last_success'])
    && strtotime($hb4_state['last_success']) >= strtotime($hb4_state['last_runtime_fallback_dispatch'])
    && !isset($hb4_state['runtime_fallback_reason']));
check('HB4.4 la salud vuelve a ok sola, sin tocar nada el operador',
    $hb4_health['status'] === 'ok'
    && $hb4_health['severity'] === 'ok'
    && $hb4_health['show_notice'] === false);

/* ------------------------------------------------------------------ */
/* HB5 — token: invalido, replay y single-use                          */
/* ------------------------------------------------------------------ */

hb_reset();
hb_state(array('last_success' => hb_ago(7 * 3600)));
$hb_monitor->maybe_dispatch_runtime_heartbeat();
$hb5_token = get_transient(SIEMWP_Heartbeat_Monitor::TOKEN_TRANSIENT);
$_POST['token'] = 'token-erroneo';
check('HB5.1 token invalido => rechazado sin ejecutar el check',
    $hb_monitor->process_runner_request() === 'invalid_token'
    && $GLOBALS['hb_runner_calls'] === 0
    && get_transient(SIEMWP_Heartbeat_Monitor::TOKEN_TRANSIENT) === $hb5_token);
$_POST['token'] = '';
check('HB5.2 token vacio => rechazado (sin bypass por hash_equals con vacios)',
    $hb_monitor->process_runner_request() === 'invalid_token'
    && $GLOBALS['hb_runner_calls'] === 0);
$_POST['token'] = $hb5_token;
check('HB5.3 token valido => ran_ok',
    $hb_monitor->process_runner_request() === 'ran_ok'
    && $GLOBALS['hb_runner_calls'] === 1);
check('HB5.4 replay del mismo token => invalid_token (consumido antes de trabajar)',
    $hb_monitor->process_runner_request() === 'invalid_token'
    && $GLOBALS['hb_runner_calls'] === 1);

/* ------------------------------------------------------------------ */
/* HB6 — staleness y locks DENTRO del runner                           */
/* ------------------------------------------------------------------ */

hb_reset();
hb_state(array('last_success' => hb_ago(3600)));
set_transient(SIEMWP_Heartbeat_Monitor::TOKEN_TRANSIENT, 'tok-hb6', 600);
$_POST['token'] = 'tok-hb6';
check('HB6.1 last_success <6h => skipped aunque el token sea valido',
    $hb_monitor->process_runner_request() === 'skipped'
    && $GLOBALS['hb_runner_calls'] === 0);

// Regresión anti-deadlock: el marcador de fallback recién escrito y el lock
// de 15 min del dispatcher NO deben vetar al check confirmatorio.
hb_reset();
hb_state(array(
    'last_success' => hb_ago(7 * 3600),
    'last_runtime_fallback_dispatch' => hb_ago(5),
));
set_transient(SIEMWP_Heartbeat_Monitor::LOCK_TRANSIENT, 1, 900);
set_transient(SIEMWP_Heartbeat_Monitor::TOKEN_TRANSIENT, 'tok-hb6b', 600);
$_POST['token'] = 'tok-hb6b';
check('HB6.2 marcador de fallback fresco + lock del dispatcher NO bloquean la confirmacion',
    $hb_monitor->process_runner_request() === 'ran_ok'
    && $GLOBALS['hb_runner_calls'] === 1);

hb_reset();
hb_state(array('last_success' => hb_ago(7 * 3600)));
set_transient(SIEMWP_Heartbeat_Monitor::RUNNER_LOCK, 1, 120);
set_transient(SIEMWP_Heartbeat_Monitor::TOKEN_TRANSIENT, 'tok-hb6c', 600);
$_POST['token'] = 'tok-hb6c';
check('HB6.3 runner-lock activo => skipped (runner y single-event no se solapan)',
    $hb_monitor->process_runner_request() === 'skipped'
    && $GLOBALS['hb_runner_calls'] === 0);

hb_reset();
hb_state(array('last_success' => hb_ago(7 * 3600)));
$GLOBALS['hb_runner_result'] = false;
set_transient(SIEMWP_Heartbeat_Monitor::TOKEN_TRANSIENT, 'tok-hb6d', 600);
$_POST['token'] = 'tok-hb6d';
check('HB6.4 check fallido => skipped y el runner-lock queda liberado',
    $hb_monitor->process_runner_request() === 'skipped'
    && $GLOBALS['hb_runner_calls'] === 1
    && get_transient(SIEMWP_Heartbeat_Monitor::RUNNER_LOCK) === false);

/* ------------------------------------------------------------------ */
/* HB7 — política del notice (badge 12h / notice 24h)                  */
/* ------------------------------------------------------------------ */

hb_reset();
hb_state(array(
    'last_success' => hb_ago(2 * 3600),
    'last_runtime_fallback_dispatch' => hb_ago(600),
));
$hb7 = $hb_monitor->get_heartbeat_cron_health();
check('HB7.1 fallback activo + success 2h => severity ok, sin notice, label suavizado',
    $hb7['status'] === 'fallback_active'
    && $hb7['severity'] === 'ok'
    && $hb7['show_notice'] === false
    && $hb7['label'] === 'Traffic fallback covering monitoring');

hb_state(array(
    'last_success' => hb_ago(13 * 3600),
    'last_runtime_fallback_dispatch' => hb_ago(600),
));
$hb7 = $hb_monitor->get_heartbeat_cron_health();
check('HB7.2 fallback activo + success 13h => badge warning pero todavia sin notice',
    $hb7['status'] === 'fallback_active'
    && $hb7['severity'] === 'warning'
    && $hb7['show_notice'] === false);

hb_state(array(
    'last_success' => hb_ago(25 * 3600),
    'last_runtime_fallback_dispatch' => hb_ago(600),
));
$hb7 = $hb_monitor->get_heartbeat_cron_health();
check('HB7.3 fallback activo + success 25h => notice sitewide (riesgo real)',
    $hb7['status'] === 'fallback_active'
    && $hb7['severity'] === 'warning'
    && $hb7['show_notice'] === true);

hb_state(array('last_runtime_fallback_dispatch' => hb_ago(600)));
$hb7 = $hb_monitor->get_heartbeat_cron_health();
check('HB7.4 fallback activo sin NINGUN success => notice',
    $hb7['status'] === 'fallback_active' && $hb7['show_notice'] === true);

hb_state(array('last_success' => hb_ago(13 * 3600)));
$hb7 = $hb_monitor->get_heartbeat_cron_health();
check('HB7.5 success 13h sin fallback => stale_success con badge warning sin notice',
    $hb7['status'] === 'stale_success'
    && $hb7['severity'] === 'warning'
    && $hb7['show_notice'] === false);

hb_state(array('last_success' => hb_ago(25 * 3600)));
$hb7 = $hb_monitor->get_heartbeat_cron_health();
check('HB7.6 success 25h => stale_success con notice',
    $hb7['status'] === 'stale_success' && $hb7['show_notice'] === true);

hb_state(array('last_success' => hb_ago(3600)));
$hb7 = $hb_monitor->get_heartbeat_cron_health();
check('HB7.7 success 1h => todo ok',
    $hb7['status'] === 'ok' && $hb7['severity'] === 'ok' && $hb7['show_notice'] === false);

unset($GLOBALS['siemwp_test_cron_events']['siemwp_check_heartbeat']);
hb_state(array('last_success' => hb_ago(3600)));
$hb7 = $hb_monitor->get_heartbeat_cron_health();
check('HB7.8 sin schedule del heartbeat => missing_schedule sigue avisando siempre',
    $hb7['status'] === 'missing_schedule' && $hb7['show_notice'] === true);

/* ------------------------------------------------------------------ */
/* HB8 — handler del single-event de cron                              */
/* ------------------------------------------------------------------ */

hb_reset();
hb_state(array('last_success' => hb_ago(7 * 3600)));
$hb_monitor->run_scheduled_check();
check('HB8.1 single-event con success viejo => el check confirmatorio corre',
    $GLOBALS['hb_runner_calls'] === 1);

hb_reset();
hb_state(array('last_success' => hb_ago(3600)));
$hb_monitor->run_scheduled_check();
check('HB8.2 single-event con success fresco => no-op',
    $GLOBALS['hb_runner_calls'] === 0);

/* ------------------------------------------------------------------ */
/* HB9 — skew de zona horaria: current_time('mysql') guarda hora LOCAL */
/* y un strtotime() plano la leería como UTC. parse_local_time debe    */
/* convertir vía get_gmt_from_date para que los umbrales no se corran  */
/* con el offset del sitio.                                            */
/* ------------------------------------------------------------------ */

// Sitio UTC-7 (p.ej. EE.UU.): un last_success recién escrito en hora local
// "parece" de hace 7h con strtotime plano y dispararía el fallback sin
// necesidad. Con la conversión no debe disparar.
hb_reset();
$GLOBALS['siemwp_test_gmt_offset'] = -7;
hb_state(array('last_success' => current_time('mysql')));
$hb_monitor->maybe_dispatch_runtime_heartbeat();
$hb9_state = hb_get_state();
check('HB9.1 sitio UTC-7: last_success recien escrito NO dispara el fallback',
    !isset($hb9_state['last_runtime_fallback_dispatch'])
    && SIEMWP_SIEM_Connector::get_instance()->heartbeats === array());

// Sitio UTC+2 (p.ej. Europa central en verano): un last_success de hace 7h reales cuyo string
// local "parece" de hace solo 5h con strtotime plano. Con la conversión el
// staleness real (>6h) debe detectarse y disparar.
hb_reset();
$GLOBALS['siemwp_test_gmt_offset'] = 2;
hb_state(array('last_success' => gmdate('Y-m-d H:i:s', time() - 7 * 3600 + 2 * 3600)));
$hb_monitor->maybe_dispatch_runtime_heartbeat();
$hb9_state = hb_get_state();
check('HB9.2 sitio UTC+2: last_success de hace 7h reales SI dispara el fallback',
    isset($hb9_state['last_runtime_fallback_dispatch'])
    && SIEMWP_SIEM_Connector::get_instance()->heartbeats === array('online'));
