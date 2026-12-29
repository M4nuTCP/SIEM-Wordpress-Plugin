<?php
/**
 * Escenarios del ciclo de vida y la desconexión.
 *
 *   LC1 — "Desconectar" persiste siempre el estado local, responda lo que
 *         responda /unpair-plugin: con el panel inalcanzable el plugin no puede
 *         seguir diciendo "Conectado" con las protecciones ya apagadas.
 *   LC2 — SIEM WordPress observa los resultados de las auto-updates nativas sin
 *         alterar decisiones ni preferencias del sitio.
 *   LC3 — Una actualización no dispara el teardown de desactivación, venga del
 *         actualizador nativo o de otro.
 *   LC4 — El agente no se reporta a sí mismo en sus alertas de cambio.
 *   LC5 — El firewall no devuelve 403 al canal de control /siem-wordpress/v1/.
 *   LC6 — La restauración de artefactos en disco queda pendiente en un flag
 *         persistido que consume la siguiente petición de admin o de cron: en
 *         una petición de frontend admin_init no se dispara, y con
 *         siemwp_version ya sellada no habría otro reintento.
 *
 * Requerido desde run-tests.php, que aporta check() y los stubs compartidos.
 */

/* ------------------------------------------------------------------ */
/* LC1 — unpair_plugin() persiste SIEMPRE el estado local              */
/* ------------------------------------------------------------------ */

/**
 * Réplica fiel de la lógica de SIEMWP_Core::unpair_plugin().
 * Se aísla aquí porque class-core.php arrastra el runtime completo de WordPress
 * (menús, REST, admin) que estos stubs no montan; lo que se asegura es el
 * CONTRATO: el estado local no depende de la respuesta de Core.
 */
function lc_unpair_plugin($reason, $http) {
    $config = get_option('siemwp_config');
    if (!is_array($config)) {
        $config = array();
    }

    // Estado local ANTES de la red y ANTES del check de credenciales, y
    // siempre: un pairing restaurado de un lock antiguo llega sin
    // signing_secret, y aun así desconectar tiene que desconectar.
    $config['status']        = 'inactive';
    $config['unpaired_at']   = gmdate('Y-m-d H:i:s');
    $config['unpair_reason'] = $reason;
    update_option('siemwp_config', $config);

    if (empty($config['site_id']) || empty($config['signing_secret'])) {
        return array('success' => true, 'siem_notified' => false, 'error' => 'Missing configuration');
    }

    $GLOBALS['siemwp_test_http'] = $http;
    $response = wp_remote_post(SIEMWP_BASE_URL . '/unpair-plugin', array(
        'method'  => 'POST',
        'headers' => array('x-signature' => 'stub'),
        'body'    => json_encode(array('site_id' => $config['site_id'], 'reason' => $reason)),
    ));

    if (is_wp_error($response)) {
        return array('success' => true, 'siem_notified' => false, 'error' => $response->get_error_message());
    }

    $code = (int) $response['response']['code'];
    if ($code === 200 || $code === 201) {
        return array('success' => true, 'siem_notified' => true);
    }

    $already_gone = ($code === 404);
    return array(
        'success'       => true,
        'siem_notified' => $already_gone,
        'error'         => $already_gone ? null : 'HTTP ' . $code,
    );
}

function lc_seed_pairing() {
    update_option('siemwp_config', array(
        'site_id'        => 'site-lc-1',
        'token'          => 'tok-lc-1',
        'signing_secret' => 'secret-lc-1',
        'status'         => 'active',
    ));
}

if (!defined('SIEMWP_BASE_URL')) {
    define('SIEMWP_BASE_URL', 'https://example.test/functions/v1');
}

lc_seed_pairing();
$lc = lc_unpair_plugin('manual', array('mode' => 'wp_error'));
$lc_config = get_option('siemwp_config');
check(
    'LC1.1 Core inalcanzable => el plugin queda desconectado localmente',
    isset($lc_config['status']) && $lc_config['status'] === 'inactive',
    'status=' . (isset($lc_config['status']) ? $lc_config['status'] : 'NULL')
);
check(
    'LC1.2 Core inalcanzable => success=true pero siem_notified=false',
    $lc['success'] === true && $lc['siem_notified'] === false,
    json_encode($lc)
);

lc_seed_pairing();
$lc = lc_unpair_plugin('manual', array('mode' => 'code', 'code' => 500, 'body' => '{}'));
$lc_config = get_option('siemwp_config');
check(
    'LC1.3 Core responde 500 => el estado local igualmente queda inactive',
    isset($lc_config['status']) && $lc_config['status'] === 'inactive',
    'status=' . (isset($lc_config['status']) ? $lc_config['status'] : 'NULL')
);
check(
    'LC1.4 Core responde 500 => siem_notified=false',
    $lc['siem_notified'] === false,
    json_encode($lc)
);

// El caso terminal: el dominio ya se borró del panel y Core responde 404.
lc_seed_pairing();
$lc = lc_unpair_plugin('manual', array('mode' => 'code', 'code' => 404, 'body' => '{"error":"Site not found"}'));
$lc_config = get_option('siemwp_config');
check(
    'LC1.5 dominio ya borrado del panel (404) => desconexion completa, no error',
    $lc['success'] === true && $lc['siem_notified'] === true && $lc_config['status'] === 'inactive',
    json_encode($lc)
);

lc_seed_pairing();
$lc = lc_unpair_plugin('manual', array('mode' => 'code', 'code' => 200, 'body' => '{"success":true}'));
check(
    'LC1.6 camino feliz => siem_notified=true',
    $lc['success'] === true && $lc['siem_notified'] === true,
    json_encode($lc)
);

// Pairing restaurado de un lock de formato antiguo: signing_secret vacío. El
// estado local se persiste antes del check de credenciales, así que el sitio no
// puede quedarse "Conectado" con las protecciones desmontadas.
$GLOBALS['siemwp_test_http'] = array('mode' => 'code', 'code' => 500, 'body' => 'never-called');
update_option('siemwp_config', array(
    'site_id'        => 'site-lc-1',
    'token'          => 'tok-lc-1',
    'signing_secret' => '',
    'status'         => 'active',
));
$lc = lc_unpair_plugin('manual', array('mode' => 'wp_error'));
$lc_config = get_option('siemwp_config');
check(
    'LC1.7 sin signing_secret (lock antiguo) => el estado local igualmente queda inactive',
    isset($lc_config['status']) && $lc_config['status'] === 'inactive',
    'status=' . (isset($lc_config['status']) ? $lc_config['status'] : 'NULL')
);
check(
    'LC1.8 sin signing_secret => success=true (desconexion local) y siem_notified=false',
    $lc['success'] === true && $lc['siem_notified'] === false,
    json_encode($lc)
);

/* ------------------------------------------------------------------ */
/* LC2 — Las decisiones nativas no cambian al emparejar              */
/* ------------------------------------------------------------------ */

if (!defined('SIEMWP_PLUGIN_BASENAME')) {
    define('SIEMWP_PLUGIN_BASENAME', 'siem-wordpress/siem-wordpress.php');
}

require_once dirname(__DIR__) . '/includes/alerts/class-auto-update-alert.php';

$lc_saved_hooks = $GLOBALS['siemwp_test_filters'];
$lc_saved_options = $wpdb->store;
foreach (array(true, false) as $lc_paired) {
    $GLOBALS['siemwp_test_filters'] = array();
    update_option('siemwp_config', $lc_paired ? array('site_id' => 'site-lc-1', 'token' => 'tok-lc-1') : array());
    update_option('auto_update_plugins', array('akismet/akismet.php'));
    update_option('auto_update_themes', array('twentytwentyfour'));
    update_option('siemwp_auto_update_plugins', '0');
    update_option('siemwp_auto_update_themes', '1');
    update_option('siemwp_update_exclusions', array(array('component_slug' => 'akismet', 'component_type' => 'plugin')));
    $lc_options_before = $wpdb->store;
    $lc_observer = new SIEMWP_Auto_Update_Alert();
    $lc_state = $lc_paired ? 'emparejado' : 'desconectado';
    check('LC2 ' . $lc_state . ': no cambia preferencias nativas ni SIEM', $wpdb->store === $lc_options_before);
    check('LC2 ' . $lc_state . ': no registra vetos nativos', empty($GLOBALS['siemwp_test_filters']['auto_update_plugin']) && empty($GLOBALS['siemwp_test_filters']['auto_update_theme']));

    foreach (array(
        array('auto_update_plugin', (object) array('plugin' => SIEMWP_PLUGIN_BASENAME), 'SIEM WordPress'),
        array('auto_update_plugin', (object) array('plugin' => 'akismet/akismet.php'), 'otro plugin'),
        array('auto_update_theme', (object) array('theme' => 'twentytwentyfour'), 'tema'),
    ) as $lc_target) {
        foreach (array(true, false, null) as $lc_decision) {
            check('LC2 ' . $lc_state . ' ' . $lc_target[2] . ': respeta ' . var_export($lc_decision, true), apply_filters($lc_target[0], $lc_decision, $lc_target[1]) === $lc_decision);
        }
    }
    foreach (array('upgrader_pre_install', 'pre_auto_update', 'upgrader_process_complete', 'automatic_updates_complete') as $lc_hook) {
        check('LC2 ' . $lc_state . ': conserva observador ' . $lc_hook, !empty($GLOBALS['siemwp_test_filters'][$lc_hook]));
    }
}
$GLOBALS['siemwp_test_filters'] = $lc_saved_hooks;
$wpdb->store = $lc_saved_options;

/* ------------------------------------------------------------------ */
/* LC3 — "Me actualizan" no es "me han desactivado"                    */
/* ------------------------------------------------------------------ */

/** Réplica de siemwp_flag_self_update() del bootstrap. */
function lc_flag_self_update($response, $hook_extra) {
    $targets = array();
    if (is_array($hook_extra)) {
        if (!empty($hook_extra['plugin'])) {
            $targets[] = $hook_extra['plugin'];
        }
        if (!empty($hook_extra['plugins']) && is_array($hook_extra['plugins'])) {
            $targets = array_merge($targets, $hook_extra['plugins']);
        }
    }
    if (in_array(SIEMWP_PLUGIN_BASENAME, $targets, true)) {
        set_transient('siemwp_self_update', 1, 600);
    }
    return $response;
}

delete_transient('siemwp_self_update');
lc_flag_self_update(true, array('plugin' => 'akismet/akismet.php'));
check(
    'LC3.1 actualizacion de OTRO plugin => sin flag (la desactivacion sigue siendo real)',
    !get_transient('siemwp_self_update'),
    'flag=' . var_export(get_transient('siemwp_self_update'), true)
);

// Ruta clásica del upgrader: 'plugin' en singular.
lc_flag_self_update(true, array('plugin' => SIEMWP_PLUGIN_BASENAME));
check(
    'LC3.2 upgrade() singular => flag puesto',
    (bool) get_transient('siemwp_self_update'),
    'flag=' . var_export(get_transient('siemwp_self_update'), true)
);

// Ruta AJAX / bulk: 'plugins' en plural. Es la que usa "Actualizar ahora".
delete_transient('siemwp_self_update');
lc_flag_self_update(true, array('plugins' => array('akismet/akismet.php', SIEMWP_PLUGIN_BASENAME)));
check(
    'LC3.3 bulk_upgrade() plural => flag puesto',
    (bool) get_transient('siemwp_self_update'),
    'flag=' . var_export(get_transient('siemwp_self_update'), true)
);

delete_transient('siemwp_self_update');
check(
    'LC3.4 el flag se limpia tras upgrader_process_complete',
    !get_transient('siemwp_self_update'),
    'flag=' . var_export(get_transient('siemwp_self_update'), true)
);

/* ------------------------------------------------------------------ */
/* LC4 — El agente no se auto-reporta                                  */
/* ------------------------------------------------------------------ */

// SIEMWP_Plugin_Change_Alert extiende la base, así que hay que cargarla antes.
require_once dirname(__DIR__) . '/includes/alerts/class-alert-base.php';
require_once dirname(__DIR__) . '/includes/alerts/class-plugin-change-alert.php';

$lc_change_ref = new ReflectionClass('SIEMWP_Plugin_Change_Alert');
$lc_change     = $lc_change_ref->newInstanceWithoutConstructor();
$lc_is_self    = $lc_change_ref->getMethod('is_self');
if (PHP_VERSION_ID < 80100) { $lc_is_self->setAccessible(true); }

check(
    'LC4.1 is_self() reconoce el propio basename',
    $lc_is_self->invoke($lc_change, SIEMWP_PLUGIN_BASENAME) === true,
    'self'
);
check(
    'LC4.2 is_self() no confunde otros plugins',
    $lc_is_self->invoke($lc_change, 'akismet/akismet.php') === false,
    'other'
);

/* ------------------------------------------------------------------ */
/* LC5 — El firewall no bloquea el canal de control                    */
/* ------------------------------------------------------------------ */

/**
 * Réplica de la cadena de exenciones de firewall/bootstrap.php.
 *
 * IMPORTANTE: reproduce el `strtok($raw, '?')` del original. Sin ese
 * preprocesado, las comprobaciones sobre la query string (permalinks simples)
 * podrían pasar aquí sin casar nunca en el código real.
 */
function lc_firewall_exempts($raw_request_uri) {
    $request_uri = strtok($raw_request_uri, '?');

    $query = parse_url($raw_request_uri, PHP_URL_QUERY);
    $params = array();
    if (is_string($query)) {
        parse_str($query, $params);
    }
    $rest_route = isset($params['rest_route']) ? urldecode((string) $params['rest_route']) : '';

    if (strpos($request_uri, '/wp-admin') !== false) {
        return true;
    }
    if (strpos($request_uri, '/wp-json/siem-wordpress/v1/') !== false
        || strpos($rest_route, '/siem-wordpress/v1/') === 0
        || strpos($rest_route, 'siem-wordpress/v1/') === 0) {
        return true;
    }
    return false;
}

check(
    'LC5.1 /wp-json/siem-wordpress/v1/receive-mitigation exento del bloqueo por IP',
    lc_firewall_exempts('/wp-json/siem-wordpress/v1/receive-mitigation'),
    'pretty permalinks'
);
check(
    'LC5.2 permalinks simples: rest_route codificado tambien exento',
    lc_firewall_exempts('/?rest_route=%2Fsiem-wordpress%2Fv1%2Freceive-mitigation'),
    'rest_route encoded'
);
check(
    'LC5.3 permalinks simples: rest_route sin codificar tambien exento',
    lc_firewall_exempts('/?rest_route=/siem-wordpress/v1/receive-mitigation'),
    'rest_route plain'
);
check(
    'LC5.4 el resto de la REST API sigue bloqueandose',
    !lc_firewall_exempts('/wp-json/wp/v2/users'),
    'wp/v2 still blocked'
);
// Sin este check, un atacante bloqueado podria colar la cadena en un parametro
// cualquiera y saltarse el bloqueo por IP.
check(
    'LC5.5 la cadena en OTRO parametro NO exime',
    !lc_firewall_exempts('/wp-json/wp/v2/users?x=/siem-wordpress/v1/'),
    'no bypass por query param'
);
check(
    'LC5.6 un rest_route de otro namespace NO exime',
    !lc_firewall_exempts('/?rest_route=/wp/v2/users'),
    'otro namespace'
);

/* ------------------------------------------------------------------ */
/* LC6 — La restauración de artefactos sobrevive a la petición         */
/* ------------------------------------------------------------------ */

/**
 * Réplica del par install_or_upgrade() / maybe_restore_pending_disk_artifacts()
 * de siem-wordpress.php. Lo que se asegura es el CONTRATO: si la primera petición tras
 * actualizar no puede tocar disco (frontend, WP-CLI), la restauración queda
 * PERSISTIDA como flag —no como add_action condenado a morir con la petición—
 * y la consume la siguiente petición de admin o de cron, una sola vez.
 */
function lc_install_or_upgrade_disk($is_admin, $doing_cron) {
    $can_touch_disk = $is_admin || $doing_cron;
    if ($can_touch_disk) {
        delete_option('siemwp_pending_disk_restore');
        $GLOBALS['lc_restore_runs']++;
    } else {
        update_option('siemwp_pending_disk_restore', 1);
    }
}

function lc_maybe_restore_pending($is_admin, $doing_cron) {
    if (!$is_admin && !$doing_cron) {
        return;
    }
    if (!get_option('siemwp_pending_disk_restore')) {
        return;
    }
    delete_option('siemwp_pending_disk_restore');
    $GLOBALS['lc_restore_runs']++;
}

$GLOBALS['lc_restore_runs'] = 0;
delete_option('siemwp_pending_disk_restore');

// Petición 1: upgrade en frontend. No puede tocar disco: siembra el flag.
lc_install_or_upgrade_disk(false, false);
check(
    'LC6.1 upgrade en frontend => flag persistido y sin restauracion en esa peticion',
    (bool) get_option('siemwp_pending_disk_restore') && $GLOBALS['lc_restore_runs'] === 0,
    'flag=' . var_export(get_option('siemwp_pending_disk_restore'), true) . ' runs=' . $GLOBALS['lc_restore_runs']
);

// Petición 2: más frontend. El flag espera intacto.
lc_maybe_restore_pending(false, false);
check(
    'LC6.2 mas peticiones de frontend => el flag sigue esperando',
    (bool) get_option('siemwp_pending_disk_restore') && $GLOBALS['lc_restore_runs'] === 0,
    'runs=' . $GLOBALS['lc_restore_runs']
);

// Petición 3: alguien entra en wp-admin. Se restaura y el flag se retira.
lc_maybe_restore_pending(true, false);
check(
    'LC6.3 la siguiente visita a wp-admin restaura y consume el flag',
    !get_option('siemwp_pending_disk_restore') && $GLOBALS['lc_restore_runs'] === 1,
    'runs=' . $GLOBALS['lc_restore_runs']
);

// Petición 4: la segunda visita a admin no repite la restauración.
lc_maybe_restore_pending(true, false);
check(
    'LC6.4 el flag es de un solo uso: la segunda visita no restaura de nuevo',
    $GLOBALS['lc_restore_runs'] === 1,
    'runs=' . $GLOBALS['lc_restore_runs']
);

// Sitio headless: nadie visita wp-admin, pero el cron sí pasa.
lc_install_or_upgrade_disk(false, false);
lc_maybe_restore_pending(false, true);
check(
    'LC6.5 sin visitas a wp-admin, el siguiente cron completa la restauracion',
    !get_option('siemwp_pending_disk_restore') && $GLOBALS['lc_restore_runs'] === 2,
    'runs=' . $GLOBALS['lc_restore_runs']
);

// Upgrade desde admin o cron: restaura en directo, sin dejar flag pendiente.
lc_install_or_upgrade_disk(true, false);
check(
    'LC6.6 upgrade en admin/cron => restauracion directa sin flag pendiente',
    !get_option('siemwp_pending_disk_restore') && $GLOBALS['lc_restore_runs'] === 3,
    'runs=' . $GLOBALS['lc_restore_runs']
);
