<?php
/**
 * Escenarios del registry de health warnings (telemetría hacia el SIEM).
 *
 * Cubre SIEMWP_Health_Warnings::get_active_warnings(): mapeo de cada fuente
 * (salud WP-Cron, storage en fallback a BD, carpetas de firewall/logs) a su
 * código estable, el gating por severity, la re-derivación de los transients
 * en el momento del heartbeat (sitios sin admins), el recovery oportunista de
 * storage y las URLs de documentación localizadas.
 *
 * Requerido desde run-tests.php DESPUÉS de heartbeat-scenario.php: reutiliza
 * sus helpers globales (hb_reset/hb_ago/hb_state) y define aquí los fakes de
 * SIEMWP_Firewall_Manager y siemwp_refresh_log_storage_notice (las suites
 * anteriores no los usan).
 */

class SIEMWP_Firewall_Manager {
    private static $instance = null;
    public $refresh_calls = 0;

    public static function get_instance() {
        if (self::$instance === null) {
            self::$instance = new self();
        }
        return self::$instance;
    }

    public function refresh_storage_notice() {
        $this->refresh_calls++;
        if (isset($GLOBALS['hw_firewall_refresh_cb']) && is_callable($GLOBALS['hw_firewall_refresh_cb'])) {
            call_user_func($GLOBALS['hw_firewall_refresh_cb']);
        }
    }
}

function siemwp_refresh_log_storage_notice() {
    $GLOBALS['hw_log_refresh_calls']++;
    if (isset($GLOBALS['hw_log_refresh_cb']) && is_callable($GLOBALS['hw_log_refresh_cb'])) {
        call_user_func($GLOBALS['hw_log_refresh_cb']);
    }
    return false;
}

function hw_reset() {
    hb_reset(); // store/transients/cron fake limpios + sitio pareado + heartbeat programado
    hb_state(array('last_success' => hb_ago(3600))); // salud WP-Cron: ok
    SIEMWP_Storage::$mode                     = SIEMWP_Storage::MODE_DISK;
    SIEMWP_Storage::$disk_writable            = true;
    SIEMWP_Storage::$status_override          = null;
    SIEMWP_Storage::$recovery_calls           = 0;
    SIEMWP_Storage::$recovery_clears_fallback = true;
    SIEMWP_Firewall_Manager::get_instance()->refresh_calls = 0;
    $GLOBALS['hw_firewall_refresh_cb'] = null;
    $GLOBALS['hw_log_refresh_calls']   = 0;
    $GLOBALS['hw_log_refresh_cb']      = null;
    $GLOBALS['siemwp_test_locale']    = 'en_US';
}

function hw_storage($mode, $disk_writable, $fallback_keys) {
    SIEMWP_Storage::$status_override = array(
        'mode'          => $mode,
        'disk_writable' => $disk_writable,
        'keys'          => array(),
        'fallback_keys' => $fallback_keys,
        'last_recovery' => '',
        'probe_at'      => '',
    );
}

/* ------------------------------------------------------------------ */
/* HW1 — todo sano                                                     */
/* ------------------------------------------------------------------ */

hw_reset();
check('HW1.1 todo sano => lista vacia',
    SIEMWP_Health_Warnings::get_active_warnings() === array());

/* ------------------------------------------------------------------ */
/* HW2 — salud WP-Cron: solo severity warning viaja                    */
/* ------------------------------------------------------------------ */

hw_reset();
hb_state(array('last_success' => hb_ago(13 * 3600)));
check('HW2.1 stale_success (13h) => wp_cron_stale_success',
    SIEMWP_Health_Warnings::get_active_warnings() === array('wp_cron_stale_success'));

hw_reset();
hb_state(array(
    'last_success' => hb_ago(2 * 3600),
    'last_runtime_fallback_dispatch' => hb_ago(600),
));
check('HW2.2 fallback cubierto (severity ok) => NO viaja',
    SIEMWP_Health_Warnings::get_active_warnings() === array());

hw_reset();
unset($GLOBALS['siemwp_test_cron_events']['siemwp_check_heartbeat']);
check('HW2.3 missing_schedule => wp_cron_missing_schedule',
    SIEMWP_Health_Warnings::get_active_warnings() === array('wp_cron_missing_schedule'));

/* ------------------------------------------------------------------ */
/* HW3 — storage en fallback a BD                                      */
/* ------------------------------------------------------------------ */

hw_reset();
hw_storage(SIEMWP_Storage::MODE_DISK, false, array('firewall_blocks'));
check('HW3.1 disk_required + disco KO + fallback_keys => storage_db_fallback sin recovery',
    SIEMWP_Health_Warnings::get_active_warnings() === array('storage_db_fallback')
    && SIEMWP_Storage::$recovery_calls === 0);

hw_reset();
hw_storage(SIEMWP_Storage::MODE_DB, false, array('firewall_blocks'));
check('HW3.2 db_forced (eleccion deliberada) => no viaja',
    SIEMWP_Health_Warnings::get_active_warnings() === array());

hw_reset();
hw_storage(SIEMWP_Storage::MODE_DISK, false, array());
check('HW3.3 sin fallback_keys => no viaja',
    SIEMWP_Health_Warnings::get_active_warnings() === array());

/* ------------------------------------------------------------------ */
/* HW4 — recovery oportunista cuando el disco vuelve                   */
/* ------------------------------------------------------------------ */

hw_reset();
hw_storage(SIEMWP_Storage::MODE_DISK, true, array('firewall_blocks'));
check('HW4.1 disco recuperado + datos en BD => attempt_recovery y sin warning al migrar',
    SIEMWP_Health_Warnings::get_active_warnings() === array()
    && SIEMWP_Storage::$recovery_calls === 1);

hw_reset();
SIEMWP_Storage::$recovery_clears_fallback = false;
hw_storage(SIEMWP_Storage::MODE_DISK, true, array('firewall_blocks'));
check('HW4.2 recovery que no consigue migrar => el warning sigue viajando',
    SIEMWP_Health_Warnings::get_active_warnings() === array('storage_db_fallback')
    && SIEMWP_Storage::$recovery_calls === 1);

/* ------------------------------------------------------------------ */
/* HW5 — carpeta de firewall                                           */
/* ------------------------------------------------------------------ */

hw_reset();
set_transient('siemwp_firewall_storage_unwritable', array('message' => 'x', 'status' => 'cannot_create_directory', 'paths' => array(), 'time' => time()), 3600);
check('HW5.1 cannot_create_directory => firewall_storage_cannot_create (y re-probe invocado)',
    SIEMWP_Health_Warnings::get_active_warnings() === array('firewall_storage_cannot_create')
    && SIEMWP_Firewall_Manager::get_instance()->refresh_calls === 1);

hw_reset();
set_transient('siemwp_firewall_storage_unwritable', array('message' => 'x', 'status' => 'directory_not_writable', 'paths' => array(), 'time' => time()), 3600);
check('HW5.2 directory_not_writable => firewall_storage_not_writable',
    SIEMWP_Health_Warnings::get_active_warnings() === array('firewall_storage_not_writable'));

/* ------------------------------------------------------------------ */
/* HW6 — carpeta de logs (incluida la re-derivación sin admins)        */
/* ------------------------------------------------------------------ */

hw_reset();
set_transient('siemwp_log_access_notice', array('message' => 'x', 'status' => 'unknown', 'paths' => array(), 'time' => time()), 3600);
check('HW6.1 log notice presente (status unknown) => log_storage_not_writable',
    SIEMWP_Health_Warnings::get_active_warnings() === array('log_storage_not_writable')
    && $GLOBALS['hw_log_refresh_calls'] === 1);

// Sitio sin visitas de admin: el transient caducó, pero el re-probe del
// heartbeat lo re-deriva y el warning viaja igualmente.
hw_reset();
$GLOBALS['hw_log_refresh_cb'] = function () {
    set_transient('siemwp_log_access_notice', array('message' => 'x', 'status' => 'directory_not_writable', 'paths' => array(), 'time' => time()), 3600);
};
check('HW6.2 transient caducado + probe KO en heartbeat => el warning se re-deriva',
    SIEMWP_Health_Warnings::get_active_warnings() === array('log_storage_not_writable'));

/* ------------------------------------------------------------------ */
/* HW7 — combinado: dedupe + orden estable                             */
/* ------------------------------------------------------------------ */

hw_reset();
hb_state(array('last_success' => hb_ago(13 * 3600)));
hw_storage(SIEMWP_Storage::MODE_DISK, false, array('firewall_blocks'));
set_transient('siemwp_firewall_storage_unwritable', array('message' => 'x', 'status' => 'directory_not_writable', 'paths' => array(), 'time' => time()), 3600);
set_transient('siemwp_log_access_notice', array('message' => 'x', 'status' => 'unknown', 'paths' => array(), 'time' => time()), 3600);
check('HW7.1 varias fuentes => array ordenado sin duplicados',
    SIEMWP_Health_Warnings::get_active_warnings() === array(
        'firewall_storage_not_writable',
        'log_storage_not_writable',
        'storage_db_fallback',
        'wp_cron_stale_success',
    ));

/* ------------------------------------------------------------------ */
/* HW8 — URLs de documentación                                         */
/* ------------------------------------------------------------------ */

hw_reset();
$hw_docs = 'https://m4nutcp.github.io/SIEM-Wordpress-DOCS/troubleshooting/';
check('HW8.1 every wp_cron_* code and the notice constant point to the same guide',
    SIEMWP_Health_Warnings::get_doc_url('wp_cron_fallback_active') === $hw_docs . 'wp-cron/'
    && SIEMWP_Health_Warnings::get_doc_url('wp_cron_missing_schedule') === $hw_docs . 'wp-cron/'
    && SIEMWP_WP_CRON_DOC_URL === $hw_docs . 'wp-cron/');

check('HW8.2 storage codes point to their own guide',
    SIEMWP_Health_Warnings::get_doc_url('storage_db_fallback') === $hw_docs . 'database-fallback/'
    && SIEMWP_Health_Warnings::get_doc_url('firewall_storage_cannot_create') === $hw_docs . 'cannot-create-folder/'
    && SIEMWP_Health_Warnings::get_doc_url('firewall_storage_not_writable') === $hw_docs . 'folder-not-writable/'
    && SIEMWP_Health_Warnings::get_doc_url('log_storage_not_writable') === $hw_docs . 'folder-not-writable/');

check('HW8.3 codigo desconocido => cadena vacia',
    SIEMWP_Health_Warnings::get_doc_url('nope') === '');
