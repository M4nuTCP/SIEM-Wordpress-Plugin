<?php
/**
 * Entorno mínimo para los tests del login oculto ("Rename login").
 *
 * Se usa de dos formas:
 *  - In-process desde tests/login-hidden-access.php (tests unitarios por
 *    Reflection sobre SIEMWP_Static_Security).
 *  - Como wp-load.php falso del docroot temporal que sirve `php -S` con
 *    tests/login-router.php: cada request HTTP real carga este fichero y
 *    siemwp_login_test_boot_request() simula el hook `init` llamando a
 *    handle_login_access(). Se usa un servidor web real porque
 *    filter_input(INPUT_GET) solo ve la query string en SAPI web.
 *
 * El escenario (opciones, sesión) se lee de <ABSPATH>/.scenario.json.
 */

if (defined('SIEMWP_LOGIN_TEST_ENV')) {
    return;
}
define('SIEMWP_LOGIN_TEST_ENV', true);

if (!defined('ABSPATH')) {
    $siemwp_login_docroot = isset($_SERVER['DOCUMENT_ROOT']) && $_SERVER['DOCUMENT_ROOT'] !== ''
        ? $_SERVER['DOCUMENT_ROOT']
        : sys_get_temp_dir();
    define('ABSPATH', rtrim($siemwp_login_docroot, '/') . '/');
}
if (!defined('OBJECT')) {
    define('OBJECT', 'OBJECT');
}
if (!defined('HOUR_IN_SECONDS')) {
    define('HOUR_IN_SECONDS', 3600);
}

require_once __DIR__ . '/wp-stubs.php';

/* Stubs que wp-stubs.php no trae (todos con guarda). */
if (!function_exists('wp_parse_args')) {
    function wp_parse_args($args, $defaults = array()) {
        if (is_object($args)) {
            $args = get_object_vars($args);
        } elseif (!is_array($args)) {
            parse_str((string) $args, $args);
        }
        return array_merge((array) $defaults, $args);
    }
}
if (!function_exists('remove_action')) {
    function remove_action($tag, $callback, $priority = 10) {
        $GLOBALS['siemwp_login_test_removed_actions'][] = array($tag, $callback, $priority);
        return true;
    }
}
if (!function_exists('has_filter')) {
    function has_filter($tag, $callback = false) { return empty($GLOBALS['siemwp_test_filters'][$tag]) ? false : 10; }
}
/* Claves de core simuladas: 'good-key' para el usuario "test user" es válida,
   'expired-key' está caducada; request 7 con 'good-confirm' es válida. */
if (!function_exists('check_password_reset_key')) {
    function check_password_reset_key($key, $login) {
        if ($login === 'test user' && $key === 'good-key') {
            return new WP_User(5);
        }
        return new WP_Error($key === 'expired-key' ? 'expired_key' : 'invalid_key', 'x');
    }
}
if (!class_exists('WP_User_Request')) {
    class WP_User_Request { public $ID = 0; public function __construct($id = 0) { $this->ID = (int) $id; } }
}
if (!function_exists('wp_get_user_request')) {
    function wp_get_user_request($request_id) { return (int) $request_id === 7 ? new WP_User_Request(7) : false; }
}
if (!function_exists('wp_validate_user_request_key')) {
    function wp_validate_user_request_key($request_id, $key) {
        if ((int) $request_id === 7 && $key === 'good-confirm') {
            return true;
        }
        return new WP_Error(((int) $request_id === 7 && $key === 'expired-confirm') ? 'expired_key' : 'invalid_key', 'x');
    }
}
if (!function_exists('did_action')) {
    /* The login runs on init, so 'init' has fired; anything else only when a test says so. */
    function did_action($tag) {
        if (isset($GLOBALS['siemwp_login_test_did_actions'][$tag])) {
            return (int) $GLOBALS['siemwp_login_test_did_actions'][$tag];
        }
        return $tag === 'init' ? 1 : 0;
    }
}
if (!function_exists('wp_is_recovery_mode')) {
    function wp_is_recovery_mode() { return !empty($GLOBALS['siemwp_login_test_recovery']); }
}
if (!function_exists('wp_parse_url')) {
    function wp_parse_url($url, $component = -1) { return parse_url($url, $component); }
}
if (!function_exists('get_home_path')) {
    function get_home_path() { return ABSPATH; }
}
if (!function_exists('untrailingslashit')) {
    function untrailingslashit($value) { return rtrim((string) $value, '/\\'); }
}
if (!function_exists('absint')) {
    function absint($value) { return abs((int) $value); }
}
if (!function_exists('wp_salt')) {
    function wp_salt($scheme = 'auth') { return 'siem-wordpress-test-salt-' . $scheme; }
}
if (!function_exists('add_rewrite_rule')) {
    function add_rewrite_rule($regex, $query, $after = 'bottom') {
        $GLOBALS['siemwp_login_test_rewrites'][$regex] = $query;
    }
}
if (!function_exists('flush_rewrite_rules')) {
    function flush_rewrite_rules($hard = true) { $GLOBALS['siemwp_login_test_flushes'] = 1 + (isset($GLOBALS['siemwp_login_test_flushes']) ? $GLOBALS['siemwp_login_test_flushes'] : 0); }
}
if (!function_exists('get_page_by_path')) {
    function get_page_by_path($path, $output = OBJECT, $post_type = 'page') { return null; }
}
if (!function_exists('add_settings_error')) {
    function add_settings_error($setting, $code, $message, $type = 'error') {
        $GLOBALS['siemwp_login_test_settings_errors'][] = array('code' => $code, 'message' => $message, 'type' => $type);
    }
}
if (!function_exists('site_url')) {
    function site_url($path = '', $scheme = null) {
        $base = isset($GLOBALS['siemwp_test_site_base']) ? (string) $GLOBALS['siemwp_test_site_base']
            : (isset($GLOBALS['siemwp_test_home_base']) ? (string) $GLOBALS['siemwp_test_home_base'] : 'https://shop.example');
        $url = $base . ('' !== (string) $path ? '/' . ltrim((string) $path, '/') : '');
        return apply_filters('site_url', $url, $path, $scheme, null);
    }
}
if (!function_exists('wp_login_url')) {
    function wp_login_url($redirect = '', $force_reauth = false) {
        $login_url = site_url('wp-login.php', 'login');
        if (!empty($redirect)) {
            $login_url = add_query_arg('redirect_to', urlencode($redirect), $login_url);
        }
        return apply_filters('login_url', $login_url, $redirect, $force_reauth);
    }
}
if (!function_exists('esc_url_raw')) {
    function esc_url_raw($url, $protocols = null) { return (string) $url; }
}
if (!function_exists('is_main_site')) {
    function is_main_site($site_id = null) { return true; }
}
if (!function_exists('is_admin')) {
    function is_admin() { return false; }
}
if (!function_exists('siemwp_get_wp_filesystem')) {
    /** WP_Filesystem_Direct mínimo (mkdir NO recursivo, como el real). */
    class SIEMWP_Login_Test_Filesystem {
        public $method = 'direct';
        public function mkdir($path, $chmod = false) { return @mkdir($path, 0755); }
        public function put_contents($file, $contents, $mode = false) { return file_put_contents($file, $contents) !== false; }
        public function delete($file) { return @unlink($file); }
    }
    function siemwp_get_wp_filesystem() { return new SIEMWP_Login_Test_Filesystem(); }
}

require_once dirname(__DIR__) . '/includes/class-static-security.php';

/**
 * Simula WordPress hasta `init` para UNA request web: siembra opciones desde
 * .scenario.json y ejecuta handle_login_access(). Un 404 del plugin (wp_die)
 * se convierte en el marcador SIEMWP_404.
 */
function siemwp_login_test_boot_request() {
    $scenario_file = ABSPATH . '.scenario.json';
    $scenario = file_exists($scenario_file) ? json_decode((string) file_get_contents($scenario_file), true) : array();
    if (!is_array($scenario)) {
        $scenario = array();
    }

    if (isset($scenario['options']) && is_array($scenario['options'])) {
        foreach ($scenario['options'] as $name => $value) {
            update_option($name, $value);
        }
    }
    $GLOBALS['siemwp_test_logged_in'] = !empty($scenario['logged_in']);
    $GLOBALS['siemwp_login_test_recovery'] = !empty($scenario['recovery']);
    if (!empty($scenario['signup_target'])) {
        $GLOBALS['siemwp_login_test_signup_target'] = (string) $scenario['signup_target'];
    }
    if (!empty($scenario['home_base'])) {
        $GLOBALS['siemwp_test_home_base'] = (string) $scenario['home_base'];
    }
    if (!empty($scenario['site_base'])) {
        $GLOBALS['siemwp_test_site_base'] = (string) $scenario['site_base'];
    }
    // wp_safe_redirect() prints REDIRECT:<location> (the plugin exits after it).
    $GLOBALS['siemwp_test_markers'] = true;

    SIEMWP_Static_Security::flush_settings_cache();
    $security = SIEMWP_Static_Security::get_instance();

    try {
        $security->handle_login_access();
    } catch (SIEMWP_Test_Died $died) {
        echo "SIEMWP_404\n";
        exit;
    }
}
