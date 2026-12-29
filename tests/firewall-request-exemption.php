<?php
/**
 * Exenciones de rutas para IPs bloqueadas, sin subcadenas.
 *
 * Capa temprana (firewall/bootstrap.php, auto_prepend_file) y capa WordPress
 * (SIEMWP_Mitigation_Manager::early_blocking_check en plugins_loaded:0):
 *   - helpers puros con $server sintético,
 *   - bootstrap real ejecutado como auto_prepend_file contra entrypoints reales
 *     (incluye la ubicación del fichero de bloqueos: uploads/ y wp-content/),
 *   - early_blocking_check real en un subproceso.
 *
 * Uso: php tests/firewall-request-exemption.php
 */

$fre_repo = dirname(__DIR__);

/* ------------------------------------------------------------------ */
/* Subproceso: early_blocking_check real con contexto inyectado         */
/* ------------------------------------------------------------------ */
if (isset($argv[1]) && $argv[1] === 'runtime-child') {
    $fre_ctx = json_decode((string) getenv('FRE_CTX'), true);
    define('ABSPATH', '/srv/wp/');
    if (!empty($fre_ctx['doing_ajax'])) { define('DOING_AJAX', true); }
    if (!empty($fre_ctx['wp_admin'])) { define('WP_ADMIN', true); }
    if (!empty($fre_ctx['wp_use_themes'])) { define('WP_USE_THEMES', true); }
    foreach (array('REQUEST_URI', 'QUERY_STRING', 'SCRIPT_FILENAME', 'HTTP_X_SITE_ID', 'HTTP_X_SIEMWP_TOKEN', 'HTTP_X_SIGNATURE', 'HTTP_X_SIGNATURE_V2') as $fre_key) {
        unset($_SERVER[$fre_key]);
        if (isset($fre_ctx['server'][$fre_key])) { $_SERVER[$fre_key] = $fre_ctx['server'][$fre_key]; }
    }
    $_POST = isset($fre_ctx['post']) ? $fre_ctx['post'] : array();
    function get_option($name, $default = false) {
        if ($name === 'siemwp_config') {
            return array('site_id' => 'site-fre', 'token' => 'tok-fre', 'signing_secret' => 'sec-fre', 'status' => 'active');
        }
        return $name === 'siemwp_blocked_ips' ? array('192.0.2.10' => array('permanent' => true, 'reason' => 'test', 'blocked_at' => '2026-10-15 10:00:00')) : $default;
    }
    function apply_filters($tag, $value) { return $value; }
    function siemwp_resolve_client_ip() { return $GLOBALS['fre_ctx']['ip']; }
    function current_time($type) { return '2026-10-15 10:00:00'; }
    function wp_date($format, $ts) { return gmdate($format, $ts); }
    function plugins_url($path, $file) { return 'https://example.test/wp-content/plugins/siem-wordpress/' . ltrim($path, './'); }
    function esc_html($v) { return htmlspecialchars((string) $v, ENT_QUOTES); }
    function esc_url($v) { return (string) $v; }
    function wp_kses($v, $allowed) { return $v; }
    function siemwp_log($m) {}
    function is_admin() { return defined('WP_ADMIN') && WP_ADMIN; }
    function home_url($path = '') { return 'https://example.test' . $GLOBALS['fre_ctx']['home'] . ltrim($path, '/'); }
    function wp_validate_auth_cookie($cookie = '', $scheme = '') {
        echo 'SESSION_CHECK;';
        return $scheme === 'logged_in' && !empty($GLOBALS['fre_ctx']['session']) ? 7 : false;
    }
    // The session only exempts users who work in wp-admin (edit_posts by default).
    function user_can($user, $capability) { return (int) $user === 7 && $capability === 'edit_posts'; }
    $fre_src = str_replace("\r\n", "\n", file_get_contents($fre_repo . '/includes/class-mitigation-manager.php'));
    $fre_src = str_replace("PHP_SAPI === 'cli'", 'false', $fre_src, $fre_sapi);
    $fre_src = str_replace("require_once __DIR__ . '/", 'require_once ' . var_export($fre_repo . '/includes/', true) . " . '", $fre_src, $fre_req);
    if ($fre_sapi !== 2 || $fre_req !== 3) { echo 'FIXTURE_BROKEN'; exit(3); }
    $fre_tmp = tempnam(sys_get_temp_dir(), 'fre');
    file_put_contents($fre_tmp, $fre_src);
    require $fre_tmp;
    unlink($fre_tmp);
    SIEMWP_Mitigation_Manager::early_blocking_check();
    echo 'PASSED_THROUGH';
    exit(0);
}

$fre_checks = 0;
$fre_failures = 0;
function fre_check($label, $condition, $detail = '') {
    global $fre_checks, $fre_failures;
    $fre_checks++;
    if ($condition) {
        echo "PASS  $label\n";
        return;
    }
    $fre_failures++;
    echo "FAIL  $label" . ($detail !== '' ? " — $detail" : '') . "\n";
}

/* ------------------------------------------------------------------ */
/* A. Helper puro del bootstrap                                         */
/* ------------------------------------------------------------------ */
echo "== A. siemwp_firewall_request_exemption (bootstrap) ==\n";

define('ABSPATH', '/srv/wp/');
define('SIEMWP_FIREWALL_BYPASS', true);
require $fre_repo . '/firewall/bootstrap.php';

function fre_server($uri, $script, $script_name = null, $query = null) {
    $server = array('REQUEST_URI' => $uri);
    if ($script !== null) { $server['SCRIPT_FILENAME'] = $script; }
    if ($script_name !== null) { $server['SCRIPT_NAME'] = $script_name; }
    if ($query !== null) { $server['QUERY_STRING'] = $query; }
    return $server;
}
function fre_boot($label, $expected, $uri, $script, $script_name = null, $root = '/srv/wp/', $post = null, $query = null) {
    $actual = siemwp_firewall_request_exemption(fre_server($uri, $script, $script_name, $query), $root, $post);
    fre_check("A $label => $expected", $actual === $expected, 'got ' . var_export($actual, true));
}

$w = '/srv/wp/';
// Variantes de ruta que no pueden eximir: todas bloquean.
fre_boot('/', 'none', '/', $w . 'index.php', '/index.php');
fre_boot('/wp-login.php', 'none', '/wp-login.php', $w . 'wp-login.php', '/wp-login.php');
fre_boot('POST /wp-login.php/wp-admin (PATH_INFO)', 'none', '/wp-login.php/wp-admin', $w . 'wp-login.php', '/wp-login.php');
fre_boot('/xmlrpc.php/wp-admin', 'none', '/xmlrpc.php/wp-admin', $w . 'xmlrpc.php', '/xmlrpc.php');
fre_boot('/xmlrpc.php', 'none', '/xmlrpc.php', $w . 'xmlrpc.php', '/xmlrpc.php');
fre_boot('/pagina/wp-admin?x=1 por index.php', 'none', '/pagina/wp-admin?x=1', $w . 'index.php', '/index.php');
fre_boot('/blog/wp-login.php servido por index.php', 'none', '/blog/wp-login.php', $w . 'index.php', '/index.php');
fre_boot('/wp-content/uploads/wp-admin/x.php', 'none', '/wp-content/uploads/wp-admin/x.php', $w . 'wp-content/uploads/wp-admin/x.php', '/wp-content/uploads/wp-admin/x.php');
fre_boot('/wp-login.php?rest_route=/siem-wordpress/v1/x', 'none', '/wp-login.php?rest_route=/siem-wordpress/v1/x', $w . 'wp-login.php', '/wp-login.php');
// Exenciones legítimas.
fre_boot('/wp-cron.php', 'cron', '/wp-cron.php', $w . 'wp-cron.php', '/wp-cron.php');
fre_boot('/wp-cron.php?doing_wp_cron=1', 'cron', '/wp-cron.php?doing_wp_cron=1', $w . 'wp-cron.php', '/wp-cron.php');
fre_boot('/wp-admin/admin-ajax.php', 'defer_to_runtime', '/wp-admin/admin-ajax.php', $w . 'wp-admin/admin-ajax.php', '/wp-admin/admin-ajax.php');
fre_boot('/wp-admin/', 'defer_to_runtime', '/wp-admin/', $w . 'wp-admin/index.php', '/wp-admin/index.php');
fre_boot('/wp-admin/admin-post.php', 'defer_to_runtime', '/wp-admin/admin-post.php', $w . 'wp-admin/admin-post.php', '/wp-admin/admin-post.php');
fre_boot('proxy:fcgi SCRIPT_FILENAME', 'cron', '/wp-cron.php', 'proxy:fcgi://127.0.0.1:9000/srv/wp/wp-cron.php', '/wp-cron.php');
fre_boot('/wp-json/siem-wordpress/v1/receive-mitigation', 'control_channel', '/wp-json/siem-wordpress/v1/receive-mitigation', $w . 'index.php', '/index.php');
fre_boot('/wp-json/siem-wordpress/v1', 'control_channel', '/wp-json/siem-wordpress/v1', $w . 'index.php', '/index.php');
fre_boot('/?rest_route=/siem-wordpress/v1/receive-mitigation', 'control_channel', '/?rest_route=/siem-wordpress/v1/receive-mitigation', $w . 'index.php', '/index.php');
fre_boot('/?rest_route=%2Fsiem-wordpress%2Fv1%2Fconnection-health', 'control_channel', '/?rest_route=%2Fsiem-wordpress%2Fv1%2Fconnection-health', $w . 'index.php', '/index.php');
fre_boot('/?rest_route=siem-wordpress/v1/x (sin barra)', 'control_channel', '/?rest_route=siem-wordpress/v1/x', $w . 'index.php', '/index.php');
fre_boot('absolute-form http://host/wp-json/siem-wordpress/v1/x', 'control_channel', 'http://example.test/wp-json/siem-wordpress/v1/x', $w . 'index.php', '/index.php');
fre_boot('/wp-json/wp/v2/users', 'rest', '/wp-json/wp/v2/users', $w . 'index.php', '/index.php');
fre_boot('/wp-json/', 'rest', '/wp-json/', $w . 'index.php', '/index.php');
fre_boot('/wp-json/siem-wordpress/v1x (límite de segmento)', 'rest', '/wp-json/siem-wordpress/v1x', $w . 'index.php', '/index.php');
fre_boot('/?rest_route=/wp/v2/users', 'rest', '/?rest_route=/wp/v2/users', $w . 'index.php', '/index.php');
fre_boot('/?rest_route[]=/siem-wordpress/v1/x (array)', 'rest', '/?rest_route[]=/siem-wordpress/v1/x', $w . 'index.php', '/index.php');
fre_boot('/?rest_route=/siem-wordpress/v1/../../wp/v2/users', 'rest', '/?rest_route=/siem-wordpress/v1/../../wp/v2/users', $w . 'index.php', '/index.php');
// rest_route tiene precedencia sobre el path (POST > GET) en WordPress.
fre_boot('/wp-json/siem-wordpress/v1/x?rest_route=/wp/v2/users', 'rest', '/wp-json/siem-wordpress/v1/x?rest_route=/wp/v2/users', $w . 'index.php', '/index.php');
fre_boot('/wp-json/wp/v2/users?rest_route=/siem-wordpress/v1/x', 'control_channel', '/wp-json/wp/v2/users?rest_route=/siem-wordpress/v1/x', $w . 'index.php', '/index.php');
fre_boot('POST rest_route=/wp/v2/users sobre /wp-json/siem-wordpress/v1/x', 'rest', '/wp-json/siem-wordpress/v1/x', $w . 'index.php', '/index.php', $w, '/wp/v2/users');
fre_boot('POST rest_route=/siem-wordpress/v1/x en /', 'control_channel', '/', $w . 'index.php', '/index.php', $w, '/siem-wordpress/v1/x');
fre_boot('GET y POST rest_route distintos', 'rest', '/?rest_route=/siem-wordpress/v1/x', $w . 'index.php', '/index.php', $w, '/siem-wordpress/v1/y');
fre_boot('QUERY_STRING manda sobre la query de REQUEST_URI', 'rest', '/?rest_route=/siem-wordpress/v1/x', $w . 'index.php', '/index.php', $w, null, 'rest_route=/wp/v2/users');
// Segmentos . y .. => nada exento.
fre_boot('/wp-admin/../wp-login.php', 'none', '/wp-admin/../wp-login.php', $w . 'wp-admin/admin-ajax.php', '/wp-admin/admin-ajax.php');
fre_boot('/wp-json/siem-wordpress/v1/%2e%2e/%2e%2e/wp/v2/users', 'none', '/wp-json/siem-wordpress/v1/%2e%2e/%2e%2e/wp/v2/users', $w . 'index.php', '/index.php');
fre_boot('/./wp-cron.php', 'none', '/./wp-cron.php', $w . 'wp-cron.php', '/wp-cron.php');
// WordPress en subdirectorio /blog/.
$b = '/srv/www/blog/';
fre_boot('subdir /blog/wp-admin/admin-ajax.php', 'defer_to_runtime', '/blog/wp-admin/admin-ajax.php', $b . 'wp-admin/admin-ajax.php', '/blog/wp-admin/admin-ajax.php', $b);
fre_boot('subdir /blog/wp-cron.php', 'cron', '/blog/wp-cron.php', $b . 'wp-cron.php', '/blog/wp-cron.php', $b);
fre_boot('subdir /blog/wp-json/siem-wordpress/v1/x', 'control_channel', '/blog/wp-json/siem-wordpress/v1/x', $b . 'index.php', '/blog/index.php', $b);
fre_boot('subdir /blog/wp-json/wp/v2/users', 'rest', '/blog/wp-json/wp/v2/users', $b . 'index.php', '/blog/index.php', $b);
fre_boot('subdir /otro/wp-json/siem-wordpress/v1/x (prefijo calculado /blog)', 'none', '/otro/wp-json/siem-wordpress/v1/x', $b . 'index.php', '/blog/index.php', $b);
fre_boot('subdir /blog/wp-login.php/wp-admin', 'none', '/blog/wp-login.php/wp-admin', $b . 'wp-login.php', '/blog/wp-login.php', $b);
// WordPress en su propio directorio (index.php por encima de la raíz).
$o = '/srv/www/wp/';
fre_boot('index.php sobre la raíz: /wp-json/siem-wordpress/v1/x', 'control_channel', '/wp-json/siem-wordpress/v1/x', '/srv/www/index.php', '/index.php', $o);
fre_boot('index.php sobre la raíz: /?rest_route=/siem-wordpress/v1/x', 'control_channel', '/?rest_route=/siem-wordpress/v1/x', '/srv/www/index.php', '/index.php', $o);
fre_boot('index.php sobre la raíz: /wp-json/wp/v2/users', 'rest', '/wp-json/wp/v2/users', '/srv/www/index.php', '/index.php', $o);
fre_boot('index.php ajeno fuera de la raíz', 'none', '/?rest_route=/siem-wordpress/v1/x', '/srv/other/index.php', '/index.php', $o);
// SCRIPT_NAME no utilizable: prefijo vacío o UN segmento que no sea un .php.
fre_boot('sin SCRIPT_NAME: /blog/wp-json/siem-wordpress/v1/x', 'control_channel', '/blog/wp-json/siem-wordpress/v1/x', $w . 'index.php', null);
fre_boot('sin SCRIPT_NAME: /a/b/wp-json/siem-wordpress/v1/x', 'none', '/a/b/wp-json/siem-wordpress/v1/x', $w . 'index.php', null);
fre_boot('sin SCRIPT_NAME: /index.php/wp-json/siem-wordpress/v1/x', 'none', '/index.php/wp-json/siem-wordpress/v1/x', $w . 'index.php', null);
// Sin SCRIPT_FILENAME: sólo rutas ancladas.
fre_boot('sin script: /wp-cron.php', 'cron', '/wp-cron.php', null);
fre_boot('sin script: /blog/wp-admin/admin-ajax.php', 'defer_to_runtime', '/blog/wp-admin/admin-ajax.php', null);
fre_boot('sin script: /wp-login.php/wp-admin', 'none', '/wp-login.php/wp-admin', null);
fre_boot('sin script: /pagina/sub/wp-admin', 'none', '/pagina/sub/wp-admin', null);
fre_boot('sin script: /wp-json/siem-wordpress/v1/x', 'control_channel', '/wp-json/siem-wordpress/v1/x', null);
fre_boot('sin REQUEST_URI ni script', 'none', '', null);

/* ------------------------------------------------------------------ */
/* B. Método puro de la capa WordPress                                  */
/* ------------------------------------------------------------------ */
echo "\n== B. SIEMWP_Mitigation_Manager::request_block_exemption ==\n";

foreach (array('get_option', 'update_option', 'apply_filters') as $fre_stub) {
    if (!function_exists($fre_stub)) {
        eval('function ' . $fre_stub . '() { return func_num_args() > 1 ? func_get_arg(1) : null; }');
    }
}
if (!defined('SIEMWP_BASE_URL')) { define('SIEMWP_BASE_URL', 'https://core.test/functions/v1'); }
require $fre_repo . '/includes/class-mitigation-manager.php';

$GLOBALS['fre_session_calls'] = 0;
function fre_rt($label, $expected, $uri, $script, $ctx = array(), $session = false, $home = '/', $max_session_calls = null) {
    $server = array('REQUEST_URI' => $uri);
    if ($script !== null) { $server['SCRIPT_FILENAME'] = $script; }
    // Live requests compute control_credentials from the headers; the pure
    // method is exercised with "Core sent its credentials" unless a case says otherwise.
    $ctx = array_merge(array('abspath' => '/srv/wp/', 'control_credentials' => true), $ctx);
    $GLOBALS['fre_session_calls'] = 0;
    $actual = SIEMWP_Mitigation_Manager::request_block_exemption($server, $home, function () use ($session) {
        $GLOBALS['fre_session_calls']++;
        return $session;
    }, $ctx);
    $ok = $actual === $expected && ($max_session_calls === null || $GLOBALS['fre_session_calls'] <= $max_session_calls);
    fre_check("B $label => $expected", $ok, 'got ' . var_export($actual, true) . ' session_calls=' . $GLOBALS['fre_session_calls']);
}

$front = array('wp_use_themes' => true);
$ajax = array('doing_ajax' => true, 'is_admin' => true);
fre_rt('CLI', 'cron_or_cli', '/', $w . 'index.php', array('cli' => true), false, '/', 0);
fre_rt('DOING_CRON', 'cron_or_cli', '/wp-cron.php', $w . 'wp-cron.php', array('doing_cron' => true), false, '/', 0);
fre_rt('/ front-end', 'none', '/', $w . 'index.php', $front, true, '/', 0);
fre_rt('/wp-login.php sin sesión', 'none', '/wp-login.php', $w . 'wp-login.php');
fre_rt('/wp-login.php/wp-admin con sesión sigue bloqueado', 'none', '/wp-login.php/wp-admin', $w . 'wp-login.php', array(), true, '/', 0);
fre_rt('/xmlrpc.php/wp-admin', 'none', '/xmlrpc.php/wp-admin', $w . 'xmlrpc.php', array(), true, '/', 0);
fre_rt('/cualquier-pagina/wp-admin?evil=1', 'none', '/cualquier-pagina/wp-admin?evil=1', $w . 'index.php', $front, true, '/', 0);
fre_rt('/blog/wp-login.php por index.php', 'none', '/blog/wp-login.php', $w . 'index.php', $front, true, '/', 0);
fre_rt('admin-ajax sin sesión', 'none', '/wp-admin/admin-ajax.php', $w . 'wp-admin/admin-ajax.php', $ajax, false, '/', 1);
fre_rt('admin-ajax con sesión', 'authenticated_admin_context', '/wp-admin/admin-ajax.php', $w . 'wp-admin/admin-ajax.php', $ajax, true, '/', 1);
fre_rt('wp-admin/ (is_admin) con sesión', 'authenticated_admin_context', '/wp-admin/', $w . 'wp-admin/index.php', array('is_admin' => true), true);
fre_rt('script bajo wp-admin/ sin constantes, sin sesión', 'none', '/wp-admin/load-styles.php', $w . 'wp-admin/load-styles.php');
fre_rt('DOING_AJAX con URI arbitraria y sesión', 'authenticated_admin_context', '/x', null, array('doing_ajax' => true), true);
fre_rt('/wp-json/wp/v2/users sin sesión', 'rest', '/wp-json/wp/v2/users', $w . 'index.php', $front, false, '/', 1);
fre_rt('/wp-json/wp/v2/users con sesión', 'authenticated_admin_context', '/wp-json/wp/v2/users', $w . 'index.php', $front, true);
fre_rt('/wp-json/siem-wordpress/v1/receive-mitigation (sin mirar la cookie)', 'control_channel', '/wp-json/siem-wordpress/v1/receive-mitigation', $w . 'index.php', $front, false, '/', 0);
fre_rt('/?rest_route=/siem-wordpress/v1/receive-mitigation', 'control_channel', '/?rest_route=/siem-wordpress/v1/receive-mitigation', $w . 'index.php', $front, false, '/', 0);
fre_rt('/?rest_route=/wp/v2/users', 'rest', '/?rest_route=/wp/v2/users', $w . 'index.php', $front);
fre_rt('/wp-login.php?rest_route=/siem-wordpress/v1/x', 'none', '/wp-login.php?rest_route=/siem-wordpress/v1/x', $w . 'wp-login.php', array(), true, '/', 0);
// The channel is only exempt when the request plausibly comes from Core.
$fre_nocreds = array_merge($front, array('control_credentials' => false));
fre_rt('canal sin credenciales (pretty) => JSON 403', 'rest', '/wp-json/siem-wordpress/v1/receive-mitigation', $w . 'index.php', $fre_nocreds, false);
fre_rt('canal sin credenciales (rest_route) => JSON 403', 'rest', '/?rest_route=/siem-wordpress/v1/receive-mitigation', $w . 'index.php', $fre_nocreds, false);
fre_rt('canal sin credenciales + sesión => pasa', 'authenticated_admin_context', '/wp-json/siem-wordpress/v1/x', $w . 'index.php', $fre_nocreds, true);
fre_rt('canal sin credenciales, plain permalinks /wp-json/siem-wordpress/v1/?p=1 => JSON 403', 'rest', '/wp-json/siem-wordpress/v1/?p=1', $w . 'index.php', $fre_nocreds, false);
fre_rt('/sso sin credenciales => control_channel', 'control_channel', '/wp-json/siem-wordpress/v1/sso?token=abc', $w . 'index.php', $fre_nocreds, false, '/', 0);
fre_rt('/sso por rest_route sin credenciales => control_channel', 'control_channel', '/?rest_route=/siem-wordpress/v1/sso&token=abc', $w . 'index.php', $fre_nocreds, false, '/', 0);
fre_rt('/sso/extra sin credenciales => JSON 403', 'rest', '/wp-json/siem-wordpress/v1/sso/extra', $w . 'index.php', $fre_nocreds, false);
fre_rt('/wp-json/siem-wordpress/v1/x?rest_route=/wp/v2/users', 'rest', '/wp-json/siem-wordpress/v1/x?rest_route=/wp/v2/users', $w . 'index.php', $front);
fre_rt('POST rest_route=/wp/v2/users sobre /wp-json/siem-wordpress/v1/x', 'rest', '/wp-json/siem-wordpress/v1/x', $w . 'index.php', $front + array('post_rest_route' => '/wp/v2/users'));
fre_rt('GET/POST rest_route en conflicto', 'rest', '/?rest_route=/siem-wordpress/v1/x', $w . 'index.php', $front + array('post_rest_route' => '/siem-wordpress/v1/y'));
fre_rt('path REST anclado aunque no haya WP_USE_THEMES', 'control_channel', '/wp-json/siem-wordpress/v1/x', '/srv/other/router.php');
fre_rt('REST_REQUEST definido', 'rest', '/algo', $w . 'index.php', array('rest_request' => true));
fre_rt('home /blog/: /blog/wp-json/siem-wordpress/v1/x', 'control_channel', '/blog/wp-json/siem-wordpress/v1/x', $w . 'index.php', $front, false, '/blog/');
fre_rt('home /blog/: /blog/wp-json/wp/v2/users', 'rest', '/blog/wp-json/wp/v2/users', $w . 'index.php', $front, false, '/blog/');
fre_rt('home /blog/: /otro/wp-json/siem-wordpress/v1/x', 'none', '/otro/wp-json/siem-wordpress/v1/x', $w . 'index.php', $front, false, '/blog/');
fre_rt('.. en la ruta REST', 'none', '/wp-json/siem-wordpress/v1/../../wp/v2/users', $w . 'index.php', $front, true, '/', 0);
fre_rt('/wp-content/uploads/wp-admin/x.php', 'none', '/wp-content/uploads/wp-admin/x.php', $w . 'wp-content/uploads/wp-admin/x.php', array(), true, '/', 0);
fre_rt('bool en vez de callable', 'authenticated_admin_context', '/wp-admin/', $w . 'wp-admin/index.php', array('is_admin' => true), true);
$fre_src = (string) file_get_contents($fre_repo . '/includes/class-mitigation-manager.php');
fre_check('B early_blocking_check no exime por subcadena de REQUEST_URI', strpos($fre_src, "strpos(\$request_uri, '/wp-admin')") === false && strpos($fre_src, "strpos(\$request_uri, '/wp-json/')") === false);

/* ------------------------------------------------------------------ */
/* C. early_blocking_check real (subproceso, clase sin el corte de CLI) */
/* ------------------------------------------------------------------ */
echo "\n== C. early_blocking_check end-to-end ==\n";

function fre_runtime($label, $ctx, $expect) {
    $ctx = array_merge(array('ip' => '192.0.2.10', 'home' => '/', 'session' => false), $ctx);
    $env = array('FRE_CTX' => json_encode($ctx), 'PATH' => (string) getenv('PATH'));
    $pipes = array();
    $process = proc_open(escapeshellarg(PHP_BINARY) . ' ' . escapeshellarg(__FILE__) . ' runtime-child', array(0 => array('pipe', 'r'), 1 => array('pipe', 'w'), 2 => array('pipe', 'w')), $pipes, null, $env);
    fclose($pipes[0]);
    $out = stream_get_contents($pipes[1]);
    $err = stream_get_contents($pipes[2]);
    fclose($pipes[1]);
    fclose($pipes[2]);
    $code = proc_close($process);
    $outcomes = array(
        'html' => strpos($out, 'Access Denied') !== false && strpos($out, 'PASSED_THROUGH') === false,
        'json' => strpos($out, '{"code":"ip_blocked"') !== false && strpos($out, 'PASSED_THROUGH') === false,
        'pass' => strpos($out, 'PASSED_THROUGH') !== false && strpos($out, 'Access Denied') === false,
    );
    fre_check("C $label => $expect", $code === 0 && $outcomes[$expect], 'rc=' . $code . ' out=' . substr($out, 0, 160) . ' err=' . substr($err, 0, 200));
    return $out;
}

$w_idx = array('REQUEST_URI' => '/', 'SCRIPT_FILENAME' => '/srv/wp/index.php');
fre_runtime('IP bloqueada en /', array('wp_use_themes' => true, 'server' => $w_idx), 'html');
$fre_out = fre_runtime('IP no bloqueada en /', array('ip' => '198.51.100.7', 'wp_use_themes' => true, 'server' => $w_idx), 'pass');
fre_check('C IP no bloqueada no valida la cookie', strpos($fre_out, 'SESSION_CHECK') === false);
fre_runtime('/wp-login.php/wp-admin', array('server' => array('REQUEST_URI' => '/wp-login.php/wp-admin', 'SCRIPT_FILENAME' => '/srv/wp/wp-login.php')), 'html');
fre_runtime('/wp-json/wp/v2/users sin sesión', array('wp_use_themes' => true, 'server' => array('REQUEST_URI' => '/wp-json/wp/v2/users', 'SCRIPT_FILENAME' => '/srv/wp/index.php')), 'json');
fre_runtime('/wp-json/wp/v2/users con sesión', array('wp_use_themes' => true, 'session' => true, 'server' => array('REQUEST_URI' => '/wp-json/wp/v2/users', 'SCRIPT_FILENAME' => '/srv/wp/index.php')), 'pass');
// Core always sends x-site-id + x-siemwp-token (or a signature): only then is the channel exempt.
$fre_creds = array('HTTP_X_SITE_ID' => 'site-fre', 'HTTP_X_SIEMWP_TOKEN' => 'tok-fre');
$fre_out = fre_runtime('/wp-json/siem-wordpress/v1/receive-mitigation', array('wp_use_themes' => true, 'server' => $fre_creds + array('REQUEST_URI' => '/wp-json/siem-wordpress/v1/receive-mitigation', 'SCRIPT_FILENAME' => '/srv/wp/index.php')), 'pass');
fre_check('C el canal SIEM no valida la cookie', strpos($fre_out, 'SESSION_CHECK') === false);
fre_runtime('/?rest_route=/siem-wordpress/v1/receive-mitigation', array('wp_use_themes' => true, 'server' => $fre_creds + array('REQUEST_URI' => '/?rest_route=/siem-wordpress/v1/receive-mitigation', 'QUERY_STRING' => 'rest_route=/siem-wordpress/v1/receive-mitigation', 'SCRIPT_FILENAME' => '/srv/wp/index.php')), 'pass');
fre_runtime('canal con firma HMAC (connection-health)', array('wp_use_themes' => true, 'server' => array('HTTP_X_SITE_ID' => 'site-fre', 'HTTP_X_SIGNATURE' => 'abc', 'REQUEST_URI' => '/wp-json/siem-wordpress/v1/connection-health', 'SCRIPT_FILENAME' => '/srv/wp/index.php')), 'pass');
fre_runtime('canal sin credenciales => JSON 403', array('wp_use_themes' => true, 'server' => array('REQUEST_URI' => '/wp-json/siem-wordpress/v1/receive-mitigation', 'SCRIPT_FILENAME' => '/srv/wp/index.php')), 'json');
fre_runtime('canal con token incorrecto => JSON 403', array('wp_use_themes' => true, 'server' => array('HTTP_X_SITE_ID' => 'site-fre', 'HTTP_X_SIEMWP_TOKEN' => 'nope', 'REQUEST_URI' => '/wp-json/siem-wordpress/v1/receive-mitigation', 'SCRIPT_FILENAME' => '/srv/wp/index.php')), 'json');
fre_runtime('canal con site_id ajeno => JSON 403', array('wp_use_themes' => true, 'server' => array('HTTP_X_SITE_ID' => 'other', 'HTTP_X_SIEMWP_TOKEN' => 'tok-fre', 'REQUEST_URI' => '/wp-json/siem-wordpress/v1/receive-mitigation', 'SCRIPT_FILENAME' => '/srv/wp/index.php')), 'json');
fre_runtime('plain permalinks: /wp-json/siem-wordpress/v1/?p=1 sin credenciales => JSON 403', array('wp_use_themes' => true, 'server' => array('REQUEST_URI' => '/wp-json/siem-wordpress/v1/?p=1', 'QUERY_STRING' => 'p=1', 'SCRIPT_FILENAME' => '/srv/wp/index.php')), 'json');
fre_runtime('/sso sin credenciales => pasa', array('wp_use_themes' => true, 'server' => array('REQUEST_URI' => '/wp-json/siem-wordpress/v1/sso?token=abc', 'QUERY_STRING' => 'vt=abc', 'SCRIPT_FILENAME' => '/srv/wp/index.php')), 'pass');
$fre_ajax = array('REQUEST_URI' => '/wp-admin/admin-ajax.php', 'SCRIPT_FILENAME' => '/srv/wp/wp-admin/admin-ajax.php');
fre_runtime('admin-ajax sin sesión', array('doing_ajax' => true, 'wp_admin' => true, 'server' => $fre_ajax), 'html');
$fre_out = fre_runtime('admin-ajax con sesión', array('doing_ajax' => true, 'wp_admin' => true, 'session' => true, 'server' => $fre_ajax), 'pass');
fre_check('C la cookie se valida una sola vez', substr_count($fre_out, 'SESSION_CHECK') === 1);
fre_runtime('/pagina/wp-admin?evil=1', array('wp_use_themes' => true, 'session' => true, 'server' => array('REQUEST_URI' => '/pagina/wp-admin?evil=1', 'SCRIPT_FILENAME' => '/srv/wp/index.php')), 'html');

/* ------------------------------------------------------------------ */
/* D. Bootstrap real como auto_prepend_file + ubicación de blocks.php   */
/* ------------------------------------------------------------------ */
echo "\n== D. bootstrap auto_prepend_file real ==\n";

function fre_rmtree($path) {
    if (is_file($path) || is_link($path)) { @unlink($path); return; }
    foreach ((array) @scandir($path) as $entry) {
        if ($entry !== '.' && $entry !== '..') { fre_rmtree($path . '/' . $entry); }
    }
    @rmdir($path);
}

$fre_root = rtrim(sys_get_temp_dir(), '/\\') . '/siem-wordpress-fre-' . bin2hex(random_bytes(6));
$fre_fw = $fre_root . '/wp-content/plugins/siem-wordpress/firewall';
$fre_bootstrap = str_replace("\r\n", "\n", (string) file_get_contents($fre_repo . '/firewall/bootstrap.php'));
$fre_bootstrap = str_replace("if (PHP_SAPI === 'cli') {\n            return;\n        }", "if (false) {\n            return;\n        }", $fre_bootstrap, $fre_cli_cut);
$fre_setup = $fre_cli_cut === 1
    && @mkdir($fre_fw, 0700, true)
    && @mkdir($fre_root . '/wp-content/plugins/siem-wordpress/includes', 0700, true)
    && @mkdir($fre_root . '/wp-admin', 0700, true)
    && copy($fre_repo . '/includes/ip-target.php', $fre_root . '/wp-content/plugins/siem-wordpress/includes/ip-target.php')
    && file_put_contents($fre_fw . '/bootstrap.php', $fre_bootstrap) !== false
    && file_put_contents($fre_root . '/wp-load.php', "<?php\n") !== false;
foreach (array('index.php', 'wp-login.php', 'xmlrpc.php', 'wp-cron.php', 'wp-admin/admin-ajax.php') as $fre_entry) {
    $fre_setup = $fre_setup && file_put_contents($fre_root . '/' . $fre_entry, "<?php echo 'ENTRY_REACHED';\n") !== false;
}
fre_check('D fixture WordPress mínima creada', $fre_setup);

$fre_uploads_dir = $fre_root . '/wp-content/uploads/siem-wordpress-data/firewall';
$fre_content_dir = $fre_root . '/wp-content/siem-wordpress-data/firewall';
function fre_write_blocks($dir, $blocked, $mtime) {
    if (!is_dir($dir)) { mkdir($dir, 0700, true); }
    $state = array('whitelist' => array(), 'blocked_ips' => $blocked ? array('192.0.2.10' => array('expires_at' => 0)) : array());
    file_put_contents($dir . '/blocks.php', '<?php return ' . var_export($state, true) . ';');
    touch($dir . '/blocks.php', $mtime);
    clearstatcache();
}
function fre_prepend($label, $entry, $uri, $expect, $query = '') {
    global $fre_root, $fre_fw;
    $env = array('REMOTE_ADDR' => '192.0.2.10', 'REQUEST_URI' => $uri, 'QUERY_STRING' => $query, 'PATH' => (string) getenv('PATH'));
    $pipes = array();
    $process = proc_open(
        escapeshellarg(PHP_BINARY) . ' -d auto_prepend_file=' . escapeshellarg($fre_fw . '/bootstrap.php') . ' ' . escapeshellarg($fre_root . '/' . $entry),
        array(0 => array('pipe', 'r'), 1 => array('pipe', 'w'), 2 => array('pipe', 'w')),
        $pipes, $fre_root, $env
    );
    fclose($pipes[0]);
    $out = stream_get_contents($pipes[1]);
    $err = stream_get_contents($pipes[2]);
    fclose($pipes[1]);
    fclose($pipes[2]);
    $code = proc_close($process);
    $outcomes = array(
        'html' => strpos($out, 'Access Denied') !== false && strpos($out, 'ENTRY_REACHED') === false,
        'json' => strpos($out, '{"code":"ip_blocked"') !== false && strpos($out, 'ENTRY_REACHED') === false,
        'pass' => $out === 'ENTRY_REACHED',
    );
    fre_check("D $label => $expect", $code === 0 && $outcomes[$expect], 'rc=' . $code . ' out=' . substr($out, 0, 120) . ' err=' . substr($err, 0, 200));
}

if ($fre_setup) {
    $fre_now = time();
    // Ubicación normal (SIEMWP_Storage en modo disco): uploads/siem-wordpress-data/.
    fre_write_blocks($fre_uploads_dir, true, $fre_now);
    fre_prepend('blocks.php sólo en uploads/: / bloqueado', 'index.php', '/', 'html');
    fre_prepend('/wp-login.php', 'wp-login.php', '/wp-login.php', 'html');
    fre_prepend('/wp-login.php/wp-admin (PATH_INFO)', 'wp-login.php', '/wp-login.php/wp-admin', 'html');
    fre_prepend('/xmlrpc.php/wp-admin', 'xmlrpc.php', '/xmlrpc.php/wp-admin', 'html');
    fre_prepend('/pagina/wp-admin?x=1', 'index.php', '/pagina/wp-admin?x=1', 'html', 'x=1');
    fre_prepend('/wp-cron.php', 'wp-cron.php', '/wp-cron.php', 'pass');
    fre_prepend('/wp-admin/admin-ajax.php (decide la capa WP)', 'wp-admin/admin-ajax.php', '/wp-admin/admin-ajax.php', 'pass');
    fre_prepend('/?rest_route=/siem-wordpress/v1/receive-mitigation', 'index.php', '/?rest_route=/siem-wordpress/v1/receive-mitigation', 'pass', 'rest_route=/siem-wordpress/v1/receive-mitigation');
    fre_prepend('/?rest_route=/wp/v2/users', 'index.php', '/?rest_route=/wp/v2/users', 'json', 'rest_route=/wp/v2/users');
    // Fallback directo del manager: wp-content/siem-wordpress-data/.
    fre_rmtree($fre_root . '/wp-content/uploads');
    fre_write_blocks($fre_content_dir, true, $fre_now);
    fre_prepend('blocks.php sólo en wp-content/: / bloqueado', 'index.php', '/', 'html');
    // Ambos: gana el escrito más recientemente.
    fre_write_blocks($fre_uploads_dir, false, $fre_now + 60);
    fre_prepend('ambos, uploads/ más reciente sin bloqueo => pasa', 'index.php', '/', 'pass');
    fre_write_blocks($fre_content_dir, true, $fre_now + 120);
    fre_prepend('ambos, wp-content/ más reciente con bloqueo => bloquea', 'index.php', '/', 'html');
}
fre_rmtree($fre_root);

echo "\n$fre_checks checks, $fre_failures failures\n";
exit($fre_failures === 0 ? 0 : 1);
