<?php
/**
 * Regresión del login oculto ("Rename login"):
 *  - /?siem-wordpress-login=1 no muestra el formulario en ningún modo; el modo
 *    compatibilidad (sin permalinks bonitos) usa /?siem-wordpress-login=<token por
 *    sitio>, y las entradas legítimas (slug por rewrite, fichero de entrada,
 *    regla .htaccess) siguen funcionando.
 *  - El slug nunca puede sacar el entrypoint físico fuera de la raíz web.
 *
 * Parte A: tests unitarios in-process (Reflection).
 * Parte B: requests HTTP reales contra `php -S` + tests/login-router.php,
 *          porque filter_input(INPUT_GET) solo funciona en SAPI web y
 *          load_login_screen()/send_404_and_exit() terminan con exit.
 *
 *   php tests/login-hidden-access.php
 */

$docroot = rtrim(sys_get_temp_dir(), '/') . '/siem-wordpress-login-test-' . getmypid();

function login_test_rrmdir($dir) {
    if (!is_dir($dir)) {
        return;
    }
    foreach (array_diff((array) scandir($dir), array('.', '..')) as $item) {
        $path = $dir . '/' . $item;
        if (is_dir($path) && !is_link($path)) {
            login_test_rrmdir($path);
        } else {
            @unlink($path);
        }
    }
    @rmdir($dir);
}

login_test_rrmdir($docroot);
mkdir($docroot, 0755, true);
define('ABSPATH', $docroot . '/');

require __DIR__ . '/login-wp-env.php';

$GLOBALS['siemwp_test_logged_in'] = false;

$checks = 0;
$failures = 0;
function check_login($ok, $label, $detail = '') {
    global $checks, $failures;
    $checks++;
    if ($ok) {
        echo "PASS $label\n";
        return;
    }
    $failures++;
    fwrite(STDERR, "FAIL $label" . ($detail !== '' ? "\n     -> $detail" : '') . "\n");
}

function login_call($object, $method, ...$args) {
    $reflection = new ReflectionMethod('SIEMWP_Static_Security', $method);
    if (PHP_VERSION_ID < 80100) { $reflection->setAccessible(true); }
    return $reflection->invoke($object, ...$args);
}

const LOGIN_SLUG = 'secret-login';
$verified_signature = md5(strtolower('https://shop.example|' . LOGIN_SLUG));
$expected_token = substr(hash_hmac('sha256', 'siem-wordpress-login-fallback|' . LOGIN_SLUG, wp_salt('auth')), 0, 24);

function login_set_state($settings, $pretty) {
    update_option(SIEMWP_Static_Security::OPTION_NAME, $settings);
    update_option('permalink_structure', $pretty ? '/%postname%/' : '');
    SIEMWP_Static_Security::flush_settings_cache();
}

$enabled_settings = array('rename_login_enabled' => true, 'rename_login_slug' => LOGIN_SLUG);
$security = (new ReflectionClass('SIEMWP_Static_Security'))->newInstanceWithoutConstructor();

/* ================================================================== */
/* Parte A — unitarios                                                 */
/* ================================================================== */

echo "--- sanitize_login_slug ---\n";
$slug_cases = array(
    '../../x'     => 'x',
    '..'          => SIEMWP_Static_Security::DEFAULT_LOGIN_SLUG,
    '.'           => SIEMWP_Static_Security::DEFAULT_LOGIN_SLUG,
    'a/../b'      => 'a/b',
    './x'         => 'x',
    'a..b'        => 'a..b',     // a plain name: only the exact "." / ".." segments traverse
    'x/.../y'     => 'x/.../y',
    '..\\..\\x'   => '....x',    // "\" se elimina => "....x", un nombre literal, no un segmento ".."
    'mi-login'    => 'mi-login',
    'mi login/2'  => 'mi-login/2',
    ' Mi Login '  => 'Mi-Login',
    '/acceso/'    => 'acceso',
    '.hidden'     => '.hidden',
    'v1.2~x_y'    => 'v1.2~x_y',
    ''            => SIEMWP_Static_Security::DEFAULT_LOGIN_SLUG,
);
foreach ($slug_cases as $input => $expected) {
    $actual = login_call($security, 'sanitize_login_slug', $input);
    check_login($actual === $expected, "sanitize_login_slug('$input') === '$expected'", "got '$actual'");
    $again = login_call($security, 'sanitize_login_slug', $actual);
    check_login($again === $actual, "sanitize_login_slug is idempotent for '$actual'", "got '$again'");
}

echo "--- entrypoint never leaves the web root ---\n";
$lexical_cases = array(
    array('/var/www/html/../x', '/var/www/html/', false),
    array('/var/www/html/x', '/var/www/html', true),
    array('/var/www/html/a/./b', '/var/www/html/', true),
    array('/var/www/html', '/var/www/html/', false),
    array('/var/www/htmlx/a', '/var/www/html', false),
    array('/var/www/html/a/../../html/b', '/var/www/html/', true),
    array('/var/www/html/a/../../other/b', '/var/www/html/', false),
    array('C:\\sites\\wp\\login', 'C:/sites/wp/', true),
    array('C:\\sites\\wp\\..\\login', 'C:/sites/wp/', false),
    array('/login', '/', true),
);
foreach ($lexical_cases as $case) {
    $actual = login_call($security, 'is_path_inside_directory', $case[0], $case[1]);
    check_login($actual === $case[2], 'is_path_inside_directory(' . $case[0] . ', ' . $case[1] . ') === ' . var_export($case[2], true));
}

foreach (array('../../x', '..', 'a/../../../b', 'x/../../..', '....//....//etc', LOGIN_SLUG, 'a/b/c') as $slug) {
    $paths = login_call($security, 'get_login_entrypoint_paths', $slug);
    $dir = str_replace('\\', '/', $paths['dir']);
    $has_dot_segment = preg_match('#(^|/)\.{1,2}(/|$)#', substr($dir, strlen(ABSPATH))) === 1;
    check_login(strpos($dir, ABSPATH) === 0 && !$has_dot_segment && strlen($dir) > strlen(ABSPATH), "entrypoint dir for '$slug' stays inside home", $dir);
    check_login($paths['depth'] === count(explode('/', $paths['slug'])) + 1, "entrypoint depth matches slug '$slug'");
}

// ensure_login_entrypoint() con un slug de traversal: nada fuera del docroot.
$escape_name = 'siem-wordpress-escape-probe-' . getmypid();
$escape_targets = array(dirname($docroot) . '/' . $escape_name, dirname(dirname($docroot)) . '/' . $escape_name);
login_call($security, 'ensure_login_entrypoint', '../../' . $escape_name);
foreach ($escape_targets as $target) {
    $escaped = file_exists($target);
    check_login(!$escaped, "ensure_login_entrypoint('../../...') writes nothing at $target");
    if ($escaped) {
        @unlink($target . '/index.php');
        @rmdir($target);
    }
}
check_login(is_file($docroot . '/' . $escape_name . '/index.php'), 'traversal slug is confined to the web root');
login_test_rrmdir($docroot . '/' . $escape_name);

echo "--- validation tells the admin/panel ---\n";
$validation = login_call($security, 'validate_login_slug_settings', array('rename_login_enabled' => true, 'rename_login_slug' => 'x'), array(), '../../x');
check_login($validation instanceof WP_Error && strpos($validation->get_error_message(), '".."') !== false, 'validate rejects a received slug with ".."');
$validation = login_call($security, 'validate_login_slug_settings', array('rename_login_enabled' => true, 'rename_login_slug' => 'mi-login'), array(), 'mi login');
check_login($validation === true, 'validate keeps accepting slugs the sanitizer only normalizes (spaces)');
$validation = login_call($security, 'validate_login_slug_settings', array('rename_login_enabled' => true, 'rename_login_slug' => 'acceso'), array(), 'acceso!');
check_login($validation === true, 'validate keeps the historical silent cleanup for other characters');
$validation = login_call($security, 'validate_login_slug_settings', array('rename_login_enabled' => false, 'rename_login_slug' => 'x'), array(), '../x');
check_login($validation === true, 'disabling rename login is never blocked');
$validation = login_call($security, 'validate_login_slug_settings', array('rename_login_enabled' => true, 'rename_login_slug' => 'mi-login'), array());
check_login($validation === true, 'two-argument callers keep working');

login_set_state($enabled_settings, true);
$before = get_option(SIEMWP_Static_Security::OPTION_NAME);
$pushed = $security->apply_remote_settings(array('rename_login_enabled' => true, 'rename_login_slug' => '../../evil'));
check_login($pushed instanceof WP_Error && strpos($pushed->get_error_message(), '".."') !== false, 'panel push with ".." slug is rejected with a clear error');
check_login(get_option(SIEMWP_Static_Security::OPTION_NAME) === $before, 'rejected push leaves the settings untouched');
$saved = $security->save_settings(array('rename_login_enabled' => '1', 'rename_login_slug' => 'a/../b'));
check_login($saved instanceof WP_Error, 'admin form save with ".." slug is rejected');

$pushed = $security->apply_remote_settings(array('rename_login_enabled' => true, 'rename_login_slug' => 'Mi Login'));
check_login(is_array($pushed) && $pushed['rename_login_slug'] === 'Mi-Login', 'panel push with spaces still succeeds (normalized slug)');
login_test_rrmdir($docroot . '/Mi-Login');

// Slug heredado con ".." ya guardado: un push que no trae slug no se bloquea.
update_option(SIEMWP_Static_Security::OPTION_NAME, array('rename_login_enabled' => true, 'rename_login_slug' => '../legacy'));
SIEMWP_Static_Security::flush_settings_cache();
$pushed = $security->apply_remote_settings(array('disable_xmlrpc' => true));
check_login(is_array($pushed) && $pushed['rename_login_slug'] === 'legacy', 'push without slug over a legacy ".." slug succeeds and heals it');
login_test_rrmdir($docroot . '/legacy');

echo "--- login URLs per mode ---\n";
// Fallback: sin permalinks bonitos, sin fichero, sin .htaccess.
login_set_state($enabled_settings, false);
$token = login_call($security, 'get_login_fallback_token', LOGIN_SLUG);
check_login($token === $expected_token && preg_match('/^[0-9a-f]{24}$/', $token) === 1, 'fallback token is the per-site HMAC (24 hex)');
check_login($token !== login_call($security, 'get_login_fallback_token', 'otro-login'), 'fallback token depends on the slug');
$url = login_call($security, 'get_login_entrypoint_url', LOGIN_SLUG);
check_login($url === 'https://shop.example/?siem-wordpress-login=' . $expected_token, 'fallback entry URL carries the token', $url);
check_login(strpos($url, 'siem-wordpress-login=1') === false, 'fallback entry URL never uses the public flag 1');
check_login($security->get_public_login_url() === $url, 'get_public_login_url() matches the entry URL');
check_login($security->filter_login_url('https://shop.example/wp-login.php', '', false) === $url, 'login_url filter hands out the token URL in fallback mode');
check_login($security->filter_login_site_url('https://shop.example/wp-login.php', 'wp-login.php', 'login') === $url, 'site_url filter hands out the token URL in fallback mode');
check_login(strpos($security->filter_login_url('x', 'https://shop.example/wp-admin/', true), $url . '&redirect_to=') === 0, 'login_url keeps redirect_to/reauth on the token URL');

$instance = SIEMWP_Static_Security::get_instance(); // registra filtros reales
check_login(wp_login_url() === $url, 'wp_login_url() returns the token URL in fallback mode', wp_login_url());

// Rewrite de WordPress (permalinks bonitos).
login_set_state($enabled_settings, true);
check_login(login_call($security, 'get_login_entrypoint_url', LOGIN_SLUG) === 'https://shop.example/' . LOGIN_SLUG . '/', 'pretty permalinks: entry URL is the slug');
check_login(wp_login_url() === 'https://shop.example/' . LOGIN_SLUG . '/', 'wp_login_url() returns the slug with pretty permalinks');
$GLOBALS['siemwp_login_test_rewrites'] = array();
$security->register_login_rewrite_rule();
check_login(isset($GLOBALS['siemwp_login_test_rewrites']['^secret\-login/?$']) && $GLOBALS['siemwp_login_test_rewrites']['^secret\-login/?$'] === 'index.php?siem-wordpress-login=1', 'WordPress rewrite rule unchanged for a normal slug');

// Fichero de entrada físico real (generado por el plugin).
login_set_state($enabled_settings, false);
check_login(login_call($security, 'ensure_login_entrypoint', LOGIN_SLUG) === true, 'entrypoint file created for the slug');
$entry_file = $docroot . '/' . LOGIN_SLUG . '/index.php';
$entry_contents = (string) @file_get_contents($entry_file);
check_login(strpos($entry_contents, 'SIEM WordPress Login Entry v2') !== false, 'entrypoint file has the v2 marker');
check_login(login_call($security, 'get_login_entrypoint_url', LOGIN_SLUG) === 'https://shop.example/' . LOGIN_SLUG . '/', 'entry file: entry URL is the slug even without pretty permalinks');
check_login(wp_login_url() === 'https://shop.example/' . LOGIN_SLUG . '/', 'wp_login_url() returns the slug with the entry file');
unlink($entry_file);
rmdir(dirname($entry_file));

// Regla .htaccess (Apache), con el mismo formato que sync_login_htaccess_rule().
// preg_quote() escapa "-" y "." del slug; ese caso se cubre más abajo con
// LOGIN_SLUG ("hyphenated slug").
function login_htaccess_rule($slug) {
    return "# BEGIN SIEM WordPress Login URL\n<IfModule mod_rewrite.c>\nRewriteEngine On\nRewriteRule ^" . preg_quote($slug, '/') . "/?\$ index.php?siem-wordpress-login=1 [QSA,L]\n</IfModule>\n# END SIEM WordPress Login URL\n";
}
$htaccess_slug = 'acceso';
$htaccess_settings = array('rename_login_enabled' => true, 'rename_login_slug' => $htaccess_slug);
login_set_state($htaccess_settings, false);
file_put_contents($docroot . '/.htaccess', login_htaccess_rule($htaccess_slug));
check_login(login_call($security, 'get_login_entrypoint_url', $htaccess_slug) === 'https://shop.example/' . $htaccess_slug . '/', '.htaccess rule: entry URL is the slug');
check_login(wp_login_url() === 'https://shop.example/' . $htaccess_slug . '/', 'wp_login_url() returns the slug with the .htaccess rule');
unlink($docroot . '/.htaccess');

echo "--- reset link and redirects of the renamed login ---\n";
// The reset email must carry a plain "&" (no esc_url in the site_url filters)
// and "lost password" must not end in /<slug>/wp-login.php (404).
login_set_state($enabled_settings, true);
$slug_url = 'https://shop.example/' . LOGIN_SLUG . '/';
$reset_path = 'wp-login.php?login=' . rawurlencode('test user') . '&key=AbC123&action=rp';
$reset = $security->filter_login_network_site_url('https://shop.example/' . $reset_path, $reset_path, 'login');
check_login($reset === $slug_url . '?login=test%20user&key=AbC123&action=rp', 'reset link keeps plain "&" and the encoded query', $reset);
$rt_path = 'wp-login.php?action=lostpassword&redirect_to=' . urlencode('https://shop.example/?a=1&b=2');
$rt = $security->filter_login_site_url('https://shop.example/' . $rt_path, $rt_path, 'login', null);
check_login($rt === $slug_url . '?action=lostpassword&redirect_to=' . urlencode('https://shop.example/?a=1&b=2'), 'redirect_to keeps its own encoded "&"', $rt);
foreach (array('filter_login_url', 'filter_core_login_url', 'filter_login_redirect') as $raw_method) {
    $raw_reflection = new ReflectionMethod('SIEMWP_Static_Security', $raw_method);
    $raw_lines = file($raw_reflection->getFileName());
    $raw_source = implode('', array_slice($raw_lines, $raw_reflection->getStartLine() - 1, $raw_reflection->getEndLine() - $raw_reflection->getStartLine() + 1));
    $calls_esc_url = false;
    foreach (token_get_all('<?php ' . $raw_source) as $raw_token) {
        if (is_array($raw_token) && $raw_token[0] === T_STRING && strtolower($raw_token[1]) === 'esc_url') {
            $calls_esc_url = true; // comments are T_COMMENT, so only code counts
        }
    }
    check_login(!$calls_esc_url, $raw_method . '() returns a raw URL (no esc_url for HTML)');
}

$_SERVER['REQUEST_URI'] = '/' . LOGIN_SLUG . '/?action=lostpassword';
$redirect_cases = array(
    array('/' . LOGIN_SLUG . '/wp-login.php?checkemail=confirm', $slug_url . '?checkemail=confirm', 'lost password confirmation goes to the slug'),
    array('wp-login.php?checkemail=registered', $slug_url . '?checkemail=registered', 'relative registration confirmation goes to the slug'),
    array('https://shop.example/wp-login.php?checkemail=confirm', $slug_url . '?checkemail=confirm', 'absolute same-site wp-login.php goes to the slug'),
    array('https://otra.example/wp-login.php?checkemail=confirm', 'https://otra.example/wp-login.php?checkemail=confirm', 'another host is left alone'),
    array('https://shop.example/wp-admin/', 'https://shop.example/wp-admin/', 'non-login redirect is left alone'),
    array('/wp-login.php?siem-wordpress-login=1&action=rp', '/wp-login.php?siem-wordpress-login=1&action=rp', 'internal siem-wordpress-login redirect is left alone'),
);
foreach ($redirect_cases as $redirect_case) {
    $got = $security->filter_login_redirect($redirect_case[0], 302);
    check_login($got === $redirect_case[1], 'from the slug: ' . $redirect_case[2], $got);
}
foreach (array('/wp-login.php?action=lostpassword', '/wp-login.php?action=rp&key=x&login=y') as $direct_uri) {
    $_SERVER['REQUEST_URI'] = $direct_uri;
    $got = $security->filter_login_redirect('/wp-login.php?checkemail=confirm', 302);
    check_login($got === '/wp-login.php?checkemail=confirm', 'direct ' . $direct_uri . ': redirect not rewritten (slug stays hidden)', $got);
}
// The filter must be really hooked (get_instance() above).
check_login(!empty($GLOBALS['siemwp_test_filters']['wp_redirect']), 'filter_login_redirect is hooked to wp_redirect');
$_SERVER['REQUEST_URI'] = '/' . LOGIN_SLUG . '/?action=lostpassword';
$got = apply_filters('wp_redirect', 'wp-login.php?checkemail=confirm', 302);
check_login($got === $slug_url . '?checkemail=confirm', 'wp_redirect hook: confirmation from the slug goes to the slug', $got);
// WordPress installed in a subdirectory (home = /blog).
$GLOBALS['siemwp_test_home_base'] = 'https://shop.example/blog';
$_SERVER['REQUEST_URI'] = '/blog/' . LOGIN_SLUG . '/?action=lostpassword';
$got = $security->filter_login_redirect('wp-login.php?checkemail=confirm', 302);
check_login($got === 'https://shop.example/blog/' . LOGIN_SLUG . '/?checkemail=confirm', 'subdirectory install: confirmation goes to /blog/<slug>/', $got);
$_SERVER['REQUEST_URI'] = '/blog/wp-login.php?action=lostpassword';
$got = $security->filter_login_redirect('/blog/wp-login.php?checkemail=confirm', 302);
check_login($got === '/blog/wp-login.php?checkemail=confirm', 'subdirectory install: direct wp-login.php is not rewritten', $got);
unset($GLOBALS['siemwp_test_home_base']);
login_set_state($enabled_settings, false);
$_SERVER['REQUEST_URI'] = '/?siem-wordpress-login=' . $expected_token . '&action=lostpassword';
$_GET['siem-wordpress-login'] = $expected_token;
$got = $security->filter_login_redirect('/wp-login.php?checkemail=confirm', 302);
check_login($got === 'https://shop.example/?siem-wordpress-login=' . $expected_token . '&checkemail=confirm', 'compatibility mode: confirmation goes to the token URL', $got);
$_GET['siem-wordpress-login'] = '1';
$got = $security->filter_login_redirect('/wp-login.php?checkemail=confirm', 302);
check_login($got === '/wp-login.php?checkemail=confirm', 'compatibility mode: the public flag 1 does not reveal the token URL', $got);
unset($_GET['siem-wordpress-login'], $_SERVER['REQUEST_URI']);
login_set_state(array('rename_login_enabled' => false, 'rename_login_slug' => LOGIN_SLUG), true);
// Request through the slug path, so only the rename_login_enabled guard can stop the rewrite.
$_SERVER['REQUEST_URI'] = '/' . LOGIN_SLUG . '/?action=lostpassword';
check_login($security->filter_login_redirect('/wp-login.php?checkemail=confirm', 302) === '/wp-login.php?checkemail=confirm', 'rename disabled: redirect untouched');
unset($_SERVER['REQUEST_URI']);

echo "--- hidden login does not leak the slug ---\n";
login_set_state($enabled_settings, true);
update_option(SIEMWP_Static_Security::LOGIN_ROUTE_VERIFIED_OPTION, $verified_signature);
$GLOBALS['siemwp_test_logged_in'] = false;

// Home-relative path (subdirectory installs).
$GLOBALS['siemwp_test_home_base'] = 'https://shop.example/blog';
foreach (array('/blog' => '', '/blog/' => '', '/blog/secret-login/' => 'secret-login', '/blogger/secret-login' => 'blogger/secret-login', '/blog/x/../secret-login' => 'x/../secret-login', '/secret-login/' => 'secret-login') as $rel_uri => $rel_expected) {
    $_SERVER['REQUEST_URI'] = $rel_uri;
    $rel_got = login_call($security, 'get_home_relative_request_path');
    check_login($rel_got === $rel_expected, "home-relative path of $rel_uri is '$rel_expected'", $rel_got);
}
foreach (array('/blog/secret-login/' => true, '/blog/secret-login/index.php' => true, '/blogger/secret-login/' => false, '/blog/secret-login/x' => false) as $rel_uri => $rel_expected) {
    $_SERVER['REQUEST_URI'] = $rel_uri;
    check_login(login_call($security, 'is_renamed_login_request') === $rel_expected, "is_renamed_login_request($rel_uri) is " . ($rel_expected ? 'true' : 'false'));
}
unset($GLOBALS['siemwp_test_home_base']);

// Effective action, as wp-login.php computes it.
$action_cases = array(
    array(array('action' => 'postpass', 'key' => 'x'), array(), 'resetpass'),
    array(array('action' => 'postpass', 'checkemail' => '1'), array(), 'checkemail'),
    array(array('action' => array('x')), array(), 'login'),
    array(array('action' => 'foo'), array(), 'login'),
    array(array('action' => 'lostpassword'), array(), 'lostpassword'),
    array(array('action' => 'postpass'), array('action' => 'login'), 'login'),
    array(array(), array(), 'login'),
);
foreach ($action_cases as $action_case) {
    $_GET = $action_case[0];
    $_REQUEST = array_merge($action_case[0], $action_case[1]);
    $got = login_call($security, 'get_effective_login_action');
    check_login($got === $action_case[2], 'effective action ' . json_encode($action_case[0]) . ' + POST ' . json_encode($action_case[1]) . ' => ' . $action_case[2], $got);
}
$GLOBALS['siemwp_test_filters']['login_form_foo'] = array('__return_true');
$_GET = $_REQUEST = array('action' => 'foo');
check_login(login_call($security, 'get_effective_login_action') === 'foo', 'effective action keeps a plugin action that has a login_form_ handler');
unset($GLOBALS['siemwp_test_filters']['login_form_foo']);
$_GET = $_REQUEST = array();

// Native wp-login.php URL bypasses the filters, and only while computing it.
$native = login_call($security, 'get_native_login_url');
check_login($native === 'https://shop.example/wp-login.php', 'native login URL is core wp-login.php', $native);
check_login(wp_login_url() === $slug_url, 'after the native URL, wp_login_url() is the slug again', wp_login_url());

// Protected-post form: postpass is not rewritten (it would show the slug to every visitor).
check_login($security->filter_login_site_url('https://shop.example/wp-login.php?action=postpass', 'wp-login.php?action=postpass', 'login_post') === 'https://shop.example/wp-login.php?action=postpass', 'postpass form keeps wp-login.php');
check_login($security->filter_login_site_url('https://shop.example/wp-login.php?action=postpass&x=1', 'wp-login.php?action=postpass&x=1', 'login_post') === $slug_url . '?action=postpass&x=1', 'other postpass variants are still rewritten');
check_login($security->filter_login_site_url('https://shop.example/wp-login.php', 'wp-login.php', 'login') === $slug_url, 'wp-login.php is still rewritten');

// Recovery-mode email link points at core wp-login.php.
$recovery = $security->filter_recovery_mode_begin_url($slug_url . '?action=enter_recovery_mode', 'TOK', 'KEY');
check_login($recovery === 'https://shop.example/wp-login.php?action=enter_recovery_mode&rm_token=TOK&rm_key=KEY', 'recovery link goes to wp-login.php with the tokens', $recovery);
check_login($security->filter_recovery_mode_begin_url('u', '', 'KEY') === 'u', 'recovery link untouched without a token');

// Personal-data request email: confirmation link without the slug.
$request_mail = $security->filter_request_email_confirm_url("Confirm: ###CONFIRM_URL###\n", array('confirm_url' => $slug_url . '?action=confirmaction&request_id=12&confirm_key=AbC123'));
check_login($request_mail === "Confirm: https://shop.example/wp-login.php?action=confirmaction&request_id=12&confirm_key=AbC123\n", 'data request email links to wp-login.php confirmaction', $request_mail);
check_login($security->filter_request_email_confirm_url('no placeholder', array('confirm_url' => $slug_url . '?request_id=1&confirm_key=x')) === 'no placeholder', 'data request email without placeholder untouched');
check_login($security->filter_request_email_confirm_url('###CONFIRM_URL###', array('confirm_url' => $slug_url)) === '###CONFIRM_URL###', 'data request email without request_id untouched');

// auth_redirect() inside wp-admin for an anonymous visitor: native wp-login.php, never the slug.
$expected_reauth = add_query_arg('reauth', '1', add_query_arg('redirect_to', urlencode('https://shop.example/wp-admin/customize.php'), $slug_url));
check_login($security->filter_login_url('x', 'https://shop.example/wp-admin/customize.php', true) === $expected_reauth, 'outside wp-admin, reauth still goes to the slug');

// Guard on redirects to the slug (wp-signup.php, wp-register.php, direct wp-login.php).
// (SCRIPT_NAME-based contexts, wp-signup.php and direct wp-login.php, are covered over HTTP in part B.)
$guard_cases = array(
    array('/index.php', '/wp-register.php', $slug_url . '?action=register', false, true),
    array('/index.php', '/foo/wp-register.php', '/' . LOGIN_SLUG . '/', false, true),
    array('/index.php', '/wp-register.php', 'https://shop.example/registro/', false, false),
    array('/index.php', '/wp-register.php', $slug_url . '?action=register', true, false),
    array('/index.php', '/wp-register.php', 'https://otra.example/' . LOGIN_SLUG . '/', false, false),
    array('/index.php', '/private-page/', $slug_url . '?redirect_to=x', false, false),
    array('/index.php', '/' . LOGIN_SLUG . '/', $slug_url . '?loggedout=true', false, false),
    // Leading slashes: '//wp-register.php' parses as a host, not a path.
    array('/index.php', '//wp-register.php', $slug_url . '?action=register', false, true),
    array('/index.php', '///wp-register.php?x=1', $slug_url . '?action=register', false, true),
    // redirect_canonical() takes the path from HTTP_HOST . REQUEST_URI (X-Forwarded-Host shims).
    array('/index.php', '/', $slug_url . '?action=register', false, true, 'shop.example/wp-register.php?'),
    array('/index.php', '/sample-page/', $slug_url . '?action=register', false, true, 'shop.example/wp-register.php?'),
    array('/index.php', '/sample-page/', $slug_url . '?action=register', false, false, 'shop.example'),
);
foreach ($guard_cases as $guard_case) {
    $_SERVER['SCRIPT_NAME'] = $guard_case[0];
    $_SERVER['REQUEST_URI'] = $guard_case[1];
    $_SERVER['HTTP_HOST'] = isset($guard_case[5]) ? $guard_case[5] : 'shop.example';
    $GLOBALS['siemwp_test_logged_in'] = $guard_case[3];
    $blocked = false;
    try {
        $security->guard_slug_redirect($guard_case[2], 302);
    } catch (SIEMWP_Test_Died $died) {
        $blocked = true;
    }
    check_login($blocked === $guard_case[4], 'guard ' . (isset($guard_case[5]) ? 'Host ' . $guard_case[5] . ' ' : '') . $guard_case[1] . ' -> ' . $guard_case[2] . ($guard_case[3] ? ' (logged in)' : '') . ' is ' . ($guard_case[4] ? 'a 404' : 'left alone'));
}
$GLOBALS['siemwp_test_logged_in'] = false;
unset($_SERVER['HTTP_HOST']);
$allow_flag = new ReflectionProperty('SIEMWP_Static_Security', 'allow_slug_redirect');
if (PHP_VERSION_ID < 80100) { $allow_flag->setAccessible(true); }
$allow_flag->setValue($security, true);
$_SERVER['REQUEST_URI'] = '/wp-register.php';
check_login($security->guard_slug_redirect($slug_url . '?action=rp', 302) === $slug_url . '?action=rp', 'guard lets the deliberate valid-key redirect through');
$allow_flag->setValue($security, false);
// A correct password was just accepted (wp_login fired, current user not yet
// set): core may send the admin to confirm_admin_email on the slug.
$GLOBALS['siemwp_login_test_did_actions']['wp_login'] = 1;
$confirm_location = $slug_url . '?redirect_to=x&action=confirm_admin_email';
check_login($security->guard_slug_redirect($confirm_location, 302) === $confirm_location, 'guard lets the post-login confirm_admin_email redirect through');
unset($GLOBALS['siemwp_login_test_did_actions']['wp_login']);

if (!function_exists('login_hook_registered')) {
    function login_hook_registered($hook, $method) {
        foreach (isset($GLOBALS['siemwp_test_filters'][$hook]) ? (array) $GLOBALS['siemwp_test_filters'][$hook] : array() as $callback) {
            if (is_array($callback) && isset($callback[0], $callback[1]) && $callback[0] instanceof SIEMWP_Static_Security && $callback[1] === $method) {
                return true;
            }
        }
        return false;
    }
}
// The recovery and data-request filters are really hooked.
check_login(login_hook_registered('recovery_mode_begin_url', 'filter_recovery_mode_begin_url'), 'recovery_mode_begin_url is hooked');
check_login(login_hook_registered('user_request_action_email_content', 'filter_request_email_confirm_url'), 'user_request_action_email_content is hooked');
check_login(login_hook_registered('wp_redirect', 'guard_slug_redirect'), 'guard_slug_redirect is hooked to wp_redirect');

// /login & co. (wp_redirect_admin_locations) are removed for anonymous visitors only.
$_SERVER['SCRIPT_NAME'] = '/index.php';
$_SERVER['REQUEST_URI'] = '/login';
$GLOBALS['siemwp_login_test_removed_actions'] = array();
$security->handle_login_access();
check_login(in_array(array('template_redirect', 'wp_redirect_admin_locations', 1000), $GLOBALS['siemwp_login_test_removed_actions'], true), 'anonymous: wp_redirect_admin_locations removed (/login no longer redirects to the slug)');
$GLOBALS['siemwp_test_logged_in'] = true;
$GLOBALS['siemwp_login_test_removed_actions'] = array();
$security->handle_login_access();
check_login(empty($GLOBALS['siemwp_login_test_removed_actions']), 'logged in: wp_redirect_admin_locations kept');
$GLOBALS['siemwp_test_logged_in'] = false;

// Compatibility mode: the language switcher keeps the token.
$compat_flag = new ReflectionProperty('SIEMWP_Static_Security', 'login_entry_is_compat');
if (PHP_VERSION_ID < 80100) { $compat_flag->setAccessible(true); }
ob_start();
$security->print_compat_language_token();
check_login(ob_get_clean() === '', 'no token input outside compatibility mode');
$compat_flag->setValue($security, true);
ob_start();
$security->print_compat_language_token();
$token_input = ob_get_clean();
check_login($token_input === '<input type="hidden" name="siem-wordpress-login" value="' . $expected_token . '" form="language-switcher" />', 'compatibility mode: language switcher carries the token', $token_input);
$compat_flag->setValue($security, false);

// Direct POST: the error screens are trapped on the hook core runs right before re-drawing them.
foreach (array('login' => 'wp_login_errors', 'lostpassword' => 'lost_password', 'retrievepassword' => 'lost_password', 'register' => 'registration_redirect') as $trap_action => $trap_hook) {
    unset($GLOBALS['siemwp_test_filters'][$trap_hook]);
    login_call($security, 'guard_direct_wp_login_post', $trap_action);
    $trapped = !empty($GLOBALS['siemwp_test_filters'][$trap_hook]) && in_array(array($security, 'trap_direct_login_screen'), $GLOBALS['siemwp_test_filters'][$trap_hook], true);
    check_login($trapped, "direct POST $trap_action: error screen trapped on $trap_hook");
    $trap_died = false;
    try {
        $security->trap_direct_login_screen(null);
    } catch (SIEMWP_Test_Died $died) {
        $trap_died = true;
    }
    check_login($trap_died, "direct POST $trap_action: the trap answers 404");
    unset($GLOBALS['siemwp_test_filters'][$trap_hook]);
}

// load_login_screen() declares wp-login.php's variables global.
$screen_ref = new ReflectionMethod('SIEMWP_Static_Security', 'load_login_screen');
$screen_src = implode('', array_slice(file($screen_ref->getFileName()), $screen_ref->getStartLine() - 1, $screen_ref->getEndLine() - $screen_ref->getStartLine() + 1));
foreach (array('$error', '$interim_login', '$action', '$user_login', '$errors', '$redirect_to', '$rp_cookie', '$customize_login') as $global_name) {
    check_login(preg_match('/global [^;]*\\' . $global_name . '\b/', $screen_src) === 1, 'load_login_screen declares ' . $global_name . ' global');
}

// LAST in part A (WP_ADMIN cannot be undefined): auth_redirect inside wp-admin.
define('WP_ADMIN', true);
$_SERVER['REQUEST_URI'] = '/wp-admin/customize.php';
$reauth_url = $security->filter_login_url('x', 'https://shop.example/wp-admin/customize.php', true);
check_login($reauth_url === add_query_arg('reauth', '1', add_query_arg('redirect_to', urlencode('https://shop.example/wp-admin/customize.php'), 'https://shop.example/wp-login.php')), 'wp-admin anonymous auth_redirect goes to wp-login.php, not the slug', $reauth_url);
check_login(strpos($reauth_url, LOGIN_SLUG) === false, 'wp-admin anonymous auth_redirect has no slug');
// The public internal flag must not switch that off. (filter_input does not
// see $_GET in CLI, so this only pins the outcome; the real ?siem-wordpress-login=1
// request is checked over HTTP in part B, /wp-admin/reauth.php.)
$_GET['siem-wordpress-login'] = '1';
$_SERVER['REQUEST_URI'] = '/wp-admin/customize.php?siem-wordpress-login=1';
$flag_reauth = $security->filter_login_url($slug_url, 'https://shop.example/wp-admin/customize.php?siem-wordpress-login=1', true);
check_login(strpos($flag_reauth, LOGIN_SLUG) === false && strpos($flag_reauth, 'https://shop.example/wp-login.php') === 0, 'wp-admin auth_redirect with ?siem-wordpress-login=1 still goes to wp-login.php', $flag_reauth);
unset($_GET['siem-wordpress-login']);
$_SERVER['REQUEST_URI'] = '/wp-admin/customize.php';
check_login($security->filter_login_url('x', '', false) === $slug_url, 'wp-admin: wp_login_url() without reauth is still the slug');
$GLOBALS['siemwp_test_filters']['siemwp_reveal_login_on_auth_redirect'] = array('__return_true');
check_login(strpos($security->filter_login_url('x', 'https://shop.example/wp-admin/', true), $slug_url) === 0, 'siemwp_reveal_login_on_auth_redirect restores the slug');
unset($GLOBALS['siemwp_test_filters']['siemwp_reveal_login_on_auth_redirect']);
$GLOBALS['siemwp_test_logged_in'] = true;
check_login(strpos($security->filter_login_url('x', 'https://shop.example/wp-admin/', true), $slug_url) === 0, 'wp-admin reauth with a session keeps the slug');
$GLOBALS['siemwp_test_logged_in'] = false;
unset($_SERVER['REQUEST_URI'], $_SERVER['SCRIPT_NAME']);

/* ================================================================== */
/* Parte B — requests HTTP reales                                      */
/* ================================================================== */

echo "--- real HTTP requests (php -S) ---\n";
file_put_contents($docroot . '/wp-load.php', "<?php\nrequire_once " . var_export(__DIR__ . '/login-wp-env.php', true) . ";\nsiemwp_login_test_boot_request();\n");
file_put_contents($docroot . '/index.php', "<?php\nrequire_once __DIR__ . '/wp-load.php';\necho \"SIEMWP_PASSTHROUGH\\n\";\n");
// wp-signup.php on single site: wp_redirect(wp_registration_url()).
file_put_contents($docroot . '/wp-signup.php', <<<'PHPSIGNUP'
<?php
require_once __DIR__ . '/wp-load.php';
try {
    $target = isset($GLOBALS['siemwp_login_test_signup_target']) ? $GLOBALS['siemwp_login_test_signup_target'] : site_url('wp-login.php?action=register', 'login');
    echo 'SIGNUP_TO:' . apply_filters('wp_redirect', $target, 302) . "\n";
} catch (SIEMWP_Test_Died $died) {
    echo "SIEMWP_404\n";
}
PHPSIGNUP
);
// auth_redirect() inside wp-admin, over HTTP so filter_input(INPUT_GET) sees ?siem-wordpress-login=1.
@mkdir($docroot . '/wp-admin', 0755);
file_put_contents($docroot . '/wp-admin/reauth.php', "<?php
define('WP_ADMIN', true);
require_once " . var_export(__DIR__ . '/login-wp-env.php', true) . ";
" . <<<'PHPREAUTH'
$scenario = json_decode((string) file_get_contents(ABSPATH . '.scenario.json'), true);
foreach ($scenario['options'] as $name => $value) {
    update_option($name, $value);
}
$GLOBALS['siemwp_test_logged_in'] = !empty($scenario['logged_in']);
SIEMWP_Static_Security::flush_settings_cache();
$slug = 'https://shop.example/' . $scenario['slug'] . '/';
echo 'REAUTH:' . SIEMWP_Static_Security::get_instance()->filter_login_url($slug, 'https://shop.example/wp-admin/customize.php', true) . "
";
PHPREAUTH
);
// redirect_canonical() on a front-end URL after a shim rewrote $_SERVER['HTTP_HOST']
// (filter_input still sees the original Host, so the guard must read $_SERVER).
file_put_contents($docroot . '/xfh.php', "<?php
require_once " . var_export(__DIR__ . '/login-wp-env.php', true) . ";
" . <<<'PHPXFH'
$scenario = json_decode((string) file_get_contents(ABSPATH . '.scenario.json'), true);
foreach ($scenario['options'] as $name => $value) {
    update_option($name, $value);
}
$GLOBALS['siemwp_test_logged_in'] = !empty($scenario['logged_in']);
SIEMWP_Static_Security::flush_settings_cache();
$_SERVER['HTTP_HOST'] = isset($_GET['h']) ? (string) $_GET['h'] : 'shop.example';
$target = 'https://shop.example/' . $scenario['slug'] . '/?action=register';
try {
    echo 'LEFT:' . SIEMWP_Static_Security::get_instance()->guard_slug_redirect($target, 301) . "
";
} catch (SIEMWP_Test_Died $died) {
    echo "SIEMWP_404
";
}
PHPXFH
);
file_put_contents($docroot . '/wp-login.php', "<?php\nrequire_once __DIR__ . '/wp-load.php';\necho \"SIEMWP_LOGIN_FORM\\n\";\nexit;\n");

$server = null;
$port = 0;
for ($attempt = 0; $attempt < 5 && $server === null; $attempt++) {
    $port = mt_rand(20000, 45000);
    $proc = proc_open(
        array(PHP_BINARY, '-S', '127.0.0.1:' . $port, '-t', $docroot, __DIR__ . '/login-router.php'),
        array(0 => array('file', '/dev/null', 'r'), 1 => array('file', '/dev/null', 'w'), 2 => array('file', '/dev/null', 'w')),
        $pipes
    );
    if (!is_resource($proc)) {
        continue;
    }
    for ($i = 0; $i < 50; $i++) {
        $socket = @fsockopen('127.0.0.1', $port, $errno, $errstr, 0.2);
        if ($socket) {
            fclose($socket);
            $server = $proc;
            break;
        }
        $status = proc_get_status($proc);
        if (!$status['running']) {
            break;
        }
        usleep(100000);
    }
    if ($server === null) {
        proc_terminate($proc);
        proc_close($proc);
    }
}
check_login($server !== null, 'php -S test server started');

function login_scenario($settings, $pretty, $verified, $logged_in = false, $extra = array()) {
    global $docroot, $verified_signature;
    $options = array(
        SIEMWP_Static_Security::OPTION_NAME => $settings,
        'permalink_structure' => $pretty ? '/%postname%/' : '',
    );
    if ($verified) {
        $options[SIEMWP_Static_Security::LOGIN_ROUTE_VERIFIED_OPTION] = $verified_signature;
    }
    if (isset($extra['verified_signature'])) {
        $options[SIEMWP_Static_Security::LOGIN_ROUTE_VERIFIED_OPTION] = $extra['verified_signature'];
        unset($extra['verified_signature']);
    }
    file_put_contents($docroot . '/.scenario.json', json_encode(array_merge(array('options' => $options, 'logged_in' => $logged_in), $extra)));
}

function login_request($path, $post = null) {
    global $port;
    $http = array('ignore_errors' => true, 'timeout' => 10);
    if (is_array($post)) {
        $http['method'] = 'POST';
        $http['header'] = "Content-Type: application/x-www-form-urlencoded\r\n";
        $http['content'] = http_build_query($post);
    }
    $context = stream_context_create(array('http' => $http));
    $body = @file_get_contents('http://127.0.0.1:' . $port . $path, false, $context);
    $body = (string) $body;
    if (strpos($body, 'SIEMWP_LOGIN_FORM') !== false) {
        return array('login', $body);
    }
    if (strpos($body, 'SIEMWP_404') !== false) {
        return array('404', $body);
    }
    if (strpos($body, 'REDIRECT:') !== false) {
        return array('redirect', $body);
    }
    if (strpos($body, 'SIEMWP_PASSTHROUGH') !== false) {
        return array('passthrough', $body);
    }
    return array('unknown', $body);
}

function expect_request($path, $expected, $mode, $post = null) {
    list($outcome, $body) = login_request($path, $post);
    $method = is_array($post) ? 'POST' : 'GET';
    check_login($outcome === $expected, "[$mode] $method $path => $expected", "got $outcome: " . substr(trim($body), 0, 400));
    check_login(preg_match('/(Warning|Notice|Deprecated|Fatal error):/', $body) !== 1, "[$mode] $method $path emits no PHP warnings", substr(trim($body), 0, 400));
    return $body;
}

function expect_redirect($path, $location, $mode) {
    $body = expect_request($path, 'redirect', $mode);
    check_login(strpos($body, 'REDIRECT:' . $location . "\n") !== false, "[$mode] GET $path redirects to $location", substr(trim($body), 0, 400));
}

/* Direct wp-login.php requests (enforcement active): only valid secrets pass. */
function expect_direct_wp_login_matrix($mode, $slug_url) {
    expect_request('/wp-login.php?action=rp&key=x&login=admin', '404', $mode);
    expect_request('/wp-login.php?key=x', '404', $mode);
    expect_request('/wp-login.php?action=rp&key=good-key', '404', $mode);
    expect_request('/wp-login.php?action=rp&key[]=good-key&login=test%20user', '404', $mode);
    expect_request('/wp-login.php?action=login&key=x', '404', $mode);
    expect_redirect('/wp-login.php?action=rp&key=good-key&login=test%20user', $slug_url . '?action=rp&key=good-key&login=test%20user', $mode);
    expect_redirect('/wp-login.php?action=rp&key=expired-key&login=test%20user', $slug_url . '?action=rp&key=expired-key&login=test%20user', $mode);
    expect_request('/wp-login.php?action=confirmaction&request_id=7&confirm_key=good-confirm', 'login', $mode);
    expect_request('/wp-login.php?action=confirmaction&request_id=7&confirm_key=expired-confirm', 'login', $mode);
    expect_request('/wp-login.php?action=confirmaction&request_id=8&confirm_key=expired-confirm', '404', $mode);
    expect_request('/wp-login.php?action=confirmaction&request_id=7&confirm_key=bad', '404', $mode);
    expect_request('/wp-login.php?action=confirmaction&request_id=8&confirm_key=good-confirm', '404', $mode);
    expect_request('/wp-login.php?action=confirmaction&request_id=7&key=x&confirm_key=good-confirm', '404', $mode);
    expect_request('/wp-login.php?action=entered_recovery_mode', '404', $mode);
    expect_request('/wp-login.php?action=postpass', '404', $mode);
    expect_request('/wp-login.php?action=logout', '404', $mode);
    // POST: forms posting to /wp-login.php keep working; only error screens are trapped.
    expect_request('/wp-login.php', 'login', $mode, array('log' => 'admin', 'pwd' => 'x'));
    expect_request('/wp-login.php?action=foo', 'login', $mode, array('log' => 'admin'));
    expect_request('/wp-login.php?action=postpass', 'login', $mode, array('post_password' => 'x'));
    expect_request('/wp-login.php?action=lostpassword', 'login', $mode, array('user_login' => 'admin'));
    expect_request('/wp-login.php?action=register', 'login', $mode, array('user_login' => 'admin'));
    expect_request('/wp-login.php?action=logout', '404', $mode, array('x' => '1'));
    expect_request('/wp-login.php?action=resetpass', '404', $mode, array('rp_key' => 'x'));
    expect_request('/wp-login.php?action=postpass&key=x', '404', $mode, array('post_password' => 'x'));
    expect_request('/wp-login.php?action=postpass&checkemail=1', '404', $mode, array('post_password' => 'x'));
    expect_request('/wp-login.php?action=confirm_admin_email', '404', $mode, array('x' => '1'));
}

if ($server !== null) {
    $wrong_token = str_repeat('0', 24);
    $other_slug_token = substr(hash_hmac('sha256', 'siem-wordpress-login-fallback|otro-login', wp_salt('auth')), 0, 24);

    // Rename desactivado: nada cambia.
    login_scenario(array('rename_login_enabled' => false, 'rename_login_slug' => LOGIN_SLUG), true, false);
    expect_request('/?siem-wordpress-login=1', 'passthrough', 'disabled');
    expect_request('/wp-login.php', 'login', 'disabled');

    // Modo rewrite de WordPress: permalinks bonitos, ruta verificada.
    $mode = 'rewrite';
    login_scenario($enabled_settings, true, true);
    expect_request('/?siem-wordpress-login=1', 'passthrough', $mode);
    expect_request('/?siem-wordpress-login=' . $expected_token, 'passthrough', $mode);
    expect_request('/' . LOGIN_SLUG . '/', 'login', $mode);
    expect_request('/' . LOGIN_SLUG, 'login', $mode);
    expect_request('/' . LOGIN_SLUG . '/?action=lostpassword', 'login', $mode);
    expect_request('/wp-login.php', '404', $mode);
    expect_request('/wp-login.php?siem-wordpress-login=1', '404', $mode);
    expect_request('//wp-login.php?siem-wordpress-login=1', '404', $mode);
    expect_request('/wp-login.php/x?siem-wordpress-login=1', '404', $mode);
    expect_direct_wp_login_matrix($mode, 'https://shop.example/' . LOGIN_SLUG . '/');
    expect_request('/wp-admin/', '404', $mode);
    // auth_redirect() in wp-admin with the internal flag: still native wp-login.php.
    login_scenario($enabled_settings, true, true, false, array('slug' => LOGIN_SLUG));
    foreach (array('/wp-admin/reauth.php', '/wp-admin/reauth.php?siem-wordpress-login=1') as $reauth_path) {
        list(, $reauth_body) = login_request($reauth_path);
        check_login(strpos($reauth_body, 'REAUTH:https://shop.example/wp-login.php?') !== false && strpos($reauth_body, LOGIN_SLUG) === false, "[$mode] GET $reauth_path: anonymous reauth goes to wp-login.php", substr(trim($reauth_body), 0, 400));
    }
    // Shim that copies X-Forwarded-Host into $_SERVER['HTTP_HOST'].
    login_scenario($enabled_settings, true, true, false, array('slug' => LOGIN_SLUG));
    expect_request('/xfh.php?h=' . rawurlencode('shop.example/wp-register.php?'), '404', $mode);
    list(, $xfh_body) = login_request('/xfh.php?h=shop.example');
    check_login(strpos($xfh_body, 'LEFT:https://shop.example/' . LOGIN_SLUG . '/?action=register') !== false, "[$mode] normal Host: guard leaves the front-end redirect alone", substr(trim($xfh_body), 0, 400));
    // Control: with a session the same script returns the slug.
    login_scenario($enabled_settings, true, true, true, array('slug' => LOGIN_SLUG));
    list(, $reauth_body) = login_request('/wp-admin/reauth.php?siem-wordpress-login=1');
    check_login(strpos($reauth_body, 'REAUTH:https://shop.example/' . LOGIN_SLUG . '/') !== false, "[$mode] reauth with a session keeps the slug", substr(trim($reauth_body), 0, 400));
    login_scenario($enabled_settings, true, true);
    expect_request('/wp-admin', '404', $mode);
    expect_request('/wp-admin/customize.php', '404', $mode);
    expect_request('/wp-admin/admin-ajax.php', 'passthrough', $mode);
    expect_request('/wp-admin-tips/', 'passthrough', $mode);
    expect_request('/wp-administrator/', 'passthrough', $mode);
    expect_request('/wp-signup.php', '404', $mode);
    login_scenario($enabled_settings, true, true, false, array('signup_target' => 'https://shop.example/registro/'));
    $signup_body = expect_request('/wp-signup.php', 'unknown', $mode . ', register_url filtered');
    check_login(strpos($signup_body, 'SIGNUP_TO:https://shop.example/registro/') !== false, "[$mode] wp-signup.php with a filtered register_url keeps its redirect", $signup_body);
    login_scenario($enabled_settings, true, true, true);
    $signup_body = expect_request('/wp-signup.php', 'unknown', $mode . ', logged in');
    check_login(strpos($signup_body, 'SIGNUP_TO:https://shop.example/' . LOGIN_SLUG . '/?action=register') !== false, "[$mode] wp-signup.php logged in keeps its redirect", $signup_body);
    login_scenario($enabled_settings, true, true);
    expect_request('/' . LOGIN_SLUG . '/index.php', 'passthrough', $mode);
    login_scenario($enabled_settings, true, true, false, array('recovery' => true));
    expect_request('/wp-login.php?action=entered_recovery_mode', 'login', $mode . ', recovery cookie');
    expect_request('/wp-login.php?action=entered_recovery_mode&checkemail=1', '404', $mode . ', recovery cookie');
    login_scenario($enabled_settings, true, true, true);
    expect_request('/wp-login.php?action=logout', 'login', $mode . ', logged in', array('x' => '1'));
    expect_request('/wp-admin/', 'passthrough', $mode . ', logged in');
    expect_request('/wp-login.php', 'login', $mode . ', logged in');

    // Modo compatibilidad: sin permalinks bonitos, sin fichero ni .htaccess.
    $mode = 'fallback';
    login_scenario($enabled_settings, false, false);
    expect_request('/?siem-wordpress-login=1', 'passthrough', $mode);
    expect_request('/?siem-wordpress-login=' . $expected_token, 'login', $mode);
    expect_request('/?siem-wordpress-login=' . $expected_token . '&action=rp&key=x&login=admin', 'login', $mode);
    expect_request('/?siem-wordpress-login=' . $wrong_token, 'passthrough', $mode);
    expect_request('/?siem-wordpress-login=' . strtoupper($expected_token), 'passthrough', $mode);
    expect_request('/?siem-wordpress-login=' . substr($expected_token, 0, 23), 'passthrough', $mode);
    expect_request('/?siem-wordpress-login=' . $other_slug_token, 'passthrough', $mode);
    expect_request('/?siem-wordpress-login[]=' . $expected_token, 'passthrough', $mode);
    // Sin enforcement posible, wp-login.php sigue abierto (fail-open).
    expect_request('/wp-login.php', 'login', $mode);
    expect_request('/wp-admin/', 'passthrough', $mode);
    expect_request('/wp-admin/customize.php', 'passthrough', $mode);

    // Fichero de entrada físico real (sin permalinks bonitos).
    $mode = 'entry file';
    $entry_dir = $docroot . '/' . LOGIN_SLUG;
    mkdir($entry_dir);
    file_put_contents($entry_dir . '/index.php', $entry_contents);
    login_scenario($enabled_settings, false, false);
    expect_request('/' . LOGIN_SLUG . '/', 'login', $mode);
    expect_request('/?siem-wordpress-login=1', 'passthrough', $mode);
    expect_request('/wp-login.php', '404', $mode);
    expect_request('/wp-login.php?siem-wordpress-login=1', '404', $mode);
    expect_direct_wp_login_matrix($mode, 'https://shop.example/' . LOGIN_SLUG . '/');
    // Con permalinks bonitos el fichero sigue siendo la entrada y el token no vale.
    login_scenario($enabled_settings, true, false);
    expect_request('/' . LOGIN_SLUG . '/', 'login', $mode . ' + pretty');
    expect_request('/?siem-wordpress-login=1', 'passthrough', $mode . ' + pretty');
    expect_request('/?siem-wordpress-login=' . $expected_token, 'passthrough', $mode . ' + pretty');
    expect_request('/wp-login.php', '404', $mode . ' + pretty');
    unlink($entry_dir . '/index.php');
    rmdir($entry_dir);

    // Regla .htaccess: Apache entrega /<slug>/ con QUERY_STRING siem-wordpress-login=1.
    $mode = '.htaccess';
    file_put_contents($docroot . '/.htaccess', login_htaccess_rule($htaccess_slug));
    login_scenario($htaccess_settings, false, false);
    expect_request('/' . $htaccess_slug . '/?siem-wordpress-login=1', 'login', $mode);
    expect_request('/?siem-wordpress-login=1', 'passthrough', $mode);
    expect_request('/wp-login.php', '404', $mode);
    expect_request('/wp-login.php?siem-wordpress-login=1', '404', $mode);
    // Slug con "-": la regla lo lleva escapado por preg_quote() y se detecta igual.
    $mode = '.htaccess, hyphenated slug';
    file_put_contents($docroot . '/.htaccess', login_htaccess_rule(LOGIN_SLUG));
    login_scenario($enabled_settings, false, false);
    expect_request('/' . LOGIN_SLUG . '/?siem-wordpress-login=1', 'login', $mode);
    expect_request('/?siem-wordpress-login=1', 'passthrough', $mode);
    expect_request('/wp-login.php', '404', $mode);
    expect_request('/wp-login.php?siem-wordpress-login=1', '404', $mode);
    unlink($docroot . '/.htaccess');

    // WordPress in a subdirectory (home = site = /blog), WP rewrite verified.
    $mode = 'subdirectory /blog';
    $blog_signature = md5(strtolower('https://shop.example/blog|' . LOGIN_SLUG));
    login_scenario($enabled_settings, true, false, false, array('home_base' => 'https://shop.example/blog', 'verified_signature' => $blog_signature));
    expect_request('/blog/' . LOGIN_SLUG . '/', 'login', $mode);
    expect_request('/blog/' . LOGIN_SLUG, 'login', $mode);
    expect_request('/blogger/' . LOGIN_SLUG . '/', 'passthrough', $mode);
    expect_request('/blog/x/../' . LOGIN_SLUG . '/', 'passthrough', $mode);
    expect_request('/blog//' . LOGIN_SLUG . '/', 'passthrough', $mode);
    expect_request('/blog/wp-admin/', '404', $mode);
    expect_request('/blog/wp-admin-tips/', 'passthrough', $mode);
    expect_request('/blog/wp-login.php', '404', $mode);
    expect_redirect('/blog/wp-login.php?action=rp&key=good-key&login=test%20user', 'https://shop.example/blog/' . LOGIN_SLUG . '/?action=rp&key=good-key&login=test%20user', $mode);
    // Compatibility mode in /blog: the token works at /blog/.
    login_scenario($enabled_settings, false, false, false, array('home_base' => 'https://shop.example/blog'));
    expect_request('/blog/?siem-wordpress-login=' . $expected_token, 'login', $mode . ', compatibility');
    expect_request('/blog?siem-wordpress-login=' . $expected_token, 'login', $mode . ', compatibility');
    expect_request('/blog/?siem-wordpress-login=1', 'passthrough', $mode . ', compatibility');

    // WordPress in its own directory (site = /wp, home = /).
    $mode = 'own directory /wp';
    login_scenario($enabled_settings, true, true, false, array('site_base' => 'https://shop.example/wp'));
    expect_request('/' . LOGIN_SLUG . '/', 'login', $mode);
    expect_request('/wp/wp-admin/', '404', $mode);
    expect_request('/wp/wp-admin/admin-ajax.php', 'passthrough', $mode);
    expect_request('/wp/wp-login.php', '404', $mode);

    proc_terminate($server);
    proc_close($server);
}

login_test_rrmdir($docroot);

if ($failures > 0) {
    fwrite(STDERR, "SUITE: FAIL ($failures of $checks checks failed)\n");
    exit(1);
}
echo "SUITE: PASS ($checks checks)\n";
