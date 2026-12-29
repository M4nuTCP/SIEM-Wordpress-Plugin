<?php
/** Regression: runtime data stays private on default and custom WordPress URLs. */
define('ABSPATH', sys_get_temp_dir() . '/siem-wordpress-runtime-paths-' . getmypid() . '/');
define('OBJECT', 'OBJECT');
$GLOBALS['test_upload_url'] = 'https://example.test/wp-content/uploads';
$GLOBALS['test_content_url'] = 'https://example.test/wp-content';
$GLOBALS['test_uri'] = '';
function get_option($name, $default = false) { return $default; }
function wp_parse_args($args, $defaults) { return array_merge($defaults, $args); }
function wp_upload_dir($time = null, $create = false) {
    return array('basedir' => '/srv/private-custom-mount', 'baseurl' => $GLOBALS['test_upload_url']);
}
function content_url() { return $GLOBALS['test_content_url']; }
function wp_parse_url($url, $component = -1) { return parse_url($url, $component); }
function trailingslashit($path) { return rtrim($path, '/\\') . '/'; }
function siemwp_get_server_var($name) { return $GLOBALS['test_uri']; }
function status_header($status) { $GLOBALS['test_status'] = $status; }
function nocache_headers() {}
function esc_html__($text, $domain = '') { return $text; }
function wp_die($message = '', $title = '', $args = array()) { throw new RuntimeException('denied', $args['response']); }
function sanitize_text_field($value) { return strip_tags($value); }
function get_page_by_path($path, $output, $type) { return null; }
function wp_generate_uuid4() { return 'synthetic-probe-uuid'; }
function __($text, $domain = '') { return $text; }
class WP_Error { public $code; public function __construct($code, $message) { $this->code = $code; } }
require dirname(__DIR__) . '/includes/class-static-security.php';
$security = (new ReflectionClass('SIEMWP_Static_Security'))->newInstanceWithoutConstructor();
$checks = 0;
function check_runtime($ok, $label) {
    global $checks;
    $checks++;
    if (!$ok) { fwrite(STDERR, "FAIL $label\n"); exit(1); }
    echo "PASS $label\n";
}
function blocked_runtime($security, $path) {
    $GLOBALS['test_uri'] = $path;
    try { $security->protect_common_paths(); } catch (RuntimeException $error) { return $error->getCode() === 403; }
    return false;
}
foreach (array('/wp-content/uploads', '/blog/media', '/custom%20media') as $base) {
    $GLOBALS['test_upload_url'] = 'https://cdn.example.test' . $base;
    $GLOBALS['test_content_url'] = 'https://example.test/blog/content';
    $snippet = $security->get_nginx_config_snippet();
    foreach (array('siem-wordpress-data', 'siem-wordpress-logs', 'siem-wordpress-firewall') as $directory) {
        $path = rawurldecode($base) . '/' . $directory . '/';
        check_runtime(strpos($snippet, 'location ^~ "' . $path . '" {') !== false, 'Nginx protects configured ' . $directory . ' URL');
        check_runtime(blocked_runtime($security, $base . '/' . $directory . '/.siem-wordpress-pairing.lock'), 'PHP protects configured ' . $directory . ' URL even with hardening disabled');
    }
    check_runtime(strpos($snippet, 'location ^~ "/wp-content/uploads/siem-wordpress-data/" {') !== false, 'default uploads path always protected');
    check_runtime(strpos($snippet, 'location ^~ "/blog/content/siem-wordpress-data/" {') !== false, 'custom content path protected');
    check_runtime(blocked_runtime($security, '/wp-content/uploads/siem-wordpress-data/.siem-wordpress-pairing.lock?download=1'), 'reported URL denied including query string');
    check_runtime(blocked_runtime($security, '/wp-content/uploads/siem-wordpress-data'), 'directory without slash denied');
    check_runtime(!blocked_runtime($security, $base . '/photo.jpg'), 'public media still available');
    check_runtime(!blocked_runtime($security, $base . '/siem-wordpress-data-public/photo.jpg'), 'sibling directory not blocked');
    check_runtime(!blocked_runtime($security, '/wp-json/siem-wordpress/v1/delegated-admins'), 'REST authentication flow not intercepted');
}
$GLOBALS['test_upload_url'] = 'https://example.test/media%22%3B%24value';
check_runtime(strpos($security->get_nginx_config_snippet(), 'media\\";\\$value/siem-wordpress-data/') !== false, 'Nginx metacharacters quoted');

// A login permission probe must never overwrite a pre-existing site file.
mkdir(ABSPATH);
$existing = ABSPATH . 'my-login.php';
file_put_contents($existing, 'existing site content');
$validate = new ReflectionMethod('SIEMWP_Static_Security', 'validate_login_slug_settings');
if (PHP_VERSION_ID < 80100) { $validate->setAccessible(true); }
$settings = array('rename_login_enabled' => true, 'rename_login_slug' => 'my-login');
check_runtime($validate->invoke($security, $settings, array()) === true, 'login root writable probe succeeds');
check_runtime(file_get_contents($existing) === 'existing site content', 'login probe preserves existing slug.php');
$probe = ABSPATH . '.siem-wordpress-write-test-synthetic-probe-uuid.tmp';
check_runtime(!file_exists($probe), 'successful temporary probe removed');
file_put_contents($probe, 'collision must survive');
check_runtime($validate->invoke($security, $settings, array()) instanceof WP_Error, 'exclusive probe fails safely on collision');
check_runtime(file_get_contents($probe) === 'collision must survive', 'collision never overwritten or removed');
unlink($probe);
unlink($existing);
rmdir(ABSPATH);
echo "SUITE: PASS ($checks checks)\n";
