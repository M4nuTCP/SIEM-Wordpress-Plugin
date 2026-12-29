<?php
if ( ! defined( 'ABSPATH' ) ) { exit; }
require_once __DIR__ . '/class-block-duration.php';
require_once __DIR__ . '/ip-target.php';
require_once __DIR__ . '/organization-whitelist.php';

class SIEMWP_Mitigation_Manager {

    const BLOCK_TRANSIENT_INDEX = 'siemwp_block_transients';
    const BLOCK_TRANSIENT_INDEX_LIMIT = 500;

    private static $instance = null;
    private $blocked_ips_key = 'siemwp_blocked_ips';
    private $pending_block_notices_key = 'siemwp_pending_block_notices';
    private $sync_interval = 86400;
    private $firewall_manager;
    private $generic_alert_endpoint = '';
    // Acknowledgement of the last ip_trust received in push_rules (null if
    // none).
    private $last_ip_trust_ack = null;

    private static $blocked_ips_cache = null;
    private static $cache_loaded = false;
    private static $blocking_executed = false;
    
    public static function get_instance() {
        if (self::$instance === null) {
            self::$instance = new self();
        }
        return self::$instance;
    }
    
    public static function early_blocking_check() {
        if (self::$blocking_executed) {
            return;
        }

        self::$blocking_executed = true;

        // Never block CLI or cron — these are server-side trusted contexts.
        if (PHP_SAPI === 'cli' || (defined('DOING_CRON') && DOING_CRON)) {
            return;
        }

        // Every plausible client identity (see siemwp_resolve_client_ip_candidates()):
        // one IP in the normal case; several when forwarded headers disagree.
        if (function_exists('siemwp_resolve_client_ip_candidates')) {
            $candidates = siemwp_resolve_client_ip_candidates();
        } else {
            $ip = self::get_client_ip_static();
            if (function_exists('siemwp_normalize_ip_value')) {
                $ip = siemwp_normalize_ip_value($ip);
            }
            $candidates = array($ip);
        }
        $candidates = array_values(array_unique(array_filter(array_map('strval', (array) $candidates), 'strlen')));
        if (empty($candidates)) {
            return;
        }

        // Never block localhost (only when EVERY candidate is localhost).
        if (array_diff($candidates, array('127.0.0.1', '::1', 'localhost')) === array()) {
            return;
        }

        // Check whitelist: exempt only when EVERY candidate is whitelisted, so a
        // spoofed forwarded header can never borrow a whitelisted identity.
        $whitelist = siemwp_get_effective_whitelist();
        $whitelist = is_array($whitelist) ? array_map(function($entry) {
            return function_exists('siemwp_normalize_ip_value')
                ? siemwp_normalize_ip_value($entry)
                : trim((string) $entry);
        }, $whitelist) : array();
        if (array_diff($candidates, $whitelist) === array()) {
            return;
        }

        if (!self::$cache_loaded) {
            self::$blocked_ips_cache = self::normalize_ip_keyed_entries(get_option('siemwp_blocked_ips', array()));
            self::$cache_loaded = true;
        }

        // Blocked when ANY candidate has an active block.
        // Site behind Cloudflare and request arriving from a CF edge: a block
        // target that MATCHED and lies fully inside the CF ranges is ignored
        // (it would deny every visitor routed through that edge). Evaluated
        // lazily, only once a target matches. Twin of firewall/bootstrap.php.
        $edge_exempt = null;
        $skip_target = function ($target) use (&$edge_exempt) {
            if ($edge_exempt === null) {
                $edge_exempt = self::cloudflare_edge_enforcement_exempt();
            }
            if (!$edge_exempt || !self::target_inside_cloudflare($target)) {
                return false;
            }
            // Once per target and hour: every request through that edge hits it.
            $log_key = 'siemwp_cf_edge_skip_' . md5((string) $target);
            if (function_exists('get_transient') && !get_transient($log_key)) {
                if (function_exists('set_transient')) {
                    set_transient($log_key, 1, 3600);
                }
                siemwp_log('[SIEM WordPress] Cloudflare edge block target ignored on a site behind Cloudflare: ' . $target);
            }
            return true;
        };
        $ip = '';
        $block_data = null;
        foreach ($candidates as $candidate) {
            $candidate_block = self::find_active_block(self::$blocked_ips_cache, $candidate, $skip_target);
            if ($candidate_block === null) {
                continue;
            }
            // Let other plugins exempt specific IPs from blocking.
            // Example: a geolocation plugin may know a blocked IP is a trusted payment gateway.
            if (!apply_filters('siemwp_should_block_ip', true, $candidate)) {
                continue;
            }
            $ip = $candidate;
            $block_data = $candidate_block;
            break;
        }
        if ($block_data === null) {
            return;
        }

        // The IP is blocked: only now decide whether this route is exempt, so
        // the session cookie is validated once and only for blocked IPs.
        $exemption = self::request_block_exemption(
            self::current_request_server_vars(),
            self::current_home_path(),
            function () {
                return self::has_valid_wordpress_session();
            }
        );

        if ($exemption === 'rest') {
            self::execute_rest_block_static($ip);
        }
        if ($exemption === 'none') {
            self::execute_block_static($ip, $block_data);
        }
    }

    /**
     * Decide which exemption, if any, applies to a request from a BLOCKED IP.
     *
     * Exemptions are decided by WordPress' own context constants, by the
     * executed script (SCRIPT_FILENAME relative to ABSPATH) and by paths
     * ANCHORED at the home path — never by substrings of REQUEST_URI, so
     * "/wp-login.php/wp-admin" or "/any-page/wp-admin" are not exempt. Mirrors
     * siemwp_firewall_request_exemption() in firewall/bootstrap.php.
     *
     *   'cron_or_cli'                 CLI or DOING_CRON: never blocked.
     *   'control_channel'             Core's /siem-wordpress/v1/ REST routes (pretty
     *                                 path or rest_route): they authenticate
     *                                 with the site token and are how the panel
     *                                 unblocks, so they always pass.
     *   'authenticated_admin_context' admin (DOING_AJAX, is_admin(), script under
     *                                 wp-admin/) or REST request WITH a valid
     *                                 logged-in session.
     *   'rest'                        REST request WITHOUT a session: JSON 403.
     *   'none'                        everything else (front-end, wp-login.php,
     *                                 xmlrpc.php, admin without session): blocked.
     *
     * REST_REQUEST is not defined yet at plugins_loaded:0, so REST is detected
     * through the anchored "wp-json" path or the rest_route parameter, which
     * WordPress honours over the path (POST over GET) and only from the front
     * controller.
     *
     * @param array         $server            REQUEST_URI, QUERY_STRING, SCRIPT_FILENAME.
     * @param string        $home_path         Path of home_url('/'), e.g. "/" or "/blog/".
     * @param bool|callable $has_valid_session Session flag, or a callable evaluated
     *                                         lazily (at most once) when needed.
     * @param array|null    $context           Request context; null reads the
     *                                         current request (see current_request_context()).
     * @return string
     */
    public static function request_block_exemption(array $server, $home_path, $has_valid_session, $context = null) {
        if (!is_array($context)) {
            $context = self::current_request_context();
        }

        if (!empty($context['cli']) || !empty($context['doing_cron'])) {
            return 'cron_or_cli';
        }

        $session_state = null;
        $session_valid = function () use (&$session_state, $has_valid_session) {
            if ($session_state === null) {
                $session_state = is_callable($has_valid_session)
                    ? (bool) call_user_func($has_valid_session)
                    : (bool) $has_valid_session;
            }
            return $session_state;
        };

        $abspath = isset($context['abspath']) && is_string($context['abspath']) ? $context['abspath'] : '';
        $script_filename = isset($server['SCRIPT_FILENAME']) && is_string($server['SCRIPT_FILENAME']) ? $server['SCRIPT_FILENAME'] : '';
        $relative_script = self::script_relative_path($script_filename, $abspath);

        $is_admin_context = !empty($context['doing_ajax'])
            || !empty($context['is_admin'])
            || ($relative_script !== null && strpos($relative_script, 'wp-admin/') === 0);
        if ($is_admin_context) {
            return $session_valid() ? 'authenticated_admin_context' : 'none';
        }

        $request_uri = isset($server['REQUEST_URI']) && is_string($server['REQUEST_URI']) ? $server['REQUEST_URI'] : '';
        $path = self::normalize_request_path($request_uri);
        $remainder = is_string($path) ? self::strip_home_path($path, $home_path) : null;
        $path_is_rest = $remainder !== null && ($remainder === 'wp-json' || strpos($remainder, 'wp-json/') === 0);

        $is_front = !empty($context['wp_use_themes'])
            || $relative_script === 'index.php'
            || self::is_front_controller_above_root($script_filename, $abspath);

        $is_rest = false;
        if ($is_front || $path_is_rest) {
            $query_string = isset($server['QUERY_STRING']) && is_string($server['QUERY_STRING']) ? $server['QUERY_STRING'] : null;
            if ($query_string === null) {
                $uri_parts = explode('?', $request_uri, 2);
                $query_string = isset($uri_parts[1]) ? $uri_parts[1] : '';
            }
            $query = array();
            if ($query_string !== '') {
                @parse_str($query_string, $query); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged -- PHP already reported any max_input_vars overflow while building $_GET.
            }
            $get_present = array_key_exists('rest_route', $query);
            $post_present = array_key_exists('post_rest_route', $context);

            if ($get_present || $post_present) {
                $route = $post_present ? $context['post_rest_route'] : $query['rest_route'];
                if ($get_present && $post_present && $query['rest_route'] !== $context['post_rest_route']) {
                    $route = null; // WordPress aborts with 400; never the SIEM channel.
                }
                if (self::is_control_route($route) && self::control_channel_is_exempt($route, $context)) {
                    return 'control_channel';
                }
                $is_rest = true;
            } elseif ($path_is_rest) {
                $route = (string) substr($remainder, strlen('wp-json'));
                if (self::is_control_route($route) && self::control_channel_is_exempt($route, $context)) {
                    return 'control_channel';
                }
                $is_rest = true;
            }
        }

        if (!empty($context['rest_request'])) {
            $is_rest = true;
        }

        if ($is_rest) {
            return $session_valid() ? 'authenticated_admin_context' : 'rest';
        }

        return 'none';
    }

    /**
     * The SIEM channel is exempt from IP blocking so the panel can always
     * unblock, but ONLY for requests that plausibly come from Core: the public
     * /sso redemption (its own single-use token is the credential), or a
     * request whose x-site-id matches this site AND that carries a channel
     * credential (the exact site token, a v2 signature, or an HMAC signature).
     * Without that, a blocked IP could run every init/wp_loaded hook — and,
     * on plain permalinks, the whole front-end — just by naming /siem-wordpress/v1/.
     * The handlers still authenticate for real; this is only the gate.
     */
    private static function control_channel_is_exempt($route, array $context) {
        if (preg_match('~^/?siem-wordpress/v1/sso/?$~i', (string) $route)) {
            return true;
        }
        return !empty($context['control_credentials']);
    }

    /**
     * Context flags of the current request for request_block_exemption().
     */
    private static function current_request_context() {
        $context = array(
            'cli'           => PHP_SAPI === 'cli',
            'doing_cron'    => defined('DOING_CRON') && DOING_CRON,
            'doing_ajax'    => defined('DOING_AJAX') && DOING_AJAX,
            // WP_ADMIN is defined by wp-admin entrypoints before wp-load.php.
            'is_admin'      => function_exists('is_admin') && is_admin(),
            'rest_request'  => defined('REST_REQUEST') && REST_REQUEST,
            // index.php defines WP_USE_THEMES before loading WordPress: only the
            // front controller routes rest_route.
            'wp_use_themes' => defined('WP_USE_THEMES'),
            'abspath'       => defined('ABSPATH') ? (string) ABSPATH : '',
            'control_credentials' => self::request_carries_control_credentials(),
        );

        // phpcs:ignore WordPress.Security.NonceVerification.Missing -- Only compared against the SIEM route prefix; WordPress itself routes REST by this value.
        if (isset($_POST['rest_route'])) {
            // phpcs:ignore WordPress.Security.NonceVerification.Missing, WordPress.Security.ValidatedSanitizedInput -- Compared, never stored or printed; must equal what WordPress will route.
            $context['post_rest_route'] = $_POST['rest_route'];
        }

        return $context;
    }

    /**
     * Does the request carry plausible SIEM-channel credentials? x-site-id must
     * equal the paired site_id, plus the exact site token, or a v2 signature,
     * or an HMAC signature (only valid on connection-health; the handler
     * enforces that). Comparisons are constant-time; nothing is logged.
     */
    private static function request_carries_control_credentials() {
        $config = function_exists('get_option') ? get_option('siemwp_config') : null;
        if (!is_array($config)) {
            return false;
        }
        $site_id = isset($config['site_id']) && is_string($config['site_id']) ? $config['site_id'] : '';
        $token   = isset($config['token']) && is_string($config['token']) ? $config['token'] : '';
        $header  = function ($key) {
            // phpcs:ignore WordPress.Security.ValidatedSanitizedInput -- Compared with hash_equals / tested for presence only; never stored or printed.
            return isset($_SERVER[$key]) && is_string($_SERVER[$key]) ? (string) $_SERVER[$key] : '';
        };
        $incoming_site = $header('HTTP_X_SITE_ID');
        if ($site_id === '' || $incoming_site === '' || !hash_equals($site_id, $incoming_site)) {
            return false;
        }
        $incoming_token = $header('HTTP_X_SIEMWP_TOKEN');
        if ($token !== '' && $incoming_token !== '' && hash_equals($token, $incoming_token)) {
            return true;
        }
        return $header('HTTP_X_SIGNATURE_V2') !== '' || $header('HTTP_X_SIGNATURE') !== '';
    }

    private static function current_request_server_vars() {
        $server = array();
        foreach (array('REQUEST_URI', 'QUERY_STRING', 'SCRIPT_FILENAME') as $key) {
            // phpcs:ignore WordPress.Security.ValidatedSanitizedInput -- Compared against fixed WordPress paths, never stored or printed; sanitize_text_field() would strip %XX octets and change the path.
            if (isset($_SERVER[$key]) && is_string($_SERVER[$key])) {
                // phpcs:ignore WordPress.Security.ValidatedSanitizedInput -- See above.
                $server[$key] = $_SERVER[$key];
            }
        }
        return $server;
    }

    private static function current_home_path() {
        if (!function_exists('home_url')) {
            return '/';
        }

        $home_path = function_exists('wp_parse_url')
            ? wp_parse_url(home_url('/'), PHP_URL_PATH)
            : parse_url(home_url('/'), PHP_URL_PATH); // phpcs:ignore WordPress.WP.AlternativeFunctions.parse_url_parse_url -- Fallback when wp_parse_url() is unavailable.

        return is_string($home_path) && $home_path !== '' ? $home_path : '/';
    }

    /**
     * A valid WordPress logged-in session of a user who works in wp-admin
     * (edit_posts: contributors and above). pluggable.php is loaded before
     * plugins_loaded, and the logged_in cookie is scoped to the whole site, so
     * it reaches wp-admin, admin-ajax.php and REST alike.
     *
     * Subscribers/customers are deliberately NOT enough: on sites with open
     * registration an attacker could register from a clean IP and reuse that
     * cookie to reach admin-ajax/REST from the blocked one. The capability
     * can be adjusted with the siemwp_blocked_ip_session_capability filter.
     */
    private static function has_valid_wordpress_session() {
        if (!function_exists('wp_validate_auth_cookie')) {
            return false;
        }

        $user_id = wp_validate_auth_cookie('', 'logged_in');
        if (!is_numeric($user_id) || (int) $user_id <= 0) {
            return false;
        }

        $capability = 'edit_posts';
        if (function_exists('apply_filters')) {
            $filtered = apply_filters('siemwp_blocked_ip_session_capability', $capability, (int) $user_id);
            if (is_string($filtered) && $filtered !== '') {
                $capability = $filtered;
            }
        }

        if (!function_exists('user_can')) {
            return false;
        }

        return (bool) user_can((int) $user_id, $capability);
    }

    private static function normalize_fs_path($path) {
        if (!is_string($path) || $path === '' || strpos($path, "\0") !== false) {
            return '';
        }

        // Apache mod_proxy_fcgi may hand over "proxy:fcgi://host:port/abs/path".
        $path = (string) preg_replace('#^proxy:[a-z]+://[^/]*#i', '', $path);
        $real = @realpath($path); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged -- open_basedir may reject the probe.
        if (is_string($real) && $real !== '') {
            $path = $real;
        }

        return (string) preg_replace('#/{2,}#', '/', str_replace('\\', '/', $path));
    }

    /** Executed script relative to ABSPATH ("wp-admin/admin-ajax.php"), or null. */
    private static function script_relative_path($script_filename, $abspath) {
        $script = self::normalize_fs_path($script_filename);
        $root = rtrim(self::normalize_fs_path($abspath), '/');
        if ($script === '' || $root === '') {
            return null;
        }

        $root .= '/';
        if (strpos($script, $root) !== 0) {
            return null;
        }

        $relative = (string) substr($script, strlen($root));
        if ($relative === '') {
            return null;
        }
        foreach (explode('/', $relative) as $segment) {
            if ($segment === '' || $segment === '.' || $segment === '..') {
                return null;
            }
        }

        return $relative;
    }

    /** WordPress in its own directory: index.php in an ancestor of ABSPATH. */
    private static function is_front_controller_above_root($script_filename, $abspath) {
        $script = self::normalize_fs_path($script_filename);
        $root = rtrim(self::normalize_fs_path($abspath), '/') . '/';
        if ($script === '' || $root === '/' || basename($script) !== 'index.php') {
            return false;
        }

        $script_dir = rtrim(dirname($script), '/') . '/';

        return $script_dir !== $root && strpos($root, $script_dir) === 0;
    }

    /**
     * Path of REQUEST_URI without query, decoded once, slashes collapsed;
     * null when absent, false when it carries a "." or ".." segment.
     */
    private static function normalize_request_path($request_uri) {
        if (!is_string($request_uri) || $request_uri === '') {
            return null;
        }

        $parts = explode('?', $request_uri, 2);
        $raw = (string) preg_replace('#^[a-z][a-z0-9+.\-]*://[^/]*#i', '', $parts[0]);
        $path = str_replace('\\', '/', rawurldecode($raw));
        $path = '/' . ltrim((string) preg_replace('#/{2,}#', '/', $path), '/');

        foreach (explode('/', $path) as $segment) {
            if ($segment === '.' || $segment === '..') {
                return false;
            }
        }

        return $path;
    }

    /** Path relative to the home path (no leading slash), or null when outside it. */
    private static function strip_home_path($path, $home_path) {
        $home = is_string($home_path) ? rawurldecode($home_path) : '/';
        $home = '/' . trim((string) preg_replace('#/{2,}#', '/', $home), '/');
        if ($home === '/') {
            return (string) substr($path, 1);
        }
        if ($path === $home || strpos($path, $home . '/') === 0) {
            return ltrim((string) substr($path, strlen($home)), '/');
        }

        return null;
    }

    /** Core's SIEM channel: "/siem-wordpress/v1" or "/siem-wordpress/v1/..." (leading slash optional). */
    private static function is_control_route($route) {
        return is_string($route)
            && preg_match('~^/?siem-wordpress/v1(?:/|$)~', $route)
            && !preg_match('~(?:^|/)\.{1,2}(?:/|$)~', $route);
    }

    /** JSON 403 for REST clients, same body as the firewall bootstrap. */
    private static function execute_rest_block_static($ip) {
        if (!headers_sent()) {
            header('HTTP/1.1 403 Forbidden');
            header('Content-Type: application/json; charset=UTF-8');
            header('X-Blocked-By: SIEM WordPress');
            header('Cache-Control: no-cache, no-store, must-revalidate');
        }

        siemwp_log('[SIEM WordPress] Blocked IP: ' . $ip);

        echo '{"code":"ip_blocked","message":"Access denied by SIEM WordPress Firewall","data":{"status":403}}';
        exit;
    }

    private static function find_active_block($entries, $ip, $skip_target = null) {
        if (!is_array($entries)) { return null; }
        if (isset($entries[$ip]) && self::is_block_active_static($entries[$ip])
            && ($skip_target === null || !$skip_target((string) $ip))) { return $entries[$ip]; }
        foreach ($entries as $target => $data) {
            if (self::is_block_active_static($data) && siemwp_ip_target_contains($target, $ip)) {
                if ($skip_target !== null && $skip_target((string) $target)) { continue; }
                return $data;
            }
        }
        return null;
    }

    /**
     * Are blocked targets contained in Cloudflare ignored in this request? Only
     * if the site is behind CF (latch or mode 'on') and REMOTE_ADDR is a CF
     * edge. Without the Cloudflare helpers: false.
     */
    private static function cloudflare_edge_enforcement_exempt() {
        if (!function_exists('siemwp_site_behind_cloudflare') || !function_exists('siemwp_ip_is_cloudflare')) {
            return false;
        }
        try {
            $remote_addr = function_exists('siemwp_get_server_var')
                ? siemwp_get_server_var('REMOTE_ADDR')
                : (isset($_SERVER['REMOTE_ADDR']) && is_string($_SERVER['REMOTE_ADDR']) ? $_SERVER['REMOTE_ADDR'] : ''); // phpcs:ignore WordPress.Security.ValidatedSanitizedInput -- Only matched against fixed CIDR ranges, never stored or printed.
            if (function_exists('siemwp_normalize_ip_value')) {
                $remote_addr = siemwp_normalize_ip_value($remote_addr);
            }
            if (!is_string($remote_addr) || $remote_addr === '') {
                return false;
            }
            return siemwp_ip_is_cloudflare($remote_addr) === true && siemwp_site_behind_cloudflare() === true;
        } catch (\Throwable $e) {
            return false;
        }
    }

    /**
     * True when a block target (IP or CIDR) lies entirely inside one of the
     * Cloudflare ranges: its prefix is at least as long as the range's and
     * the range contains its network address.
     */
    private static function target_inside_cloudflare($target) {
        if (!function_exists('siemwp_cloudflare_ip_ranges')) {
            return false;
        }
        $target = siemwp_normalize_ip_target((string) $target);
        if ($target === '') {
            return false;
        }
        $parts = explode('/', $target);
        $network = $parts[0];
        $prefix = count($parts) === 2 ? (int) $parts[1] : (strpos($network, ':') === false ? 32 : 128);
        try {
            foreach ((array) siemwp_cloudflare_ip_ranges() as $range) {
                $range = siemwp_normalize_ip_target((string) $range);
                if ($range === '' || strpos($range, '/') === false) {
                    continue;
                }
                $range_prefix = (int) substr($range, strpos($range, '/') + 1);
                if ($prefix >= $range_prefix && siemwp_ip_target_contains($range, $network)) {
                    return true;
                }
            }
        } catch (\Throwable $e) {
            return false;
        }
        return false;
    }

    /**
     * Is $ip a Cloudflare edge or a proxy declared in the panel, on a site
     * behind Cloudflare? Blocking it would make the site unreachable for
     * everyone. It depends on the site (latch), not on the request: brute-force
     * closures run in cron. Without the helper, or if it fails: false.
     */
    private static function is_proxy_edge_ip($ip) {
        if (!function_exists('siemwp_ip_is_proxy_edge')) {
            return false;
        }
        try {
            return siemwp_ip_is_proxy_edge($ip) === true;
        } catch (\Throwable $e) {
            return false;
        }
    }

    private static function find_equivalent_ip_key($entries, $ip) {
        $keys = self::find_equivalent_ip_keys($entries, $ip);
        return empty($keys) ? null : $keys[0];
    }

    private static function find_equivalent_ip_keys($entries, $ip) {
        if (!is_array($entries)) {
            return array();
        }

        $normalized_ip = siemwp_normalize_ip_target($ip);
        if ($normalized_ip === '') {
            return array();
        }

        $keys = array();
        foreach ($entries as $entry_ip => $_data) {
            $normalized_entry = siemwp_normalize_ip_target($entry_ip);
            if ($normalized_entry === $normalized_ip) {
                $keys[] = $entry_ip;
            }
        }

        return $keys;
    }

    private static function normalize_ip_keyed_entries($entries) {
        if (!is_array($entries)) {
            return array();
        }

        $normalized_entries = array();
        foreach ($entries as $entry_ip => $data) {
            $normalized_ip = siemwp_normalize_ip_target($entry_ip);
            if ($normalized_ip === '') {
                continue;
            }

            if (!isset($normalized_entries[$normalized_ip]) || self::should_replace_equivalent_block(
                $normalized_entries[$normalized_ip],
                $data
            )) {
                $normalized_entries[$normalized_ip] = $data;
            }
        }

        return $normalized_entries;
    }

    private static function should_replace_equivalent_block($existing, $candidate) {
        $existing_active = self::is_block_active_static($existing);
        $candidate_active = self::is_block_active_static($candidate);
        if ($existing_active !== $candidate_active) {
            return $candidate_active;
        }

        $existing_permanent = !empty($existing['permanent']);
        $candidate_permanent = !empty($candidate['permanent']);
        if ($existing_permanent !== $candidate_permanent) {
            return $candidate_permanent;
        }

        $local_sources = array('manual_block', 'auto_block');
        $existing_local = isset($existing['source']) && in_array($existing['source'], $local_sources, true);
        $candidate_local = isset($candidate['source']) && in_array($candidate['source'], $local_sources, true);
        if ($existing_local !== $candidate_local) {
            return $candidate_local;
        }

        if (!$candidate_permanent) {
            $existing_expiry = self::parse_expiration_timestamp(
                !empty($existing['expires_at']) ? $existing['expires_at'] : (isset($existing['blocked_until']) ? $existing['blocked_until'] : null)
            );
            $candidate_expiry = self::parse_expiration_timestamp(
                !empty($candidate['expires_at']) ? $candidate['expires_at'] : (isset($candidate['blocked_until']) ? $candidate['blocked_until'] : null)
            );
            if ($existing_expiry !== $candidate_expiry) {
                return (int) $candidate_expiry > (int) $existing_expiry;
            }
        }

        return false;
    }

    /** Consolidate all aliases into one canonical key without weakening a block. */
    private static function consolidate_equivalent_block(&$entries, $ip, $incoming, $preserve_only_local = false) {
        $selected = $incoming;
        foreach (self::find_equivalent_ip_keys($entries, $ip) as $equivalent_key) {
            $existing = $entries[$equivalent_key];
            $source = isset($existing['source']) ? $existing['source'] : '';
            $eligible = !$preserve_only_local || in_array($source, array('manual_block', 'auto_block', 'siemwp_blacklist'), true);
            if ($eligible && self::should_replace_equivalent_block($selected, $existing)) {
                $selected = $existing;
            }
            unset($entries[$equivalent_key]);
        }
        $entries[$ip] = $selected;
    }
    
    private static function parse_expiration_timestamp($value) {
        if (empty($value)) {
            return null;
        }

        if (is_numeric($value)) {
            return (int) $value;
        }

        if (!is_string($value)) {
            return null;
        }

        if (function_exists('wp_timezone')) {
            $timezone = wp_timezone();
            if ($timezone instanceof DateTimeZone) {
                $dt = date_create($value, $timezone);
                if ($dt instanceof DateTimeInterface) {
                    return $dt->getTimestamp();
                }
            }
        }

        $timestamp = strtotime($value);
        return $timestamp ? (int) $timestamp : null;
    }

    private static function is_block_active_static($block_data) {
        if (isset($block_data['permanent']) && $block_data['permanent']) {
            return true;
        }
        
        if (!empty($block_data['blocked_until'])) {
            $expires_at = self::parse_expiration_timestamp($block_data['blocked_until']);
            return $expires_at && $expires_at > time();
        }
        
        if (!empty($block_data['expires_at'])) {
            $expires_at = self::parse_expiration_timestamp($block_data['expires_at']);
            return $expires_at && $expires_at > time();
        }
        
        return false;
    }

    private static function get_block_cache_ttl($block_data) {
        if (!is_array($block_data)) {
            return 300;
        }

        if (isset($block_data['permanent']) && $block_data['permanent']) {
            return 300;
        }

        $expires_at = null;

        if (!empty($block_data['blocked_until'])) {
            $expires_at = self::parse_expiration_timestamp($block_data['blocked_until']);
        } elseif (!empty($block_data['expires_at'])) {
            $expires_at = self::parse_expiration_timestamp($block_data['expires_at']);
        }

        if ($expires_at) {
            $remaining = $expires_at - time();
            if ($remaining <= 0) {
                return 0;
            }
            return min(300, $remaining);
        }

        return 300;
    }
    
    private static function execute_block_static($ip, $block_data = null) {
        if ($block_data === null) {
            if (self::$blocked_ips_cache !== null && isset(self::$blocked_ips_cache[$ip])) {
                $block_data = self::$blocked_ips_cache[$ip];
            } else {
                $block_data = array('reason' => 'Security Block', 'blocked_at' => current_time('mysql'), 'permanent' => true);
            }
        }

        // Ensure block_data has required fields
        if (!isset($block_data['reason'])) {
            $block_data['reason'] = 'Security Block';
        }
        if (!isset($block_data['blocked_at'])) {
            $block_data['blocked_at'] = current_time('mysql');
        }

        if (!headers_sent()) {
            header('HTTP/1.1 403 Forbidden');
            header('X-Blocked-By: SIEM WordPress');
            header('Cache-Control: no-cache, no-store, must-revalidate');
        }

        siemwp_log('[SIEM WordPress] Blocked IP: ' . $ip);

        $reason = ucwords(str_replace('_', ' ', $block_data['reason']));
        $blocked_timestamp = strtotime($block_data['blocked_at']);
        if (false === $blocked_timestamp) {
            $blocked_timestamp = time();
        }
        $blocked_date = wp_date('F j, Y g:i A', $blocked_timestamp);

        $logo_url = plugins_url('../assets/logo.svg', __FILE__);
        $style_url = plugins_url('../assets/block-page.css', __FILE__);
        $style_markup = self::get_block_page_styles_markup($style_url);
        $status_section = '';

        if (isset($block_data['permanent']) && $block_data['permanent']) {
            $status_section = '<div class="d"><div class="l">Status</div><div class="v">Blocked</div></div>';
        } elseif (!empty($block_data['blocked_until'])) {
            $expires = self::parse_expiration_timestamp($block_data['blocked_until']);
            if ($expires && $expires > time()) {
                $status_section = '<div class="d"><div class="l">Status</div><div class="v">Blocked</div></div>';
            } else {
                $status_section = '<div class="d"><div class="l">Status</div><div class="v">Expired</div></div>';
            }
        }

        $reference = esc_html(substr(md5($ip . $block_data['blocked_at']), 0, 8));
        $ipEscaped = esc_html($ip);
        $reasonEscaped = esc_html($reason);
        $blockedDateEscaped = esc_html($blocked_date);
        $logoUrlEscaped = esc_url($logo_url);
        $statusSectionSafe = wp_kses(
            $status_section,
            array(
                'div' => array(
                    'class' => true,
                ),
            )
        );

        $html_template = implode('', array(
            '<!DOCTYPE html>',
            '<html>',
            '<head>',
            '<meta charset="UTF-8">',
            '<meta name="viewport" content="width=device-width,initial-scale=1">',
            '<title>Access Denied</title>',
            '%1$s',
            '</head>',
            '<body>',
            '<div class="c">',
            '    <div class="logo"><img src="%2$s" alt="SIEM WordPress Logo"></div>',
            '    <h1>Access Denied</h1>',
            '    <div class="st">Your access has been blocked by SIEM WordPress</div>',
            '    <div class="b">',
            '        <div class="d"><div class="l">Your IP Address</div><div class="v">%3$s</div></div>',
            '        <div class="d"><div class="l">Block Reason</div><div class="v">%4$s</div></div>',
            '        <div class="d"><div class="l">Blocked Since</div><div class="v">%5$s</div></div>',
            '        %6$s',
            '    </div>',
            '    <div class="h">If you think this block is a mistake, please contact the site administrator or access the SIEM WordPress panel to review and unblock your IP.</div>',
            '    <div class="f"><strong>Protected by SIEM WordPress</strong><br>Reference: %7$s</div>',
            '</div>',
            '</body>',
            '</html>'
        ));

        $html = sprintf(
            $html_template,
            $style_markup,
            $logoUrlEscaped,
            $ipEscaped,
            $reasonEscaped,
            $blockedDateEscaped,
            $statusSectionSafe,
            $reference
        );

        echo wp_kses($html, self::get_block_page_allowed_tags());

        exit;
    }

    private static function get_client_ip_static() {
        return self::resolve_client_ip();
    }
    
    private function __construct() {
        $this->generic_alert_endpoint = siemwp_base_url() . '/generic-alert';
        $this->firewall_manager = SIEMWP_Firewall_Manager::get_instance();

        add_action('siemwp_sync_mitigation_config', array($this, 'sync_mitigation_config'));

        add_action('admin_init', function() {
            if (!wp_next_scheduled('siemwp_sync_mitigation_config')) {
                wp_schedule_event(time(), 'daily', 'siemwp_sync_mitigation_config');
            }
        });

        add_action('siemwp_alert_created', array($this, 'check_auto_block'), 10, 2);
        add_action('siemwp_alert_sent', array($this, 'handle_alert_sent'), 10, 2);

        // AJAX handlers registered once in SIEMWP_Core::register_ajax_handlers().
        // Only register handlers here that are NOT already registered by Core.
        add_action('wp_ajax_siemwp_bulk_unblock_ips', array($this, 'ajax_bulk_unblock_ips'));
        add_action('wp_ajax_siemwp_save_suppress_blocked_alerts', array($this, 'ajax_save_suppress_blocked_alerts'));

        add_action('siemwp_cleanup', array($this, 'cleanup'));

        add_action('plugins_loaded', array(__CLASS__, 'early_blocking_check'), 0);

        $this->firewall_manager->sync_from_options();
    }

    private function verify_admin_ajax_request($capability = 'manage_options') {
        // Use `false` to prevent `check_ajax_referer` from exiting; we send JSON errors and return early ourselves.
        $verified = check_ajax_referer('siemwp_nonce', 'nonce', false);

        if (!$verified) {
            wp_send_json_error('Security check failed');
            return false;
        }

        if (!current_user_can($capability)) {
            wp_send_json_error('Security check failed');
            return false;
        }

        return true;
    }

    private function fast_ip_block_check() {
        $ip = $this->get_client_ip();
        $block = self::find_active_block(get_option($this->blocked_ips_key, array()), $ip);
        if ($block !== null) { $this->execute_block($ip, $block); }
    }

    private function execute_block($ip, $block_data = null) {
        if ($block_data === null) {
            if (self::$blocked_ips_cache !== null && isset(self::$blocked_ips_cache[$ip])) {
                $block_data = self::$blocked_ips_cache[$ip];
            } else {
                $block_data = array('reason' => 'Security Block', 'blocked_at' => current_time('mysql'), 'permanent' => true);
            }
        }

        // Ensure block_data has required fields
        if (!isset($block_data['reason'])) {
            $block_data['reason'] = 'Security Block';
        }
        if (!isset($block_data['blocked_at'])) {
            $block_data['blocked_at'] = current_time('mysql');
        }

        if (!headers_sent()) {
            header('HTTP/1.1 403 Forbidden');
            header('X-Blocked-By: SIEM WordPress');
            header('Cache-Control: no-cache, no-store, must-revalidate');
        }

        siemwp_log('[SIEM WordPress] Blocked IP: ' . $ip); 

        $reason = ucwords(str_replace('_', ' ', $block_data['reason']));
        $blocked_timestamp = strtotime($block_data['blocked_at']);
        if (false === $blocked_timestamp) {
            $blocked_timestamp = time();
        }
        $blocked_date = wp_date('F j, Y g:i A', $blocked_timestamp);

        $logo_url = plugins_url('../assets/logo.svg', __FILE__);
        $style_url = plugins_url('../assets/block-page.css', __FILE__);
        $style_markup = self::get_block_page_styles_markup($style_url);
        $status_section = '';

        if (isset($block_data['permanent']) && $block_data['permanent']) {
            $status_section = '<div class="d"><div class="l">Status</div><div class="v">Blocked</div></div>';
        } elseif (!empty($block_data['blocked_until'])) {
            $expires = self::parse_expiration_timestamp($block_data['blocked_until']);
            if ($expires && $expires > time()) {
                $status_section = '<div class="d"><div class="l">Status</div><div class="v">Blocked</div></div>';
            } else {
                $status_section = '<div class="d"><div class="l">Status</div><div class="v">Expired</div></div>';
            }
        }

        $reference = esc_html(substr(md5($ip . $block_data['blocked_at']), 0, 8));
        $ipEscaped = esc_html($ip);
        $reasonEscaped = esc_html($reason);
        $blockedDateEscaped = esc_html($blocked_date);
        $logoUrlEscaped = esc_url($logo_url);
        $statusSectionSafe = wp_kses(
            $status_section,
            array(
                'div' => array(
                    'class' => true,
                ),
            )
        );

        $html_template = implode('', array(
            '<!DOCTYPE html>',
            '<html>',
            '<head>',
            '<meta charset="UTF-8">',
            '<meta name="viewport" content="width=device-width,initial-scale=1">',
            '<title>Access Denied</title>',
            '%1$s',
            '</head>',
            '<body>',
            '<div class="c">',
            '    <div class="logo"><img src="%2$s" alt="SIEM WordPress Logo"></div>',
            '    <h1>Access Denied</h1>',
            '    <div class="st">Your access has been blocked by SIEM WordPress</div>',
            '    <div class="b">',
            '        <div class="d"><div class="l">Your IP Address</div><div class="v">%3$s</div></div>',
            '        <div class="d"><div class="l">Block Reason</div><div class="v">%4$s</div></div>',
            '        <div class="d"><div class="l">Blocked Since</div><div class="v">%5$s</div></div>',
            '        %6$s',
            '    </div>',
            '    <div class="h">If you think this block is a mistake, please contact the site administrator or access the SIEM WordPress panel to review and unblock your IP.</div>',
            '    <div class="f"><strong>Protected by SIEM WordPress</strong><br>Reference: %7$s</div>',
            '</div>',
            '</body>',
            '</html>'
        ));

        $html = sprintf(
            $html_template,
            $style_markup,
            $logoUrlEscaped,
            $ipEscaped,
            $reasonEscaped,
            $blockedDateEscaped,
            $statusSectionSafe,
            $reference
        );

        echo wp_kses($html, self::get_block_page_allowed_tags());

        exit;
    }

    private function is_block_active($block_data) {
        if (isset($block_data['permanent']) && $block_data['permanent']) {
            return true;
        }
        
        if (!empty($block_data['blocked_until'])) {
            $expires_at = self::parse_expiration_timestamp($block_data['blocked_until']);
            return $expires_at && $expires_at > time();
        }
        
        if (!empty($block_data['expires_at'])) {
            $expires_at = self::parse_expiration_timestamp($block_data['expires_at']);
            return $expires_at && $expires_at > time();
        }
        
        return false;
    }
    
    public function fetch_mitigation_config_v2() {
        $config = get_option('siemwp_config');
        
        if (empty($config['site_id']) || empty($config['token'])) {
            return false;
        }
        
        $endpoint = siemwp_base_url() . '/mitigation-config';
        
        $headers = array(
            'Content-Type'    => 'application/json',
            'x-siemwp-token' => $config['token'],
            'x-site-id'       => $config['site_id'],
            'User-Agent'      => 'SIEMWP-Plugin/' . SIEMWP_VERSION,
        );
        
        $args = array(
            'headers' => $headers,
            'timeout' => 30,
            'sslverify' => true
        );
        
        $response = wp_remote_get($endpoint, $args);
        
        if (is_wp_error($response)) {
            return false;
        }
        
        $status_code = wp_remote_retrieve_response_code($response);
        $body = wp_remote_retrieve_body($response);
        
        if ($status_code !== 200) {
            return false;
        }
        
        $data = json_decode($body, true);
        
        if (!$data || !isset($data['success']) || !$data['success']) {
            return false;
        }
        
        return $data['data'];
    }
    
    public function sync_mitigation_config() {
        $plugin_config = get_option('siemwp_config');

        if (empty($plugin_config['site_id']) || empty($plugin_config['token'])) {
            return false;
        }

        // Build local state to send alongside the sync request (bidirectional in one call)
        $persisted_current_blocks = $this->firewall_manager->sync_from_options() === true;
        $local_blocked = $this->get_blocked_ips();
        $blocked_ips_payload = array();
        foreach ($local_blocked as $ip => $data) {
            $source = isset($data['source']) ? $data['source'] : '';
            $type   = in_array($source, array('auto_block', 'siem_sync', 'siem_push', 'siemwp_blacklist'), true)
                      ? 'automatic'
                      : 'manual';

            // Resolve expiration from either expires_at or blocked_until
            $expires = self::block_expiry_utc($data);

            $blocked_ips_payload[] = array(
                'ip'         => $ip,
                'reason'     => isset($data['reason'])     ? $data['reason']     : '',
                'type'       => $type,
                'blocked_at' => isset($data['blocked_at_utc']) ? $data['blocked_at_utc'] : self::block_time_utc(isset($data['blocked_at']) ? $data['blocked_at'] : null),
                'expires_at' => $expires,
                'applied'    => $persisted_current_blocks,
            );
        }

        $whitelist_ips = array_values(get_option('siemwp_ip_whitelist', array()));

        $body_json = wp_json_encode(array(
            'blocked_ips'   => $blocked_ips_payload,
            'whitelist_ips' => $whitelist_ips,
        ));

        $response = wp_remote_post(
            siemwp_base_url() . '/mitigation-config',
            array(
                'method'  => 'POST',
                'headers' => array(
                    'Content-Type'    => 'application/json',
                    'x-siemwp-token' => $plugin_config['token'],
                    'x-site-id'       => $plugin_config['site_id'],
                ),
                'body'      => $body_json,
                'timeout'   => 30,
                'sslverify' => true,
            )
        );

        if (is_wp_error($response)) {
            siemwp_log('[SIEM WordPress] sync_mitigation_config request failed: ' . $response->get_error_message());
            return false;
        }

        $status_code = wp_remote_retrieve_response_code($response);
        $body        = wp_remote_retrieve_body($response);

        if ($status_code !== 200) {
            siemwp_log('[SIEM WordPress] sync_mitigation_config HTTP ' . $status_code . ': ' . $body);
            return false;
        }

        $data = json_decode($body, true);

        if (!$data || empty($data['success']) || !isset($data['data'])) {
            siemwp_log('[SIEM WordPress] sync_mitigation_config unexpected response: ' . $body);
            return false;
        }

        $config = $data['data'];

        // Apply SIEM's authoritative mitigation rules
        if (isset($config['mitigation_rules']) && is_array($config['mitigation_rules'])) {
            if (!$this->persist_option_exact('siemwp_mitigation_rules', $config['mitigation_rules'])) {
                return false;
            }
        }

        // Apply SIEM's whitelist (always keep localhost)
        if (isset($config['whitelist']) && is_array($config['whitelist'])) {
            $whitelist = array();
            foreach ($config['whitelist'] as $candidate) {
                $normalized = function_exists('siemwp_normalize_ip_value')
                    ? siemwp_normalize_ip_value($candidate)
                    : trim((string) $candidate);
                if ($normalized !== '' && filter_var($normalized, FILTER_VALIDATE_IP) && !in_array($normalized, $whitelist, true)) {
                    $whitelist[] = $normalized;
                }
            }
            foreach (array('127.0.0.1', '::1') as $local_ip) {
                if (!in_array($local_ip, $whitelist, true)) {
                    $whitelist[] = $local_ip;
                }
            }
            if (!$this->persist_option_exact('siemwp_ip_whitelist', $whitelist)) {
                return false;
            }
        } else {
            if (!$this->persist_option_exact('siemwp_ip_whitelist', array('127.0.0.1', '::1'))) {
                return false;
            }
        }

        // Reconcile SIEM-managed blocked IPs (adds new, updates existing, removes unblocked)
        if (isset($config['blocked_ips']) && is_array($config['blocked_ips'])) {
            if (!$this->reconcile_siem_blocked_ips($config['blocked_ips'])) {
                return false;
            }
        }

        // Apply global SIEM WordPress blacklist if enabled
        if (!empty($config['siemwp_blacklist']['enabled']) && !empty($config['siemwp_blacklist']['ips'])) {
            if (!$this->merge_siemwp_blacklist($config['siemwp_blacklist']['ips'])) {
                return false;
            }
        }

        $this->prune_expired_blocked_ips();
        $this->clear_all_block_cache();
        if ($this->firewall_manager->sync_from_options() !== true) {
            return false;
        }

        update_option('siemwp_last_config_sync', current_time('mysql'));
        update_option('siemwp_last_mitigation_sync', array(
            'timestamp'    => current_time('mysql'),
            'status'       => 'success',
            'config_hash'  => md5(json_encode($config)),
            'last_updated' => isset($config['last_updated']) ? $config['last_updated'] : null,
        ));

        $this->retry_pending_block_notices();
        siemwp_log('[SIEM WordPress] sync_mitigation_config completed successfully');
        return true;
    }

    private function push_local_mitigation_config() {
        $config = get_option('siemwp_config');

        if (empty($config['site_id']) || empty($config['token'])) {
            return false;
        }

        // Format blocked IPs: internal keyed-by-IP array → list of objects (expired entries excluded)
        $persisted_current_blocks = $this->firewall_manager->sync_from_options() === true;
        $local_blocked = $this->get_blocked_ips();
        $blocked_ips   = array();
        foreach ($local_blocked as $ip => $data) {
            $source = isset($data['source']) ? $data['source'] : '';

            // Classify as manual or automatic for the SIEM's display taxonomy
            $type = in_array($source, array('auto_block', 'siem_sync', 'siem_push', 'siemwp_blacklist'), true)
                    ? 'automatic'
                    : 'manual';

            // Resolve expiration from either expires_at or blocked_until (auto_block uses blocked_until)
            $expires = self::block_expiry_utc($data);

            $blocked_ips[] = array(
                'ip'         => $ip,
                'reason'     => isset($data['reason'])     ? $data['reason']     : '',
                'type'       => $type,
                'blocked_at' => isset($data['blocked_at_utc']) ? $data['blocked_at_utc'] : self::block_time_utc(isset($data['blocked_at']) ? $data['blocked_at'] : null),
                'expires_at' => $expires,
                'applied'    => $persisted_current_blocks,
            );
        }

        $whitelist_ips = array_values(get_option('siemwp_ip_whitelist', array()));

        $payload = array(
            'blocked_ips'   => $blocked_ips,
            'whitelist_ips' => $whitelist_ips,
        );

        $response = wp_remote_post(
            siemwp_base_url() . '/mitigation-config',
            array(
                'method'  => 'POST',
                'headers' => array(
                    'Content-Type'    => 'application/json',
                    'x-siemwp-token' => $config['token'],
                    'x-site-id'       => $config['site_id'],
                ),
                'body'      => wp_json_encode($payload),
                'timeout'   => 30,
                'sslverify' => true,
            )
        );

        if (is_wp_error($response)) {
            siemwp_log('[SIEM WordPress] push_local_mitigation_config failed: ' . $response->get_error_message());
            return false;
        }

        $status = wp_remote_retrieve_response_code($response);
        siemwp_log('[SIEM WordPress] push_local_mitigation_config HTTP ' . $status);
        return ($status >= 200 && $status < 300);
    }

    // -----------------------------------------------------------------------
    // Public action handlers called by REST /receive-mitigation
    // -----------------------------------------------------------------------

    public function apply_push_rules($data) {
        $this->last_ip_trust_ack = null;
        $result = $this->apply_push_rules_payload($data);

        // ip_trust (Cloudflare mode + panel proxies) is applied last, isolated
        // and best-effort. It never changes $result: an ip_trust that is
        // invalid, old or from another site only shows in the acknowledgement.
        // Missing key = keep what is stored.
        if (isset($data['ip_trust'])) {
            $this->last_ip_trust_ack = $this->apply_pushed_ip_trust($data['ip_trust']);
        }

        return $result;
    }

    /**
     * Acknowledgement of the ip_trust of the last apply_push_rules(), for the
     * receive-mitigation response: {ip_trust_format, ip_trust_status,
     * ip_trust_applied_revision}. null if no ip_trust was sent (or this build
     * cannot apply it): Core treats it as an earlier plugin.
     *
     * @return array|null
     */
    public function get_last_ip_trust_ack() {
        return $this->last_ip_trust_ack;
    }

    private function apply_pushed_ip_trust($ip_trust) {
        if (!function_exists('siemwp_apply_ip_trust')) {
            siemwp_log('[SIEM WordPress] ip_trust received but siemwp_apply_ip_trust() is unavailable; ignored');
            return null;
        }

        $status = 'invalid';
        $revision = null;
        try {
            $outcome = siemwp_apply_ip_trust($ip_trust, 'push');
            if (is_array($outcome) && isset($outcome['status']) && is_string($outcome['status'])) {
                $status = $outcome['status'];
                // int, or whole float on 32-bit PHP (revision in ms).
                $revision = isset($outcome['revision']) && (is_int($outcome['revision']) || is_float($outcome['revision']))
                    ? $outcome['revision']
                    : null;
            }
        } catch (\Throwable $e) {
            $status = 'sync_failed';
            siemwp_log('[SIEM WordPress] ip_trust push could not be applied: ' . $e->getMessage());
        }

        return array(
            'ip_trust_format'           => 'v1',
            'ip_trust_status'           => $status,
            'ip_trust_applied_revision' => $revision,
        );
    }

    private function apply_push_rules_payload($data) {
        if (isset($data['mitigation_rules']) && is_array($data['mitigation_rules'])) {
            if (!$this->persist_option_exact('siemwp_mitigation_rules', $data['mitigation_rules'])) {
                return false;
            }
        }

        if (isset($data['whitelist']) && is_array($data['whitelist'])) {
            $whitelist = array();
            foreach ($data['whitelist'] as $candidate) {
                $normalized = function_exists('siemwp_normalize_ip_value')
                    ? siemwp_normalize_ip_value($candidate)
                    : trim((string) $candidate);
                if ($normalized !== '' && filter_var($normalized, FILTER_VALIDATE_IP) && !in_array($normalized, $whitelist, true)) {
                    $whitelist[] = $normalized;
                }
            }
            foreach (array('127.0.0.1', '::1') as $local_ip) {
                if (!in_array($local_ip, $whitelist, true)) {
                    $whitelist[] = $local_ip;
                }
            }
            if (!$this->persist_option_exact('siemwp_ip_whitelist', $whitelist)) {
                return false;
            }
        }

        if (isset($data['blocked_ips']) && is_array($data['blocked_ips'])) {
            if (!$this->merge_blocked_ips($data['blocked_ips'])) {
                return false;
            }
        }

        $this->clear_all_block_cache();
        return $this->firewall_manager->sync_from_options() === true;
    }

    private function persist_option_exact($name, $value) {
        update_option($name, $value);
        if (function_exists('wp_cache_delete')) {
            wp_cache_delete($name, 'options');
            wp_cache_delete('alloptions', 'options');
        }
        return get_option($name, null) === $value;
    }

    private static function block_time_utc($value) {
        $timestamp = self::parse_expiration_timestamp($value);
        return $timestamp ? gmdate('c', $timestamp) : null;
    }

    private static function block_expiry_utc($block) {
        if (!empty($block['permanent'])) { return null; }
        if (!empty($block['blocked_until_ts'])) { return gmdate('c', (int) $block['blocked_until_ts']); }
        if (!empty($block['expires_at'])) {
            $date = date_create($block['expires_at'], new DateTimeZone('UTC'));
            return $date ? gmdate('c', $date->getTimestamp()) : null;
        }
        return self::block_time_utc(isset($block['blocked_until']) ? $block['blocked_until'] : null);
    }

    public function retry_pending_block_notices() {
        $pending = get_option($this->pending_block_notices_key, array());
        foreach (array_slice(array_keys($pending), 0, 20) as $alert_id) {
            $this->handle_alert_sent($alert_id, array());
        }
    }

    public function apply_push_block($ip, $reason, $duration, $expires_at) {
        $ip = siemwp_normalize_ip_target($ip);
        if (empty($ip) || siemwp_normalize_ip_target($ip) === '') {
            return false;
        }

        $minutes = SIEMWP_Block_Duration::minutes($duration);
        if ($minutes === false || ($minutes === null && !empty($expires_at)) || ($minutes !== null && empty($expires_at))) { return false; }
        if ($minutes !== null) {
            $date = date_create($expires_at, new DateTimeZone('UTC'));
            if (!$date) { return false; }
            $expires_at = gmdate('c', $date->getTimestamp());
        }

        $blocked_ips = get_option($this->blocked_ips_key, array());
        $block_data = array(
            'reason'     => $reason,
            'blocked_at' => current_time('mysql'),
            'expires_at' => $expires_at,
            'duration'   => $duration,
            'source'     => 'siem_push',
            'permanent'  => $minutes === null,
        );
        self::consolidate_equivalent_block($blocked_ips, $ip, $block_data);
        $matches_requested_expiry = self::block_expiry_utc($blocked_ips[$ip]) === self::block_expiry_utc($block_data);

        if (!$this->persist_option_exact($this->blocked_ips_key, $blocked_ips)) {
            return false;
        }

        $this->clear_all_block_cache();
        $persisted = $this->firewall_manager->sync_from_options() === true;
        return $persisted && $matches_requested_expiry;
    }

    public function apply_push_unblock($ip) {
        $ip = siemwp_normalize_ip_target($ip);
        if (empty($ip)) {
            return false;
        }

        $blocked_ips = get_option($this->blocked_ips_key, array());

        $equivalent_key = self::find_equivalent_ip_key($blocked_ips, $ip);
        if ($equivalent_key === null) {
            // The option may already reflect this command after a previous
            // firewall persistence failure. Retry the sync before ACKing.
            return $this->firewall_manager->sync_from_options() === true;
        }

        foreach (array_keys($blocked_ips) as $blocked_ip) {
            $normalized_blocked_ip = siemwp_normalize_ip_target($blocked_ip);
            if ($normalized_blocked_ip === $ip) {
                unset($blocked_ips[$blocked_ip]);
            }
        }
        if (!$this->persist_option_exact($this->blocked_ips_key, $blocked_ips)) {
            return false;
        }

        self::$blocked_ips_cache = self::normalize_ip_keyed_entries($blocked_ips);
        self::$cache_loaded      = true;
        $this->clear_all_block_cache();
        return $this->firewall_manager->sync_from_options() === true;
    }

    public function prune_expired_blocked_ips() {
        $blocked_ips    = get_option($this->blocked_ips_key, array());
        $original_count = count($blocked_ips);

        foreach ($blocked_ips as $ip => $data) {
            if (!self::is_block_active_static($data)) {
                unset($blocked_ips[$ip]);
                siemwp_log('[SIEM WordPress] Pruned expired block for IP: ' . $ip);
            }
        }

        // Hard cap to prevent the serialized option from growing unbounded.
        // Keep the newest entries (by blocked_at) when the limit is exceeded.
        $max_blocked = apply_filters('siemwp_max_blocked_ips', 5000);
        if (count($blocked_ips) > $max_blocked) {
            uasort($blocked_ips, function($a, $b) {
                $a_time = isset($a['blocked_at']) ? strtotime($a['blocked_at']) : 0;
                $b_time = isset($b['blocked_at']) ? strtotime($b['blocked_at']) : 0;
                return $b_time - $a_time;
            });
            $blocked_ips = array_slice($blocked_ips, 0, $max_blocked, true);
        }

        $removed = $original_count - count($blocked_ips);

        if ($removed > 0) {
            update_option($this->blocked_ips_key, $blocked_ips);
            self::$blocked_ips_cache = $blocked_ips;
            self::$cache_loaded      = true;
            $this->clear_all_block_cache();
            $this->firewall_manager->sync_from_options();
        }

        return $removed;
    }

    public function apply_whitelist_add($ip) {
        $ip = function_exists('siemwp_normalize_ip_value')
            ? siemwp_normalize_ip_value($ip)
            : trim((string) $ip);

        if (empty($ip) || !filter_var($ip, FILTER_VALIDATE_IP)) {
            return false;
        }

        $stored_whitelist = get_option('siemwp_ip_whitelist', array());
        $stored_whitelist = is_array($stored_whitelist) ? $stored_whitelist : array();
        $whitelist = array();
        foreach ($stored_whitelist as $entry) {
            if (!is_string($entry)) {
                continue;
            }
            $normalized_entry = function_exists('siemwp_normalize_ip_value')
                ? siemwp_normalize_ip_value($entry)
                : trim($entry);
            $value = $normalized_entry !== '' && filter_var($normalized_entry, FILTER_VALIDATE_IP)
                ? $normalized_entry
                : $entry;
            if (!in_array($value, $whitelist, true)) {
                $whitelist[] = $value;
            }
        }
        if (!in_array($ip, $whitelist, true)) {
            $whitelist[] = $ip;
        }

        if ($whitelist !== $stored_whitelist && !$this->persist_option_exact('siemwp_ip_whitelist', $whitelist)) {
            return false;
        }

        return $this->firewall_manager->sync_from_options() === true;
    }

    public function apply_whitelist_remove($ip) {
        $ip = function_exists('siemwp_normalize_ip_value')
            ? siemwp_normalize_ip_value($ip)
            : trim((string) $ip);

        if (empty($ip)) {
            return false;
        }

        // Never remove localhost entries
        if (in_array($ip, array('127.0.0.1', '::1'), true)) {
            return false;
        }

        $whitelist = get_option('siemwp_ip_whitelist', array());
        $whitelist = is_array($whitelist) ? $whitelist : array();
        $updated_whitelist = array_values(array_filter($whitelist, function($entry) use ($ip) {
            $normalized_entry = function_exists('siemwp_normalize_ip_value')
                ? siemwp_normalize_ip_value($entry)
                : trim((string) $entry);

            return $normalized_entry !== $ip;
        }));

        if ($updated_whitelist === $whitelist) {
            return $this->firewall_manager->sync_from_options() === true;
        }

        update_option('siemwp_ip_whitelist', $updated_whitelist);
        $stored = get_option('siemwp_ip_whitelist', array());
        if (!is_array($stored)) {
            return false;
        }
        foreach ($stored as $entry) {
            $normalized_entry = function_exists('siemwp_normalize_ip_value')
                ? siemwp_normalize_ip_value($entry)
                : trim((string) $entry);
            if ($normalized_entry === $ip) {
                return false;
            }
        }

        return $this->firewall_manager->sync_from_options() === true;
    }

    private function merge_blocked_ips($new_blocked_ips) {
        $local_blocked_ips = get_option($this->blocked_ips_key, array());
        $changed = false;
        $matches_requested_expiry = true;

        foreach ($new_blocked_ips as $block_data) {
            if (!is_array($block_data)) {
                continue;
            }

            // Support both ip_address (SIEM format) and ip (alternate format)
            if (!empty($block_data['ip_address'])) {
                $ip = $block_data['ip_address'];
            } elseif (!empty($block_data['ip'])) {
                $ip = $block_data['ip'];
            } else {
                continue;
            }

            if (siemwp_normalize_ip_target($ip) === '') {
                continue;
            }
            $ip = siemwp_normalize_ip_target($ip);
            $incoming_block = array(
                'reason'     => isset($block_data['reason'])     ? $block_data['reason']     : 'SIEM block',
                'blocked_at' => current_time('mysql'),
                'expires_at' => isset($block_data['expires_at']) ? $block_data['expires_at'] : null,
                'duration'   => isset($block_data['duration'])   ? $block_data['duration']   : null,
                'source'     => 'siem_sync',
                'permanent'  => !isset($block_data['expires_at']) || empty($block_data['expires_at']),
            );
            // SIEM is authoritative for its own entries, but cannot replace a
            // stronger active local/manual block for the same IP identity.
            self::consolidate_equivalent_block($local_blocked_ips, $ip, $incoming_block, true);
            if (self::block_expiry_utc($local_blocked_ips[$ip]) !== self::block_expiry_utc($incoming_block)) {
                $matches_requested_expiry = false;
            }
            $changed = true;
        }

        if ($changed) {
            if (!$this->persist_option_exact($this->blocked_ips_key, $local_blocked_ips)) {
                return false;
            }
            self::$blocked_ips_cache = self::normalize_ip_keyed_entries($local_blocked_ips);
            self::$cache_loaded      = true;
        }

        return $matches_requested_expiry;
    }

    /**
     * Reconcile SIEM-managed blocked IPs with the authoritative list from SIEM.
     * Adds/updates SIEM-managed blocks and removes SIEM-managed blocks that are
     * no longer in the SIEM list (i.e. were unblocked from the SIEM dashboard).
     * Local blocks (auto_block, manual_block) are never touched.
     */
    private function reconcile_siem_blocked_ips($siem_blocked_ips) {
        $local_blocked_ips = get_option($this->blocked_ips_key, array());
        $changed           = false;

        // Build a map of IPs that SIEM says are blocked
        $siem_ip_map = array();
        foreach ($siem_blocked_ips as $block_data) {
            if (!is_array($block_data)) {
                continue;
            }
            if (!empty($block_data['ip_address'])) {
                $ip = $block_data['ip_address'];
            } elseif (!empty($block_data['ip'])) {
                $ip = $block_data['ip'];
            } else {
                continue;
            }
            if (siemwp_normalize_ip_target($ip) !== '') {
                $ip = siemwp_normalize_ip_target($ip);
                $siem_ip_map[$ip] = $block_data;
            }
        }

        // Add or update SIEM-managed blocks
        foreach ($siem_ip_map as $ip => $block_data) {
            $incoming_block = array(
                'reason'     => isset($block_data['reason'])     ? $block_data['reason']     : 'SIEM block',
                'blocked_at' => current_time('mysql'),
                'expires_at' => isset($block_data['expires_at']) ? $block_data['expires_at'] : null,
                'duration'   => isset($block_data['duration'])   ? $block_data['duration']   : null,
                'source'     => 'siem_sync',
                'permanent'  => !isset($block_data['expires_at']) || empty($block_data['expires_at']),
            );
            // SIEM is authoritative for its own entries, but cannot replace a
            // stronger active local/manual block for the same IP identity.
            self::consolidate_equivalent_block($local_blocked_ips, $ip, $incoming_block, true);
            $changed = true;
        }

        // Remove SIEM-managed blocks that are no longer in the SIEM list
        foreach ($local_blocked_ips as $ip => $data) {
            $source = isset($data['source']) ? $data['source'] : '';
            $normalized_local_ip = siemwp_normalize_ip_target($ip);
            if (in_array($source, array('siem_sync', 'siem_push'), true) && !isset($siem_ip_map[$normalized_local_ip])) {
                unset($local_blocked_ips[$ip]);
                $transient_key = 'siemwp_blocks_' . substr(md5($ip), 0, 8);
                delete_transient($transient_key);
                self::forget_block_transient($transient_key);
                $changed = true;
                siemwp_log('[SIEM WordPress] Sync reconciled: removed SIEM-unblocked IP ' . $ip);
            }
        }

        if ($changed) {
            if (!$this->persist_option_exact($this->blocked_ips_key, $local_blocked_ips)) {
                return false;
            }
            self::$blocked_ips_cache = self::normalize_ip_keyed_entries($local_blocked_ips);
            self::$cache_loaded      = true;
        }
        return true;
    }
    
    private function merge_siemwp_blacklist($blacklist_ips) {
        if (!is_array($blacklist_ips) || empty($blacklist_ips)) {
            return true;
        }
        
        $local_blocked_ips = get_option($this->blocked_ips_key, array());
        $original_blocked_ips = $local_blocked_ips;
        
        foreach ($blacklist_ips as $ip_data) {
            if ( ! is_array( $ip_data ) || ! isset( $ip_data['ip_address'] ) ) {
                continue;
            }

            $ip = $ip_data['ip_address'];

            if ( ! filter_var( $ip, FILTER_VALIDATE_IP ) ) {
                continue;
            }
            $ip = function_exists('siemwp_normalize_ip_value') ? siemwp_normalize_ip_value($ip) : trim((string) $ip);

            $candidates = array();
            foreach (self::find_equivalent_ip_keys($local_blocked_ips, $ip) as $equivalent_key) {
                $candidates[$equivalent_key] = $local_blocked_ips[$equivalent_key];
                unset($local_blocked_ips[$equivalent_key]);
            }
            $blacklist_data = array(
                'reason' => isset($ip_data['reason']) ? $ip_data['reason'] : 'SIEM WordPress blacklist',
                'blocked_at' => current_time('mysql'),
                'source' => 'siemwp_blacklist',
                'severity' => isset($ip_data['severity']) ? $ip_data['severity'] : 'high',
                'category' => isset($ip_data['category']) ? $ip_data['category'] : 'malicious',
                'permanent' => true
            );
            $selected = self::normalize_ip_keyed_entries($candidates);
            $selected_data = isset($selected[$ip]) ? $selected[$ip] : null;
            if ($selected_data === null || self::should_replace_equivalent_block($selected_data, $blacklist_data)) {
                $selected_data = $blacklist_data;
            }
            $local_blocked_ips[$ip] = $selected_data;
        }
        
        if ($local_blocked_ips !== $original_blocked_ips) {
            if (!$this->persist_option_exact($this->blocked_ips_key, $local_blocked_ips)) {
                return false;
            }
            self::$blocked_ips_cache = self::normalize_ip_keyed_entries($local_blocked_ips);
            self::$cache_loaded = true;
        }
        return true;
    }
    
    private function clear_all_block_cache() {
        $indexed_transients = self::get_block_transient_index();

        if (!empty($indexed_transients)) {
            foreach ($indexed_transients as $transient_key) {
                delete_transient($transient_key);
            }

            delete_option(self::BLOCK_TRANSIENT_INDEX);
        }

        self::$blocked_ips_cache = null;
        self::$cache_loaded = false;
    }
    
    public function check_auto_block($alert_id, $alert_data) {
        // A request-pattern decision must not become a whole-IP block or count
        // twice toward the independent per-IP scanner threshold.
        if (isset($alert_data['details']['mitigation_kind']) && $alert_data['details']['mitigation_kind'] === 'automatic_request_pattern') { return; }
        $rules = get_option('siemwp_mitigation_rules', array());
        
        if (empty($rules)) {
            return;
        }
        
        $ip = $this->extract_ip_from_alert($alert_data);
        if (function_exists('siemwp_normalize_ip_value')) {
            $ip = siemwp_normalize_ip_value($ip);
        }
        
        if (!$ip || !filter_var($ip, FILTER_VALIDATE_IP)) {
            return;
        }
        
        // Never block localhost
        if (in_array($ip, array('127.0.0.1', '::1', 'localhost'))) {
            return;
        }

        // Never auto-block a Cloudflare edge / panel-declared proxy on a site
        // behind Cloudflare: log only, no block and no notice to Core.
        if (self::is_proxy_edge_ip($ip)) {
            siemwp_log('[SIEM WordPress] Auto-block skipped for proxy edge IP ' . $ip . ' (site behind Cloudflare)');
            return;
        }

        $whitelist = siemwp_get_effective_whitelist();
        $whitelist = is_array($whitelist) ? array_map(function($entry) {
            return function_exists('siemwp_normalize_ip_value')
                ? siemwp_normalize_ip_value($entry)
                : trim((string) $entry);
        }, $whitelist) : array();

        if (in_array($ip, $whitelist, true)) {
            return;
        }
        
        $blocked_ips = get_option($this->blocked_ips_key, array());
        $blocked_key = self::find_equivalent_ip_key($blocked_ips, $ip);
        if ($blocked_key !== null && $this->is_block_active($blocked_ips[$blocked_key])) {
            return;
        }
        
        $alert_type_normalized = $this->normalize_alert_type(isset($alert_data['type']) ? $alert_data['type'] : '');

        foreach ($rules as $rule) {
            if (!$rule['enabled']) {
                continue;
            }
            
            $alert_type_key = isset($rule['alertType']) ? $rule['alertType'] : (isset($rule['alert_type']) ? $rule['alert_type'] : '');
            
            $rule_alert_type = $this->normalize_alert_type($alert_type_key);

            if ($rule_alert_type !== $alert_type_normalized && $rule_alert_type !== 'all') {
                continue;
            }
            
            $min_severity = isset($rule['minSeverity']) ? $rule['minSeverity'] : (isset($rule['min_severity']) ? $rule['min_severity'] : 'low');
            $effective_severity = $this->resolve_alert_severity($alert_data);
            if (!$this->meets_severity_threshold($effective_severity, $min_severity)) {
                continue;
            }
            
            if ($this->should_block_ip($ip, $rule_alert_type === 'all' ? 'all' : $alert_type_normalized, $rule, $min_severity)) {
                $this->block_ip_locally($ip, $alert_data, $rule);
                break;
            }
        }
    }
    
    private function extract_ip_from_alert($alert_data) {
        if (isset($alert_data['details']['ip'])) {
            return $alert_data['details']['ip'];
        }
        
        if (isset($alert_data['details']['ip_address'])) {
            return $alert_data['details']['ip_address'];
        }
        
        if (isset($alert_data['details']['user_ip'])) {
            return $alert_data['details']['user_ip'];
        }
        
        if (isset($alert_data['details']['attacker_ip'])) {
            return $alert_data['details']['attacker_ip'];
        }
        
        return null;
    }
    
    private function should_block_ip($ip, $alert_type, $rule, $min_severity) {
        $threshold = isset($rule['threshold']) ? absint($rule['threshold']) : 5;
        $threshold = max(1, $threshold);

        $window_minutes = SIEMWP_Block_Duration::count_window_minutes($rule);
        if ($window_minutes === false) { return false; }
        $window_seconds = $window_minutes * 60;

        $counter = $this->increment_alert_counter($ip, $alert_type, $window_seconds);

        if ($counter >= $threshold) {
            return true;
        }

        // Fallback to historical scan for compatibility or when counters reset.
        $recent_alerts = $this->get_recent_alerts_for_ip($ip, $alert_type, $window_seconds, $min_severity);
        if (count($recent_alerts) >= $threshold) {
            return true;
        }
        
        if ($alert_type === 'php_file_uploaded' && $threshold === 1) {
            return true;
        }
        
        if ($alert_type === 'scanner_detected' && isset($rule['immediate_block']) && $rule['immediate_block']) {
            return true;
        }
        
        return false;
    }
    
    private function get_recent_alerts_for_ip($ip, $alert_type, $window_seconds, $min_severity) {
        $alerts = get_option('siemwp_alerts', array());

        // Performance limit: only check last 200 alerts to avoid timeouts
        if (is_array($alerts) && count($alerts) > 200) {
            $alerts = array_slice($alerts, 0, 200);
        }

        $recent_alerts = array();

        $window_seconds = max(1, (int) $window_seconds);
        $cutoff_time = time() - $window_seconds;

        foreach ($alerts as $alert) {
            if ($this->normalize_alert_type($alert['type']) !== $this->normalize_alert_type($alert_type) && $alert_type !== 'all') {
                continue;
            }

            $alert_ip = $this->extract_ip_from_alert($alert);
            if ($alert_ip !== $ip) {
                continue;
            }

            $alert_time = self::parse_expiration_timestamp($alert['timestamp']);
            if ($alert_time < $cutoff_time) {
                continue;
            }

            $effective_severity = $this->resolve_alert_severity($alert);
            if (!$this->meets_severity_threshold($effective_severity, $min_severity)) {
                continue;
            }

            $recent_alerts[] = $alert;
        }

        return $recent_alerts;
    }
    
    private function parse_duration($duration) {
        $minutes = SIEMWP_Block_Duration::minutes($duration);
        return $minutes === false ? false : ($minutes === null ? 0 : $minutes * 60);
    }

    private function normalize_alert_type($type) {
        $type = strtolower(trim((string) $type));

        if ($type === '') {
            return '';
        }

        $type = str_replace(array('-', ' '), '_', $type);

        $map = array(
            'suspicious_query_alert' => 'suspicious_query',
            'suspicious_queries' => 'suspicious_query',
            'suspicious_query_detected' => 'suspicious_query',
            'scanner_detection' => 'scanner_detected',
            'scanner_detected_alert' => 'scanner_detected',
            'brute_force_attack' => 'brute_force',
            'brute_force_ip' => 'brute_force',
            'auth.bruteforce' => 'brute_force',
            'bruteforce_ip' => 'brute_force',
            'successful_login_after_brute_force' => 'brute_force_breach',
            'file_upload' => 'php_file_uploaded',
            'php_upload' => 'php_file_uploaded',
            'user_management' => 'manage_user',
            'new_admin_created' => 'manage_user',
            'privilege_escalation' => 'manage_user',
            'file_editor' => 'file_editor_used',
        );

        return isset($map[$type]) ? $map[$type] : $type;
    }

    private function normalize_catalog_key($value) {
        if (!is_scalar($value)) {
            return '';
        }

        $normalized = strtolower(trim((string) $value));
        if ($normalized === '') {
            return '';
        }

        $normalized = preg_replace('/[^a-z0-9]+/', '_', $normalized);

        return trim($normalized, '_');
    }

    private function get_severity_override_map() {
        static $severity_map = null;

        if ($severity_map !== null) {
            return $severity_map;
        }

        $catalog = array(
            'critical' => array(
                'privilege_escalation',
                'roles.privilege_escalation',
                'plugin_cve',
                'plugin.vuln_match',
                'config.exposed_backup_files',
                'core_integrity_breach',
                'file_security_alert',
                'php_upload',
                'php_file_uploaded',
            ),
            'high' => array(
                'auth.bruteforce',
                'bruteforce_ip',
                'brute_force_alert',
                'brute_force',
                'users.new_admin_created',
                'new_admin_created',
                'plugin.deactivated_security',
                'security_plugin_disabled',
                'core.update_available_critical',
                'core_security_update',
                'option.siteurl_or_home_changed',
                'siteurl_changed',
                'theme_cve',
                'suspicious_upload',
                'elevated_default_role',
                'user_management_alert',
                'file_editor_alert',
                'core_update_alert',
                'suspicious_query_alert',
                'suspicious_query',
                'plugin_deleted',
                'theme_installed',
            ),
            'medium' => array(
                'auth.success_from_new_ip',
                'login_new_ip',
                'bruteforce_user',
                'password_reset_spike',
                'plugin.installed_or_activated',
                'plugin_activated',
                'theme_activated',
                'plugin_change',
                'plugin_change_alert',
                'file.editor_usage',
                'file_editor_used',
                'file.editor_enabled',
                'restapi.sensitive_route_access',
                'rest_access_no_auth',
                'theme_changed',
                'theme_deleted',
                'theme_change',
                'theme_change_alert',
                'user_registration_enabled',
                'email_spike',
                'directory_listing',
                'app_password_created',
                'plugin_outdated',
                'theme_outdated',
                'scanner_detected_alert',
                'scanner_detected',
            ),
            'low' => array(
                'admin_user_exists',
                'plugin_deactivated',
                'theme_deactivated',
            ),
            'info' => array(
                'user_created',
                'user_deleted',
                'system_notification',
                'heartbeat',
                'site_paired',
                'site_unpaired',
                'plugin_update',
                'theme_update',
                'plugin_installed',
            ),
        );

        $severity_map = array();

        foreach ($catalog as $severity => $types) {
            foreach ($types as $type_key) {
                $normalized = $this->normalize_catalog_key($type_key);
                if ($normalized !== '') {
                    $severity_map[$normalized] = $severity;
                }
            }
        }

        return $severity_map;
    }

    private function resolve_alert_severity($alert) {
        $default = isset($alert['severity']) ? strtolower((string) $alert['severity']) : '';
        $valid_severity = in_array($default, array('critical', 'high', 'medium', 'low', 'info'), true);
        if (!$valid_severity) {
            $default = 'low';
        }

        // New detector evidence carries a contextual severity. The legacy
        // catalog's fixed "high" must neither promote a template placeholder
        // nor demote a strong injection pattern. Rule thresholds still apply.
        $evidence_kinds = array(
            'ambiguous_template' => 'pattern_only',
            'sql_injection' => 'attack_pattern',
            'code_execution' => 'attack_pattern',
            'xss' => 'attack_pattern',
            'path_traversal' => 'attack_pattern',
            'ldap_injection' => 'attack_pattern',
            'xxe' => 'attack_pattern',
            'suspicious_query_flood' => 'attack_pattern',
        );
        $details = isset($alert['details']) && is_array($alert['details']) ? $alert['details'] : array();
        $kind = isset($details['detection_kind']) && is_string($details['detection_kind']) ? $details['detection_kind'] : '';
        if ($valid_severity
            && $this->normalize_alert_type(isset($alert['type']) ? $alert['type'] : '') === 'suspicious_query'
            && isset($evidence_kinds[$kind], $details['evidence_level'])
            && $details['evidence_level'] === $evidence_kinds[$kind]) {
            return $default;
        }

        $candidates = array();

        if (isset($alert['type'])) {
            $candidates[] = $alert['type'];
        }

        if (isset($alert['details']) && is_array($alert['details'])) {
            if (!empty($alert['details']['alert_type'])) {
                $candidates[] = $alert['details']['alert_type'];
            }

            if (!empty($alert['details']['action'])) {
                $candidates[] = $alert['details']['action'];
            }
        }

        $severity_map = $this->get_severity_override_map();

        foreach ($candidates as $candidate) {
            $normalized = $this->normalize_catalog_key($candidate);
            if ($normalized !== '' && isset($severity_map[$normalized])) {
                return $severity_map[$normalized];
            }
        }

        return $default;
    }

    private function resolve_rule_duration_seconds($rule, $fallback) {
        $minutes = SIEMWP_Block_Duration::minutes(isset($rule['duration']) ? $rule['duration'] : $fallback, isset($rule['customMinutes']) ? $rule['customMinutes'] : null);
        return $minutes === false ? false : ($minutes === null ? 0 : $minutes * 60);
    }

    private function format_rule_duration_label($rule, $fallback) {
        $duration = isset($rule['duration']) ? $rule['duration'] : $fallback;

        if ($duration === 'custom') {
            $minutes = isset($rule['customMinutes']) ? absint($rule['customMinutes']) : 0;
            $minutes = max(1, $minutes);
            return $minutes === 1 ? '1 minute' : $minutes . ' minutes';
        }

        return $this->format_duration_label($duration);
    }

    private function increment_alert_counter($ip, $alert_type, $window_seconds) {
        $counter_key = 'siemwp_alert_counter_' . md5($ip . '|' . $alert_type . '|' . (int) $window_seconds);
        $counter = get_transient($counter_key);
        $now = time();

        if (!is_array($counter) || empty($counter['first_seen']) || ($now - (int) $counter['first_seen']) > $window_seconds) {
            $counter = array(
                'count' => 1,
                'first_seen' => $now,
                'last_seen' => $now,
            );
        } else {
            $counter['count'] = isset($counter['count']) ? (int) $counter['count'] + 1 : 1;
            $counter['last_seen'] = $now;
        }

        set_transient($counter_key, $counter, $window_seconds + 60);

        return isset($counter['count']) ? (int) $counter['count'] : 1;
    }

    private function format_duration_label($duration) {
        if (empty($duration) || $duration === 'permanent') {
            return 'permanent';
        }

        $map = array(
            '1h' => '1 hour',
            '6h' => '6 hours',
            '24h' => '24 hours',
            '7d' => '7 days',
            '30d' => '30 days'
        );

        if (isset($map[$duration])) {
            return $map[$duration];
        }

        if (is_numeric($duration)) {
            return $duration . ' seconds';
        }

        return $duration;
    }
    
    private function meets_severity_threshold($alert_severity, $min_severity) {
        $severity_levels = array(
            'low' => 1,
            'medium' => 2,
            'high' => 3,
            'critical' => 4
        );
        
        $alert_level = isset($severity_levels[$alert_severity]) ? $severity_levels[$alert_severity] : 1;
        $min_level = isset($severity_levels[$min_severity]) ? $severity_levels[$min_severity] : 1;
        
        return $alert_level >= $min_level;
    }
    
    private function block_ip_locally($ip, $alert_data, $rule) {
        // Same proxy-edge guard as check_auto_block, for automatic origins
        // only: an alert typed 'manual_block' is always applied.
        $is_manual = isset($alert_data['type']) && $alert_data['type'] === 'manual_block';
        if (!$is_manual && self::is_proxy_edge_ip($ip)) {
            siemwp_log('[SIEM WordPress] Automatic block skipped for proxy edge IP ' . $ip . ' (site behind Cloudflare)');
            return;
        }

        $cache_key = 'siemwp_blocked_' . md5($ip);
        if (get_transient($cache_key)) {
            return;
        }
        
        $blocked_ips = get_option($this->blocked_ips_key, array());
        
        $duration = isset($rule['duration']) ? $rule['duration'] : '24h';
        $now = time();
        $seconds = $this->resolve_rule_duration_seconds($rule, $duration);
        if ($seconds === false) { return false; }
        $blocked_until_timestamp = $seconds === 0 ? null : $now + $seconds;

        $blocked_ips[$ip] = array(
            'reason' => $alert_data['type'],
            'blocked_at' => current_time('mysql'),
            'blocked_until' => $blocked_until_timestamp === null ? null : wp_date('Y-m-d H:i:s', $blocked_until_timestamp),
            'expires_at' => $blocked_until_timestamp === null ? null : gmdate('c', $blocked_until_timestamp),
            'blocked_at_utc' => gmdate('c', $now),
            'duration' => $duration,
            'customMinutes' => isset($rule['customMinutes']) ? $rule['customMinutes'] : null,
            // Unix timestamp (absolute UTC) of the expiry. 'blocked_until' is
            // stored in the site timezone for the UI/local logic, but the SIEM
            // needs UTC.
            'blocked_until_ts' => $blocked_until_timestamp,
            'severity' => $alert_data['severity'],
            'alert_id' => $alert_data['id'],
            'rule_triggered' => isset($rule['alertType']) ? $rule['alertType'] : $rule['alert_type'],
            'source' => 'auto_block',
            'permanent' => $seconds === 0
        );
        
        if (!$this->persist_option_exact($this->blocked_ips_key, $blocked_ips)) { return false; }
        $this->queue_block_notice($ip, $alert_data, $rule);
        if ($this->firewall_manager->sync_from_options() !== true) { return false; }

        set_transient($cache_key, true, 60);
        $transient_key = 'siemwp_blocks_' . substr(md5($ip), 0, 8);
        $ttl = $blocked_until_timestamp === null ? 300 : max(1, $blocked_until_timestamp - $now);
        $ttl = min(300, $ttl);
        set_transient($transient_key, 'blocked', $ttl);
        self::remember_block_transient($transient_key);

        self::$blocked_ips_cache = $blocked_ips;
    }

    public function handle_alert_sent($alert_id, $alert) {
        if (empty($alert_id)) {
            return;
        }

        $pending = get_option($this->pending_block_notices_key, array());
        if (!isset($pending[$alert_id])) {
            return;
        }

        $entry = $pending[$alert_id];
        $blocks = get_option($this->blocked_ips_key, array());
        if (empty($entry['ip']) || !isset($blocks[$entry['ip']]) ||
            (isset($entry['block']['blocked_at']) && $entry['block']['blocked_at'] !== $blocks[$entry['ip']]['blocked_at'])) {
            unset($pending[$alert_id]);
            $this->persist_option_exact($this->pending_block_notices_key, $pending);
            return;
        }
        if (empty($entry['ip']) || empty($entry['alert']) || empty($entry['rule'])) {
            return;
        }

        if ($this->firewall_manager->sync_from_options() !== true) { return; }
        $block_delivery = $this->notify_siem_of_block($entry['ip'], $entry['alert'], $entry['rule'], isset($entry['block']) ? $entry['block'] : null);
        if (empty($block_delivery['success'])) { return; }
        $pending = get_option($this->pending_block_notices_key, array());
        unset($pending[$alert_id]);
        $this->persist_option_exact($this->pending_block_notices_key, $pending);
        if ($entry['alert']['type'] !== 'manual_block') {
            $this->create_block_alert($entry['ip'], $entry['alert'], $entry['rule'], $block_delivery);
        }
    }

    private function queue_block_notice($ip, $alert_data, $rule) {
        if (empty($ip) || empty($alert_data['id'])) {
            return;
        }

        $pending = get_option($this->pending_block_notices_key, array());

        $pending[$alert_data['id']] = array(
            'ip' => $ip,
            'alert' => array(
                'id' => $alert_data['id'],
                'type' => isset($alert_data['type']) ? $alert_data['type'] : 'unknown',
                'severity' => isset($alert_data['severity']) ? $alert_data['severity'] : 'low',
                'title' => isset($alert_data['title']) ? $alert_data['title'] : '',
                'message' => isset($alert_data['message']) ? $alert_data['message'] : '',
                'reason' => isset($alert_data['reason']) ? $alert_data['reason'] : '',
            ),
            'rule' => $rule,
            'block' => get_option($this->blocked_ips_key, array())[$ip],
            'queued_at' => current_time('mysql'),
        );

        update_option($this->pending_block_notices_key, $pending);
    }
    
    private function notify_siem_of_block($ip, $alert_data, $rule, $applied_block = null) {
        $config = get_option('siemwp_config');

        $duration_value = isset($rule['duration']) ? $rule['duration'] : '24h';
        $duration_label = $this->format_rule_duration_label($rule, $duration_value);
        $blocked_by = (isset($alert_data['type']) && $alert_data['type'] === 'manual_block') ? 'manual' : 'automatic';
        $blocked_by_user = isset($alert_data['blocked_by_user']) ? $alert_data['blocked_by_user'] : null;
        $reason_text = '';

        if (!empty($alert_data['reason'])) {
            $reason_text = $alert_data['reason'];
        } elseif (!empty($alert_data['message'])) {
            $reason_text = $alert_data['message'];
        } elseif (!empty($alert_data['title'])) {
            $reason_text = $alert_data['title'];
        } elseif (!empty($alert_data['type'])) {
            $reason_text = $alert_data['type'];
        } else {
            $reason_text = 'Security block';
        }

        if ($duration_value === 'permanent') {
            $message = sprintf('IP %s permanently blocked', $ip);
        } else {
            $message = sprintf('IP %s blocked for %s', $ip, $duration_label);
        }

        $generic_details = array(
            'action' => 'ip_blocked',
            'ip_address' => $ip,
            'duration' => $duration_value,
            'duration_readable' => $duration_value === 'permanent' ? 'permanent' : $duration_label,
            'reason' => $reason_text,
            'blocked_by' => $blocked_by
        );

        if (!empty($alert_data['id'])) {
            $generic_details['alert_id'] = $alert_data['id'];
        }

        if (!empty($blocked_by_user)) {
            $generic_details['blocked_by_user'] = $blocked_by_user;
        }

        if (empty($config['site_id'])) {
            return array(
                'success' => false,
                'channel' => 'mitigation_update',
                'error' => 'missing_site_id'
            );
        }

        $alert_type = isset($rule['alertType']) ? $rule['alertType'] : (isset($rule['alert_type']) ? $rule['alert_type'] : 'unknown');

        $blocks = get_option($this->blocked_ips_key, array());
        $stored = is_array($applied_block) ? $applied_block : (isset($blocks[$ip]) ? $blocks[$ip] : null);
        if (!is_array($stored)) { return array('success' => false, 'error' => 'block_not_persisted'); }
        $expires_at = self::block_expiry_utc($stored);

        $payload = array(
            'site_id'        => $config['site_id'],
            'action'         => 'ip_blocked',
            'ip_address'     => $ip,
            'reason'         => $reason_text,
            'severity'       => 'info',
            'rule_triggered' => array(
                'alert_type' => $alert_type,
                'threshold'  => isset($rule['threshold']) ? $rule['threshold'] : 0,
                'duration'   => isset($rule['duration'])  ? $rule['duration']  : '1h',
                'customMinutes' => isset($rule['customMinutes']) ? $rule['customMinutes'] : null,
                'countWindowMinutes' => SIEMWP_Block_Duration::count_window_minutes($rule),
            ),
            'alert_details'  => array(
                'alert_id'      => isset($alert_data['id'])      ? $alert_data['id']      : '',
                'alert_title'   => isset($alert_data['title'])   ? $alert_data['title']   : '',
                'alert_message' => isset($alert_data['message']) ? $alert_data['message'] : '',
            ),
            'blocked_at'     => isset($stored['blocked_at_utc']) ? $stored['blocked_at_utc'] : self::block_time_utc(isset($stored['blocked_at']) ? $stored['blocked_at'] : null),
            'block_duration' => $duration_value,
            'customMinutes' => isset($rule['customMinutes']) ? $rule['customMinutes'] : null,
            'expires_at'     => $expires_at,
            'block_type'     => $blocked_by,
            'applied'        => true,
            'source'         => $blocked_by === 'manual' ? 'plugin_manual_block' : 'plugin_auto_block',
        );

        $body_json = wp_json_encode($payload);

        // Prefer HMAC auth (signing_secret); fall back to token auth if not configured
        if (!empty($config['signing_secret'])) {
            $signature = base64_encode(hash_hmac('sha256', $body_json, $config['signing_secret'], true));
            $headers   = array(
                'Content-Type' => 'application/json',
                'x-signature'  => $signature,
                'x-site-id'    => $config['site_id'],
            );
        } elseif (!empty($config['token'])) {
            $headers = array(
                'Content-Type'    => 'application/json',
                'x-siemwp-token' => $config['token'],
                'x-site-id'       => $config['site_id'],
            );
        } else {
            return array(
                'success' => false,
                'channel' => 'mitigation_update',
                'error' => 'missing_auth'
            );
        }

        $args = array(
            'method'    => 'POST',
            'headers'   => $headers,
            'body'      => $body_json,
            'timeout'   => 10,
            'sslverify' => true,
            'redirection' => 0,
        );

        $response = wp_remote_post(siemwp_base_url() . '/mitigation-update', $args);

        if (is_wp_error($response)) {
            siemwp_log('[SIEM WordPress] Block mitigation update failed: ' . $response->get_error_message());
            return array(
                'success' => false,
                'channel' => 'mitigation_update',
                'error' => $response->get_error_message()
            );
        }

        $status_code = wp_remote_retrieve_response_code($response);
        $body = wp_remote_retrieve_body($response);
        $response_data = json_decode($body, true);

        if ($status_code >= 200 && $status_code < 300 && is_array($response_data) && !empty($response_data['success'])) {
            return array(
                'success' => true,
                'channel' => 'mitigation_update',
                'data' => is_array($response_data) ? $response_data : array(
                    'message' => 'Mitigation update sent successfully'
                )
            );
        }

        siemwp_log('[SIEM WordPress] Block mitigation update unexpected status: ' . $status_code . ' - ' . $body);

        return array(
            'success' => false,
            'channel' => 'mitigation_update',
            'error' => 'HTTP ' . $status_code
        );
    }
    
    private function create_block_alert($ip, $original_alert, $rule, $delivery_result = null) {
        $alert = array(
            'id' => 'block_' . time() . '_' . wp_generate_password(8, false),
            'type' => 'mitigation_action',
            'severity' => 'info',
            'title' => 'IP Address Auto-Blocked',
            'message' => sprintf(
                'IP %s has been automatically blocked due to %s activity (threshold: %d incidents in %s)',
                $ip,
                $original_alert['type'],
                isset($rule['threshold']) ? $rule['threshold'] : 0,
                isset($rule['duration']) ? $rule['duration'] : '1h'
            ),
            'details' => array(
                'blocked_ip' => $ip,
                'trigger_alert_type' => $original_alert['type'],
                'trigger_alert_id' => $original_alert['id'],
                'rule' => $rule,
                'block_duration' => isset($rule['duration']) ? $rule['duration'] : '24h',
                'action' => 'auto_blocked'
            ),
            'timestamp' => current_time('mysql'),
            'status' => 'new',
            'sent_to_siem' => false
        );
        
        $alerts = get_option('siemwp_alerts', array());
        array_unshift($alerts, $alert);
        $alerts = array_slice($alerts, 0, 100);
        update_option('siemwp_alerts', $alerts);

        if (is_array($delivery_result) && !empty($delivery_result['success'])) {
            $sent_alert = $this->mark_alert_sent_local($alert['id'], array(
                'success' => true,
                'data' => array(
                    'channel' => isset($delivery_result['channel']) ? $delivery_result['channel'] : 'mitigation_update',
                    'message' => 'Alert delivered via mitigation update endpoint',
                    'original_response' => isset($delivery_result['data']) && is_array($delivery_result['data']) ? $delivery_result['data'] : array()
                )
            ));
            if ($sent_alert !== null) {
                $this->dispatch_alert_sent($sent_alert['id'], $sent_alert);
            }
            return;
        }

        $siem = SIEMWP_SIEM_Connector::get_instance();
        $result = $siem->send_alert($alert);
        if (!empty($result['success'])) {
            $sent_alert = $this->mark_alert_sent_local($alert['id'], $result);
            if ($sent_alert !== null) {
                $this->dispatch_alert_sent($sent_alert['id'], $sent_alert);
            }
        }
    }

    private function mark_alert_sent_local($alert_id, $result) {
        $alerts = get_option('siemwp_alerts', array());
        $sent_alert = null;

        if ($this->ensure_alert_base_available() && method_exists('SIEMWP_Alert_Base', 'apply_sent_result_to_alerts')) {
            $sent_alert = SIEMWP_Alert_Base::apply_sent_result_to_alerts($alerts, $alert_id, $result);
        } else {
            foreach ($alerts as &$stored_alert) {
                if ($stored_alert['id'] === $alert_id) {
                    $stored_alert['sent_to_siem'] = true;
                    $stored_alert['siem_response'] = isset($result['data']) && is_array($result['data']) ? $result['data'] : array();
                    $stored_alert['sent_at'] = current_time('mysql');
                    unset($stored_alert['last_error']);
                    $sent_alert = $stored_alert;
                    break;
                }
            }
        }

        update_option('siemwp_alerts', $alerts);
        return $sent_alert;
    }

    private function dispatch_alert_sent($alert_id, $alert) {
        if (empty($alert_id) || !is_array($alert)) {
            return;
        }

        if ($this->ensure_alert_base_available() && method_exists('SIEMWP_Alert_Base', 'dispatch_alert_sent_static')) {
            SIEMWP_Alert_Base::dispatch_alert_sent_static($alert_id, $alert);
            return;
        }

        do_action('siemwp_alert_sent', $alert_id, $alert);
    }

    private function ensure_alert_base_available() {
        if (class_exists('SIEMWP_Alert_Base')) {
            return true;
        }

        if (!function_exists('siemwp_plugin_path')) {
            return false;
        }

        $alerts_file = siemwp_plugin_path('includes/alerts/class-alert-base.php');
        if (file_exists($alerts_file)) {
            require_once $alerts_file;
        }

        return class_exists('SIEMWP_Alert_Base');
    }
    
    private function notify_siem_of_unblock($ip, $reason, $unblocked_by = null) {
        $config = get_option('siemwp_config');

        $unblocked_actor = $unblocked_by ?: 'system';
        $message = sprintf('IP %s unblocked', $ip);

        if (empty($config['site_id'])) {
            return;
        }

        $payload = array(
            'site_id'      => $config['site_id'],
            'action'       => 'ip_unblocked',
            'ip_address'   => $ip,
            'reason'       => $reason,
            'unblocked_at' => current_time('c'),
            'unblocked_by' => $unblocked_actor,
        );

        $body_json = wp_json_encode($payload);

        // Prefer HMAC auth (signing_secret); fall back to token auth if not configured
        if (!empty($config['signing_secret'])) {
            $signature = base64_encode(hash_hmac('sha256', $body_json, $config['signing_secret'], true));
            $headers   = array(
                'Content-Type' => 'application/json',
                'x-signature'  => $signature,
                'x-site-id'    => $config['site_id'],
            );
        } elseif (!empty($config['token'])) {
            $headers = array(
                'Content-Type'    => 'application/json',
                'x-siemwp-token' => $config['token'],
                'x-site-id'       => $config['site_id'],
            );
        } else {
            return; // No auth method available
        }

        $args = array(
            'method'    => 'POST',
            'headers'   => $headers,
            'body'      => $body_json,
            'timeout'   => 10,
            'sslverify' => true,
        );

        $response = wp_remote_post(siemwp_base_url() . '/mitigation-update', $args);

        if (!is_wp_error($response)) {
            $status_code = wp_remote_retrieve_response_code($response);
            if ($status_code >= 200 && $status_code < 300) {
                return;
            }

            siemwp_log('[SIEM WordPress] Unblock mitigation update unexpected status: ' . $status_code . ' - ' . wp_remote_retrieve_body($response));
        } else {
            siemwp_log('[SIEM WordPress] Unblock mitigation update failed: ' . $response->get_error_message());
        }

        $this->send_generic_alert(array(
            'alert_type' => 'system_notification',
            'severity' => 'info',
            'title' => 'IP unblocked',
            'message' => $message,
            'details' => array(
                'action' => 'ip_unblocked',
                'ip_address' => $ip,
                'reason' => $reason,
                'unblocked_by' => $unblocked_actor
            ),
            'system_event' => true
        ), $config);
    }

    public function dispatch_generic_alert($payload, $config = null) {
        $this->send_generic_alert($payload, $config);
    }

    private function send_generic_alert($payload, $config = null) {
        if ($config === null) {
            $config = get_option('siemwp_config');
        }

        if (empty($config['site_id']) || empty($config['token'])) {
            return;
        }

        $payload['site_id'] = $config['site_id'];
        if (!isset($payload['system_event'])) {
            $payload['system_event'] = true;
        }

        $args = array(
            'method' => 'POST',
            'headers' => array(
                'Content-Type' => 'application/json',
                'x-siemwp-token' => $config['token'],
                'x-site-id' => $config['site_id']
            ),
            'body' => wp_json_encode($payload),
            'timeout' => 15,
            'sslverify' => true
        );

        $response = wp_remote_post($this->generic_alert_endpoint, $args);

        if (is_wp_error($response)) {
            siemwp_log('[SIEM WordPress] Failed to send generic SIEM alert: ' . $response->get_error_message()); 
            return;
        }

        $status_code = wp_remote_retrieve_response_code($response);

        if ($status_code < 200 || $status_code >= 300) {
            $body = wp_remote_retrieve_body($response);
            siemwp_log('[SIEM WordPress] Generic SIEM alert unexpected status: ' . $status_code . ' - ' . $body); 
        }
    }
    
    private function get_client_ip() {
        return self::resolve_client_ip();
    }

    public function ajax_unblock_ip() {
        if (!$this->verify_admin_ajax_request()) {
            return;
        }

        // phpcs:disable WordPress.Security.NonceVerification.Missing -- Nonce is verified earlier in this handler (check_ajax_referer/verify_admin_ajax_request).
        if (!isset($_POST['ip'])) {
            wp_send_json_error('IP address required');
        }

        $ip = sanitize_text_field(wp_unslash($_POST['ip']));
        $ip = siemwp_normalize_ip_target($ip);
        // phpcs:enable WordPress.Security.NonceVerification.Missing

        if (empty($ip)) {
            wp_send_json_error('IP address required');
        }

        if (siemwp_normalize_ip_target($ip) === '') {
            wp_send_json_error('Valid IP address required');
        }

        // Share the durable removal and idempotent firewall retry with REST.
        if (!$this->apply_push_unblock($ip)) {
            wp_send_json_error('Unable to apply IP unblock. Please retry.');
        }

        $current_user = wp_get_current_user();
        $username = ($current_user && $current_user->exists()) ? $current_user->user_login : 'system';

        $this->notify_siem_of_unblock($ip, 'manual_unblock', $username);
        $this->push_local_mitigation_config();

        wp_send_json_success('IP unblocked successfully');
    }

    public function ajax_bulk_unblock_ips() {
        if ( ! $this->verify_admin_ajax_request() ) {
            return;
        }

        $raw_ips = filter_input(INPUT_POST, 'ips', FILTER_SANITIZE_FULL_SPECIAL_CHARS, FILTER_REQUIRE_ARRAY);

        if (null === $raw_ips) {
            $raw_ips = filter_input(INPUT_POST, 'ips', FILTER_SANITIZE_FULL_SPECIAL_CHARS);
        }

        if (null !== $raw_ips && function_exists('wp_unslash')) {
            $raw_ips = wp_unslash($raw_ips);
        } elseif (null !== $raw_ips && function_exists('stripslashes_deep')) {
            $raw_ips = stripslashes_deep($raw_ips);
        }

        $ips_input = self::get_sanitized_ips_input_from_post($raw_ips);

        $ips = array();
        foreach ((array) $ips_input as $ip) {
            $ip = sanitize_text_field($ip);
            if (siemwp_normalize_ip_target($ip) !== '') {
                $ips[] = siemwp_normalize_ip_target($ip);
            }
        }

        $ips = array_values(array_unique($ips));

        if (empty($ips)) {
            wp_send_json_error('No valid IP addresses provided');
        }

        $blocked_ips = get_option($this->blocked_ips_key, array());
        $unblocked = array();

        foreach ($ips as $ip) {
            $found = false;
            foreach (array_keys($blocked_ips) as $blocked_ip) {
                $normalized = siemwp_normalize_ip_target($blocked_ip);
                if ($normalized === $ip) {
                    unset($blocked_ips[$blocked_ip]);
                    $found = true;
                }
            }
            if ($found) {
                $unblocked[] = $ip;
            }
        }

        if (!$this->persist_option_exact($this->blocked_ips_key, $blocked_ips)) {
            wp_send_json_error('Unable to persist IP unblocks. Please retry.');
        }
        $this->clear_all_block_cache();
        if ($this->firewall_manager->sync_from_options() !== true) {
            wp_send_json_error('Unable to apply IP unblocks. Please retry.');
        }

        // An earlier attempt may have persisted the map but failed firewall sync.
        // Preserve the response schema while confirming the idempotent retry.
        if (empty($unblocked)) {
            $unblocked = $ips;
        }

        $current_user = wp_get_current_user();
        $username = ($current_user && $current_user->exists()) ? $current_user->user_login : 'system';

        foreach ($unblocked as $ip) {
            $this->notify_siem_of_unblock($ip, 'manual_bulk_unblock', $username);
        }
        $this->push_local_mitigation_config();

        $count = count($unblocked);
        $message = $count === 1
            ? '1 IP address unblocked successfully.'
            : sprintf('%d IP addresses unblocked successfully.', $count);

        wp_send_json_success(array(
            'message' => $message,
            'unblocked' => $unblocked
        ));
    }
    
    public function ajax_block_ip() {
        if ( ! $this->verify_admin_ajax_request() ) {
            return;
        }

        // phpcs:disable WordPress.Security.NonceVerification.Missing -- Nonce is verified earlier in this handler (check_ajax_referer/verify_admin_ajax_request).
        if (!isset($_POST['ip'])) {
            wp_send_json_error('Valid IP address required');
        }

        $ip = sanitize_text_field(wp_unslash($_POST['ip']));
        $reason = isset($_POST['reason']) ? sanitize_text_field(wp_unslash($_POST['reason'])) : 'manual_block';
        $duration = isset($_POST['duration']) ? sanitize_text_field(wp_unslash($_POST['duration'])) : 'permanent';
        // phpcs:enable WordPress.Security.NonceVerification.Missing

        if (empty($ip) || siemwp_normalize_ip_target($ip) === '') {
            wp_send_json_error('Valid IP address required');
        }
        $ip = siemwp_normalize_ip_target($ip);
        
        // Never allow blocking localhost
        if (in_array($ip, array('127.0.0.1', '::1'))) {
            wp_send_json_error('Cannot block localhost IP addresses');
        }
        
        $blocked_ips = get_option($this->blocked_ips_key, array());
        $existing_key = self::find_equivalent_ip_key($blocked_ips, $ip);
        if ($existing_key !== null && $existing_key !== $ip) {
            unset($blocked_ips[$existing_key]);
        }

        $current_user = wp_get_current_user();
        $blocked_by_user = ($current_user && $current_user->exists()) ? $current_user->user_login : 'system';

        $now = time();
        $seconds = $this->parse_duration($duration);
        if ($seconds === false) { wp_send_json_error('Invalid block duration'); return; }
        $blocked_until_timestamp = $seconds === 0 ? null : $now + $seconds;

        $blocked_ips[$ip] = array(
            'reason' => $reason,
            'blocked_at' => current_time('mysql'),
            'blocked_until' => $duration === 'permanent' ? null : wp_date('Y-m-d H:i:s', $blocked_until_timestamp),
            'blocked_until_ts' => $blocked_until_timestamp,
            'expires_at' => $blocked_until_timestamp === null ? null : gmdate('c', $blocked_until_timestamp),
            'blocked_at_utc' => gmdate('c', $now),
            'duration' => $duration,
            'severity' => 'high',
            'source' => 'manual_block',
            'permanent' => $duration === 'permanent',
            'blocked_by' => $blocked_by_user
        );
        
        if (!$this->persist_option_exact($this->blocked_ips_key, $blocked_ips) || $this->firewall_manager->sync_from_options() !== true) {
            wp_send_json_error('Block could not be persisted; retry to complete synchronization'); return;
        }

        $this->clear_all_block_cache();
        $transient_key = 'siemwp_blocks_' . substr(md5($ip), 0, 8);
        $ttl = 300;
        if ($blocked_until_timestamp) {
            $ttl = max(1, $blocked_until_timestamp - $now);
            $ttl = min(300, $ttl);
        }
        set_transient($transient_key, 'blocked', $ttl);
        self::remember_block_transient($transient_key);

        self::$blocked_ips_cache = $blocked_ips;

        $this->firewall_manager->sync_from_options();

        $manual_id = 'manual_' . time() . '_' . md5($ip);
        $this->queue_block_notice($ip, array(
            'type' => 'manual_block',
            'severity' => 'high',
            'title' => 'Manual IP Block',
            'message' => 'IP manually blocked by administrator',
            'id' => $manual_id,
            'reason' => $reason,
            'blocked_by_user' => $blocked_by_user
        ), array(
            'alert_type' => 'manual',
            'duration' => $duration,
            'threshold' => 0
        ));
        $this->handle_alert_sent($manual_id, array());
        $this->push_local_mitigation_config();

        wp_send_json_success('IP blocked successfully');
    }
    
    public function ajax_sync_mitigation() {
        if ( ! $this->verify_admin_ajax_request() ) {
            return;
        }

        $result = $this->sync_mitigation_config();

        if ($result) {
            wp_send_json_success('Mitigation configuration synced successfully');
        } else {
            wp_send_json_error('Failed to sync mitigation configuration');
        }
    }
    
    public function ajax_save_suppress_blocked_alerts() {
        if ( ! $this->verify_admin_ajax_request() ) {
            return;
        }
        // Use integers (1/0) so update_option never skips the save due to
        // false === false equality when the option hasn't been created yet.
        $enabled = (isset($_POST['enabled']) && $_POST['enabled'] === '1') ? 1 : 0; // phpcs:ignore WordPress.Security.NonceVerification.Missing -- Nonce verified via check_ajax_referer() in verify_admin_ajax_request().
        update_option('siemwp_suppress_blocked_alerts', $enabled);
        wp_send_json_success(array('enabled' => (bool) $enabled));
    }

    public function get_statistics() {
        $blocked_ips = get_option($this->blocked_ips_key, array());
        $whitelist = siemwp_get_effective_whitelist();
        $rules = get_option('siemwp_mitigation_rules', array());
        $last_sync = get_option('siemwp_last_mitigation_sync', array());
        
        $blocks_by_source = array(
            'auto_block' => 0,
            'manual_block' => 0,
            'siem_blacklist' => 0,
            'siemwp_blacklist' => 0,
            'siem_sync' => 0
        );
        
        foreach ($blocked_ips as $ip => $data) {
            $source = isset($data['source']) ? $data['source'] : 'unknown';
            if (isset($blocks_by_source[$source])) {
                $blocks_by_source[$source]++;
            } else {
                $blocks_by_source['siem_blacklist']++;
            }
        }
        
        $active_rules = 0;
        foreach ($rules as $rule) {
            if ($rule['enabled']) {
                $active_rules++;
            }
        }
        
        return array(
            'total_blocked' => count($blocked_ips),
            'whitelisted' => count($whitelist),
            'active_rules' => $active_rules,
            'blocks_by_source' => $blocks_by_source,
            'last_sync' => $last_sync,
            'php_blocking_active' => true
        );
    }
    
    public function get_blocked_ips() {
        $this->prune_expired_blocked_ips();
        return get_option($this->blocked_ips_key, array());
    }
    
    public function get_whitelist() {
        $whitelist = get_option('siemwp_ip_whitelist', array());
        
        // Always ensure localhost is in whitelist
        $localhost_ips = array('127.0.0.1', '::1');
        $updated = false;
        foreach ($localhost_ips as $localhost_ip) {
            if (!in_array($localhost_ip, $whitelist)) {
                $whitelist[] = $localhost_ip;
                $updated = true;
            }
        }
        
        if ($updated) {
            update_option('siemwp_ip_whitelist', $whitelist);
            $this->firewall_manager->sync_from_options();
        }

        return $whitelist;
    }
    
    public function get_mitigation_rules() {
        return get_option('siemwp_mitigation_rules', array());
    }

    private static function get_block_page_allowed_tags() {
        return array(
            'html'  => array(),
            'head'  => array(),
            'meta'  => array(
                'charset' => true,
                'name'    => true,
                'content' => true,
            ),
            'title' => array(),
            'link'  => array(
                'rel'  => true,
                'href' => true,
            ),
            'body'  => array(
                'class' => true,
            ),
            'div'   => array(
                'class' => true,
            ),
            'img'   => array(
                'src'   => true,
                'alt'   => true,
            ),
            'h1'    => array(),
            'strong'=> array(),
            'br'    => array(),
        );
    }

    private static function get_block_page_styles_markup($style_url) {
        // Use a plain <link> tag instead of the WordPress enqueue API.
        // Block pages render at plugins_loaded priority 0, before WordPress
        // styles infrastructure is ready. Using wp_register_style/wp_print_styles
        // here triggers "called incorrectly" notices.
        $safe_url = esc_url($style_url);
        if ($safe_url === '') {
            return '';
        }

        $version = defined('SIEMWP_VERSION') ? SIEMWP_VERSION : '';
        if ($version !== '') {
            $safe_url .= (strpos($safe_url, '?') !== false ? '&' : '?') . 'ver=' . urlencode($version);
        }

        // phpcs:ignore WordPress.WP.EnqueuedResources.NonEnqueuedStylesheet -- This complete denial page exits at plugins_loaded:0, before WordPress can enqueue or print styles.
        return '<link rel="stylesheet" href="' . $safe_url . '" />';
    }

    private static function resolve_client_ip() {
        return function_exists('siemwp_resolve_client_ip')
            ? siemwp_resolve_client_ip()
            : 'unknown';
    }

    private static function get_sanitized_ips_input_from_post($raw_ips) {
        if (null === $raw_ips) {
            return array();
        }

        if (is_string($raw_ips)) {
            $decoded = json_decode($raw_ips, true);

            if (is_array($decoded)) {
                return self::sanitize_ip_array($decoded);
            }

            $sanitized_string = self::sanitize_textarea_value($raw_ips);
            $string_ips = preg_split('/[\s,]+/', $sanitized_string, -1, PREG_SPLIT_NO_EMPTY);

            return self::sanitize_ip_array($string_ips);
        }

        if (is_array($raw_ips)) {
            return self::sanitize_ip_array($raw_ips);
        }

        return array();
    }

    private static function sanitize_ip_array($ips) {
        $sanitized = array();

        foreach ((array) $ips as $ip_value) {
            $clean_value = self::sanitize_ip_value($ip_value);

            if ($clean_value !== '') {
                $sanitized[] = $clean_value;
            }
        }

        return $sanitized;
    }

    private static function sanitize_ip_value($ip_value) {
        if (is_array($ip_value)) {
            $ip_value = reset($ip_value);
        }

        if (function_exists('wp_unslash')) {
            $ip_value = wp_unslash($ip_value);
        } elseif (function_exists('stripslashes_deep')) {
            $ip_value = stripslashes_deep($ip_value);
        }

        $ip_value = self::sanitize_text_value($ip_value);

        return is_string($ip_value) ? trim($ip_value) : '';
    }

    private static function sanitize_text_value($value) {
        if (function_exists('sanitize_text_field')) {
            return sanitize_text_field($value);
        }

        if (is_scalar($value) || (is_object($value) && method_exists($value, '__toString'))) {
            $value = (string) $value;
        } else {
            return '';
        }

        return preg_replace('/[^A-Za-z0-9:\.\-_, ]/', '', $value);
    }

    private static function sanitize_textarea_value($value) {
        if (function_exists('sanitize_textarea_field')) {
            return sanitize_textarea_field($value);
        }

        if (is_scalar($value) || (is_object($value) && method_exists($value, '__toString'))) {
            $value = (string) $value;
        } else {
            return '';
        }

        $value = preg_replace('/[^A-Za-z0-9:\.\-_,\s]/', '', $value);

        return trim($value);
    }

    private static function remember_block_transient($transient_key) {
        if (!is_string($transient_key) || $transient_key === '') {
            return;
        }

        $sanitized_key = sanitize_text_field($transient_key);
        if ($sanitized_key === '') {
            return;
        }

        $index = self::get_block_transient_index();

        if (!in_array($sanitized_key, $index, true)) {
            $index[] = $sanitized_key;
            self::update_block_transient_index($index);
        }
    }

    private static function forget_block_transient($transient_key) {
        if (!is_string($transient_key) || $transient_key === '') {
            return;
        }

        $sanitized_key = sanitize_text_field($transient_key);
        if ($sanitized_key === '') {
            return;
        }

        $index = self::get_block_transient_index();
        $position = array_search($sanitized_key, $index, true);

        if ($position !== false) {
            unset($index[$position]);
            self::update_block_transient_index($index);
        }
    }

    private static function get_block_transient_index() {
        $stored = get_option(self::BLOCK_TRANSIENT_INDEX, array());

        if (!is_array($stored)) {
            return array();
        }

        $normalized = array();
        foreach ($stored as $transient_key) {
            if (is_string($transient_key) && $transient_key !== '') {
                $normalized[] = sanitize_text_field($transient_key);
            }
        }

        $normalized = array_values(array_unique($normalized));
        $active_transients = array();

        foreach ($normalized as $transient_key) {
            if (get_transient($transient_key) !== false) {
                $active_transients[] = $transient_key;
            }
        }

        if (count($active_transients) !== count($normalized)) {
            self::update_block_transient_index($active_transients);
        }

        return $active_transients;
    }

    private static function update_block_transient_index($index) {
        $clean_index = array();

        foreach ((array) $index as $transient_key) {
            if (is_string($transient_key) && $transient_key !== '') {
                $clean_index[] = sanitize_text_field($transient_key);
            }
        }

        $clean_index = array_values(array_unique($clean_index));

        if (count($clean_index) > self::BLOCK_TRANSIENT_INDEX_LIMIT) {
            $clean_index = array_slice($clean_index, -self::BLOCK_TRANSIENT_INDEX_LIMIT);
        }

        if (empty($clean_index)) {
            delete_option(self::BLOCK_TRANSIENT_INDEX);
            return;
        }

        update_option(self::BLOCK_TRANSIENT_INDEX, $clean_index, false);
    }

    public function get_last_sync_info() {
        $last_sync = get_option('siemwp_last_config_sync', false);
        $sync_details = get_option('siemwp_last_mitigation_sync', array());
        
        if (!$last_sync && empty($sync_details)) {
            return array(
                'status' => 'never',
                'message' => 'Never synchronized',
                'timestamp' => null
            );
        }
        
        return array(
            'status' => isset($sync_details['status']) ? $sync_details['status'] : 'unknown',
            'message' => isset($sync_details['status']) && $sync_details['status'] === 'success' ? 'Configuration synced successfully' : 'Sync failed',
            'timestamp' => $last_sync ? $last_sync : (isset($sync_details['timestamp']) ? $sync_details['timestamp'] : null),
            'last_updated' => isset($sync_details['last_updated']) ? $sync_details['last_updated'] : null
        );
    }
    
    public function cleanup() {
        wp_clear_scheduled_hook('siemwp_sync_mitigation_config');

        delete_option($this->blocked_ips_key);
        delete_option('siemwp_ip_whitelist');
        delete_option('siemwp_mitigation_rules');
        delete_option('siemwp_last_mitigation_sync');
        delete_option('siemwp_last_config_sync');

        $this->clear_all_block_cache();

        $this->firewall_manager->remove_firewall();
    }

    /**
     * Reset all SIEM-managed mitigation state when the pairing ends.
     *
     * Unlike cleanup(), the firewall infrastructure stays installed — it
     * belongs to plugin activation, not to the pairing, and nothing would
     * reinstall it on a later re-pair. We only empty the blocklist so no
     * visitor stays blocked without a panel (or WP admin page) to unblock it.
     */
    public function reset_local_state_on_disconnect() {
        delete_option($this->blocked_ips_key);
        delete_option('siemwp_ip_whitelist');
        delete_option('siemwp_mitigation_rules');
        delete_option('siemwp_last_mitigation_sync');
        delete_option('siemwp_last_config_sync');

        $this->clear_all_block_cache();

        // Re-sync the on-disk firewall state from the (now empty) options so
        // the WAF blocklist and its .htaccess deny rules are emptied too.
        $this->firewall_manager->sync_from_options();
    }
}
