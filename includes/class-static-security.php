<?php

if (!defined('ABSPATH')) {
    exit;
}

class SIEMWP_Static_Security {
    const OPTION_NAME = 'siemwp_hardening_settings';
    const DEFAULT_LOGIN_SLUG = 'siem-wordpress-login';
    const LOGIN_HTACCESS_MARKER = 'SIEM WordPress Login URL';
    const LOGIN_HTACCESS_SYNC_OPTION = 'siemwp_login_htaccess_sync_signature';
    const LOGIN_ROUTE_VERIFIED_OPTION = 'siemwp_login_route_verified_signature';
    const COMMON_PATHS_HTACCESS_MARKER = 'SIEM WordPress Common Paths';
    const COMMON_PATHS_HTACCESS_SYNC_OPTION = 'siemwp_common_paths_htaccess_sync_signature';

private static $instance = null;
    private $login_notice_message = '';
    /** Set right before the one deliberate redirect to the slug (valid reset key). */
    private $allow_slug_redirect = false;
    /** While true, the login URL filters return core's URL untouched. */
    private static $bypass_login_url_filters = false;
    /** The login screen was entered through the compatibility URL (?siem-wordpress-login=<token>). */
    private $login_entry_is_compat = false;

    public static function get_instance() {
        if (self::$instance === null) {
            self::$instance = new self();
        }

        return self::$instance;
    }

    private function __construct() {
        // Load settings ONCE per request. All hook registrations below read from
        // the cached copy, eliminating redundant get_option() calls.
        $s = $this->get_settings();

        // --- Always register (lightweight, needed for form handling) ---
        add_action('admin_init', array($this, 'maybe_sync_server_hardening_rules'), 1);
        add_action('admin_init', array($this, 'maybe_deferred_flush_rewrite_rules'), 2);

        // --- Conditional: only register hooks for ENABLED features ---
        if (!empty($s['disable_xmlrpc'])) {
            add_filter('xmlrpc_enabled', array($this, 'filter_xmlrpc_enabled'));
        }

        if (!empty($s['restrict_rest_api'])) {
            add_filter('rest_authentication_errors', array($this, 'filter_rest_authentication_errors'), 10, 3);
            add_filter('rest_pre_dispatch', array($this, 'filter_rest_pre_dispatch'), 10, 3);
        }

        if (!empty($s['limit_login_attempts'])) {
            add_filter('authenticate', array($this, 'enforce_login_attempt_limit'), 99, 3);
            add_action('wp_login_failed', array($this, 'record_failed_login'));
            add_action('wp_login', array($this, 'reset_login_attempts'), 10, 2);
            add_filter('login_errors', array($this, 'append_login_attempt_notice'));
            add_action('login_init', array($this, 'maybe_render_login_lockout_screen'));
        }

        if (!empty($s['rename_login_enabled'])) {
            add_action('init', array($this, 'register_login_rewrite_rule'));
            add_action('init', array($this, 'handle_login_access'));
            add_filter('login_url', array($this, 'filter_login_url'), 10, 3);
            add_filter('site_url', array($this, 'filter_login_site_url'), 10, 4);
            add_filter('network_site_url', array($this, 'filter_login_network_site_url'), 10, 3);
            add_filter('wp_redirect', array($this, 'filter_login_redirect'), 10, 2);
            add_filter('wp_redirect', array($this, 'guard_slug_redirect'), PHP_INT_MAX, 2);
            add_filter('recovery_mode_begin_url', array($this, 'filter_recovery_mode_begin_url'), 10, 3);
            add_filter('user_request_action_email_content', array($this, 'filter_request_email_confirm_url'), PHP_INT_MAX, 2);
            // Register query var so WordPress doesn't strip it from index.php rewrites.
            add_filter('query_vars', function ($vars) {
                $vars[] = 'siem-wordpress-login';
                return $vars;
            });
        }

        if (!empty($s['block_user_enumeration'])) {
            // Early intercept: block ?author=N BEFORE WordPress resolves the
            // author slug and redirects (redirect_canonical leaks the username).
            add_action('parse_request', array($this, 'block_author_query_early'));
            // Late intercept: block /author/slug/ pages that bypass the query param.
            add_action('template_redirect', array($this, 'block_user_enumeration'));
        }

        // Always register — protects SIEM WordPress's own directories even when the
        // "Protect Common Paths" setting is off. The method itself checks the
        // setting before blocking public directories (uploads, plugins, themes).
        add_action('template_redirect', array($this, 'protect_common_paths'));

        if (!empty($s['hide_wp_version'])) {
            add_filter('the_generator', array($this, 'filter_wp_generator'));
            add_action('init', array($this, 'maybe_remove_emoji_version_hints'), 1);
        }

        if (!empty($s['hide_login_errors'])) {
            add_filter('login_errors', array($this, 'genericize_login_errors'), 5);
        }
    }

    /**
     * Request-scoped settings cache. Reduces 8-10 get_option() calls per
     * request down to 1. Cleared when settings are saved.
     */
    private static $settings_cache = null;

    public function get_settings() {
        if (self::$settings_cache !== null) {
            return self::$settings_cache;
        }

        $defaults = array(
            'disable_xmlrpc' => false,
            'restrict_rest_api' => false,
            'rename_login_enabled' => false,
            'rename_login_slug' => self::DEFAULT_LOGIN_SLUG,
            'block_user_enumeration' => false,
            'protect_common_paths' => false,
            'limit_login_attempts' => false,
            'login_attempt_limit' => 5,
            'login_lockout_minutes' => 5,
            'hide_wp_version' => false,
            'hide_login_errors' => false,
        );

        $stored = get_option(self::OPTION_NAME, array());

        if (!is_array($stored)) {
            $stored = array();
        }

        self::$settings_cache = wp_parse_args($stored, $defaults);
        return self::$settings_cache;
    }

    /**
     * Invalidate the settings cache after saving. Called from handle_form_submission()
     * and apply_remote_settings().
     */
    public static function flush_settings_cache() {
        self::$settings_cache = null;
    }

    public function get_setting($key, $default = null) {
        $settings = $this->get_settings();

        if (array_key_exists($key, $settings)) {
            return $settings[$key];
        }

        return $default;
    }

    public function save_settings($data) {
        $previous_settings = $this->get_settings();

        $settings = array(
            'disable_xmlrpc' => !empty($data['disable_xmlrpc']),
            'restrict_rest_api' => !empty($data['restrict_rest_api']),
            'rename_login_enabled' => !empty($data['rename_login_enabled']),
            'rename_login_slug' => $this->sanitize_login_slug($data['rename_login_slug'] ?? self::DEFAULT_LOGIN_SLUG),
            'block_user_enumeration' => !empty($data['block_user_enumeration']),
            'protect_common_paths' => !empty($data['protect_common_paths']),
            'limit_login_attempts' => !empty($data['limit_login_attempts']),
            'login_attempt_limit' => isset($data['login_attempt_limit']) ? max(1, absint($data['login_attempt_limit'])) : 5,
            'login_lockout_minutes' => isset($data['login_lockout_minutes']) ? max(1, absint($data['login_lockout_minutes'])) : 5,
            'hide_wp_version' => !empty($data['hide_wp_version']),
            'hide_login_errors' => !empty($data['hide_login_errors']),
        );

        $validation = $this->validate_login_slug_settings(
            $settings,
            $previous_settings,
            array_key_exists('rename_login_slug', (array) $data) ? $data['rename_login_slug'] : null
        );
        if (is_wp_error($validation)) {
            return $validation;
        }

        // Silent safety checks: verify each newly-enabled toggle is safe in this
        // environment before persisting. Generates warnings (non-blocking) or errors
        // (blocks activation) via add_settings_error():
        // check → warn → activate anyway (unless definitively unsafe).
        $this->run_pre_activation_checks($settings, $previous_settings);

        $updated = update_option(self::OPTION_NAME, $settings);
        self::flush_settings_cache();

        $login_toggle_changed = $previous_settings['rename_login_enabled'] !== $settings['rename_login_enabled'];
        $login_slug_changed = $previous_settings['rename_login_slug'] !== $settings['rename_login_slug'];

        if ($login_toggle_changed || $login_slug_changed) {
            delete_option(self::LOGIN_ROUTE_VERIFIED_OPTION);
        }

        if ($updated) {
            $login_slug_changed_when_enabled = $settings['rename_login_enabled'] && $login_slug_changed;

            if ($login_toggle_changed || $login_slug_changed_when_enabled) {
                flush_rewrite_rules();
            }
        }

        $this->maybe_sync_server_hardening_rules($settings);
        $this->maybe_sync_login_entrypoint($previous_settings, $settings);

        return $updated;
    }

    /**
     * Silent pre-activation safety checks for each hardening toggle.
     *
     * Runs BEFORE settings are persisted. Checks if newly-enabled features
     * are safe in the current environment. Generates non-blocking warnings
     * via add_settings_error() so the admin is informed but not blocked.
     *
     * Only checks toggles that are being turned ON (not already active).
     */
    private function run_pre_activation_checks($settings, $previous) {
        // --- disable_xmlrpc ---
        if (!empty($settings['disable_xmlrpc']) && empty($previous['disable_xmlrpc'])) {
            // Check if XML-RPC is already disabled by server or another plugin.
            $already_disabled = !apply_filters('xmlrpc_enabled', true); // phpcs:ignore WordPress.NamingConventions.PrefixAllGlobals.NonPrefixedHooknameFound -- WordPress core's existing filter, not a plugin-defined hook.
            if ($already_disabled) {
                add_settings_error('siemwp_hardening_messages', 'siemwp_xmlrpc_redundant',
                    __('XML-RPC is already disabled by your server or another plugin. Enabling this toggle is redundant but harmless.', 'siem-wordpress'),
                    'info'
                );
            }
        }

        // --- restrict_rest_api ---
        if (!empty($settings['restrict_rest_api']) && empty($previous['restrict_rest_api'])) {
            // Check if WooCommerce is active with checkout blocks.
            if (class_exists('WooCommerce')) {
                $checkout_page_id = function_exists('wc_get_page_id') ? wc_get_page_id('checkout') : 0;
                $has_block_checkout = false;
                if ($checkout_page_id > 0) {
                    $checkout_content = get_post_field('post_content', $checkout_page_id);
                    if (is_string($checkout_content) && strpos($checkout_content, 'woocommerce/checkout') !== false) {
                        $has_block_checkout = true;
                    }
                }
                if ($has_block_checkout) {
                    add_settings_error('siemwp_hardening_messages', 'siemwp_rest_wc_checkout',
                        __('WooCommerce checkout blocks detected. REST API routes for the Store API are whitelisted, but verify that checkout still works after enabling this feature.', 'siem-wordpress'),
                        'warning'
                    );
                }
            }
        }

        // --- block_user_enumeration ---
        if (!empty($settings['block_user_enumeration']) && empty($previous['block_user_enumeration'])) {
            // Check if theme has author.php (auto-allowed at runtime, but warn admin).
            $theme_dir = get_template_directory();
            if (file_exists($theme_dir . '/author.php')) {
                add_settings_error('siemwp_hardening_messages', 'siemwp_enum_author_template',
                    __('Your theme includes author archive templates (author.php). SIEM WordPress will allow author pages automatically to avoid breaking theme functionality.', 'siem-wordpress'),
                    'info'
                );
            }

            // Check if SEO plugin has author sitemaps.
            $active_plugins = get_option('active_plugins', array());
            foreach ($active_plugins as $p) {
                if (strpos($p, 'wordpress-seo/') === 0 || strpos($p, 'seo-by-rank-math/') === 0) {
                    add_settings_error('siemwp_hardening_messages', 'siemwp_enum_seo_author',
                        __('An SEO plugin with author sitemaps is active. Author archive pages will return 404 for unauthenticated users, which may affect SEO if author sitemaps link to them.', 'siem-wordpress'),
                        'warning'
                    );
                    break;
                }
            }
        }

        // --- protect_common_paths ---
        if (!empty($settings['protect_common_paths']) && empty($previous['protect_common_paths'])) {
            // Check if .htaccess is writable for server-level rules.
            $htaccess_path = $this->get_htaccess_path();
            if (!empty($htaccess_path) && file_exists($htaccess_path) && !wp_is_writable($htaccess_path)) {
                add_settings_error('siemwp_hardening_messages', 'siemwp_paths_htaccess_readonly',
                    __('The .htaccess file is not writable. Server-level directory protection rules cannot be applied. PHP-level protection is still active.', 'siem-wordpress'),
                    'warning'
                );
            }
        }

        // --- limit_login_attempts ---
        if (!empty($settings['limit_login_attempts']) && empty($previous['limit_login_attempts'])) {
            // Check if IP detection works.
            $ip = $this->get_client_ip();
            if ($ip === '' || $ip === 'unknown') {
                add_settings_error('siemwp_hardening_messages', 'siemwp_login_no_ip',
                    __('Client IP detection returned an empty result. Login attempt limiting may not work correctly on this hosting setup. Check your proxy or CDN configuration.', 'siem-wordpress'),
                    'warning'
                );
            }

            // Check if another plugin already handles this (inform, don't block).
            if ($this->another_plugin_handles_login_limiting()) {
                $conflict_name = $this->get_active_login_limiter_name();
                add_settings_error('siemwp_hardening_messages', 'siemwp_login_limit_yield',
                    sprintf(
                        /* translators: %s: name of the conflicting plugin */
                        __('%s already handles login attempt limiting. SIEM WordPress will automatically yield to avoid double lockouts.', 'siem-wordpress'),
                        '<strong>' . esc_html($conflict_name) . '</strong>'
                    ),
                    'info'
                );
            }
        }
    }

    /**
     * Get the human-readable name of the active login-limiting plugin.
     */
    private function get_active_login_limiter_name() {
        if (class_exists('wfConfig'))              return 'Wordfence';
        if (class_exists('ITSEC_Modules'))          return 'iThemes Security';
        if (class_exists('Limit_Login_Attempts'))   return 'Limit Login Attempts Reloaded';
        if (defined('SUCURISCAN_VERSION'))           return 'Sucuri Security';
        if (function_exists('loginizer_init'))       return 'Loginizer';
        if (class_exists('AIO_WP_Security'))         return 'All In One WP Security';
        return __('Another security plugin', 'siem-wordpress');
    }

    public function apply_remote_settings( array $data ) {
        $previous = $this->get_settings();

        // Partial merge: only overwrites the keys present in $data
        $merged = array_merge( $previous, array_intersect_key( $data, $previous ) );

        $settings = array(
            'disable_xmlrpc'          => !empty( $merged['disable_xmlrpc'] ),
            'restrict_rest_api'       => !empty( $merged['restrict_rest_api'] ),
            'rename_login_enabled'    => !empty( $merged['rename_login_enabled'] ),
            'rename_login_slug'       => $this->sanitize_login_slug( $merged['rename_login_slug'] ?? self::DEFAULT_LOGIN_SLUG ),
            'block_user_enumeration'  => !empty( $merged['block_user_enumeration'] ),
            'protect_common_paths'    => !empty( $merged['protect_common_paths'] ),
            'limit_login_attempts'    => !empty( $merged['limit_login_attempts'] ),
            'login_attempt_limit'     => max( 1, absint( $merged['login_attempt_limit'] ?? 5 ) ),
            'login_lockout_minutes'   => max( 1, absint( $merged['login_lockout_minutes'] ?? 5 ) ),
            'hide_wp_version'         => !empty( $merged['hide_wp_version'] ),
            'hide_login_errors'       => !empty( $merged['hide_login_errors'] ),
        );

        // Only the slug actually sent by the panel is checked for "..": a slug
        // merged from the stored settings must not block unrelated pushes.
        $validation = $this->validate_login_slug_settings(
            $settings,
            $previous,
            array_key_exists( 'rename_login_slug', $data ) ? $data['rename_login_slug'] : null
        );
        if (is_wp_error($validation)) {
            return $validation;
        }

        update_option( self::OPTION_NAME, $settings );
        self::flush_settings_cache();

        // Clear the path check if the slug or the login toggle changes
        $login_toggle_changed = $previous['rename_login_enabled'] !== $settings['rename_login_enabled'];
        $login_slug_changed   = $previous['rename_login_slug'] !== $settings['rename_login_slug'];
        if ( $login_toggle_changed || $login_slug_changed ) {
            delete_option( self::LOGIN_ROUTE_VERIFIED_OPTION );
        }

        // Create/delete the physical login entrypoint file and regenerate the
        // rewrite rules
        $this->maybe_sync_login_entrypoint( $previous, $settings );
        if ( $login_toggle_changed || ( $settings['rename_login_enabled'] && $login_slug_changed ) ) {
            // Defer flush to avoid timeout during REST API push from SIEM.
            // The rewrite rules will be regenerated on the next admin page load.
            if ( defined( 'REST_REQUEST' ) && REST_REQUEST ) {
                set_transient( 'siemwp_flush_rewrite_rules', '1', 300 );
            } else {
                flush_rewrite_rules();
            }
        }

        // admin_init will sync .htaccess on the next visit to the panel
        // (maybe_sync_server_hardening_rules requires is_admin())

        // Return $settings (effective configuration) whether or not
        // update_option changed anything: an idempotent push (same values) is a
        // success, not an error.
        return $settings;
    }

    private function validate_login_slug_settings($settings, $previous_settings = array(), $raw_slug = null) {
        if (!is_array($settings) || empty($settings['rename_login_enabled'])) {
            return true;
        }

        // A ".." in the received slug is never a legitimate login URL: the
        // entrypoint must stay inside the web root. Reject it loudly instead of
        // saving a silently different slug. Other characters the sanitizer drops
        // (accents, punctuation) are dropped silently, because the panel sends
        // free text.
        $raw_has_dot_segment = false;
        if (is_string($raw_slug)) {
            foreach (preg_split('#[\\\\/]+#', $raw_slug) as $raw_segment) {
                if (trim($raw_segment) === '..' || trim($raw_segment) === '.') {
                    $raw_has_dot_segment = true;
                }
            }
        }
        if ($raw_has_dot_segment) {
            return new WP_Error(
                'siemwp_slug_invalid',
                __('The login URL slug cannot contain "..". Use only letters, numbers, hyphens, underscores, dots, tildes and "/" between segments.', 'siem-wordpress')
            );
        }

        $normalized_slug = $this->sanitize_login_slug($settings['rename_login_slug'] ?? self::DEFAULT_LOGIN_SLUG);
        if ($normalized_slug === '') {
            return true;
        }

        $previous_enabled = !empty($previous_settings['rename_login_enabled']);
        $previous_slug = $this->sanitize_login_slug($previous_settings['rename_login_slug'] ?? self::DEFAULT_LOGIN_SLUG);
        $slug_changed = !$previous_enabled || $previous_slug !== $normalized_slug;

        // Only revalidate when enabling the feature or changing the slug.
        if (!$slug_changed) {
            return true;
        }

        if (in_array(strtolower($normalized_slug), $this->get_reserved_login_slugs(), true)) {
            return new WP_Error(
                'siemwp_slug_reserved',
                sprintf(
                    /* translators: %s: login slug value */
                    __('The slug "%s" is reserved by WordPress and cannot be used as a login URL.', 'siem-wordpress'),
                    esc_html($normalized_slug)
                )
            );
        }

        $conflicting_post = get_page_by_path($normalized_slug, OBJECT, 'any');
        if ($conflicting_post) {
            return new WP_Error(
                'siemwp_slug_conflict',
                sprintf(
                    /* translators: %s: login slug value */
                    __('The slug "%s" is already used by an existing page or post. Please choose a different login URL slug.', 'siem-wordpress'),
                    esc_html($normalized_slug)
                )
            );
        }

        // Pre-flight write test: verify we can create the login entrypoint file
        // BEFORE saving. If the server can't write to the WordPress root, enabling
        // login rename would hide wp-login.php without providing an alternative,
        // effectively locking all users out.
        // Never probe using the requested slug: that could overwrite an existing file.
        $test_file = ABSPATH . '.siem-wordpress-write-test-' . wp_generate_uuid4() . '.tmp';
        $test_content = '<?php // SIEM WordPress write test';
        // The login entrypoint belongs in the web root. Exclusive creation tests
        // PHP's real permission without touching user files or prompting for FTP.
        $probe = @fopen($test_file, 'x'); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fopen, PluginCheck.CodeAnalysis.WriteFile.ABSPATHDetected -- Exclusive, plugin-owned temporary root permission probe.
        $write_ok = false;
        if ($probe !== false) {
            $write_ok = fwrite($probe, $test_content) === strlen($test_content); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fwrite, PluginCheck.CodeAnalysis.WriteFile.ABSPATHDetected -- Same exclusive temporary root permission probe; no user data is stored here.
            fclose($probe); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fclose -- Close the exclusive permission probe.
            @unlink($test_file); // phpcs:ignore WordPress.WP.AlternativeFunctions.unlink_unlink -- Remove only our exclusively created probe.
        }
        if (!$write_ok) {
            return new WP_Error(
                'siemwp_slug_write_failed',
                __('Cannot create the login entrypoint file. The WordPress root directory is not writable. Login URL rename cannot be enabled safely on this hosting.', 'siem-wordpress')
            );
        }

        // Detect conflicting login-rename plugins
        $active_plugins = get_option('active_plugins', array());
        foreach ($active_plugins as $p) {
            if (strpos($p, 'wps-hide-login/') === 0) {
                return new WP_Error(
                    'siemwp_slug_duplicate_plugin',
                    __('WPS Hide Login is active and already renames the login URL. Using both simultaneously will cause conflicts. Please deactivate one of them.', 'siem-wordpress')
                );
            }
        }

        return true;
    }

    private function get_reserved_login_slugs() {
        return array(
            'wp-admin',
            'wp-json',
            'wp-includes',
            'wp-content',
            'wp-login',
            'wp-cron',
            'admin',
            'login',
            'dashboard',
        );
    }

    public function cleanup_on_deactivation() {
        $settings = $this->get_settings();
        // Only the main site may touch the physical entrypoint in multisite.
        if (!is_multisite() || (function_exists('is_main_site') && is_main_site())) {
            $this->remove_login_entrypoint($settings['rename_login_slug'] ?? self::DEFAULT_LOGIN_SLUG);
        }
        delete_option(self::LOGIN_ROUTE_VERIFIED_OPTION);
        delete_option(self::LOGIN_HTACCESS_SYNC_OPTION);
        delete_option(self::COMMON_PATHS_HTACCESS_SYNC_OPTION);
        // Best-effort marker cleanup. Only the main site may modify .htaccess in multisite.
        if (!is_multisite() || (function_exists('is_main_site') && is_main_site())) {
            $this->remove_htaccess_markers(self::LOGIN_HTACCESS_MARKER, true);
            $this->remove_htaccess_markers(self::COMMON_PATHS_HTACCESS_MARKER, true);
        }
    }

    /**
     * Turn off every hardening feature and remove its server-side artifacts.
     *
     * Called when the pairing with the SIEM ends (remote_disconnect, manual
     * unpair, heartbeat auth failure). Hardening is panel-managed state and,
     * once disconnected, the WP admin renders the setup screen instead of the
     * hardening page — there would be no UI left to switch it off, so it must
     * not keep enforcing (e.g. a hidden login route nobody can disable).
     */
    public function disable_all_hardening_on_disconnect() {
        // get_home_path() lives in wp-admin/includes/file.php and is not loaded
        // in REST/cron context, where disconnects arrive. Without it the
        // entrypoint/.htaccess paths fall back to ABSPATH, which is wrong on
        // subdirectory installs.
        if (!function_exists('get_home_path')) {
            $file_include = ABSPATH . 'wp-admin/includes/file.php';
            if (file_exists($file_include)) {
                require_once $file_include;
            }
        }

        // Same teardown as plugin deactivation: physical login entrypoint,
        // both .htaccess marker blocks and the sync signatures.
        $this->cleanup_on_deactivation();

        delete_option(self::OPTION_NAME);
        self::flush_settings_cache();

        // Drop the siem-wordpress-login rewrite rule. Defer during REST pushes to
        // avoid timeouts (same pattern as apply_remote_settings); the transient
        // is consumed by maybe_deferred_flush_rewrite_rules on admin_init.
        if (defined('REST_REQUEST') && REST_REQUEST) {
            set_transient('siemwp_flush_rewrite_rules', '1', 300);
        } else {
            flush_rewrite_rules(false);
        }
    }

    public function maybe_deferred_flush_rewrite_rules() {
        if (!is_admin() || !current_user_can('manage_options')) {
            return;
        }

        $pending = get_transient('siemwp_flush_rewrite_rules');
        if ($pending) {
            delete_transient('siemwp_flush_rewrite_rules');
            flush_rewrite_rules();
        }
    }

    /**
     * Rebuild the disk artifacts removed by cleanup_on_deactivation().
     *
     * cleanup_on_deactivation() deletes the physical login entrypoint, both
     * .htaccess blocks and their sync signatures. They must be restored on
     * reactivation so that the custom login URL keeps working and wp-login.php
     * stays hidden, as the stored option says.
     *
     * Called from install_or_upgrade(), so it covers both the activation and
     * the first load after an update.
     */
    public function restore_after_activation() {
        $settings = $this->get_settings();
        if (!is_array($settings)) {
            return;
        }

        // No capability check: there is no user here (activation /
        // plugins_loaded), and the desired state is already stored in the
        // option.
        $this->maybe_sync_login_entrypoint($settings, $settings);
        $this->maybe_sync_login_htaccess_rule($settings);
        $this->maybe_sync_common_paths_htaccess_rule($settings);
    }

    public function maybe_sync_server_hardening_rules($settings = null) {
        if (!is_admin() || !current_user_can('manage_options')) {
            return;
        }

        if (null === $settings) {
            $settings = $this->get_settings();
        }

        if (!is_array($settings)) {
            $settings = $this->get_settings();
        }

        $this->maybe_sync_login_htaccess_rule($settings);
        $this->maybe_sync_common_paths_htaccess_rule($settings);
    }

    private function maybe_sync_login_entrypoint($previous_settings, $settings) {
        // In multisite, the physical entrypoint lives in the shared document root.
        // Only the main site may create or remove it to prevent subsites from
        // overwriting each other's entrypoint or polluting the network root.
        if (is_multisite() && function_exists('is_main_site') && !is_main_site()) {
            return;
        }

        $prev_slug = isset($previous_settings['rename_login_slug'])
            ? $previous_settings['rename_login_slug']
            : self::DEFAULT_LOGIN_SLUG;
        $next_slug = isset($settings['rename_login_slug'])
            ? $settings['rename_login_slug']
            : self::DEFAULT_LOGIN_SLUG;

        if (empty($settings['rename_login_enabled'])) {
            $this->remove_login_entrypoint($prev_slug);
            return;
        }

        if ($prev_slug !== $next_slug) {
            $this->remove_login_entrypoint($prev_slug);
        }

        $this->ensure_login_entrypoint($next_slug);
    }

    public function render_admin_page() {
        $this->maybe_handle_form_submission();

        $settings = $this->get_settings();
        $login_slug = isset($settings['rename_login_slug']) ? $settings['rename_login_slug'] : self::DEFAULT_LOGIN_SLUG;
        $login_url = $this->get_login_entrypoint_url($login_slug);
        $this->maybe_add_environment_notices($settings);
        ?>
        <div class="wrap siem-wordpress-hardening">
            <h1><?php echo esc_html__('SIEM WordPress Hardening', 'siem-wordpress'); ?></h1>
            <?php settings_errors('siemwp_hardening_messages'); ?>
            <form method="post" action="<?php echo esc_url(admin_url('admin.php?page=siem-wordpress-hardening')); ?>">
                <?php wp_nonce_field('siemwp_hardening_save', 'siemwp_hardening_nonce'); ?>
                <?php $this->render_settings_fields($settings, $login_slug, $login_url); ?>
                <?php submit_button(__('Save Changes', 'siem-wordpress')); ?>
            </form>
        </div>
        <?php
    }

    public function render_settings_fields($settings, $login_slug, $login_url) {
        ?>
        <div class="siem-wordpress-hardening-layout">
            <div class="siem-wordpress-hardening-top">
                <div class="siem-wordpress-hardening-controls">
                    <div class="siem-wordpress-hardening-controls-grid">
                        <div class="siem-wordpress-hardening-toggle">
                            <div class="siem-wordpress-toggle-header">
                                <div class="siem-wordpress-toggle-row">
                                    <label class="siem-wordpress-switch" for="disable_xmlrpc">
                                        <input type="checkbox" id="disable_xmlrpc" name="disable_xmlrpc" value="1" <?php checked(!empty($settings['disable_xmlrpc'])); ?> />
                                        <span class="siem-wordpress-slider"></span>
                                    </label>
                                    <label class="siem-wordpress-toggle-title" for="disable_xmlrpc"><b><?php echo esc_html__('Disable XML-RPC', 'siem-wordpress'); ?></b></label>
                                    <span class="siem-wordpress-toggle-note"><?php echo esc_html__('Disables XML-RPC. Incompatible with Jetpack, ManageWP, MainWP and other services that rely on XML-RPC authentication.', 'siem-wordpress'); ?></span>
                                </div>
                            </div>
                        </div>

                        <div class="siem-wordpress-hardening-toggle siem-wordpress-hardening-toggle--stacked">
                            <div class="siem-wordpress-toggle-header">
                                <div class="siem-wordpress-toggle-row">
                                    <label class="siem-wordpress-switch" for="rename_login_enabled">
                                        <input type="checkbox" id="rename_login_enabled" name="rename_login_enabled" value="1" <?php checked(!empty($settings['rename_login_enabled'])); ?> />
                                        <span class="siem-wordpress-slider"></span>
                                    </label>
                                    <label class="siem-wordpress-toggle-title" for="rename_login_enabled"><b><?php echo esc_html__('Rename Login URL', 'siem-wordpress'); ?></b></label>
                                    <span class="siem-wordpress-toggle-note"><?php echo esc_html__('Hides wp-login.php behind a custom slug.', 'siem-wordpress'); ?></span>
                                </div>
                            </div>
                            <div class="siem-wordpress-hardening-inline-inputs">
                                <label class="siem-wordpress-inline-field" for="rename_login_slug"><?php echo esc_html__('Login slug', 'siem-wordpress'); ?></label>
                                <input type="text" id="rename_login_slug" name="rename_login_slug" value="<?php echo esc_attr($login_slug); ?>" class="regular-text" />
                            </div>
                            <p class="description siem-wordpress-toggle-description" style="margin-top: 6px;">
                                <?php echo esc_html__('Set any slug you prefer for the new login URL.', 'siem-wordpress'); ?>
                            </p>
                            <div class="siem-wordpress-login-url siem-wordpress-login-url--inline"><?php echo esc_html($login_url); ?></div>
                        </div>

                        <div class="siem-wordpress-hardening-toggle">
                            <div class="siem-wordpress-toggle-header">
                                <div class="siem-wordpress-toggle-row">
                                    <label class="siem-wordpress-switch" for="restrict_rest_api">
                                        <input type="checkbox" id="restrict_rest_api" name="restrict_rest_api" value="1" <?php checked(!empty($settings['restrict_rest_api'])); ?> />
                                        <span class="siem-wordpress-slider"></span>
                                    </label>
                                    <label class="siem-wordpress-toggle-title" for="restrict_rest_api"><b><?php echo esc_html__('Restrict REST API', 'siem-wordpress'); ?></b></label>
                                    <span class="siem-wordpress-toggle-note"><?php echo esc_html__('Requires authentication for REST API.', 'siem-wordpress'); ?></span>
                                </div>
                            </div>
                        </div>

                        <div class="siem-wordpress-hardening-toggle">
                            <div class="siem-wordpress-toggle-header">
                                <div class="siem-wordpress-toggle-row">
                                    <label class="siem-wordpress-switch" for="block_user_enumeration">
                                        <input type="checkbox" id="block_user_enumeration" name="block_user_enumeration" value="1" <?php checked(!empty($settings['block_user_enumeration'])); ?> />
                                        <span class="siem-wordpress-slider"></span>
                                    </label>
                                    <label class="siem-wordpress-toggle-title" for="block_user_enumeration"><b><?php echo esc_html__('Block User Enumeration', 'siem-wordpress'); ?></b></label>
                                    <span class="siem-wordpress-toggle-note"><?php echo esc_html__('Prevents author ID scraping.', 'siem-wordpress'); ?></span>
                                </div>
                            </div>
                        </div>

                        <div class="siem-wordpress-hardening-toggle">
                            <div class="siem-wordpress-toggle-header">
                                <div class="siem-wordpress-toggle-row">
                                    <label class="siem-wordpress-switch" for="protect_common_paths">
                                        <input type="checkbox" id="protect_common_paths" name="protect_common_paths" value="1" <?php checked(!empty($settings['protect_common_paths'])); ?> />
                                        <span class="siem-wordpress-slider"></span>
                                    </label>
                                    <label class="siem-wordpress-toggle-title" for="protect_common_paths"><b><?php echo esc_html__('Protect Common Paths', 'siem-wordpress'); ?></b></label>
                                    <span class="siem-wordpress-toggle-note"><?php echo esc_html__('Blocks directory indexing access.', 'siem-wordpress'); ?></span>
                                </div>
                            </div>
                        </div>

                        <div class="siem-wordpress-hardening-toggle">
                            <div class="siem-wordpress-toggle-header">
                                <div class="siem-wordpress-toggle-row">
                                    <label class="siem-wordpress-switch" for="hide_wp_version">
                                        <input type="checkbox" id="hide_wp_version" name="hide_wp_version" value="1" <?php checked(!empty($settings['hide_wp_version'])); ?> />
                                        <span class="siem-wordpress-slider"></span>
                                    </label>
                                    <label class="siem-wordpress-toggle-title" for="hide_wp_version"><b><?php echo esc_html__('Hide WordPress Version', 'siem-wordpress'); ?></b></label>
                                    <span class="siem-wordpress-toggle-note"><?php echo esc_html__('Hides WordPress version from public view.', 'siem-wordpress'); ?></span>
                                </div>
                            </div>
                        </div>

                        <div class="siem-wordpress-hardening-toggle">
                            <div class="siem-wordpress-toggle-header">
                                <div class="siem-wordpress-toggle-row">
                                    <label class="siem-wordpress-switch" for="hide_login_errors">
                                        <input type="checkbox" id="hide_login_errors" name="hide_login_errors" value="1" <?php checked(!empty($settings['hide_login_errors'])); ?> />
                                        <span class="siem-wordpress-slider"></span>
                                    </label>
                                    <label class="siem-wordpress-toggle-title" for="hide_login_errors"><b><?php echo esc_html__('Hide Login User Enumeration', 'siem-wordpress'); ?></b></label>
                                    <span class="siem-wordpress-toggle-note"><?php echo esc_html__('Prevents username discovery through login error messages.', 'siem-wordpress'); ?></span>
                                </div>
                            </div>
                        </div>

                        <div class="siem-wordpress-hardening-toggle siem-wordpress-hardening-toggle--stacked">
                            <div class="siem-wordpress-toggle-header">
                                <div class="siem-wordpress-toggle-row">
                                    <label class="siem-wordpress-switch" for="limit_login_attempts">
                                        <input type="checkbox" id="limit_login_attempts" name="limit_login_attempts" value="1" <?php checked(!empty($settings['limit_login_attempts'])); ?> />
                                        <span class="siem-wordpress-slider"></span>
                                    </label>
                                    <label class="siem-wordpress-toggle-title" for="limit_login_attempts"><b><?php echo esc_html__('Login Attempt Limit', 'siem-wordpress'); ?></b></label>
                                    <span class="siem-wordpress-toggle-note"><?php echo esc_html__('Locks out repeated failures.', 'siem-wordpress'); ?></span>
                                </div>
                            </div>
                            <div class="siem-wordpress-hardening-number-grid">
                                <label class="siem-wordpress-number-field" for="login_attempt_limit">
                                    <span><?php echo esc_html__('Maximum attempts', 'siem-wordpress'); ?></span>
                                    <input type="number" id="login_attempt_limit" name="login_attempt_limit" value="<?php echo esc_attr(absint($settings['login_attempt_limit'])); ?>" min="1" />
                                </label>
                                <label class="siem-wordpress-number-field" for="login_lockout_minutes">
                                    <span><?php echo esc_html__('Lockout minutes', 'siem-wordpress'); ?></span>
                                    <input type="number" id="login_lockout_minutes" name="login_lockout_minutes" value="<?php echo esc_attr(absint($settings['login_lockout_minutes'])); ?>" min="1" />
                                </label>
                            </div>
                            <p class="description siem-wordpress-toggle-description"><?php echo esc_html__('When the threshold is reached, the IP is blocked from login for the configured minutes.', 'siem-wordpress'); ?></p>
                        </div>
                    </div>
                </div>
            </div>

        </div>
        <?php
        // Build conflict map: toggle ID => array of detected plugins that may conflict.
        $active_plugins = get_option('active_plugins', array());
        $conflicts = array();

        // XML-RPC conflicts
        $xmlrpc_conflicts = array();
        foreach ($active_plugins as $p) {
            if (strpos($p, 'jetpack/') === 0)        $xmlrpc_conflicts[] = 'Jetpack';
            if (strpos($p, 'jetrails') !== false)     $xmlrpc_conflicts[] = 'JetRails';
        }
        // These plugins are not detected via active_plugins but via known classes
        if (class_exists('ManageWP_Worker'))          $xmlrpc_conflicts[] = 'ManageWP';
        if (class_exists('MainWP_Child'))              $xmlrpc_conflicts[] = 'MainWP';
        if (class_exists('IWP_MMB_Core'))              $xmlrpc_conflicts[] = 'InfiniteWP';
        if (!empty($xmlrpc_conflicts))                 $conflicts['disable_xmlrpc'] = $xmlrpc_conflicts;

        // Login attempt limit conflicts
        $login_limit_conflicts = array();
        if (class_exists('wfConfig'))                  $login_limit_conflicts[] = 'Wordfence';
        if (class_exists('ITSEC_Lockout'))             $login_limit_conflicts[] = 'iThemes Security';
        if (class_exists('Limit_Login_Attempts'))      $login_limit_conflicts[] = 'Limit Login Attempts Reloaded';
        if (defined('SUCURISCAN_VERSION'))              $login_limit_conflicts[] = 'Sucuri Security';
        if (function_exists('loginizer_init'))          $login_limit_conflicts[] = 'Loginizer';
        if (!empty($login_limit_conflicts))            $conflicts['limit_login_attempts'] = $login_limit_conflicts;

        // REST API restriction conflicts
        $rest_conflicts = array();
        foreach ($active_plugins as $p) {
            if (strpos($p, 'woocommerce/') === 0)     $rest_conflicts[] = 'WooCommerce';
            if (strpos($p, 'jetpack/') === 0)          $rest_conflicts[] = 'Jetpack';
        }
        if (!empty($rest_conflicts))                   $rest_conflicts[] = '(whitelisted routes exist, but verify checkout/sync after enabling)';
        if (!empty($rest_conflicts))                   $conflicts['restrict_rest_api'] = $rest_conflicts;

        // Rename login conflicts
        $login_rename_conflicts = array();
        foreach ($active_plugins as $p) {
            if (strpos($p, 'woocommerce/') === 0)     $login_rename_conflicts[] = 'WooCommerce (My Account login)';
            if (strpos($p, 'wps-hide-login/') === 0)  $login_rename_conflicts[] = 'WPS Hide Login (duplicate feature)';
            if (strpos($p, 'jetpack/') === 0)          $login_rename_conflicts[] = 'Jetpack (SSO)';
        }
        if (!empty($login_rename_conflicts))           $conflicts['rename_login_enabled'] = $login_rename_conflicts;

        if (!empty($conflicts)) :
        ?>
        <script>
        (function(){
            var conflicts = <?php echo wp_json_encode($conflicts); ?>;
            document.querySelectorAll('.siem-wordpress-hardening-toggle input[type="checkbox"]').forEach(function(cb) {
                cb.addEventListener('change', function(e) {
                    if (!this.checked) return;
                    var list = conflicts[this.id];
                    if (!list || !list.length) return;
                    var msg = 'Warning: Enabling this feature may conflict with:\n\n';
                    list.forEach(function(p){ msg += '  • ' + p + '\n'; });
                    msg += '\nDo you want to enable it anyway?';
                    if (!confirm(msg)) {
                        e.preventDefault();
                        this.checked = false;
                    }
                });
            });
        })();
        </script>
        <?php
        endif;
    }

    public function maybe_handle_form_submission() {
        $request_method = siemwp_get_server_var('REQUEST_METHOD');

        if ($request_method !== 'POST') {
            return;
        }

        $page_raw = filter_input(INPUT_GET, 'page', FILTER_SANITIZE_FULL_SPECIAL_CHARS);
        $page = $page_raw !== null ? sanitize_key(wp_unslash($page_raw)) : '';

        $tab_raw = filter_input(INPUT_GET, 'tab', FILTER_SANITIZE_FULL_SPECIAL_CHARS);
        $tab = $tab_raw !== null ? sanitize_key(wp_unslash($tab_raw)) : '';

        $allowed_targets = array(
            'siem-wordpress-hardening',
            'siem-wordpress',
        );

        if (!in_array($page, $allowed_targets, true)) {
            return;
        }

        if ($page === 'siem-wordpress' && $tab !== 'hardening') {
            return;
        }

        $this->handle_form_submission();
    }

    private function handle_form_submission() {
        if (!current_user_can('manage_options')) {
            add_settings_error('siemwp_hardening_messages', 'siemwp_hardening_cap', __('You do not have permission to update these settings.', 'siem-wordpress'));
            return;
        }

        $nonce = isset($_POST['siemwp_hardening_nonce']) ? sanitize_text_field(wp_unslash($_POST['siemwp_hardening_nonce'])) : '';

        if (!wp_verify_nonce($nonce, 'siemwp_hardening_save')) {
            add_settings_error('siemwp_hardening_messages', 'siemwp_hardening_nonce', __('Security check failed. Please try again.', 'siem-wordpress'));
            return;
        }

        $disable_xmlrpc = filter_input(INPUT_POST, 'disable_xmlrpc', FILTER_UNSAFE_RAW);
        $restrict_rest_api = filter_input(INPUT_POST, 'restrict_rest_api', FILTER_UNSAFE_RAW);
        $rename_login_enabled = filter_input(INPUT_POST, 'rename_login_enabled', FILTER_UNSAFE_RAW);
        $rename_login_slug = filter_input(INPUT_POST, 'rename_login_slug', FILTER_UNSAFE_RAW);
        $block_user_enumeration = filter_input(INPUT_POST, 'block_user_enumeration', FILTER_UNSAFE_RAW);
        $protect_common_paths = filter_input(INPUT_POST, 'protect_common_paths', FILTER_UNSAFE_RAW);
        $limit_login_attempts = filter_input(INPUT_POST, 'limit_login_attempts', FILTER_UNSAFE_RAW);
        $login_attempt_limit = filter_input(INPUT_POST, 'login_attempt_limit', FILTER_UNSAFE_RAW);
        $login_lockout_minutes = filter_input(INPUT_POST, 'login_lockout_minutes', FILTER_UNSAFE_RAW);
        $hide_wp_version = filter_input(INPUT_POST, 'hide_wp_version', FILTER_UNSAFE_RAW);
        $hide_login_errors = filter_input(INPUT_POST, 'hide_login_errors', FILTER_UNSAFE_RAW);

        $rename_login_slug = is_string($rename_login_slug) ? wp_unslash($rename_login_slug) : self::DEFAULT_LOGIN_SLUG;

        $settings = array(
            'disable_xmlrpc' => !empty($disable_xmlrpc),
            'restrict_rest_api' => !empty($restrict_rest_api),
            'rename_login_enabled' => !empty($rename_login_enabled),
            // Raw value on purpose: save_settings() sanitizes it and can then
            // reject a ".." slug instead of silently saving a different one.
            'rename_login_slug' => $rename_login_slug,
            'block_user_enumeration' => !empty($block_user_enumeration),
            'protect_common_paths' => !empty($protect_common_paths),
            'limit_login_attempts' => !empty($limit_login_attempts),
            'login_attempt_limit' => null !== $login_attempt_limit ? max(1, absint(wp_unslash($login_attempt_limit))) : 5,
            'login_lockout_minutes' => null !== $login_lockout_minutes ? max(1, absint(wp_unslash($login_lockout_minutes))) : 5,
            'hide_wp_version' => !empty($hide_wp_version),
            'hide_login_errors' => !empty($hide_login_errors),
        );

        $result = $this->save_settings($settings);
        if (is_wp_error($result)) {
            add_settings_error(
                'siemwp_hardening_messages',
                $result->get_error_code(),
                $result->get_error_message()
            );
            return;
        }

        add_settings_error('siemwp_hardening_messages', 'siemwp_hardening_saved', __('Settings saved.', 'siem-wordpress'), 'updated');
    }

    public function filter_xmlrpc_enabled($is_enabled) {
        if (!empty($this->get_setting('disable_xmlrpc'))) {
            // Let other plugins override — e.g. a management tool that needs XML-RPC
            // despite the hardening toggle being on.
            if (apply_filters('siemwp_force_allow_xmlrpc', false)) {
                return $is_enabled;
            }
            return false;
        }

        return $is_enabled;
    }

    public function filter_rest_authentication_errors($result, $request = null, $server = null) { // phpcs:ignore VariableAnalysis.CodeAnalysis.VariableAnalysis.UnusedVariable
        if ($result !== null && !empty($result)) {
            return $result;
        }

        if (!$this->should_restrict_rest_route($request)) {
            return $result;
        }

        return $this->get_rest_restricted_error();
    }

    public function filter_rest_pre_dispatch($result, $server, $request) { // phpcs:ignore VariableAnalysis.CodeAnalysis.VariableAnalysis.UnusedVariable
        if ($result !== null) {
            return $result;
        }

        if (!$this->should_restrict_rest_route($request)) {
            return $result;
        }

        return $this->get_rest_restricted_error();
    }

    private function should_restrict_rest_route($request = null) {
        if (empty($this->get_setting('restrict_rest_api'))) {
            return false;
        }

        if (is_user_logged_in()) {
            return false;
        }

        $route = $this->get_rest_route($request);
        if ($route === '') {
            return false;
        }

        if ($this->is_public_rest_route($route)) {
            return false;
        }

        // Let other plugins exempt specific REST routes dynamically.
        // Example: add_filter('siemwp_should_restrict_rest_route', '__return_false');
        return apply_filters('siemwp_should_restrict_rest_route', true, $route, $request);
    }

    private function get_rest_restricted_error() {
        return new WP_Error('siemwp_rest_restricted', __('REST API access restricted by SIEM WordPress.', 'siem-wordpress'), array('status' => 401));
    }

    private function get_rest_route($request = null) {
        if (is_object($request) && method_exists($request, 'get_route')) {
            $route = (string) $request->get_route();
            if ($route !== '') {
                return '/' . ltrim($route, '/');
            }
        }

        $rest_route_raw = filter_input(INPUT_GET, 'rest_route', FILTER_UNSAFE_RAW);
        $rest_route = $rest_route_raw !== null ? trim((string) wp_unslash($rest_route_raw)) : '';
        if ($rest_route !== '') {
            return '/' . ltrim($rest_route, '/');
        }

        $request_uri = $this->get_request_uri_path();
        if ($request_uri === '') {
            return '';
        }

        $prefix = '/' . trim(rest_get_url_prefix(), '/');
        if ($prefix === '/') {
            $prefix = '/wp-json';
        }

        $position = strpos($request_uri, $prefix);
        if ($position === false) {
            return '';
        }

        $route = substr($request_uri, $position + strlen($prefix));
        if ($route === false) {
            return '';
        }

        $route = '/' . ltrim((string) $route, '/');

        return $route;
    }

    public function enforce_login_attempt_limit($user, $username, $password) {
        if (empty($this->get_setting('limit_login_attempts'))) {
            return $user;
        }

        // Auto-yield: if another security plugin already handles login limiting,
        // do NOT double-count. This prevents cascading lockouts where the user
        // must wait for multiple independent timers to expire.
        if ($this->another_plugin_handles_login_limiting()) {
            return $user;
        }

        // If another plugin already rejected authentication (e.g., a 2FA plugin
        // returning WP_Error), respect its decision.
        if (is_wp_error($user) && $user->get_error_code() !== '') {
            return $user;
        }

        // Locked when ANY plausible client identity is locked out.
        foreach ($this->get_client_ip_candidates() as $ip) {
            // Let other plugins exempt specific IPs from login limiting.
            if (!apply_filters('siemwp_should_limit_login', true, $ip, $username)) {
                continue;
            }

            $lockout_key = $this->get_lockout_key($ip);
            $lockout_until = get_transient($lockout_key);

            if ($lockout_until && $lockout_until > time()) {
                $remaining = max(1, ceil(($lockout_until - time()) / 60));
                return new WP_Error(
                    'siemwp_login_locked',
                    sprintf(
                        /* translators: %d: minutes remaining */
                        __('Too many failed attempts. Try again in %d minutes.', 'siem-wordpress'),
                        $remaining
                    )
                );
            }
        }

        return $user;
    }

    private function another_plugin_handles_login_limiting() {
        // Detect popular security plugins that already limit login attempts AND
        // have their login-limiting feature actually enabled. Just detecting the
        // class is not enough — the user may have disabled that specific feature
        // in the other plugin, expecting SIEM WordPress to handle it.

        // Wordfence: check if brute force protection is enabled
        if (class_exists('wfConfig') && method_exists('wfConfig', 'get')) {
            $wf_enabled = wfConfig::get('loginSecurityEnabled', false);
            if ($wf_enabled) {
                return true;
            }
        }

        // iThemes Security / SolidWP: check if lockout module is active
        if (class_exists('ITSEC_Modules') && method_exists('ITSEC_Modules', 'is_active')) {
            if (ITSEC_Modules::is_active('brute-force')) {
                return true;
            }
        }

        // Limit Login Attempts Reloaded: if the class exists, it's always active
        if (class_exists('Limit_Login_Attempts')) {
            return true;
        }

        // Sucuri: check if its brute force protection is enabled via hardening option
        if (defined('SUCURISCAN_VERSION') && class_exists('SucuriScanOption')) {
            $sucuri_bf = SucuriScanOption::get_option(':hardening_brute_force');
            if ($sucuri_bf === 'enabled' || $sucuri_bf === '1') {
                return true;
            }
        }

        // Loginizer: if the function exists, it's always active
        if (function_exists('loginizer_init')) {
            return true;
        }

        // All In One WP Security: check if login lockdown is enabled
        if (class_exists('AIO_WP_Security') && function_exists('aio_wp_security_get_option')) {
            $aios_lockdown = aio_wp_security_get_option('aiowps_enable_login_lockdown');
            if ($aios_lockdown === '1') {
                return true;
            }
        }

        return false;
    }

    public function record_failed_login($username) {
        if (empty($this->get_setting('limit_login_attempts'))) {
            return;
        }

        // Yield to the other plugin that already handles this.
        if ($this->another_plugin_handles_login_limiting()) {
            return;
        }

        $ip = $this->get_client_ip();
        $candidates = $this->get_client_ip_candidates();

        if (empty($candidates)) {
            return;
        }
        if ($ip === '') {
            $ip = $candidates[0];
        }

        // On a site behind Cloudflare, a principal that is still a CF edge (or
        // a panel-declared proxy) stands for every visitor routed through it:
        // never count attempts or lock it out.
        if (function_exists('siemwp_ip_is_proxy_edge') && siemwp_ip_is_proxy_edge($ip)) {
            if (function_exists('siemwp_log')) {
                siemwp_log('[SIEM WordPress] Login attempt not recorded for proxy edge IP ' . $ip . ' (site behind Cloudflare)');
            }
            return;
        }

        $limit = (int) $this->get_setting('login_attempt_limit', 5);
        $lockout_minutes = (int) $this->get_setting('login_lockout_minutes', 5);
        $locked = false;
        $max_attempts = 0;

        // Record the attempt ONLY against the principal IP. Counting it against
        // every candidate would let an attacker behind a trusted proxy lock the
        // login of any third party just by forging a header naming that IP
        // (True-Client-IP, CF-Connecting-IP...). Lockouts therefore only ever
        // originate from a real identity; the CHECK (enforce_login_attempt_limit)
        // does consider every candidate, which cannot harm anyone else.
        $targets = array($ip);
        foreach ($targets as $candidate) {
            $attempt_key = $this->get_attempt_key($candidate);
            $lockout_key = $this->get_lockout_key($candidate);
            $attempts = (int) get_transient($attempt_key) + 1;

            if ($attempts >= $limit) {
                $lockout_until = time() + ($lockout_minutes * MINUTE_IN_SECONDS);
                set_transient($lockout_key, $lockout_until, $lockout_minutes * MINUTE_IN_SECONDS);
                delete_transient($attempt_key);
                $locked = true;
            } else {
                set_transient($attempt_key, $attempts, $lockout_minutes * MINUTE_IN_SECONDS);
            }
            $max_attempts = max($max_attempts, $attempts);
        }

        if ($locked) {

            $this->set_login_notice(
                $ip,
                sprintf(
                    /* translators: %d: minutes */
                    __('Too many failed attempts. Try again in %d minutes.', 'siem-wordpress'),
                    $lockout_minutes
                ),
                $lockout_minutes
            );
        } else {
            $remaining = max(1, $limit - $max_attempts);

            $this->set_login_notice(
                $ip,
                sprintf(
                    /* translators: %d: remaining attempts */
                    _n(
                        'Warning: %d attempt remaining before lockout.',
                        'Warning: %d attempts remaining before lockout.',
                        $remaining,
                        'siem-wordpress'
                    ),
                    $remaining
                ),
                $lockout_minutes
            );
        }
    }

    public function reset_login_attempts($user_login, $user) { // phpcs:ignore VariableAnalysis.CodeAnalysis.VariableAnalysis.UnusedVariable
        if (empty($this->get_setting('limit_login_attempts'))) {
            return;
        }

        $ip = $this->get_client_ip();
        $candidates = $this->get_client_ip_candidates();

        if ($ip === '' && empty($candidates)) {
            return;
        }

        foreach ($candidates as $candidate) {
            delete_transient($this->get_attempt_key($candidate));
            delete_transient($this->get_lockout_key($candidate));
        }
        if ($ip !== '') {
            delete_transient($this->get_attempt_key($ip));
            delete_transient($this->get_lockout_key($ip));
            delete_transient($this->get_notice_key($ip));
        }
    }

    /**
     * Replace login error messages that reveal whether a username exists.
     *
     * WordPress shows different messages for "user not found" vs "wrong password",
     * allowing attackers to enumerate valid usernames via brute force.
     * This replaces both with a single generic message.
     *
     * Runs at priority 5 (before append_login_attempt_notice at 10) so the
     * rate-limiting notice still appends correctly to the generic message.
     */
    public function genericize_login_errors($errors) {
        if (!is_string($errors) || $errors === '') {
            return $errors;
        }

        // Patterns that WordPress uses to reveal user existence.
        // These cover: invalid_username, incorrect_password, invalid_email.
        $reveal_patterns = array(
            'is not registered on this site',
            'The password you entered',
            'Unknown email address',
            'Invalid username',
            'incorrect_password',
            'invalid_username',
            'invalid_email',
        );

        foreach ($reveal_patterns as $pattern) {
            if (stripos($errors, $pattern) !== false) {
                return '<strong>' . esc_html__('Error:', 'siem-wordpress') . '</strong> '
                    . esc_html__('The username or password you entered is incorrect.', 'siem-wordpress');
            }
        }

        // Don't touch errors we don't recognize (2FA, lockout, custom plugins).
        return $errors;
    }

    public function append_login_attempt_notice($errors) {
        if (empty($this->get_setting('limit_login_attempts'))) {
            return $errors;
        }

        $ip = $this->get_client_ip();

        if ($ip === '') {
            return $errors;
        }

        $notice = $this->consume_login_notice($ip);

        if ($notice === '') {
            return $errors;
        }

        $notice_html = esc_html($notice);

        if ($errors === '') {
            return $notice_html;
        }

        return $errors . '<br />' . $notice_html;
    }

    public function register_login_rewrite_rule() {
        if (empty($this->get_setting('rename_login_enabled'))) {
            return;
        }

        $slug = trim($this->sanitize_login_slug($this->get_setting('rename_login_slug', self::DEFAULT_LOGIN_SLUG)), '/');
        // Use 'bottom' priority so existing rewrite rules (Yoast sitemaps,
        // WooCommerce products, RankMath routes) take precedence. The login
        // slug is unique enough that it won't be shadowed by other rules.
        add_rewrite_rule(
            '^' . preg_quote($slug, '#') . '/?$',
            $this->get_login_rewrite_target(),
            'bottom'
        );
    }

    public function handle_login_access() {
        if (empty($this->get_setting('rename_login_enabled'))) {
            return;
        }

        $login_slug = $this->get_setting('rename_login_slug', self::DEFAULT_LOGIN_SLUG);
        // Path relative to home_url(), so a WordPress installed in a
        // subdirectory (/blog) matches /blog/<slug>/ against the slug.
        $requested_path = $this->get_home_relative_request_path();
        // Stored slugs are already sanitized, so this is a no-op for them; it
        // only matters for a legacy slug with ".." segments, which must match
        // the same (sanitized) slug the entrypoint, rewrite and .htaccess use.
        $normalized_slug = trim($this->sanitize_login_slug($login_slug), '/');
        $requested_file = $this->get_requested_file();
        $can_enforce_hidden_login = $this->can_enforce_hidden_login($normalized_slug);

        // Compatibility-mode entry (no pretty permalinks): /?siem-wordpress-login=<token>.
        // The fixed flag "1" is never accepted here: only the per-site token
        // opens the hidden login.
        if ($requested_path === '' && $this->is_login_fallback_request($normalized_slug)) {
            $this->login_entry_is_compat = true;
            $this->load_login_screen();
        }

        if ($can_enforce_hidden_login && $this->is_wp_admin_request() && !is_user_logged_in()) {
            // Show 404 instead of redirecting to the custom login slug.
            // A redirect reveals the secret login URL to attackers.
            // Legitimate users must bookmark the custom slug.
            $this->send_404_and_exit();
        }

        if ($normalized_slug !== '' && $requested_path === $normalized_slug) {
            $this->mark_login_route_verified($normalized_slug);
            // Legacy .htaccess target (wp-login.php?siem-wordpress-login=1): core's
            // wp-login.php is already the running script, requiring it again
            // would fatal ("Cannot redeclare").
            if (basename(siemwp_get_server_var('SCRIPT_NAME')) === 'wp-login.php') {
                return;
            }
            $this->load_login_screen();
        }

        if ($can_enforce_hidden_login && !is_user_logged_in()) {
            // /login, /login.php, /admin, /dashboard (and /wp-login.php under
            // home when WordPress lives in its own directory) redirect to
            // wp_login_url(), i.e. the slug. Anonymous visitors get the theme 404.
            remove_action('template_redirect', 'wp_redirect_admin_locations', 1000);
        }

        if ($requested_file === 'wp-login.php' && !is_user_logged_in()) {
            // Without enforcement (compatibility mode) wp-login.php stays open.
            if (!$can_enforce_hidden_login) {
                return;
            }

            $request_method = isset($_SERVER['REQUEST_METHOD']) ? strtoupper(siemwp_get_server_var('REQUEST_METHOD')) : 'GET';
            $effective_action = $this->get_effective_login_action();

            /**
             * Let a direct wp-login.php request through untouched (SSO or social
             * login callbacks that hit wp-login.php by hand). Must be added
             * before init priority 10.
             *
             * @param bool   $allow            Default false.
             * @param string $effective_action The action core will run.
             * @param string $request_method   GET, POST, ...
             */
            if (apply_filters('siemwp_allow_direct_wp_login', false, $effective_action, $request_method)) {
                return;
            }

            if ($request_method !== 'GET' && $request_method !== 'HEAD') {
                $this->guard_direct_wp_login_post($effective_action);
                return;
            }

            $this->guard_direct_wp_login_get($effective_action);
        }
    }

    /**
     * The action wp-login.php will really run (same rules as core): any GET
     * "key" forces resetpass, "checkemail" forces checkemail, and an unknown
     * action without a login_form_<action> handler falls back to login.
     */
    private function get_effective_login_action() {
        // phpcs:disable WordPress.Security.NonceVerification.Recommended, WordPress.Security.ValidatedSanitizedInput -- Read-only mirror of wp-login.php's own action routing.
        $action = (isset($_REQUEST['action']) && is_string($_REQUEST['action'])) ? $_REQUEST['action'] : 'login';
        if (isset($_GET['key'])) {
            $action = 'resetpass';
        }
        if (isset($_GET['checkemail'])) {
            $action = 'checkemail';
        }
        // phpcs:enable

        $default_actions = array(
            'confirm_admin_email',
            'postpass',
            'logout',
            'lostpassword',
            'retrievepassword',
            'resetpass',
            'rp',
            'register',
            'checkemail',
            'confirmaction',
            'login',
            'entered_recovery_mode',
        );

        if (!in_array($action, $default_actions, true) && false === has_filter('login_form_' . $action)) {
            $action = 'login';
        }

        return $action;
    }

    /**
     * Anonymous GET/HEAD typed directly to wp-login.php (enforcement active).
     * Only links whose secret is valid are served; everything else is a 404,
     * so core never gets to redirect to (or print) the hidden slug.
     */
    private function guard_direct_wp_login_get($effective_action) {
        // phpcs:disable WordPress.Security.NonceVerification.Recommended, WordPress.Security.ValidatedSanitizedInput -- Values are only compared by core's own key checks, exactly as wp-login.php reads them.
        if ($effective_action === 'resetpass' && isset($_GET['key'])) {
            $key = $_GET['key'];
            $login = isset($_GET['login']) ? $_GET['login'] : null;
            if (is_string($key) && $key !== '' && is_string($login) && $login !== '' && function_exists('check_password_reset_key')) {
                $user = check_password_reset_key(wp_unslash($key), wp_unslash($login));
                // Only the account owner holds a valid (or expired) key: send
                // them to the hidden login, where core's flow works end to end.
                if ($user instanceof WP_User || (is_wp_error($user) && $user->get_error_code() === 'expired_key')) {
                    $this->redirect_to_login_entry_with_query();
                }
            }
            $this->send_404_and_exit();
        }

        if ($effective_action === 'confirmaction') {
            $request_id = (isset($_GET['request_id']) && is_scalar($_GET['request_id'])) ? absint($_GET['request_id']) : 0;
            $confirm_key = isset($_GET['confirm_key']) ? $_GET['confirm_key'] : null;
            if ($request_id > 0 && is_string($confirm_key) && $confirm_key !== '' && function_exists('wp_get_user_request') && function_exists('wp_validate_user_request_key')) {
                $request = wp_get_user_request($request_id);
                if ($request instanceof WP_User_Request) {
                    $valid = wp_validate_user_request_key($request_id, wp_unslash($confirm_key));
                    if ($valid === true || (is_wp_error($valid) && $valid->get_error_code() === 'expired_key')) {
                        return; // Core shows the confirmation at /wp-login.php (no slug on that page).
                    }
                }
            }
            $this->send_404_and_exit();
        }
        // phpcs:enable

        if ($effective_action === 'entered_recovery_mode' && function_exists('wp_is_recovery_mode') && wp_is_recovery_mode()) {
            return; // Only reachable with core's validated recovery cookie.
        }

        $this->send_404_and_exit();
    }

    /**
     * Anonymous POST typed directly to wp-login.php (enforcement active).
     * Hand-written theme forms posting to /wp-login.php keep working (a good
     * login, a lost-password email, a registration all redirect away), and
     * wp_login_failed still feeds the attempt counter, the lockout and the
     * brute-force alerts. Only the screens core would re-draw with the slug
     * in them (errors) become a 404.
     */
    private function guard_direct_wp_login_post($effective_action) {
        switch ($effective_action) {
            case 'postpass':
                return;
            case 'login':
                add_filter('wp_login_errors', array($this, 'trap_direct_login_screen'), PHP_INT_MAX);
                return;
            case 'lostpassword':
            case 'retrievepassword':
                add_action('lost_password', array($this, 'trap_direct_login_screen'), PHP_INT_MAX);
                return;
            case 'register':
                add_filter('registration_redirect', array($this, 'trap_direct_login_screen'), PHP_INT_MAX);
                return;
        }

        $this->send_404_and_exit();
    }

    /**
     * Runs right before core would re-draw the login screen (with the slug in
     * its form action and links) for a direct wp-login.php POST.
     */
    public function trap_direct_login_screen($value = null) {
        $this->send_404_and_exit();
        return $value;
    }

    private function redirect_to_login_entry_with_query() {
        $slug = $this->get_setting('rename_login_slug', self::DEFAULT_LOGIN_SLUG);
        $url = $this->append_raw_query($this->get_login_entrypoint_url($slug), $this->get_raw_query_string());

        $this->allow_slug_redirect = true;
        nocache_headers();
        if (!headers_sent()) {
            // The reset key travels in the URL.
            header('Referrer-Policy: no-referrer');
        }
        wp_safe_redirect(esc_url_raw($url), 302);
        exit;
    }

    /** Query string exactly as the client sent it (already URL-encoded). */
    private function get_raw_query_string() {
        $query = filter_input(INPUT_SERVER, 'QUERY_STRING', FILTER_UNSAFE_RAW);
        // phpcs:ignore WordPress.Security.ValidatedSanitizedInput -- CLI/test fallback; the value is only re-appended to a same-site URL and passed through esc_url_raw().
        if ((null === $query || false === $query) && isset($_SERVER['QUERY_STRING']) && is_string($_SERVER['QUERY_STRING'])) {
            // phpcs:ignore WordPress.Security.ValidatedSanitizedInput -- See above.
            $query = wp_unslash($_SERVER['QUERY_STRING']);
        }

        return is_string($query) ? $query : '';
    }

    public function filter_login_url($login_url, $redirect, $force_reauth) {
        if (empty($this->get_setting('rename_login_enabled'))) {
            return $login_url;
        }

        if (self::$bypass_login_url_filters) {
            return $login_url;
        }

        // auth_redirect() for an anonymous visitor inside wp-admin
        // (customize.php before init, admin-post/admin-ajax pages, encoded
        // wp-admin paths) would send them to the slug. Send them to core's
        // wp-login.php instead, which the hidden login answers with a 404.
        // This runs before the internal-request check: anyone can append
        // ?siem-wordpress-login=1 to a wp-admin URL, and $login_url is already the
        // slug at this point.
        if ($force_reauth && defined('WP_ADMIN') && WP_ADMIN && function_exists('is_user_logged_in') && !is_user_logged_in()) {
            $reauth_slug = $this->get_setting('rename_login_slug', self::DEFAULT_LOGIN_SLUG);
            /**
             * Return true to send auth_redirect() in wp-admin to the hidden
             * login. Off by default, because it reveals the custom URL.
             */
            if ($this->can_enforce_hidden_login($reauth_slug) && !apply_filters('siemwp_reveal_login_on_auth_redirect', false, $redirect)) {
                $native = $this->get_native_login_url();
                if (!empty($redirect)) {
                    $native = add_query_arg('redirect_to', urlencode($redirect), $native);
                }
                return esc_url_raw(add_query_arg('reauth', '1', $native));
            }
        }

        if ($this->is_internal_login_request()) {
            return $login_url;
        }

        // Don't rewrite login URLs when WooCommerce is handling its own
        // account/checkout flow — custom slugs can break redirect chains
        // on hosts with aggressive cache.
        if (
            (function_exists('is_wc_endpoint_url') && is_wc_endpoint_url()) ||
            (function_exists('is_checkout') && is_checkout()) ||
            (function_exists('is_account_page') && is_account_page())
        ) {
            return $login_url;
        }

        // Let other plugins (SSO, social login, membership) skip the redirect.
        if (!apply_filters('siemwp_should_redirect_login', true, $login_url, $redirect)) {
            return $login_url;
        }

        $slug = $this->get_setting('rename_login_slug', self::DEFAULT_LOGIN_SLUG);
        $url = $this->get_login_entrypoint_url($slug);

        if (!empty($redirect)) {
            $url = add_query_arg('redirect_to', urlencode($redirect), $url);
        }

        if ($force_reauth) {
            $url = add_query_arg('reauth', '1', $url);
        }

        // Raw URL, like core's wp_login_url(): it also feeds redirects
        // (auth_redirect) and plain-text emails. Whoever prints it in HTML
        // escapes it there; esc_url() here turned "&" into "&#038;".
        return esc_url_raw($url);
    }

    public function filter_login_site_url($url, $path, $scheme, $blog_id = null) {
        return $this->filter_core_login_url($url, $path);
    }

    public function filter_login_network_site_url($url, $path, $scheme) {
        return $this->filter_core_login_url($url, $path);
    }

    private function filter_core_login_url($url, $path) {
        if (self::$bypass_login_url_filters || empty($this->get_setting('rename_login_enabled'))) {
            return $url;
        }

        $path = ltrim((string) $path, '/');
        if ($path === '' || !preg_match('/^wp-login\.php(?:$|[?&])/', $path)) {
            return $url;
        }

        // The password form of protected posts (get_the_password_form) is shown
        // to every visitor; it posts to wp-login.php, which lets postpass through.
        if ($path === 'wp-login.php?action=postpass') {
            return $url;
        }

        $slug = $this->get_setting('rename_login_slug', self::DEFAULT_LOGIN_SLUG);
        $login_url = $this->get_login_entrypoint_url($slug);
        $query = wp_parse_url($path, PHP_URL_QUERY);

        // Keep core's query string as built (already URL-encoded):
        // parse_str() + add_query_arg() would decode the values without encoding
        // them again (a redirect_to with its own "&" would get split).
        $login_url = $this->append_raw_query($login_url, is_string($query) ? $query : '');

        // Raw URL, not esc_url(): site_url()/network_site_url() also build the
        // password-reset link of a plain-text email (retrieve_password()) and
        // redirect targets. "&#038;" there would cut key/action off as a fragment.
        return esc_url_raw($login_url);
    }

    /**
     * WordPress core sends some login flows to the relative
     * "wp-login.php?..." (lost password -> checkemail=confirm, registration ->
     * checkemail=registered). From the renamed login that resolves to
     * /<slug>/wp-login.php, which is a 404. Point those redirects at the
     * login entrypoint instead.
     *
     * Only for requests that came through the renamed login itself: from a
     * direct wp-login.php request (POSTs and reset links pass through) the
     * rewrite would reveal the hidden slug.
     */
    public function filter_login_redirect($location, $status = 302) { // phpcs:ignore VariableAnalysis.CodeAnalysis.VariableAnalysis.UnusedVariable
        if (!is_string($location) || $location === '' || empty($this->get_setting('rename_login_enabled'))) {
            return $location;
        }

        $parts = wp_parse_url($location);
        if (!is_array($parts) || empty($parts['path']) || basename((string) $parts['path']) !== 'wp-login.php') {
            return $location;
        }

        if (!empty($parts['host']) && !$this->is_own_host($parts['host'])) {
            return $location;
        }

        $query = isset($parts['query']) ? (string) $parts['query'] : '';
        if ($query !== '') {
            parse_str($query, $query_args);
            if (isset($query_args['siem-wordpress-login'])) {
                return $location;
            }
        }

        if (!$this->is_renamed_login_request()) {
            return $location;
        }

        $slug = $this->get_setting('rename_login_slug', self::DEFAULT_LOGIN_SLUG);
        $url = $this->append_raw_query($this->get_login_entrypoint_url($slug), $query);
        if (!empty($parts['fragment'])) {
            $url .= '#' . $parts['fragment'];
        }

        return esc_url_raw($url);
    }

    /**
     * Did this request arrive through the renamed login (slug path, or the
     * tokenized compatibility URL)? Same comparison handle_login_access() uses.
     */
    private function is_renamed_login_request() {
        $slug = trim($this->sanitize_login_slug($this->get_setting('rename_login_slug', self::DEFAULT_LOGIN_SLUG)), '/');
        if ($slug === '') {
            return false;
        }

        $requested_path = $this->get_home_relative_request_path();
        // <slug>/index.php is the physical entry file typed by hand.
        if ($requested_path === $slug || $requested_path === $slug . '/index.php') {
            return true;
        }

        return $requested_path === '' && $this->is_login_fallback_request($slug);
    }

    /**
     * Request path without slashes and without the path of home_url()
     * (WordPress in a subdirectory). Only the exact "<home>/" prefix is
     * removed; nothing is decoded, so non-canonical paths fail closed.
     */
    private function get_home_relative_request_path() {
        return $this->strip_base_path(trim($this->get_request_uri_path(), '/'), home_url('/'));
    }

    private function strip_base_path($path, $base_url) {
        $base = wp_parse_url($base_url, PHP_URL_PATH);
        $base = is_string($base) ? trim($base, '/') : '';
        if ($base === '') {
            return $path;
        }
        if ($path === $base) {
            return '';
        }
        if (strpos($path, $base . '/') === 0) {
            return (string) substr($path, strlen($base) + 1);
        }

        return $path;
    }

    private function is_own_host($host) {
        $host = strtolower((string) $host);
        foreach (array(home_url('/'), site_url('/')) as $own_url) {
            $own_host = wp_parse_url($own_url, PHP_URL_HOST);
            if (is_string($own_host) && $own_host !== '' && strtolower($own_host) === $host) {
                return true;
            }
        }

        return false;
    }

    /**
     * Last line of defence: an anonymous request that did not come through
     * the hidden login, in a context where nobody legitimately sends a visitor
     * to the login (wp-signup.php, wp-register.php, a direct wp-login.php),
     * never gets a redirect to the slug. Front-end redirects to the login
     * (private-site / force-login plugins) are left alone.
     */
    public function guard_slug_redirect($location, $status = 302) { // phpcs:ignore VariableAnalysis.CodeAnalysis.VariableAnalysis.UnusedVariable
        if (!is_string($location) || $location === '' || $this->allow_slug_redirect || empty($this->get_setting('rename_login_enabled'))) {
            return $location;
        }

        $script = basename(siemwp_get_server_var('SCRIPT_NAME'));
        // Collapse leading slashes first: '//wp-register.php' would otherwise
        // parse as a host with no path and slip past the check.
        $requested_path = wp_parse_url('/' . ltrim((string) siemwp_get_server_var('REQUEST_URI'), '/'), PHP_URL_PATH);
        $requested_basename = is_string($requested_path) ? basename($requested_path) : '';
        // redirect_canonical() reads the path from HTTP_HOST . REQUEST_URI, so a
        // Host header carrying '/wp-register.php?' (proxy shims that copy
        // X-Forwarded-Host) triggers its redirect on any front-end URL. Read
        // $_SERVER like core does: filter_input() sees the original header,
        // not the value such a shim writes. Only compared, never output.
        // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized,WordPress.Security.ValidatedSanitizedInput.MissingUnslash
        $canonical_host = isset($_SERVER['HTTP_HOST']) && is_string($_SERVER['HTTP_HOST']) ? $_SERVER['HTTP_HOST'] : '';
        // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized,WordPress.Security.ValidatedSanitizedInput.MissingUnslash
        $canonical_uri = isset($_SERVER['REQUEST_URI']) && is_string($_SERVER['REQUEST_URI']) ? $_SERVER['REQUEST_URI'] : '';
        $canonical_path = wp_parse_url('http://' . $canonical_host . $canonical_uri, PHP_URL_PATH);
        $canonical_basename = is_string($canonical_path) ? basename($canonical_path) : '';
        if ($script !== 'wp-signup.php' && $requested_basename !== 'wp-register.php' && $canonical_basename !== 'wp-register.php' && $this->get_requested_file() !== 'wp-login.php') {
            return $location;
        }

        // did_action('wp_login'): a correct password was just accepted in this
        // request (wp_signon does not update the current user, so
        // is_user_logged_in() is still false). Core may then send the admin to
        // the login screen itself (confirm_admin_email), which must not 404.
        if ((function_exists('is_user_logged_in') && is_user_logged_in()) || (function_exists('did_action') && did_action('wp_login')) || $this->is_renamed_login_request()) {
            return $location;
        }

        $slug = $this->get_setting('rename_login_slug', self::DEFAULT_LOGIN_SLUG);
        if (!$this->can_enforce_hidden_login($slug) || !$this->location_targets_login_entry($location, $slug)) {
            return $location;
        }

        $this->send_404_and_exit();
        return $location;
    }

    private function location_targets_login_entry($location, $slug) {
        $parts = wp_parse_url($location);
        if (!is_array($parts)) {
            return false;
        }
        if (!empty($parts['host']) && !$this->is_own_host($parts['host'])) {
            return false;
        }

        $entry = wp_parse_url($this->get_login_entrypoint_url($slug));
        if (!is_array($entry)) {
            return false;
        }

        $entry_path = isset($entry['path']) ? trim((string) $entry['path'], '/') : '';
        $location_path = isset($parts['path']) ? trim((string) $parts['path'], '/') : '';
        if ($location_path !== $entry_path) {
            return false;
        }

        if (empty($entry['query'])) {
            return true;
        }

        // Compatibility mode: the entry is /?siem-wordpress-login=<token>.
        parse_str((string) $entry['query'], $entry_args);
        parse_str(isset($parts['query']) ? (string) $parts['query'] : '', $location_args);

        return isset($entry_args['siem-wordpress-login'], $location_args['siem-wordpress-login'])
            && is_string($entry_args['siem-wordpress-login']) && is_string($location_args['siem-wordpress-login'])
            && hash_equals($entry_args['siem-wordpress-login'], $location_args['siem-wordpress-login']);
    }

    /**
     * Core's own wp-login.php URL, computed with the login URL filters off.
     */
    private function get_native_login_url() {
        $previous = self::$bypass_login_url_filters;
        self::$bypass_login_url_filters = true;
        try {
            $url = site_url('wp-login.php', 'login');
        } finally {
            self::$bypass_login_url_filters = $previous;
        }

        return $url;
    }

    /**
     * Recovery-mode email link: core only handles it when the script is the
     * real wp-login.php (pagenow), before plugins load. It cannot work through
     * the slug, so the email points at wp-login.php.
     */
    public function filter_recovery_mode_begin_url($url, $token = '', $key = '') {
        if (empty($this->get_setting('rename_login_enabled')) || !is_string($token) || $token === '' || !is_string($key) || $key === '') {
            return $url;
        }

        return add_query_arg(
            array(
                'action'   => 'enter_recovery_mode',
                'rm_token' => $token,
                'rm_key'   => $key,
            ),
            $this->get_native_login_url()
        );
    }

    /**
     * Personal-data request emails (export/erasure) can go to any address a
     * public form accepts; their confirmation link must not carry the slug.
     * The link goes to wp-login.php, which serves confirmaction with a valid key.
     */
    public function filter_request_email_confirm_url($content, $email_data = array()) {
        if (!is_string($content) || strpos($content, '###CONFIRM_URL###') === false || !is_array($email_data) || empty($email_data['confirm_url']) || !is_string($email_data['confirm_url'])) {
            return $content;
        }

        $slug = $this->get_setting('rename_login_slug', self::DEFAULT_LOGIN_SLUG);
        if (empty($this->get_setting('rename_login_enabled')) || !$this->can_enforce_hidden_login($slug)) {
            return $content;
        }

        $query = wp_parse_url($email_data['confirm_url'], PHP_URL_QUERY);
        parse_str(is_string($query) ? $query : '', $args);
        if (empty($args['request_id']) || empty($args['confirm_key']) || !is_string($args['confirm_key']) || !is_scalar($args['request_id'])) {
            return $content;
        }

        $confirm_url = add_query_arg(
            array(
                'action'      => 'confirmaction',
                'request_id'  => absint($args['request_id']),
                'confirm_key' => rawurlencode($args['confirm_key']),
            ),
            $this->get_native_login_url()
        );

        return str_replace('###CONFIRM_URL###', esc_url_raw($confirm_url), $content);
    }

    private function append_raw_query($url, $query) {
        $query = ltrim((string) $query, '?&');
        if ($query === '') {
            return $url;
        }

        return $url . (strpos($url, '?') === false ? '?' : '&') . $query;
    }

    private function maybe_add_environment_notices($settings) {
        if (!is_admin() || !current_user_can('manage_options')) {
            return;
        }

        // Warn if another security plugin already handles login attempt limiting.
        // Both plugins counting independently causes cascading lockouts.
        if (!empty($settings['limit_login_attempts'])) {
            $conflict_plugin = '';
            if (class_exists('wfConfig')) {
                $conflict_plugin = 'Wordfence';
            } elseif (class_exists('ITSEC_Lockout')) {
                $conflict_plugin = 'iThemes Security';
            } elseif (class_exists('Limit_Login_Attempts')) {
                $conflict_plugin = 'Limit Login Attempts Reloaded';
            } elseif (defined('SUCURISCAN_VERSION')) {
                $conflict_plugin = 'Sucuri Security';
            } elseif (function_exists('loginizer_init')) {
                $conflict_plugin = 'Loginizer';
            }
            if ($conflict_plugin !== '') {
                add_settings_error(
                    'siemwp_hardening_messages',
                    'siemwp_login_limit_conflict',
                    sprintf(
                        /* translators: %s: name of the conflicting security plugin */
                        __('%s also limits login attempts. Having both active may cause excessive lockouts. Consider disabling one of them.', 'siem-wordpress'),
                        '<strong>' . esc_html($conflict_plugin) . '</strong>'
                    ),
                    'warning'
                );
            }
        }

        // Warn if another security plugin uses auto_prepend_file in .htaccess.
        // Apache only supports one auto_prepend_file — the last one wins.
        if (class_exists('SIEMWP_Firewall_Manager')) {
            $firewall = SIEMWP_Firewall_Manager::get_instance();
            if (method_exists($firewall, 'is_firewall_active') && $firewall->is_firewall_active()) {
                $htaccess_path = defined('ABSPATH') ? ABSPATH . '.htaccess' : '';
                if ($htaccess_path !== '' && file_exists($htaccess_path) && is_readable($htaccess_path)) {
                    $htaccess_content = file_get_contents($htaccess_path);
                    if ($htaccess_content !== false) {
                        $has_wordfence = strpos($htaccess_content, 'wordfence') !== false || strpos($htaccess_content, 'wf-waf') !== false;
                        $has_sucuri = strpos($htaccess_content, 'sucuri') !== false || strpos($htaccess_content, 'cloudproxy') !== false;
                        $conflict_waf = '';
                        if ($has_wordfence) {
                            $conflict_waf = 'Wordfence';
                        } elseif ($has_sucuri) {
                            $conflict_waf = 'Sucuri';
                        }
                        if ($conflict_waf !== '') {
                            add_settings_error(
                                'siemwp_hardening_messages',
                                'siemwp_firewall_conflict',
                                sprintf(
                                    /* translators: 1: name of the conflicting WAF plugin, 2: same plugin name */
                                    __('%1$s also uses a firewall via .htaccess (auto_prepend_file). Apache only supports one at a time. The SIEM WordPress firewall may override the %2$s WAF. Consider using only one firewall plugin.', 'siem-wordpress'),
                                    '<strong>' . esc_html($conflict_waf) . '</strong>',
                                    esc_html($conflict_waf)
                                ),
                                'warning'
                            );
                        }
                    }
                }
            }
        }

        $entrypoint_notice = get_transient('siemwp_login_entrypoint_notice');
        if (is_string($entrypoint_notice) && $entrypoint_notice !== '') {
            add_settings_error(
                'siemwp_hardening_messages',
                'siemwp_login_entrypoint_notice',
                $entrypoint_notice,
                'warning'
            );
            delete_transient('siemwp_login_entrypoint_notice');
        }

        if (!empty($settings['rename_login_enabled'])) {
            $slug = $this->sanitize_login_slug($settings['rename_login_slug'] ?? self::DEFAULT_LOGIN_SLUG);
            if (!$this->can_enforce_hidden_login($slug)) {
                // Same URL the login filters hand out: the slug with pretty
                // permalinks, /?siem-wordpress-login=<token> without them.
                $fallback_url = esc_url($this->get_login_entrypoint_url($slug));
                add_settings_error(
                    'siemwp_hardening_messages',
                    'siemwp_login_compatibility_mode',
                    sprintf(
                        /* translators: %s: URL to the fallback login screen */
                        __('Rename Login URL is running in compatibility mode. The custom slug may not be reachable on this hosting. Use %s to access the login screen.', 'siem-wordpress'),
                        $fallback_url
                    ),
                    'warning'
                );
            }
        }

        if (!empty($settings['protect_common_paths']) && !$this->has_common_paths_htaccess_rewrite_rule()) {
            add_settings_error(
                'siemwp_hardening_messages',
                'siemwp_common_paths_partial',
                __('Protect Common Paths may be partial on this hosting because server-level rewrite rules are unavailable. Basic protection still applies where WordPress handles the request.', 'siem-wordpress'),
                'warning'
            );
        }
    }

    public function filter_wp_generator( $gen ) {
        if ( !empty( $this->get_setting( 'hide_wp_version' ) ) ) {
            return '';
        }

        return $gen;
    }

    public function filter_asset_version_src( $src, $handle ) { // phpcs:ignore VariableAnalysis.CodeAnalysis.VariableAnalysis.UnusedVariable
        static $wp_version_cached = null;

        if ( empty( $this->get_setting( 'hide_wp_version' ) ) ) {
            return $src;
        }

        if ( !is_string( $src ) || strpos( $src, 'ver=' ) === false ) {
            return $src;
        }

        if ( $wp_version_cached === null ) {
            $wp_version_cached = get_bloginfo( 'version' );
        }

        $base = strtok( $src, '?' );
        parse_str( (string) wp_parse_url( $src, PHP_URL_QUERY ), $query_args );

        // Remove ver= entirely when it matches the WordPress core version string.
        // Hashing it (e.g. md5) breaks cache invalidation in LiteSpeed Cache, W3 Total
        // Cache and WP Super Cache, which compare the ver= value against known WP versions
        // to decide when to purge. Removing it is cleaner: browsers still cache-bust on
        // deploy because the file content changes. Preserves other version values
        // (timestamps, hashes) used by page builders for CSS regeneration.
        if ( isset( $query_args['ver'] ) && $query_args['ver'] === $wp_version_cached ) {
            unset( $query_args['ver'] );
        }

        return empty( $query_args ) ? $base : $base . '?' . http_build_query( $query_args );
    }

    public function maybe_remove_emoji_version_hints() {
        if ( empty( $this->get_setting( 'hide_wp_version' ) ) ) {
            return;
        }
        // The wp-emoji-settings inline JSON contains s.w.org/images/core/emoji/X.Y.Z/
        // which Wappalyzer fingerprints to identify the exact WordPress version.
        // Removing the emoji detection script on the frontend suppresses this leak.
        // Admin emoji scripts are kept intact to avoid breaking the editor experience.
        remove_action( 'wp_head',               'print_emoji_detection_script', 7 );
        remove_action( 'wp_print_styles',        'print_emoji_styles' );
        remove_filter( 'the_content_feed',       'wp_staticize_emoji' );
        remove_filter( 'comment_text_rss',       'wp_staticize_emoji' );
        remove_filter( 'wp_mail',                'wp_staticize_emoji_for_email' );
    }

    /**
     * Early block for ?author=N queries BEFORE WordPress redirects.
     *
     * WordPress redirect_canonical() converts ?author=1 to /author/username/
     * via a 301 redirect, leaking the username in the URL. This hook fires
     * at parse_request (before redirect_canonical) and neutralizes the author
     * query so WordPress never resolves the username or redirects.
     *
     * Instead of wp_die() (ugly page), we remove the author query vars so
     * WordPress falls through to a normal 404 rendered by the theme.
     * Same approach used by Wordfence and iThemes Security.
     */
    public function block_author_query_early($wp) {
        if (is_user_logged_in()) {
            return;
        }

        $is_author_query = false;

        // Check for ?author=N in the query vars
        $author = isset($wp->query_vars['author']) ? $wp->query_vars['author'] : '';
        if ($author !== '' && is_numeric($author) && intval($author) > 0) {
            $is_author_query = true;
        }

        // Check for /author/anything/ URL pattern
        $request = isset($wp->request) ? $wp->request : '';
        if (!$is_author_query && preg_match('#^author/(.+)$#i', $request)) {
            $is_author_query = true;
        }

        if (!$is_author_query) {
            return;
        }

        // Safety checks
        $theme_dir = get_template_directory();
        if (file_exists($theme_dir . '/author.php')) {
            return;
        }
        if (apply_filters('siemwp_allow_author_archives', false)) {
            return;
        }

        // Neutralize the author query so WordPress doesn't resolve the username
        // or trigger redirect_canonical. WordPress will then treat this as a
        // request for a non-existent page → renders the theme's 404 template.
        unset($wp->query_vars['author']);
        unset($wp->query_vars['author_name']);
        $wp->query_vars['error'] = '404';
        $wp->query_vars['siemwp_blocked'] = true;

        // Prevent redirect_canonical from processing this request
        remove_action('template_redirect', 'redirect_canonical');
    }

    public function block_user_enumeration() {
        if (empty($this->get_setting('block_user_enumeration'))) {
            return;
        }

        if (is_user_logged_in()) {
            return;
        }

        $author_query = get_query_var('author');

        if (is_author() || (is_numeric($author_query) && intval($author_query) > 0)) {
            // Silent safety check: if the active theme has an author.php template,
            // it explicitly supports author archives. Blocking them would break
            // the theme's intended functionality. Allow through automatically.
            $theme_dir = get_template_directory();
            if (file_exists($theme_dir . '/author.php')) {
                return;
            }

            // Let themes or plugins that rely on author archives override this.
            // Example: add_filter('siemwp_allow_author_archives', '__return_true');
            if (apply_filters('siemwp_allow_author_archives', false)) {
                return;
            }
            global $wp_query;
            if (isset($wp_query)) {
                $wp_query->set_404();
            }
            status_header(404);
            nocache_headers();
            // Render the theme's 404 template instead of a bare exit so shutdown
            // hooks fire and visitors see a proper page, not an empty response.
            $template = get_404_template();
            if ($template) {
                include $template;
            }
            exit;
        }
    }

    public function protect_common_paths() {
        $request_uri = $this->get_request_uri_path();

        if ($request_uri === '') {
            return;
        }

        $normalized = trailingslashit(rawurldecode($request_uri));

        // Always protect sensitive SIEM WordPress directories (PHP-only fallback for all servers)
        $always_protected = $this->get_sensitive_runtime_url_paths();

        foreach ($always_protected as $path) {
            if (strpos($normalized, $path) === 0) {
                status_header(403);
                nocache_headers();
                wp_die(
                    esc_html__('Access forbidden.', 'siem-wordpress'),
                    esc_html__('403 Forbidden', 'siem-wordpress'),
                    array('response' => 403)
                );
            }
        }

        // Protect common paths only if feature is enabled
        if (empty($this->get_setting('protect_common_paths'))) {
            return;
        }

        $protected_paths = array(
            '/wp-content/uploads/',
            '/wp-content/plugins/',
            '/wp-content/themes/',
        );

        if (in_array($normalized, $protected_paths, true) && !$this->request_targets_file($request_uri)) {
            status_header(403);
            nocache_headers();
            wp_die(esc_html__('Directory access is restricted.', 'siem-wordpress'), '', array('response' => 403));
        }
    }

    private function get_client_ip() {
        if (function_exists('siemwp_resolve_client_ip')) {
            $ip = siemwp_resolve_client_ip();
            return ($ip === 'unknown') ? '' : $ip;
        }
        // Fallback: should not occur in normal plugin flow.
        $ip = siemwp_get_server_var('REMOTE_ADDR');
        return is_string($ip) ? trim($ip) : '';
    }

    /**
     * Every plausible client identity for the login lockout CHECK (see
     * siemwp_resolve_client_ip_candidates()): one IP in the normal case,
     * several when forwarded headers disagree behind a trusted proxy. A
     * lockout on any of them applies. Failed attempts are still recorded
     * against the principal IP only (see record_failed_login), so forged
     * headers can never lock a third party out. Notices keep using the
     * principal IP (get_client_ip()).
     *
     * @return string[]
     */
    private function get_client_ip_candidates() {
        $candidates = array();
        if (function_exists('siemwp_resolve_client_ip_candidates')) {
            $candidates = siemwp_resolve_client_ip_candidates();
        }
        $candidates = array_values(array_unique(array_filter(array_map('strval', (array) $candidates), 'strlen')));
        if (empty($candidates)) {
            $principal = $this->get_client_ip();
            return $principal === '' ? array() : array($principal);
        }
        return $candidates;
    }

    private function set_login_notice($ip, $message, $expiration_minutes) {
        $message = wp_strip_all_tags((string) $message);
        $this->login_notice_message = $message;

        if ($ip === '') {
            return;
        }

        set_transient(
            $this->get_notice_key($ip),
            $message,
            max(1, (int) $expiration_minutes) * MINUTE_IN_SECONDS
        );
    }

    private function consume_login_notice($ip) {
        if ($this->login_notice_message !== '') {
            $message = $this->login_notice_message;
            $this->login_notice_message = '';
            return $message;
        }

        $notice_key = $this->get_notice_key($ip);
        $stored_notice = get_transient($notice_key);

        if ($stored_notice !== false) {
            delete_transient($notice_key);
            return (string) $stored_notice;
        }

        return '';
    }

    private function get_attempt_key($ip) {
        return 'siemwp_login_attempts_' . md5($ip);
    }

    private function get_lockout_key($ip) {
        return 'siemwp_login_lockout_' . md5($ip);
    }

    private function get_notice_key($ip) {
        return 'siemwp_login_notice_' . md5($ip);
    }

    private function is_public_rest_route($route) {
        if (!is_string($route) || $route === '') {
            return false;
        }

        $route = '/' . ltrim($route, '/');

        // Block root REST discovery endpoint too — it exposes the full list of
        // registered namespaces, revealing which plugins are installed.
        if ($route === '/') {
            return false;
        }

        $public_routes = apply_filters('siemwp_public_rest_routes', array(
            '/oembed/1.0/embed',
            '/oembed/1.0/proxy',
            '/siem-wordpress/v1/',
            '/wc/store/',              // WooCommerce Store API (cart, checkout, blocks)
            '/wc/v3/',                 // WooCommerce REST API v3
            '/contact-form-7/v1/',     // Contact Form 7
            '/wpforms/v1/',            // WPForms
            '/gravityforms/v1/',       // Gravity Forms
            '/forminator/v1/',         // Forminator Forms
            '/yoast/v1/',              // Yoast SEO
            '/rankmath/v1/',           // RankMath SEO
            '/jetpack/v4/',            // Jetpack server-to-server
            '/wp-site-health/',        // WordPress Site Health checks
            '/updraftplus/',           // UpdraftPlus backup
            '/backwpup/',              // BackWPup backup
            '/elementor/v1/',          // Elementor builder
            '/fluentform/',            // Fluent Forms
            '/surecart/',              // SureCart
            '/mailpoet/v1/',           // MailPoet
            '/wp-block-editor/',       // Block editor data
        ), $route);

        foreach ($public_routes as $public_route) {
            if (is_string($public_route) && $public_route !== '' && strpos($route, $public_route) === 0) {
                return true;
            }
        }

        return false;
    }

    private function get_requested_file() {
        $script_name = siemwp_get_server_var('SCRIPT_NAME');
        $file = basename($script_name);

        // Fallback: on nginx/php-fpm setups, SCRIPT_NAME may point to index.php
        // even when the client requested /wp-login.php. Check REQUEST_URI too.
        if ($file === 'index.php' || $file === '') {
            $request_uri = $this->get_request_uri_path();
            $uri_basename = basename($request_uri);
            if ($uri_basename === 'wp-login.php') {
                return 'wp-login.php';
            }
        }

        return $file;
    }

    private function can_enforce_hidden_login($slug) {
        $normalized_slug = trim($this->sanitize_login_slug($slug), '/');

        if ($normalized_slug === '') {
            return false;
        }

        if ($this->has_login_entrypoint_file($normalized_slug)) {
            return true;
        }

        if ($this->has_login_htaccess_rewrite_rule($normalized_slug)) {
            return true;
        }

        if (!$this->has_pretty_permalinks()) {
            return false;
        }

        if (!$this->is_login_route_verified($normalized_slug)) {
            return false;
        }

        // Fail open if a physical entrypoint file exists but uses the old format
        // (hardcoded absolute paths that break after migrations or restores).
        $paths = $this->get_login_entrypoint_paths($normalized_slug);
        if (file_exists($paths['file'])) {
            return false;
        }

        return true; // No physical file — enforcement relies on WP rewrite, which is fine.
    }

    private function mark_login_route_verified($slug) {
        $signature = $this->get_login_route_signature($slug);

        if ($signature === '') {
            return;
        }

        update_option(self::LOGIN_ROUTE_VERIFIED_OPTION, $signature, false);
    }

    private function is_login_route_verified($slug) {
        $signature = $this->get_login_route_signature($slug);

        if ($signature === '') {
            return false;
        }

        return get_option(self::LOGIN_ROUTE_VERIFIED_OPTION, '') === $signature;
    }

    private function get_login_route_signature($slug) {
        $normalized_slug = trim($this->sanitize_login_slug($slug), '/');

        if ($normalized_slug === '') {
            return '';
        }

        $site_key = untrailingslashit((string) home_url('/'));
        return md5(strtolower($site_key . '|' . $normalized_slug));
    }

    private function is_wp_admin_request() {
        // wp-admin lives under site_url(); check the full path and the paths
        // relative to home and to site (subdirectory install, or WordPress in
        // its own directory). Anchored: /wp-admin-tips/ is a public post.
        $full_path = trim($this->get_request_uri_path(), '/');
        $candidates = array_unique(array(
            $full_path,
            $this->strip_base_path($full_path, home_url('/')),
            $this->strip_base_path($full_path, site_url('/')),
        ));

        $is_admin_path = false;
        foreach ($candidates as $candidate) {
            if (preg_match('#^wp-admin(?:/|$)#', $candidate) === 1) {
                $is_admin_path = true;
                break;
            }
        }

        if (!$is_admin_path) {
            return false;
        }

        $requested_file = $this->get_requested_file();

        // These wp-admin files are public or required for the login page to render
        // correctly (load-scripts/load-styles concatenate CSS/JS for wp-login).
        $public_admin_files = array(
            'admin-ajax.php',
            'admin-post.php',
            'load-scripts.php',
            'load-styles.php',
        );

        return !in_array($requested_file, $public_admin_files, true);
    }

    private function get_request_uri_path() {
        $request_uri = siemwp_get_server_var('REQUEST_URI');

        if ($request_uri === '') {
            return '';
        }

        $path = wp_parse_url($request_uri, PHP_URL_PATH);

        if (!is_string($path)) {
            return '';
        }

        return $path;
    }

    private function has_pretty_permalinks() {
        $structure = function_exists('get_option') ? (string) get_option('permalink_structure') : '';

        return $structure !== '';
    }

    private function get_login_entrypoint_url($slug) {
        $normalized_slug = trim($this->sanitize_login_slug($slug), '/');

        if ($normalized_slug !== '' && $this->has_login_entrypoint_file($normalized_slug)) {
            return $this->build_login_url($normalized_slug);
        }

        if ($normalized_slug !== '' && $this->has_login_htaccess_rewrite_rule($normalized_slug)) {
            return $this->build_login_url($normalized_slug);
        }

        if (!$this->has_pretty_permalinks()) {
            $token = $this->get_login_fallback_token($normalized_slug);
            if ($token !== '') {
                return add_query_arg('siem-wordpress-login', $token, home_url('/'));
            }
        }

        return $this->build_login_url($normalized_slug);
    }

    /**
     * Public login URL for the current settings (slug URL, or the tokenized
     * compatibility URL when the site has no pretty permalinks). Meant for
     * admin screens that show the operator where to log in.
     */
    public function get_public_login_url() {
        return $this->get_login_entrypoint_url($this->get_setting('rename_login_slug', self::DEFAULT_LOGIN_SLUG));
    }

    /**
     * Per-site secret for the compatibility-mode login URL
     * (/?siem-wordpress-login=<token>, only used without pretty permalinks).
     *
     * Derived from the auth salt and the slug: stable across requests, unknown
     * to outsiders, and it changes when the slug or the salts change. An empty
     * string disables the compatibility entry.
     */
    private function get_login_fallback_token($slug = null) {
        if (!function_exists('wp_salt')) {
            return '';
        }

        if ($slug === null) {
            $slug = $this->get_setting('rename_login_slug', self::DEFAULT_LOGIN_SLUG);
        }

        $normalized_slug = trim($this->sanitize_login_slug($slug), '/');
        $salt = (string) wp_salt('auth');

        if ($normalized_slug === '' || $salt === '') {
            return '';
        }

        return substr(hash_hmac('sha256', 'siem-wordpress-login-fallback|' . $normalized_slug, $salt), 0, 24);
    }

    /**
     * True only for the compatibility-mode entry: no pretty permalinks and the
     * GET "siem-wordpress-login" value matches the per-site token (constant time).
     */
    private function is_login_fallback_request($slug) {
        if ($this->has_pretty_permalinks()) {
            return false;
        }

        $token = $this->get_login_fallback_token($slug);
        if ($token === '') {
            return false;
        }

        $value = filter_input(INPUT_GET, 'siem-wordpress-login', FILTER_UNSAFE_RAW);
        // CLI/test fallback, same approach as siemwp_get_server_var().
        // phpcs:ignore WordPress.Security.NonceVerification.Recommended, WordPress.Security.ValidatedSanitizedInput.InputNotValidated -- Read-only comparison against a secret token; not a state change.
        if (null === $value && isset($_GET['siem-wordpress-login'])) {
            // phpcs:ignore WordPress.Security.NonceVerification.Recommended, WordPress.Security.ValidatedSanitizedInput.InputNotSanitized, WordPress.Security.ValidatedSanitizedInput.MissingUnslash -- Only compared with hash_equals() below.
            $value = $_GET['siem-wordpress-login'];
        }

        if (!is_string($value) || $value === '') {
            return false;
        }

        return hash_equals($token, $value);
    }

    private function get_login_entrypoint_paths($slug) {
        $normalized_slug = trim($this->sanitize_login_slug($slug), '/');

        if ($normalized_slug === '') {
            $normalized_slug = self::DEFAULT_LOGIN_SLUG;
        }

        $segments = array_filter(explode('/', $normalized_slug), 'strlen');
        if (empty($segments)) {
            $segments = array(self::DEFAULT_LOGIN_SLUG);
        }

        $home_path = function_exists('get_home_path') ? get_home_path() : ABSPATH;
        $home_path = trailingslashit($home_path);
        $dir = $home_path . implode('/', $segments);

        // Defense in depth: the entrypoint directory must stay inside the
        // WordPress root. Lexical check (no realpath: the directory may not
        // exist yet); anything escaping falls back to the default slug.
        if (!$this->is_path_inside_directory($dir, $home_path)) {
            $normalized_slug = self::DEFAULT_LOGIN_SLUG;
            $segments = array(self::DEFAULT_LOGIN_SLUG);
            $dir = $home_path . self::DEFAULT_LOGIN_SLUG;
        }

        return array(
            'dir'   => $dir,
            'file'  => trailingslashit($dir) . 'index.php',
            'slug'  => $normalized_slug,
            'depth' => count($segments) + 1, // levels from index.php up to get_home_path()
        );
    }

    /**
     * Lexical containment check: is $path strictly below $directory once both
     * are normalized ("\" → "/", "." and ".." collapsed)? Purely textual on
     * purpose, because the login entrypoint directory may not exist yet.
     */
    private function is_path_inside_directory($path, $directory) {
        $normalized_path = $this->normalize_path_lexically($path);
        $normalized_dir = $this->normalize_path_lexically($directory);

        if ($normalized_path === '' || $normalized_dir === '') {
            return false;
        }

        // Only a filesystem root ("/" or "C:/") already ends with a slash.
        if (substr($normalized_dir, -1) !== '/') {
            $normalized_dir .= '/';
        }

        return strpos($normalized_path, $normalized_dir) === 0
            && strlen($normalized_path) > strlen($normalized_dir);
    }

    private function normalize_path_lexically($path) {
        $path = str_replace('\\', '/', (string) $path);

        $prefix = '';
        if (preg_match('#^[A-Za-z]:#', $path)) {
            $prefix = substr($path, 0, 2);
            $path = substr($path, 2);
        }
        if (substr($path, 0, 1) === '/') {
            $prefix .= '/';
        }

        $parts = array();
        foreach (explode('/', $path) as $part) {
            if ($part === '' || $part === '.') {
                continue;
            }
            if ($part === '..') {
                if (!empty($parts) && end($parts) !== '..') {
                    array_pop($parts);
                } elseif ($prefix === '') {
                    // Relative path climbing above its start: keep the marker so
                    // it can never compare as being inside the directory.
                    $parts[] = '..';
                }
                // Absolute path: ".." above the root stays at the root.
                continue;
            }
            $parts[] = $part;
        }

        return $prefix . implode('/', $parts);
    }

    private function has_login_entrypoint_file($slug) {
        $paths = $this->get_login_entrypoint_paths($slug);
        $file = $paths['file'];

        if (!file_exists($file) || !is_readable($file)) {
            return false;
        }

        $contents = file_get_contents($file);
        if (!is_string($contents)) {
            return false;
        }

        return strpos($contents, 'SIEM WordPress Login Entry v2') !== false;
    }

    private function ensure_login_entrypoint($slug) {
        $paths = $this->get_login_entrypoint_paths($slug);
        $dir   = $paths['dir'];
        $file  = $paths['file'];
        $depth = $paths['depth'];

        if ($this->has_login_entrypoint_file($slug)) {
            return true;
        }

        if (file_exists($file)) {
            // Allow overwriting old SIEMWP-generated files (they contain stale absolute paths).
            $existing = file_get_contents($file);
            if (!is_string($existing) || strpos($existing, 'SIEM WordPress Login Entry') === false) {
                $this->set_login_entrypoint_notice(
                    sprintf(
                        /* translators: %s: File path to the login entrypoint */
                        __('The login entrypoint already exists at %s and was not created by SIEM WordPress.', 'siem-wordpress'),
                        $file
                    )
                );
                return false;
            }
            // Old SIEM WordPress file — fall through to overwrite with path-agnostic content.
        }

        $filesystem = function_exists('siemwp_get_wp_filesystem') ? siemwp_get_wp_filesystem() : null;
        if (!$filesystem || !method_exists($filesystem, 'mkdir') || !method_exists($filesystem, 'put_contents')) {
            $this->set_login_entrypoint_notice(
                __('SIEM WordPress could not create the custom login entrypoint. Please ensure the WordPress root is writable or enable permalinks.', 'siem-wordpress')
            );
            return false;
        }

        if (!is_dir($dir)) {
            $chmod = defined('FS_CHMOD_DIR') ? FS_CHMOD_DIR : 0755;
            if (!$filesystem->mkdir($dir, $chmod)) {
                $this->set_login_entrypoint_notice(
                    __('SIEM WordPress could not create the custom login entrypoint directory. Please ensure the WordPress root is writable.', 'siem-wordpress')
                );
                return false;
            }
        }

        // Use dirname(__FILE__, $depth) to locate wp-load.php at runtime.
        // $depth is the number of directory levels from index.php up to get_home_path(),
        // computed from the slug segment count — it never embeds an absolute path.
        // The fallback also checks for a subdirectory core install (e.g. /wp/wp-load.php).
        $entry_content  = "<?php\n";
        $entry_content .= "// SIEM WordPress Login Entry v2 (auto-generated — do not edit).\n";
        $entry_content .= "if ( ! isset( \$_GET['siem-wordpress-login'] ) ) { \$_GET['siem-wordpress-login'] = '1'; }\n";
        $entry_content .= "\$_siemwp_home = dirname( __FILE__, " . (int) $depth . " );\n";
        $entry_content .= "if ( file_exists( \$_siemwp_home . '/wp-load.php' ) ) {\n";
        $entry_content .= "    require_once \$_siemwp_home . '/wp-load.php';\n";
        $entry_content .= "} elseif ( file_exists( \$_siemwp_home . '/wp/wp-load.php' ) ) {\n";
        $entry_content .= "    require_once \$_siemwp_home . '/wp/wp-load.php';\n";
        $entry_content .= "} else {\n";
        $entry_content .= "    header( 'HTTP/1.1 503 Service Unavailable' );\n";
        $entry_content .= "    exit( 'WordPress could not be loaded.' );\n";
        $entry_content .= "}\n";
        $entry_content .= "require_once ABSPATH . 'wp-login.php';\n";

        $chmod    = defined('FS_CHMOD_FILE') ? FS_CHMOD_FILE : 0644;
        $write_ok = $filesystem->put_contents($file, $entry_content, $chmod);

        if (!$write_ok) {
            $this->set_login_entrypoint_notice(
                __('SIEM WordPress could not write the custom login entrypoint file. Please ensure the WordPress root is writable.', 'siem-wordpress')
            );
            return false;
        }

        return true;
    }

    private function remove_login_entrypoint($slug) {
        $paths = $this->get_login_entrypoint_paths($slug);
        $dir = $paths['dir'];
        $file = $paths['file'];

        if (!file_exists($file)) {
            return;
        }

        $contents = file_get_contents($file);
        if (!is_string($contents) || strpos($contents, 'SIEM WordPress Login Entry') === false) {
            return;
        }

        $filesystem = function_exists('siemwp_get_wp_filesystem') ? siemwp_get_wp_filesystem() : null;
        if ($filesystem && method_exists($filesystem, 'delete')) {
            $filesystem->delete($file);
        }

        if (is_dir($dir)) {
            $items = @scandir($dir);
            if (is_array($items)) {
                $items = array_diff($items, array('.', '..'));
                if (empty($items)) {
                    // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_rmdir -- WP_Filesystem already used above
                    @rmdir($dir);
                }
            }
        }
    }

    private function set_login_entrypoint_notice($message) {
        if (!is_string($message) || $message === '') {
            return;
        }

        set_transient('siemwp_login_entrypoint_notice', $message, HOUR_IN_SECONDS);
    }

    public function maybe_render_login_lockout_screen() {
        if (empty($this->get_setting('limit_login_attempts'))) {
            return;
        }

        // The lockout screen shows when ANY plausible client identity is locked.
        $ip = '';
        $lockout_until = false;
        foreach ($this->get_client_ip_candidates() as $candidate) {
            $lockout_key = $this->get_lockout_key($candidate);
            $candidate_until = get_transient($lockout_key);

            if (!$candidate_until) {
                continue;
            }

            if ($candidate_until <= time()) {
                delete_transient($lockout_key);
                continue;
            }

            $ip = $candidate;
            $lockout_until = $candidate_until;
            break;
        }

        if ($ip === '' || !$lockout_until) {
            return;
        }

        $remaining_minutes = max(1, ceil(($lockout_until - time()) / MINUTE_IN_SECONDS));
        $unlock_time = wp_date('F j, Y g:i A', $lockout_until);

        $this->render_login_lockout_page($ip, $remaining_minutes, $unlock_time);
    }

    private function render_login_lockout_page($ip, $remaining_minutes, $unlock_time) {
        $logo_url = plugins_url('../assets/logo.svg', __FILE__);
        $style_url = plugins_url('../assets/block-page.css', __FILE__);
        $style_markup = $this->get_block_page_styles_markup($style_url);

        $ip_safe = esc_html($ip);
        $remaining_safe = esc_html($remaining_minutes);
        $unlock_safe = esc_html($unlock_time);
        $logo_safe = esc_url($logo_url);

        $html_template = implode('', array(
            '<!DOCTYPE html>',
            '<html>',
            '<head>',
            '<meta charset="UTF-8">',
            '<meta name="viewport" content="width=device-width,initial-scale=1">',
            '<title>' . esc_html__('Login temporarily locked', 'siem-wordpress') . '</title>',
            '%1$s',
            '</head>',
            '<body>',
            '<div class="c">',
            '    <div class="logo"><img src="%2$s" alt="SIEM WordPress Logo"></div>',
            '    <h1>' . esc_html__('Login temporarily locked', 'siem-wordpress') . '</h1>',
            '    <div class="st">' . esc_html__('Too many failed login attempts were detected from your network.', 'siem-wordpress') . '</div>',
            '    <div class="b">',
            '        <div class="d"><div class="l">' . esc_html__('Your IP Address', 'siem-wordpress') . '</div><div class="v">%3$s</div></div>',
            '        <div class="d"><div class="l">' . esc_html__('Lockout reason', 'siem-wordpress') . '</div><div class="v">' . esc_html__('Too many failed login attempts', 'siem-wordpress') . '</div></div>',
            '        <div class="d"><div class="l">' . esc_html__('Try again in', 'siem-wordpress') . '</div><div class="v">%4$s ' . esc_html__('minutes', 'siem-wordpress') . '</div></div>',
            '        <div class="d"><div class="l">' . esc_html__('Unlocks at', 'siem-wordpress') . '</div><div class="v">%5$s</div></div>',
            '    </div>',
            '    <div class="f"><strong>' . esc_html__('Protected by SIEM WordPress', 'siem-wordpress') . '</strong><br>' . esc_html__('Login access is temporarily blocked for this IP.', 'siem-wordpress') . '</div>',
            '</div>',
            '</body>',
            '</html>'
        ));

        $html = sprintf(
            $html_template,
            $style_markup,
            $logo_safe,
            $ip_safe,
            $remaining_safe,
            $unlock_safe
        );

        echo wp_kses($html, $this->get_block_page_allowed_tags());
        exit;
    }

    private function get_block_page_allowed_tags() {
        return array(
            'html' => array(),
            'head' => array(),
            'meta' => array(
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

    private function get_block_page_styles_markup($style_url) {
        // Use a plain <link> tag instead of the WordPress enqueue API.
        // Block pages render outside the normal page lifecycle (before wp_head),
        // so calling wp_register_style/wp_enqueue_style/wp_print_styles here
        // triggers "called incorrectly" notices that pollute debug.log and can
        // break the response if WP_DEBUG_DISPLAY is on.
        $safe_url = esc_url($style_url);
        if ($safe_url === '') {
            return '';
        }

        $version = defined('SIEMWP_VERSION') ? SIEMWP_VERSION : '';
        if ($version !== '') {
            $safe_url .= (strpos($safe_url, '?') !== false ? '&' : '?') . 'ver=' . urlencode($version);
        }

        return '<link rel="stylesheet" href="' . $safe_url . '" />'; // phpcs:ignore WordPress.WP.EnqueuedResources.NonEnqueuedStylesheet -- Standalone early block response never reaches wp_head or enqueue hooks; URL is escaped above.
    }

    private function request_targets_file($request_uri) {
        // Strip query string before checking.
        $path = strtok($request_uri, '?');
        if (!is_string($path) || $path === '') {
            return false;
        }

        // Trailing slash always indicates a directory, not a file.
        if (substr($path, -1) === '/') {
            return false;
        }

        $basename = basename($path);

        // Check for a real file extension (not just any dot in the name).
        return (bool) preg_match('/\.[a-zA-Z0-9]{1,10}$/', $basename);
    }

    private function sanitize_login_slug($slug) {
        $slug = trim((string) $slug);
        $slug = trim($slug, " \t\n\r\0\x0B/");

        if ($slug === '') {
            return self::DEFAULT_LOGIN_SLUG;
        }

        $segments = array_filter(explode('/', $slug), 'strlen');
        $clean_segments = array();

        foreach ($segments as $segment) {
            $segment = sanitize_text_field($segment);
            $segment = preg_replace('/[^A-Za-z0-9\-_\.~ ]/', '', $segment);
            $segment = preg_replace('/\s+/', '-', $segment);

            // Dot segments ("." / "..", or anything containing "..") would let
            // the physical login entrypoint escape the WordPress root.
            // Only the EXACT dot segments traverse directories; "acceso..admin"
            // is a plain name and stays valid.
            if ($segment === '.' || $segment === '..') {
                continue;
            }

            if ($segment !== '') {
                $clean_segments[] = $segment;
            }
        }

        if (empty($clean_segments)) {
            return self::DEFAULT_LOGIN_SLUG;
        }

        return implode('/', $clean_segments);
    }

    public function maybe_sync_login_htaccess_rule($settings = null) {
        if (!$this->should_manage_htaccess_rules()) {
            delete_option(self::LOGIN_HTACCESS_SYNC_OPTION);
            return;
        }

        if (!is_array($settings)) {
            $settings = $this->get_settings();
        }

        $signature = $this->get_login_htaccess_signature($settings);
        $stored_signature = get_option(self::LOGIN_HTACCESS_SYNC_OPTION, '');
        $marker_exists = $this->has_login_htaccess_marker();
        $enabled = !empty($settings['rename_login_enabled']);

        if ($stored_signature === $signature && (($enabled && $marker_exists) || (!$enabled && !$marker_exists))) {
            return;
        }

        if ($this->sync_login_htaccess_rule($settings)) {
            update_option(self::LOGIN_HTACCESS_SYNC_OPTION, $signature, false);
        } else {
            delete_option(self::LOGIN_HTACCESS_SYNC_OPTION);
        }
    }

    public function maybe_sync_common_paths_htaccess_rule($settings = null) {
        if (!$this->should_manage_htaccess_rules()) {
            delete_option(self::COMMON_PATHS_HTACCESS_SYNC_OPTION);
            return;
        }

        if (!is_array($settings)) {
            $settings = $this->get_settings();
        }

        $signature = $this->get_common_paths_htaccess_signature($settings);
        $stored_signature = get_option(self::COMMON_PATHS_HTACCESS_SYNC_OPTION, '');
        $marker_exists = $this->has_common_paths_htaccess_marker();
        $enabled = !empty($settings['protect_common_paths']);

        if ($stored_signature === $signature && (($enabled && $marker_exists) || (!$enabled && !$marker_exists))) {
            return;
        }

        if ($this->sync_common_paths_htaccess_rule($settings)) {
            update_option(self::COMMON_PATHS_HTACCESS_SYNC_OPTION, $signature, false);
        } else {
            delete_option(self::COMMON_PATHS_HTACCESS_SYNC_OPTION);
        }
    }

    private function get_login_htaccess_signature($settings) {
        $enabled = !empty($settings['rename_login_enabled']);
        $slug = $this->sanitize_login_slug($settings['rename_login_slug'] ?? self::DEFAULT_LOGIN_SLUG);

        if (!$enabled) {
            return 'disabled';
        }

        return 'enabled:' . strtolower($slug);
    }

    private function sync_login_htaccess_rule($settings) {
        $lines = array();
        $enabled = !empty($settings['rename_login_enabled']);

        if ($enabled) {
            $slug = $this->sanitize_login_slug($settings['rename_login_slug'] ?? self::DEFAULT_LOGIN_SLUG);
            $normalized_slug = trim($slug, '/');

            if ($normalized_slug !== '') {
                $escaped_slug = preg_quote($normalized_slug, '/');
                $lines[] = '<IfModule mod_rewrite.c>';
                $lines[] = 'RewriteEngine On';
                $lines[] = 'RewriteRule ^' . $escaped_slug . '/?$ ' . $this->get_login_rewrite_target() . ' [QSA,L]';
                $lines[] = '</IfModule>';
            }
        }

        return $this->insert_login_htaccess_markers($lines);
    }

    private function get_common_paths_htaccess_signature($settings) {
        return !empty($settings['protect_common_paths']) ? 'enabled' : 'disabled';
    }

    private function sync_common_paths_htaccess_rule($settings) {
        $lines = array();

        if (!empty($settings['protect_common_paths'])) {
            $lines[] = '<IfModule mod_rewrite.c>';
            $lines[] = 'RewriteEngine On';
            // Block directory listing for these top-level directories.
            // RewriteRule fires before mod_dir in per-directory (.htaccess) context,
            // so /?$ catches both /uploads and /uploads/ before DirectoryIndex.
            $lines[] = 'RewriteRule ^wp-content/(plugins|themes|uploads)/?$ - [F,L]';
            // Block PHP execution inside uploads to prevent uploaded webshells.
            // Does NOT affect WooCommerce downloadable products (served via PHP with
            // query params, not direct .php file access in uploads).
            $lines[] = 'RewriteRule ^wp-content/uploads/.*\\.php$ - [F,L]';
            $lines[] = '</IfModule>';
            // Disable directory listing as a defense-in-depth measure.
            $lines[] = 'Options -Indexes';
        }

        return $this->insert_common_paths_htaccess_markers($lines);
    }

    private function has_login_htaccess_rewrite_rule($slug) {
        $htaccess_path = $this->get_htaccess_path();

        if (!file_exists($htaccess_path) || !is_readable($htaccess_path)) {
            return false;
        }

        $contents = file_get_contents($htaccess_path);
        if ($contents === false) {
            return false;
        }

        // sync_login_htaccess_rule() writes the slug through preg_quote(), so a
        // slug with "-" or "." appears escaped in the file ("secret\-login").
        // Accept that form and the plain one.
        $plain_slug = trim($slug, '/');
        $slug_pattern = '(?:' . preg_quote(preg_quote($plain_slug, '/'), '/') . '|' . preg_quote($plain_slug, '/') . ')';
        // Accept both the legacy target (wp-login.php?siem-wordpress-login=1) and the
        // current target (index.php?siem-wordpress-login=1). Older installs may still
        // have the former, while current installs use a WordPress rewrite.
        $pattern = '/RewriteRule\\s+\\^' . $slug_pattern . '\\/\\?\\$\\s+\\S*(?:wp-login|index)\\.php\\?siem-wordpress-login=1\\s+\\[QSA,L\\]/i';

        return preg_match($pattern, $contents) === 1;
    }

    private function has_common_paths_htaccess_rewrite_rule() {
        $htaccess_path = $this->get_htaccess_path();

        if (!file_exists($htaccess_path) || !is_readable($htaccess_path)) {
            return false;
        }

        $contents = file_get_contents($htaccess_path);
        if ($contents === false) {
            return false;
        }

        $pattern = '/RewriteRule\\s+\\^wp-content\\/(plugins\\|themes\\|uploads)\\/\\?\\$\\s+-\\s+\\[F,L\\]/i';

        return preg_match($pattern, $contents) === 1;
    }

    private function insert_login_htaccess_markers($lines) {
        if (!function_exists('insert_with_markers')) {
            $misc_include = ABSPATH . 'wp-admin/includes/misc.php';
            if (file_exists($misc_include)) {
                require_once $misc_include;
            }
        }

        if (!function_exists('get_home_path')) {
            $file_include = ABSPATH . 'wp-admin/includes/file.php';
            if (file_exists($file_include)) {
                require_once $file_include;
            }
        }

        if (!function_exists('insert_with_markers')) {
            return false;
        }

        $htaccess_path = $this->get_htaccess_path();
        $htaccess_dir = dirname($htaccess_path);

        if (file_exists($htaccess_path)) {
            if (!$this->path_is_writable($htaccess_path)) {
                return false;
            }
        } elseif (!is_dir($htaccess_dir) || !$this->path_is_writable($htaccess_dir)) {
            return false;
        }

        $result = insert_with_markers($htaccess_path, self::LOGIN_HTACCESS_MARKER, $lines);

        return $result !== false;
    }

    private function insert_common_paths_htaccess_markers($lines) {
        if (!function_exists('insert_with_markers')) {
            $misc_include = ABSPATH . 'wp-admin/includes/misc.php';
            if (file_exists($misc_include)) {
                require_once $misc_include;
            }
        }

        if (!function_exists('get_home_path')) {
            $file_include = ABSPATH . 'wp-admin/includes/file.php';
            if (file_exists($file_include)) {
                require_once $file_include;
            }
        }

        if (!function_exists('insert_with_markers')) {
            return false;
        }

        $htaccess_path = $this->get_htaccess_path();
        $htaccess_dir = dirname($htaccess_path);

        if (file_exists($htaccess_path)) {
            if (!$this->path_is_writable($htaccess_path)) {
                return false;
            }
        } elseif (!is_dir($htaccess_dir) || !$this->path_is_writable($htaccess_dir)) {
            return false;
        }

        $result = insert_with_markers($htaccess_path, self::COMMON_PATHS_HTACCESS_MARKER, $lines);

        return $result !== false;
    }

    private function has_login_htaccess_marker() {
        $htaccess_path = $this->get_htaccess_path();

        if (!file_exists($htaccess_path) || !is_readable($htaccess_path)) {
            return false;
        }

        $contents = file_get_contents($htaccess_path);
        if ($contents === false) {
            return false;
        }

        return strpos($contents, '# BEGIN ' . self::LOGIN_HTACCESS_MARKER) !== false;
    }

    private function has_common_paths_htaccess_marker() {
        $htaccess_path = $this->get_htaccess_path();

        if (!file_exists($htaccess_path) || !is_readable($htaccess_path)) {
            return false;
        }

        $contents = file_get_contents($htaccess_path);
        if ($contents === false) {
            return false;
        }

        return strpos($contents, '# BEGIN ' . self::COMMON_PATHS_HTACCESS_MARKER) !== false;
    }

    private function should_manage_htaccess_rules() {
        $override = apply_filters('siemwp_manage_htaccess_rules', null);
        if (is_bool($override)) {
            return $override;
        }

        // In multisite, .htaccess is a network-root resource shared by every site.
        // Per-blog settings from a subsite context must never overwrite network-level
        // rules.  Only the main site may manage it.  Network admins who need to override
        // this for a specific subsite can use the siemwp_manage_htaccess_rules filter.
        if (is_multisite() && !is_main_site()) {
            return false;
        }

        $server_software_raw = filter_input(INPUT_SERVER, 'SERVER_SOFTWARE', FILTER_SANITIZE_FULL_SPECIAL_CHARS);
        $server_software = is_string($server_software_raw) ? strtolower(sanitize_text_field($server_software_raw)) : '';

        $looks_like_apache = (strpos($server_software, 'apache') !== false || strpos($server_software, 'litespeed') !== false);
        $looks_like_nginx = strpos($server_software, 'nginx') !== false;

        if ($looks_like_apache) {
            return true;
        }

        if ($looks_like_nginx) {
            return false;
        }

        // Conservative fallback for unknown environments: never create new .htaccess files.
        return file_exists($this->get_htaccess_path());
    }

    private function remove_htaccess_markers($marker, $force = false) {
        if (!$force && !$this->should_manage_htaccess_rules()) {
            return false;
        }

        if (!is_string($marker) || $marker === '') {
            return false;
        }

        return $this->remove_htaccess_marker_block($marker);
    }

    private function remove_htaccess_marker_block($marker) {
        $htaccess_path = $this->get_htaccess_path();

        if (!file_exists($htaccess_path)) {
            return true;
        }

        if (!is_readable($htaccess_path) || !$this->path_is_writable($htaccess_path)) {
            return false;
        }

        $contents = file_get_contents($htaccess_path);
        if ($contents === false) {
            return false;
        }

        list($updated, $changed) = $this->strip_marker_blocks_from_contents($contents, $marker);
        if (!$changed) {
            return true;
        }

        return file_put_contents($htaccess_path, $updated, LOCK_EX) !== false;
    }

    private function strip_marker_blocks_from_contents($contents, $marker) {
        if (!is_string($contents) || !is_string($marker) || $marker === '') {
            return array($contents, false);
        }

        $begin_marker = '# BEGIN ' . $marker;
        $end_marker = '# END ' . $marker;
        $changed = false;
        $offset = 0;

        while (($begin_pos = strpos($contents, $begin_marker, $offset)) !== false) {
            $prefix = substr($contents, 0, $begin_pos);
            $line_start = strrpos($prefix, "\n");
            $line_start = ($line_start === false) ? 0 : ($line_start + 1);

            $end_pos = strpos($contents, $end_marker, $begin_pos);
            if ($end_pos === false) {
                break;
            }

            $line_end = strpos($contents, "\n", $end_pos);
            $line_end = ($line_end === false) ? strlen($contents) : ($line_end + 1);

            $contents = substr($contents, 0, $line_start) . substr($contents, $line_end);
            $changed = true;
            $offset = $line_start;
        }

        return array($contents, $changed);
    }

    private function get_htaccess_path() {
        if (!function_exists('get_home_path')) {
            $file_include = ABSPATH . 'wp-admin/includes/file.php';
            if (file_exists($file_include)) {
                require_once $file_include;
            }
        }

        $home_path = function_exists('get_home_path') ? get_home_path() : ABSPATH;
        return trailingslashit($home_path) . '.htaccess';
    }

    private function path_is_writable($path) {
        if (function_exists('wp_is_writable')) {
            return wp_is_writable($path);
        }

        // Conservative fallback when WordPress utility is unavailable.
        return false;
    }

    private function send_404_and_exit() {
        status_header(404);
        nocache_headers();

        remove_action('template_redirect', 'redirect_canonical');

        wp_die(
            esc_html__('Not found.', 'siem-wordpress'),
            esc_html__('404 Not Found', 'siem-wordpress'),
            array('response' => 404)
        );
    }

    private function load_login_screen() {
        if (!defined('SIEMWP_INTERNAL_LOGIN')) {
            define('SIEMWP_INTERNAL_LOGIN', true);
        }

        $_GET['siem-wordpress-login'] = '1';
        $_REQUEST['siem-wordpress-login'] = '1';

        if ($this->login_entry_is_compat) {
            add_action('login_footer', array($this, 'print_compat_language_token'));
        }

        // wp-login.php is written for the global scope: its top-level
        // variables are read back with "global" (login_header(): $error,
        // $interim_login, $action) and by plugins. Required from this method
        // they would be locals, so declare them global first (6.2 - 7.x).
        // phpcs:ignore WordPress.WP.GlobalVariablesOverride.Prohibited, VariableAnalysis.CodeAnalysis.VariableAnalysis.UnusedVariable
        global $accessibility_text, $action, $admin_email, $admin_email_check_interval, $admin_email_help_url, $admin_email_lifespan, $aria_describedby, $change_link, $customize_login, $default_actions, $error, $errors, $expire, $has_errors, $hasher, $html_link, $http_post, $interim_login, $key, $login_link_separator, $login_script, $lostpassword_redirect, $message, $query, $query_component, $reauth, $redirect_to, $referer, $registration_redirect, $registration_url, $rememberme, $rememberme_help_text, $remind_interval, $remind_me_link, $request_id, $requested_redirect_to, $result, $rp_cookie, $rp_key, $rp_login, $rp_path, $secure, $secure_cookie, $url, $user, $user_email, $user_login, $user_name, $value;

        require ABSPATH . 'wp-login.php';
        exit;
    }

    /**
     * Compatibility mode: the language switcher is a GET form without an
     * action, so submitting it would drop ?siem-wordpress-login=<token>. Attach the
     * token to that form (form="language-switcher").
     */
    public function print_compat_language_token() {
        if (!$this->login_entry_is_compat) {
            return;
        }

        $token = $this->get_login_fallback_token();
        if ($token === '') {
            return;
        }

        echo '<input type="hidden" name="siem-wordpress-login" value="' . esc_attr($token) . '" form="language-switcher" />';
    }

    private function build_login_url($slug) {
        $segments = array_map('rawurlencode', array_filter(explode('/', $slug), 'strlen'));
        $path = implode('/', $segments);

        if ($path === '') {
            $path = self::DEFAULT_LOGIN_SLUG;
        }

        return home_url('/' . $path . '/');
    }

    private function is_internal_login_request() {
        $login_flag_raw = filter_input(INPUT_GET, 'siem-wordpress-login', FILTER_UNSAFE_RAW);
        $login_flag = null !== $login_flag_raw ? sanitize_text_field(function_exists('wp_unslash') ? wp_unslash($login_flag_raw) : $login_flag_raw) : '';

        return $login_flag === '1';
    }

    private function get_core_login_path() {
        $login_path = wp_parse_url(site_url('wp-login.php'), PHP_URL_PATH);

        if (!is_string($login_path) || $login_path === '') {
            return '/wp-login.php';
        }

        return $login_path;
    }

    private function get_login_rewrite_target() {
        // Target index.php so WordPress stores this as a standard wp_rule in the
        // database (not a non_wp_rule that requires .htaccess). This makes the
        // custom slug work on both Apache and nginx without server-specific config.
        return 'index.php?siem-wordpress-login=1';
    }

    /**
     * Detect web server type.
     *
     * @return string 'apache', 'nginx', 'litespeed', or 'unknown'
     */
    public function detect_server_type() {
        $server_software = siemwp_get_server_var('SERVER_SOFTWARE');
        $server_software_lower = strtolower($server_software);

        if (strpos($server_software_lower, 'apache') !== false) {
            return 'apache';
        }

        if (strpos($server_software_lower, 'nginx') !== false) {
            return 'nginx';
        }

        if (strpos($server_software_lower, 'litespeed') !== false) {
            return 'litespeed';
        }

        return 'unknown';
    }

    /**
     * Resolve sensitive runtime URL paths for PHP and web-server protection.
     *
     * @return string[]
     */
    private function get_sensitive_runtime_url_paths() {
        // Web rules need URL paths, not filesystem paths relative to ABSPATH.
        // Keep historic defaults protected as well as custom uploads/content URLs.
        $bases = array('/wp-content', '/wp-content/uploads');
        if (function_exists('content_url')) {
            $bases[] = wp_parse_url(content_url(), PHP_URL_PATH);
        }
        $uploads = wp_upload_dir(null, false);
        if (is_array($uploads) && !empty($uploads['baseurl'])) {
            $bases[] = wp_parse_url($uploads['baseurl'], PHP_URL_PATH);
        }
        $paths = array();
        foreach ($bases as $base) {
            if (!is_string($base)) {
                continue;
            }
            $base = rawurldecode($base);
            if (preg_match('/[\x00-\x1f\x7f]/', $base)) {
                continue;
            }
            foreach (array('siem-wordpress-data', 'siem-wordpress-firewall', 'siem-wordpress-logs') as $directory) {
                $paths[] = '/' . ltrim(rtrim($base, '/') . '/' . $directory . '/', '/');
            }
        }
        return array_values(array_unique($paths));
    }

    /** Generate Nginx configuration using the actual uploads URL. */
    public function get_nginx_config_snippet() {
        $settings = $this->get_settings();
        $lines = array();
        $lines[] = '# SIEM WordPress - Nginx Configuration';
        $lines[] = '# Add this to your nginx server block configuration';
        $lines[] = '';

        // Login URL renaming
        if (!empty($settings['rename_login_enabled'])) {
            $slug = $this->sanitize_login_slug($settings['rename_login_slug'] ?? self::DEFAULT_LOGIN_SLUG);
            $normalized_slug = trim($slug, '/');

            if ($normalized_slug !== '') {
                $lines[] = '# Custom login URL';
                $lines[] = "location = /$normalized_slug {";
                $lines[] = '    rewrite ^(.*)$ ' . $this->get_login_rewrite_target() . ' break;';
                $lines[] = '}';
                $lines[] = '';
            }
        }

        // Common paths protection — block directory listing and PHP execution in uploads.
        if (!empty($settings['protect_common_paths'])) {
            $lines[] = '# Block directory listing for common WordPress paths';
            $lines[] = 'location ~* ^/wp-content/(plugins|themes|uploads)/?$ {';
            $lines[] = '    return 403;';
            $lines[] = '}';
            $lines[] = '# Block PHP execution inside uploads (prevents uploaded webshells)';
            $lines[] = 'location ~* ^/wp-content/uploads/.*\\.php$ {';
            $lines[] = '    return 403;';
            $lines[] = '}';
            $lines[] = '';
        }

        // Firewall bootstrap (if enabled)
        if (class_exists('SIEMWP_Firewall_Manager')) {
            $firewall = SIEMWP_Firewall_Manager::get_instance();
            // Prefer the external WAF loader (survives plugin updates/deletion and
            // fails open); fall back to the plugin bootstrap on older setups.
            $prepend_path = method_exists($firewall, 'get_waf_prepend_path') ? $firewall->get_waf_prepend_path() : '';
            if (!is_string($prepend_path) || $prepend_path === '' || !file_exists($prepend_path)) {
                $bootstrap_path = method_exists($firewall, 'get_bootstrap_path') ? $firewall->get_bootstrap_path() : null;
                $prepend_path = ($bootstrap_path && file_exists($bootstrap_path)) ? $bootstrap_path : '';
            }

            if ($prepend_path !== '') {
                $lines[] = '# Firewall bootstrap (add to your php-fpm pool config or nginx.conf)';
                $lines[] = '# In your location ~ \\.php$ block, add:';
                $lines[] = "# fastcgi_param PHP_VALUE \"auto_prepend_file=$prepend_path\";";
                $lines[] = '';
            }
        }

        $lines[] = '# Protect secure SIEM WordPress storage';
        foreach ($this->get_sensitive_runtime_url_paths() as $path) {
            // Quote custom paths so whitespace and Nginx metacharacters stay literal.
            $lines[] = 'location ^~ "' . addcslashes($path, '\\"$') . '" {';
            $lines[] = '    deny all;';
            $lines[] = '}';
            $lines[] = '';
        }

        if (count($lines) === 3) {
            $lines[] = '# No active features requiring Nginx configuration';
        }

        return implode("\n", $lines);
    }

    /**
     * Generate Apache .htaccess snippet for documentation purposes.
     *
     * @return string Apache configuration text
     */
    public function get_apache_config_info() {
        $server_type = $this->detect_server_type();

        if ($server_type === 'apache' || $server_type === 'litespeed') {
            return 'Your server is running ' . ucfirst($server_type) . '. .htaccess rules are managed automatically by SIEM WordPress.';
        }

        return 'Your server does not appear to be Apache. .htaccess rules will not work.';
    }
}
