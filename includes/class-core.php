<?php
if ( ! defined( 'ABSPATH' ) ) { exit; }

class SIEMWP_Core {
    private static $instance = null;
    private $alert_manager = null;
    private $siem_connector = null;
    private $inventory_sync = null;
    private $security_monitor = null;
    private $mitigation_manager = null;
    private $static_security = null;
    private $default_tab = 'dashboard';

    private function is_runtime_supported() {
        return !function_exists('siemwp_is_supported_wp_version') || siemwp_is_supported_wp_version();
    }

    private function sanitize_ajax_message($message) {
        if (is_array($message) || is_object($message)) {
            $message = wp_json_encode($message);
        }

        if (!is_scalar($message)) {
            return '';
        }

        return sanitize_text_field((string) $message);
    }

    public static function get_instance() {
        if (self::$instance === null) {
            self::$instance = new self();
        }
        return self::$instance;
    }
    
    private function __construct() {
        if (!$this->is_runtime_supported()) {
            if (is_admin() && function_exists('siemwp_unsupported_wp_notice')) {
                add_action('admin_notices', 'siemwp_unsupported_wp_notice');
                add_action('network_admin_notices', 'siemwp_unsupported_wp_notice');
            }
            return;
        }

        $this->load_dependencies();

        if (is_admin()) {
            add_action('admin_menu', array($this, 'admin_menu'));
            add_action('admin_enqueue_scripts', array($this, 'admin_scripts'));
            add_action('admin_notices', array($this, 'show_remote_disconnect_notice'));
            add_action('admin_notices', array($this, 'show_backend_not_configured_notice'));
            // Assisted connection: the WHOLE path of the linking token stays on
            // the server. admin_init runs before any admin HTML is printed, so
            // the token can be received, exchanged and redirected here without
            // ever reaching the browser.
            add_action('admin_init', array($this, 'handle_assisted_link_requests'));
            $this->register_ajax_handlers();
        }

        add_action('rest_api_init', array($this, 'register_rest_routes'));
    }
    
    private function load_dependencies() {
        if (!$this->is_runtime_supported()) {
            return;
        }

        require_once siemwp_plugin_path('includes/class-siem-connector.php');
        require_once siemwp_plugin_path('includes/class-alert-manager.php');
        require_once siemwp_plugin_path('includes/class-inventory-sync.php');
        require_once siemwp_plugin_path('includes/class-security-monitor.php');
        require_once siemwp_plugin_path('includes/class-firewall-manager.php');
        require_once siemwp_plugin_path('includes/class-mitigation-manager.php');
        require_once siemwp_plugin_path('includes/class-static-security.php');
        require_once siemwp_plugin_path('includes/class-delegated-login.php');
        require_once siemwp_plugin_path('includes/class-request-rules.php');

        $this->siem_connector = SIEMWP_SIEM_Connector::get_instance();
        $this->alert_manager = SIEMWP_Alert_Manager::get_instance();
        $this->inventory_sync = SIEMWP_Inventory_Sync::get_instance();
        $this->security_monitor = SIEMWP_Security_Monitor::get_instance();
        SIEMWP_Firewall_Manager::get_instance();
        $this->mitigation_manager = SIEMWP_Mitigation_Manager::get_instance();
        $this->static_security = SIEMWP_Static_Security::get_instance();
        new SIEMWP_Request_Rules();
    }

    public function admin_menu() {
        $menu_title = 'SIEM WordPress';
        $capability = 'manage_options';
        $icon_url = plugin_dir_url(siemwp_plugin_path('siem-wordpress.php')) . 'assets/icon-menu-20.png';
        $icon_path = plugin_dir_path(siemwp_plugin_path('siem-wordpress.php')) . 'assets/icon-menu-20.png';
        $menu_icon = file_exists($icon_path) ? $icon_url : 'dashicons-shield-alt';

        add_menu_page(
            'SIEM WordPress',
            $menu_title,
            $capability,
            'siem-wordpress',
            array($this, 'admin_page'),
            $menu_icon
        );

        add_submenu_page('siem-wordpress', 'SIEM WordPress Dashboard', 'Dashboard', $capability, 'siem-wordpress', array($this, 'admin_page'));
        add_submenu_page('siem-wordpress', 'SIEM WordPress Alerts', 'Alerts', $capability, 'siem-wordpress-alerts', array($this, 'admin_page_alerts'));
        add_submenu_page('siem-wordpress', 'SIEM WordPress Mitigation', 'Mitigation', $capability, 'siem-wordpress-mitigation', array($this, 'admin_page_mitigation'));
        add_submenu_page('siem-wordpress', 'SIEM WordPress Hardening', 'Hardening', $capability, 'siem-wordpress-hardening', array($this, 'admin_page_hardening'));
        add_submenu_page('siem-wordpress', 'SIEM WordPress Synchronization', 'Synchronization', $capability, 'siem-wordpress-sync', array($this, 'admin_page_sync'));
        add_submenu_page('siem-wordpress', 'SIEM WordPress Settings', 'Settings', $capability, 'siem-wordpress-settings', array($this, 'admin_page_settings'));
        add_submenu_page('siem-wordpress', 'SIEM WordPress Storage', 'Storage', $capability, 'siem-wordpress-storage', array($this, 'admin_page_storage'));
    }

    public function admin_page_storage() {
        if ( ! class_exists( 'SIEMWP_Storage' ) ) {
            echo '<div class="wrap"><p>Storage helper not loaded.</p></div>';
            return;
        }
        $siemwp_storage_status = SIEMWP_Storage::get_status();
        $siemwp_storage_uploads = wp_upload_dir( null, false );
        $siemwp_storage_path = is_array( $siemwp_storage_uploads ) && ! empty( $siemwp_storage_uploads['basedir'] )
            ? trailingslashit( $siemwp_storage_uploads['basedir'] ) . 'siem-wordpress-data'
            : '';
        include siemwp_plugin_path( 'views/admin-storage-status.php' );
    }

    private function register_admin_assets() {
        $plugin_file = siemwp_plugin_path('siem-wordpress.php');
        $plugin_url  = plugin_dir_url($plugin_file);

        if (!wp_script_is('siem-wordpress-admin', 'registered')) {
            wp_register_script('siem-wordpress-admin', $plugin_url . 'assets/admin.js', array('jquery'), SIEMWP_VERSION, true);
        }

        if (!wp_style_is('siem-wordpress-admin', 'registered')) {
            wp_register_style('siem-wordpress-admin', $plugin_url . 'assets/admin.css', array(), SIEMWP_VERSION);
        }
    }

    public function admin_scripts($hook) {
        if (!is_admin()) {
            return;
        }

        $valid_hooks = array(
            'toplevel_page_siem-wordpress',
            'siem-wordpress_page_siem-wordpress',
            'siem-wordpress_page_siem-wordpress-alerts',
            'siem-wordpress_page_siem-wordpress-sync',
            'siem-wordpress_page_siem-wordpress-settings',
            'siem-wordpress_page_siem-wordpress-mitigation',
            'siem-wordpress_page_siem-wordpress-hardening',
            'siem-wordpress_page_siem-wordpress-storage',
        );

        if (!in_array($hook, $valid_hooks, true)) return;

        $this->register_admin_assets();

        $localize_data = array(
            'ajaxurl' => admin_url('admin-ajax.php'),
            'nonce' => wp_create_nonce('siemwp_nonce'),
            'version' => SIEMWP_VERSION,
        );

        wp_enqueue_script('siem-wordpress-admin');
        wp_localize_script('siem-wordpress-admin', 'siemwp_ajax', $localize_data);

        wp_enqueue_style('siem-wordpress-admin');
    }
    
    private function register_ajax_handlers() {
        add_action('admin_post_siemwp_save_backend', array($this, 'handle_save_backend'));
        add_action('wp_ajax_siemwp_pair', array($this, 'ajax_pair'));
        // NOTE: the assisted connection has NO AJAX endpoints on purpose: the
        // linking token never goes through JavaScript and lives only on the
        // server (see handle_assisted_link_requests).
        add_action('wp_ajax_siemwp_unpair', array($this, 'ajax_unpair'));
        add_action('wp_ajax_siemwp_storage_recheck', array($this, 'ajax_storage_recheck'));
        add_action('wp_ajax_siemwp_storage_set_mode', array($this, 'ajax_storage_set_mode'));
        add_action('wp_ajax_siemwp_storage_recovery_now', array($this, 'ajax_storage_recovery_now'));
        add_action('wp_ajax_siemwp_mark_viewed', array($this, 'ajax_mark_viewed'));
        add_action('wp_ajax_siemwp_clear_alerts', array($this, 'ajax_clear_alerts'));
        add_action('wp_ajax_siemwp_test_connection', array($this, 'ajax_test_connection'));
        add_action('wp_ajax_siemwp_get_alerts', array($this, 'ajax_get_alerts'));
        add_action('wp_ajax_siemwp_sync_inventory', array($this, 'ajax_sync_inventory'));
        add_action('wp_ajax_siemwp_retry_alert', array($this, 'ajax_retry_alert'));
        add_action('wp_ajax_siemwp_retry_all_failed', array($this, 'ajax_retry_all_failed'));
        add_action('wp_ajax_siemwp_unblock_ip', array($this->mitigation_manager, 'ajax_unblock_ip'));
        add_action('wp_ajax_siemwp_block_ip', array($this->mitigation_manager, 'ajax_block_ip'));
        add_action('wp_ajax_siemwp_sync_mitigation', array($this->mitigation_manager, 'ajax_sync_mitigation'));
        // NOTE: siemwp_save_auto_update is intentionally NOT registered here.
        // Auto-update state is controlled exclusively by the SIEM via the REST push_auto_update action.
        // The admin UI is read-only to prevent WP ↔ SIEM desynchronisation.
    }
    
    public function admin_page() {
        $config = get_option('siemwp_config');
        $status = $this->get_status();
        $this->static_security->maybe_handle_form_submission();
        $active_tab = $this->get_active_tab();

        // Both 'not_configured' (never paired) and 'disconnected' (soft-unpaired
        // — credentials kept for the remote tunnel but the WP admin UI must
        // reflect a disconnected state) render the setup screen. The view
        // checks $status to show an extra "you can either re-pair manually or
        // wait for the panel to reactivate this site" notice in the disconnected
        // case.
        if ($status === 'not_configured' || $status === 'disconnected') {
            // Assisted connection: the panel POSTs the linking token to this
            // same screen and handle_assisted_link_requests() stores it in a
            // user transient BEFORE anything is printed. Here only the identity
            // of the request (organization + registered domain) is resolved
            // with Core, so the confirmation card can say who asks to connect
            // what. The token is NOT passed to the view nor written in the
            // HTML: the confirmation travels with a nonce.
            $siemwp_link_preview = null;
            $siemwp_link_error   = '';
            $siemwp_pending_link = $this->get_pending_linking_token();
            if ($siemwp_pending_link !== '') {
                $siemwp_link_result = $this->preview_plugin_linking($siemwp_pending_link);
                if (!empty($siemwp_link_result['success'])) {
                    $siemwp_link_preview = $siemwp_link_result;
                } else {
                    $siemwp_link_error = isset($siemwp_link_result['message'])
                        ? $siemwp_link_result['message']
                        : __('The connection link could not be verified.', 'siem-wordpress');
                }
            }
            $siemwp_link_notice = $this->consume_assisted_link_notice();

            // The view can prefill the manual form with the siemwp_site_id and
            // siemwp_pair_code parameters.
            $siemwp_prefill_site_id = $this->sanitize_prefill_site_id(
                filter_input(INPUT_GET, 'siemwp_site_id', FILTER_SANITIZE_FULL_SPECIAL_CHARS)
            );
            $siemwp_prefill_pair_code = $this->sanitize_prefill_pair_code(
                filter_input(INPUT_GET, 'siemwp_pair_code', FILTER_SANITIZE_FULL_SPECIAL_CHARS)
            );

            include siemwp_plugin_path('views/admin-setup.php');
        } else {
            include siemwp_plugin_path('views/admin-dashboard.php');
        }
    }

    /**
     * Assisted connection: SERVER-SIDE exchange of the linking token.
     *
     *   1. The panel sends a normal POST to admin.php?page=siem-wordpress with
     *      the token in the BODY, so it is not in the URL, the fragment, the
     *      Referer or the site access logs.
     *   2. This handler runs in 'admin_init', before any HTML is printed. It
     *      stores the token in a user transient and redirects
     *      (POST/Redirect/GET), so the body also disappears from the history
     *      and from a reload.
     *   3. The setup screen asks Core for the identity of the request and
     *      prints the confirmation card. The HTML holds no token, only a
     *      WordPress nonce.
     *   4. The confirmation is a POST with that nonce. PHP makes the exchange
     *      with the token kept on the server.
     *
     * The bearer never exists inside the browser, so no script, DOM, URL,
     * storage, event, log or Referer can leak it.
     *
     * THREAT MODEL of the confirmation. Adversary: a hostile same-origin script
     * running in this wp-admin with the administrator's session (another
     * vulnerable plugin, a compromised asset). It can read the WHOLE DOM (nonce
     * included), send any same-origin request with cookies and call the native
     * APIs, including HTMLFormElement.prototype.submit.call(form), which fires
     * no submit event, and requestSubmit(), whose event has isTrusted=true. NO
     * client-side guard can tell that script from a human, and neither can the
     * nonce: it is in the page.
     *
     * So authorizing the exchange requires a proof the script does NOT have:
     * the operator's WordPress password, verified HERE with wp_check_password()
     * ("sudo mode" reauthentication). A programmatic submission can only attach
     * what is in the DOM, so it arrives without the password and is rejected.
     * To stop brute force, MAX_REAUTH_FAILURES failed attempts DESTROY the
     * pending token (fail closed): a new handoff from the panel is needed.
     *
     * Residual risk: a hostile script present DURING the legitimate ceremony
     * can capture the password while it is typed. That already equals full
     * compromise of the admin session; this design guarantees that the script
     * cannot authorize the exchange ON ITS OWN.
     */

    /** Failed reauthentications that destroy the pending token. */
    const MAX_REAUTH_FAILURES = 3;
    public function handle_assisted_link_requests() {
        // phpcs:disable WordPress.Security.NonceVerification.Recommended -- only the SHAPE of the request is checked; each branch validates its nonce (or documents why it cannot have one).
        $has_handoff = isset($_POST['siemwp_link_handoff']);
        $has_confirm = isset($_POST['siemwp_link_confirm']);
        $has_cancel  = isset($_GET['siemwp_link_cancel']);
        // phpcs:enable WordPress.Security.NonceVerification.Recommended
        if (!$has_handoff && !$has_confirm && !$has_cancel) {
            return;
        }

        if (wp_doing_ajax() || (defined('DOING_CRON') && DOING_CRON)) {
            return;
        }
        if (!is_user_logged_in() || !current_user_can('manage_options')) {
            return;
        }
        // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- only checks which screen this is; each branch validates its nonce below.
        $page = isset($_GET['page']) ? sanitize_key(wp_unslash($_GET['page'])) : '';
        if ($page !== 'siem-wordpress') {
            return;
        }

        $redirect = admin_url('admin.php?page=siem-wordpress');

        if ($has_cancel) {
            check_admin_referer('siemwp_link_cancel');
            $this->clear_pending_linking_token();
            wp_safe_redirect($redirect);
            exit;
        }

        if ($has_handoff) {
            // NO nonce ON PURPOSE: the request comes from the Core panel, which
            // cannot know a nonce of this WordPress. So this endpoint does
            // nothing sensitive (it stores a token the sender already had and
            // redirects) and is limited to logged-in administrators. Instead of
            // a nonce, the origin of the POST (Origin, or the Referer host if
            // missing) must be the panel: another site cannot plant or
            // overwrite the pending token (CSRF).
            if (!$this->handoff_origin_is_allowed()) {
                $this->set_assisted_link_notice('error', __('The connection link is not valid: the request did not come from the SIEM WordPress panel. Generate a new one from the panel or pair manually below.', 'siem-wordpress'));
                wp_safe_redirect($redirect);
                exit;
            }
            // phpcs:ignore WordPress.Security.NonceVerification.Missing -- explained above: cross-origin handoff, verified origin, no sensitive effect.
            $raw   = isset($_POST['linking_token']) ? sanitize_text_field(wp_unslash($_POST['linking_token'])) : '';
            $token = $this->sanitize_linking_token($raw);
            if ($token === '') {
                $this->set_assisted_link_notice('error', __('The connection link is not valid. Generate a new one from the panel or pair manually below.', 'siem-wordpress'));
            } else {
                $this->store_pending_linking_token($token);
            }
            wp_safe_redirect($redirect);
            exit;
        }

        // Operator confirmation.
        check_admin_referer('siemwp_link_confirm', 'siemwp_link_nonce');

        $token = $this->get_pending_linking_token();
        if ($token === '') {
            $this->set_assisted_link_notice('error', __('The connection request expired. Generate a new one from the panel or pair manually below.', 'siem-wordpress'));
            wp_safe_redirect($redirect);
            exit;
        }

        // Authorization ceremony: explicit reauthentication. The nonce only
        // proves "the request came from this page"; the password proves "the
        // operator sent it". It is checked AFTER the token exists, so as not to
        // offer a permanent password oracle: without a pending handoff this
        // endpoint always answers "expired".
        if (!$this->verify_operator_reauth($redirect)) {
            exit;
        }

        // phpcs:ignore WordPress.Security.NonceVerification.Missing -- check_admin_referer() runs just above.
        $storage_choice = isset($_POST['storage_mode']) ? sanitize_key(wp_unslash($_POST['storage_mode'])) : '';
        $storage        = $this->resolve_storage_mode($storage_choice);
        if ($storage['error'] !== '') {
            $this->set_assisted_link_notice('error', $storage['error']);
            wp_safe_redirect($redirect);
            exit;
        }

        // The token is CLAIMED before the exchange: one valid confirmation
        // authorizes ONE exchange. A second submission (including a replay of
        // the same POST) finds no pending token and ends in the "expired"
        // above.
        $this->clear_pending_linking_token();

        $result = $this->pair_plugin_linking($token, '');
        if (!empty($result['success'])) {
            if ($storage['mode'] !== null && class_exists('SIEMWP_Storage')) {
                SIEMWP_Storage::set_mode($storage['mode']);
            }
            $this->inventory_sync->perform_sync('initial');
            $this->siem_connector->send_heartbeat('online');
            $message = isset($result['message']) ? $this->sanitize_ajax_message($result['message']) : '';
            $this->set_assisted_link_notice('success', $message !== '' ? $message : __('Connection successful!', 'siem-wordpress'));
        } else {
            // The token is RESTORED: a network failure must not force a new
            // link, and the exchange is idempotent on the server for a short
            // window. The retry requires the whole ceremony again (nonce +
            // password).
            $this->store_pending_linking_token($token);
            $message = isset($result['message']) ? $this->sanitize_ajax_message($result['message']) : '';
            $this->set_assisted_link_notice('error', $message !== '' ? $message : __('Pairing failed.', 'siem-wordpress'));
        }

        wp_safe_redirect($redirect);
        exit;
    }

    /**
     * Does the handoff POST come from the Core panel?
     *
     * Reads the Origin header and, only if missing, the origin of the Referer.
     * Without either it is rejected (fail closed). Allowed: the configured
     * panel origin (option siemwp_panel_origin; no default, without it the
     * handoff is rejected), plus those of the SIEMWP_PANEL_ORIGINS constant
     * (wp-config, comma separated) and the 'siemwp_panel_origins' filter.
     * http://localhost and http://127.0.0.1 (any port) only in development
     * environments. Wildcards are never accepted: on shared hosting anyone can
     * deploy a subdomain.
     */
    private function handoff_origin_is_allowed() {
        $origin_header = siemwp_get_server_var('HTTP_ORIGIN');
        $source        = 'origin';
        $raw           = $origin_header;
        if ($origin_header === '') {
            $source = 'referer';
            $raw    = siemwp_get_server_var('HTTP_REFERER');
        }

        if ($raw === '') {
            siemwp_log('[SIEM WordPress] Assisted-link handoff rejected: no Origin or Referer header');
            return false;
        }

        // Panel https → WordPress http (local development sites the panel
        // allows: localhost, *.local, *.test): the https→http downgrade makes
        // browsers send the opaque "Origin: null" and strip the Referer, so
        // nothing identifies the panel. Accept it ONLY when this WordPress is
        // itself a non-HTTPS local site; a public https site never gets here.
        if ($source === 'origin' && strtolower(trim((string) $raw)) === 'null' && $this->site_is_local_http()) {
            siemwp_log('[SIEM WordPress] Assisted-link handoff: opaque Origin accepted for a local non-HTTPS site');
            return true;
        }

        $origin = $this->normalize_panel_origin($raw);
        if ($origin !== '') {
            if (in_array($origin, $this->get_allowed_panel_origins(), true)) {
                return true;
            }
            if ($this->is_development_environment()
                && preg_match('#^http://(localhost|127\.0\.0\.1)(:[0-9]{1,5})?$#', $origin)) {
                return true;
            }
        }

        siemwp_log(sprintf(
            '[SIEM WordPress] Assisted-link handoff rejected: unrecognized %s=%s',
            $source,
            $this->sanitize_for_log($origin !== '' ? $origin : $raw, 100, 'A-Za-z0-9.:/-')
        ));
        return false;
    }

    /**
     * Reduce a URL/origin to lowercase "scheme://host[:port]", or '' if it is
     * not a plausible http(s) origin (e.g. the opaque Origin "null"). Default
     * ports are omitted, as browsers do in Origin.
     */
    private function normalize_panel_origin($value) {
        if (!is_string($value)) {
            return '';
        }
        $value = trim($value);
        if ($value === '' || strlen($value) > 2048) {
            return '';
        }
        $parts = wp_parse_url($value);
        if (!is_array($parts) || empty($parts['scheme']) || empty($parts['host'])
            || isset($parts['user']) || isset($parts['pass'])) {
            return '';
        }
        $scheme = strtolower($parts['scheme']);
        $host   = strtolower($parts['host']);
        if (($scheme !== 'https' && $scheme !== 'http') || !preg_match('/^[a-z0-9.-]+$/', $host)) {
            return '';
        }
        $port = isset($parts['port']) ? (int) $parts['port'] : 0;
        if (($scheme === 'https' && $port === 443) || ($scheme === 'http' && $port === 80)) {
            $port = 0;
        }
        return $scheme . '://' . $host . ($port > 0 ? ':' . $port : '');
    }

    /** @return string[] Normalized origins allowed to start the handoff. */
    private function get_allowed_panel_origins() {
        $origins = array();
        $configured_origin = get_option('siemwp_panel_origin', '');
        if (is_string($configured_origin) && $configured_origin !== '') {
            $origins[] = $configured_origin;
        }
        if (defined('SIEMWP_PANEL_ORIGINS') && is_string(SIEMWP_PANEL_ORIGINS)) {
            $origins = array_merge($origins, explode(',', SIEMWP_PANEL_ORIGINS));
        }
        if (function_exists('apply_filters')) {
            $filtered = apply_filters('siemwp_panel_origins', $origins);
            if (is_array($filtered)) {
                $origins = $filtered;
            }
        }
        $normalized = array();
        foreach ($origins as $candidate) {
            $origin = $this->normalize_panel_origin($candidate);
            if ($origin !== '') {
                $normalized[] = $origin;
            }
        }
        return array_values(array_unique($normalized));
    }

    /**
     * Is this WordPress a local site without HTTPS (localhost, 127.0.0.1, ::1,
     * *.local, *.test)? Same set the panel accepts for the assisted connection
     * over http (DomainOnboardingFlow.isAssistedTransportSafe).
     */
    private function site_is_local_http() {
        if (function_exists('is_ssl') && is_ssl()) {
            return false;
        }
        $home = function_exists('home_url') ? (string) home_url('/') : '';
        $parts = wp_parse_url($home);
        if (!is_array($parts) || empty($parts['host']) || (isset($parts['scheme']) && strtolower($parts['scheme']) === 'https')) {
            return false;
        }
        $host = strtolower((string) $parts['host']);
        return $host === 'localhost' || $host === '127.0.0.1' || $host === '[::1]' || $host === '::1'
            || substr($host, -6) === '.local' || substr($host, -5) === '.test';
    }

    /** WP_DEBUG activo o WP_ENVIRONMENT_TYPE local/development. */
    private function is_development_environment() {
        if (defined('WP_DEBUG') && WP_DEBUG) {
            return true;
        }
        if (function_exists('wp_get_environment_type')) {
            return in_array(wp_get_environment_type(), array('local', 'development'), true);
        }
        return false;
    }

    /**
     * Verify the operator's reauthentication for the assisted confirmation.
     *
     * Returns true only if the POST carries the WordPress password of the
     * current user and wp_check_password() accepts it. Otherwise it sets the
     * notice, redirects and returns false (the caller exits). Each failure uses
     * up one attempt; at MAX_REAUTH_FAILURES the pending token is destroyed to
     * stop a hostile script's brute force.
     */
    private function verify_operator_reauth($redirect) {
        // The password is checked EXACTLY as received (sanitizing it would
        // break legitimate passwords and adds nothing: it is never stored or
        // printed).
        // phpcs:ignore WordPress.Security.ValidatedSanitizedInput,WordPress.Security.NonceVerification.Missing -- Caller handle_assisted_link_requests verifies siemwp_link_confirm nonce and manage_options before this password check; exact password is checked then discarded.
        $password = isset($_POST['siemwp_link_password']) ? (string) wp_unslash($_POST['siemwp_link_password']) : '';

        $user = wp_get_current_user();
        $ok   = $password !== ''
            && $user && $user->exists()
            && wp_check_password($password, $user->user_pass, $user->ID);

        if ($ok) {
            delete_transient($this->assisted_link_reauth_key());
            return true;
        }

        $failures = (int) get_transient($this->assisted_link_reauth_key()) + 1;
        if ($failures >= self::MAX_REAUTH_FAILURES) {
            // Fail closed: the ceremony ends. clear_pending_linking_token()
            // deletes the token AND the attempt counter, so nothing is left to
            // exchange or to probe.
            $this->clear_pending_linking_token();
            $this->set_assisted_link_notice('error', __('Too many failed confirmation attempts. The connection request was discarded — generate a new link from the panel.', 'siem-wordpress'));
        } else {
            set_transient($this->assisted_link_reauth_key(), $failures, 15 * MINUTE_IN_SECONDS);
            $this->set_assisted_link_notice('error', $password === ''
                ? __('Your WordPress password is required to confirm the connection.', 'siem-wordpress')
                : __('The password does not match your WordPress account. The connection was not authorized.', 'siem-wordpress'));
        }

        wp_safe_redirect($redirect);
        return false;
    }

    /**
     * Decides the storage mode for a pairing exactly like ajax_pair() does: if
     * disk is writable the operator never sees the choice; if it is not, they
     * must have picked the database fallback explicitly.
     *
     * @return array{mode: string|null, error: string}
     */
    private function resolve_storage_mode($storage_choice) {
        if (!class_exists('SIEMWP_Storage')) {
            return array('mode' => null, 'error' => '');
        }
        if (SIEMWP_Storage::is_disk_writable(true)) {
            return array('mode' => SIEMWP_Storage::MODE_DISK, 'error' => '');
        }
        if ($storage_choice === SIEMWP_Storage::MODE_DB) {
            return array('mode' => SIEMWP_Storage::MODE_DB, 'error' => '');
        }
        if ($storage_choice === SIEMWP_Storage::MODE_DISK) {
            return array('mode' => null, 'error' => __('Permission check failed for /siem-wordpress-data. Re-check permissions or pick the database fallback.', 'siem-wordpress'));
        }
        return array('mode' => null, 'error' => __('Choose a storage option (disk or database fallback) before connecting.', 'siem-wordpress'));
    }

    /**
     * Transient key for the pending linking token. Per USER, never per site: the
     * token belongs to the operator that opened the assisted connection, and two
     * administrators can be onboarding different panels at the same time.
     */
    private function assisted_link_token_key() {
        return 'siemwp_link_pending_' . get_current_user_id();
    }

    private function assisted_link_notice_key() {
        return 'siemwp_link_notice_' . get_current_user_id();
    }

    /** Counter of failed reauthentications of the assisted confirmation. */
    private function assisted_link_reauth_key() {
        return 'siemwp_link_reauth_fails_' . get_current_user_id();
    }

    /**
     * Stores the bearer server-side for 15 minutes (the token's own lifetime).
     * A stored token marks the START of a fresh ceremony, so the reauth strike
     * counter is reset here: this covers both the handoff of a brand-new link
     * and the network-failure restore path (where reauth already succeeded and
     * the counter is already 0, so the reset is a harmless no-op). Without this,
     * strikes from an abandoned ceremony would carry over and could burn the
     * operator's first legitimate attempt on the next connection.
     */
    private function store_pending_linking_token($token) {
        set_transient($this->assisted_link_token_key(), $token, 15 * MINUTE_IN_SECONDS);
        delete_transient($this->assisted_link_reauth_key());
    }

    /** Returns the pending bearer, re-validating its format on the way out. */
    private function get_pending_linking_token() {
        $stored = get_transient($this->assisted_link_token_key());
        return is_string($stored) ? $this->sanitize_linking_token($stored) : '';
    }

    /**
     * Discards the pending token AND the reauth strike counter: the ceremony is
     * over (success, reclaim before redeem, cancel), so the next one starts
     * clean. Tying the counter's lifecycle to the token is what keeps a stale
     * strike from an abandoned or cancelled ceremony from affecting a later one.
     */
    private function clear_pending_linking_token() {
        delete_transient($this->assisted_link_token_key());
        delete_transient($this->assisted_link_reauth_key());
    }

    private function set_assisted_link_notice($type, $message) {
        set_transient(
            $this->assisted_link_notice_key(),
            array('type' => ($type === 'success' ? 'success' : 'error'), 'message' => (string) $message),
            2 * MINUTE_IN_SECONDS
        );
    }

    /** Reads and clears the one-shot notice left by the redirect. */
    private function consume_assisted_link_notice() {
        $notice = get_transient($this->assisted_link_notice_key());
        if (!is_array($notice) || empty($notice['message'])) {
            return null;
        }
        delete_transient($this->assisted_link_notice_key());
        return array(
            'type'    => (isset($notice['type']) && $notice['type'] === 'success') ? 'success' : 'error',
            'message' => (string) $notice['message'],
        );
    }

    /**
     * Validates a raw linking token coming from the assisted-connection handoff
     * or from the server-side store. Tokens are single-use base64url strings of
     * 40-64 chars (43 typical). Returns the token, or '' when the format is
     * not plausible so the caller can fall back to the manual form.
     */
    private function sanitize_linking_token($raw) {
        if (!is_string($raw)) {
            return '';
        }
        $raw = trim($raw);
        return preg_match('/^[A-Za-z0-9_-]{40,64}$/', $raw) ? $raw : '';
    }

    /** Prefill helper: only a well-formed UUID may reach the Site ID input. */
    private function sanitize_prefill_site_id($raw) {
        if (!is_string($raw)) {
            return '';
        }
        $raw = trim($raw);
        return preg_match('/^[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i', $raw) ? $raw : '';
    }

    /** Prefill helper: only an 8-char base64-like code may reach the Pair Code input. */
    private function sanitize_prefill_pair_code($raw) {
        if (!is_string($raw)) {
            return '';
        }
        $raw = trim($raw);
        return preg_match('/^[A-Za-z0-9+\/=]{8}$/', $raw) ? $raw : '';
    }

    public function admin_page_alerts() {
        $this->set_default_tab('alerts');
        $this->admin_page();
    }

    public function admin_page_sync() {
        $this->set_default_tab('sync');
        $this->admin_page();
    }

    /** admin-post handler: stores the backend URL, rotation public key and panel origin. */
    public function handle_save_backend() {
        if (!current_user_can('manage_options')) {
            wp_die(esc_html__('You do not have permission to do this.', 'siem-wordpress'), '', array('response' => 403));
        }
        check_admin_referer('siemwp_save_backend', 'siemwp_backend_nonce');

        $invalid = false;
        $fields  = array(
            'siemwp_base_url'            => 'siemwp_normalize_base_url',
            'siemwp_rotation_public_key' => 'siemwp_normalize_rotation_key',
            'siemwp_panel_origin'        => 'siemwp_normalize_base_url',
        );
        foreach ($fields as $name => $normalizer) {
            if (!isset($_POST[$name])) {
                continue; // disabled field (constant-controlled) is not submitted
            }
            $raw   = trim((string) wp_unslash($_POST[$name]));
            $value = $raw === '' ? '' : call_user_func($normalizer, $raw);
            if ($raw !== '' && $value === '') {
                $invalid = true;
                continue;
            }
            update_option($name, $value, false);
        }
        if (isset($_POST['siemwp_base_url'])) {
            // A new backend deserves a fresh start for the circuit breaker.
            delete_option('siemwp_circuit_breaker');
        }

        wp_safe_redirect(add_query_arg('siemwp_backend_saved', $invalid ? 'invalid' : '1', admin_url('admin.php?page=siem-wordpress-settings')));
        exit;
    }

    /** Admin notice shown while no backend URL is configured. */
    public function show_backend_not_configured_notice() {
        if (!current_user_can('manage_options') || siemwp_backend_configured()) {
            return;
        }
        printf(
            '<div class="notice notice-warning siem-wordpress-visual-text"><p><strong>SIEM WordPress:</strong> %s <a href="%s">%s</a></p></div>',
            esc_html__('Configure your backend URL: the plugin makes no remote calls until one is set (SIEMWP_BASE_URL in wp-config.php or SIEM WordPress > Settings).', 'siem-wordpress'),
            esc_url(admin_url('admin.php?page=siem-wordpress-settings')),
            esc_html__('Open settings', 'siem-wordpress')
        );
    }

    public function admin_page_settings() {
        $this->set_default_tab('settings');
        $this->admin_page();
    }

    public function admin_page_mitigation() {
        $this->set_default_tab('mitigation');
        $this->admin_page();
    }

    public function admin_page_hardening() {
        $this->set_default_tab('hardening');
        $this->admin_page();
    }

    private function set_default_tab($tab) {
        $allowed_tabs = $this->get_allowed_tabs();

        if (in_array($tab, $allowed_tabs, true)) {
            $this->default_tab = $tab;
        }
    }

    private function get_active_tab() {
        $allowed_tabs = $this->get_allowed_tabs();
        $active_tab   = $this->default_tab;

        // Read "tab" from INPUT_GET instead of using $_GET directly
        $tab_raw = filter_input(INPUT_GET, 'tab', FILTER_SANITIZE_FULL_SPECIAL_CHARS);

        if (null !== $tab_raw) {
            // filter_input adds no magic quotes, but wp_unslash is harmless
            // here
            $requested_tab = sanitize_key(wp_unslash($tab_raw));

            if (in_array($requested_tab, $allowed_tabs, true)) {
                $active_tab = $requested_tab;
            }
        } else {
            // Same for "page"
            $page_raw = filter_input(INPUT_GET, 'page', FILTER_SANITIZE_FULL_SPECIAL_CHARS);

            if (null !== $page_raw) {
                $page_slug = sanitize_key(wp_unslash($page_raw));
                $tab_from_page = $this->map_page_to_tab($page_slug);

                if ($tab_from_page && in_array($tab_from_page, $allowed_tabs, true)) {
                    $active_tab = $tab_from_page;
                }
            }
        }

        return $active_tab;
    }

    private function map_page_to_tab($page_slug) {
        $map = array(
            'siem-wordpress' => 'dashboard',
            'siem-wordpress-alerts' => 'alerts',
            'siem-wordpress-mitigation' => 'mitigation',
            'siem-wordpress-hardening' => 'hardening',
            'siem-wordpress-sync' => 'sync',
            'siem-wordpress-settings' => 'settings',
        );

        return $map[$page_slug] ?? '';
    }

    private function get_allowed_tabs() {
        return array('dashboard', 'alerts', 'mitigation', 'hardening', 'sync', 'settings');
    }

    private function verify_admin_ajax_request($capability = 'manage_options') {
        if (!$this->is_runtime_supported()) {
            $message = function_exists('siemwp_unsupported_wp_message') ? siemwp_unsupported_wp_message() : 'Unsupported WordPress version.';
            wp_send_json_error($message);
            return false;
        }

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
    
    public function ajax_pair() {
        if (!$this->verify_admin_ajax_request()) {
            return;
        }

        // phpcs:disable WordPress.Security.NonceVerification.Missing -- Nonce is verified earlier in this handler (check_ajax_referer/verify_admin_ajax_request).
        $site_id = isset($_POST['site_id']) ? sanitize_text_field(wp_unslash($_POST['site_id'])) : '';
        $pair_code = isset($_POST['pair_code']) ? sanitize_text_field(wp_unslash($_POST['pair_code'])) : '';
        $public_ip_whitelist = isset($_POST['public_ip_whitelist']) ? sanitize_text_field(wp_unslash($_POST['public_ip_whitelist'])) : '';
        $storage_choice = isset($_POST['storage_mode']) ? sanitize_key(wp_unslash($_POST['storage_mode'])) : '';
        // phpcs:enable WordPress.Security.NonceVerification.Missing
        $public_ip_whitelist = trim($public_ip_whitelist);

        if (empty($site_id) || empty($pair_code)) {
            wp_send_json_error('Site ID and Pair Code required');
            return;
        }

        if ($public_ip_whitelist !== '' && !filter_var($public_ip_whitelist, FILTER_VALIDATE_IP)) {
            wp_send_json_error('Invalid public IP format');
            return;
        }

        // Decide storage mode for this pairing. If disk is writable now, force
        // disk_required (the operator never sees the choice in the UI). If disk
        // is not writable, the operator must have explicitly picked db_forced.
        $effective_mode = null;
        if (class_exists('SIEMWP_Storage')) {
            $disk_ok = SIEMWP_Storage::is_disk_writable(true);
            if ($disk_ok) {
                $effective_mode = SIEMWP_Storage::MODE_DISK;
            } else {
                if ($storage_choice === SIEMWP_Storage::MODE_DB) {
                    $effective_mode = SIEMWP_Storage::MODE_DB;
                } elseif ($storage_choice === SIEMWP_Storage::MODE_DISK) {
                    // Operator clicked disk but the probe still fails — ask for re-check.
                    wp_send_json_error('Permission check failed for /siem-wordpress-data. Re-check permissions or pick the database fallback.');
                    return;
                } else {
                    wp_send_json_error('Choose a storage option (disk or database fallback) before connecting.');
                    return;
                }
            }
        }

        $result = $this->pair_plugin($site_id, $pair_code, $public_ip_whitelist);
        if ($result['success']) {
            if ($effective_mode !== null && class_exists('SIEMWP_Storage')) {
                SIEMWP_Storage::set_mode($effective_mode);
            }
            $this->inventory_sync->perform_sync('initial');
            $this->siem_connector->send_heartbeat('online');
            $message = isset($result['message']) ? $this->sanitize_ajax_message($result['message']) : '';
            wp_send_json_success($message);
        } else {
            $message = isset($result['message']) ? $this->sanitize_ajax_message($result['message']) : 'Pairing failed.';
            wp_send_json_error($message);
        }
    }

    /**
     * AJAX endpoint for the setup screen: re-runs the disk write probe
     * (busts the 5-minute cache) and returns the fresh result so the UI
     * can move from the "choose fallback" state to the "all good" state
     * right after the operator chmods the directory.
     */
    public function ajax_storage_recheck() {
        if (!$this->verify_admin_ajax_request()) {
            return;
        }
        if (!class_exists('SIEMWP_Storage')) {
            wp_send_json_error('Storage helper unavailable');
            return;
        }
        SIEMWP_Storage::invalidate_disk_probe_cache();
        $writable = SIEMWP_Storage::is_disk_writable(true);
        wp_send_json_success(array('disk_writable' => $writable));
    }

    /**
     * AJAX endpoint for the diagnostic page: lets the operator manually flip
     * between disk_required and db_forced after pairing (e.g. they fixed perms
     * later, or want to opt into DB on a misbehaving host).
     */
    public function ajax_storage_set_mode() {
        if (!$this->verify_admin_ajax_request()) {
            return;
        }
        if (!class_exists('SIEMWP_Storage')) {
            wp_send_json_error('Storage helper unavailable');
            return;
        }
        // phpcs:disable WordPress.Security.NonceVerification.Missing -- verified above
        $mode = isset($_POST['mode']) ? sanitize_key(wp_unslash($_POST['mode'])) : '';
        // phpcs:enable
        if (!in_array($mode, array(SIEMWP_Storage::MODE_DISK, SIEMWP_Storage::MODE_DB), true)) {
            wp_send_json_error('Invalid mode');
            return;
        }
        if ($mode === SIEMWP_Storage::MODE_DISK && !SIEMWP_Storage::is_disk_writable(true)) {
            wp_send_json_error('Disk is not writable; cannot switch to disk mode.');
            return;
        }
        SIEMWP_Storage::set_mode($mode);
        wp_send_json_success(array('mode' => $mode));
    }

    /**
     * AJAX endpoint for the diagnostic page: triggers an immediate recovery
     * attempt (migrate DB-fallback rows back to disk). Useful right after
     * the operator chmods the directory, to skip waiting for the daily cron.
     */
    public function ajax_storage_recovery_now() {
        if (!$this->verify_admin_ajax_request()) {
            return;
        }
        if (!class_exists('SIEMWP_Storage')) {
            wp_send_json_error('Storage helper unavailable');
            return;
        }
        $result = SIEMWP_Storage::attempt_recovery();
        wp_send_json_success($result);
    }
    
    public function ajax_unpair() {
        if ( ! $this->verify_admin_ajax_request() ) {
            return;
        }

        // SOFT UNPAIR: keep credentials alive so the SIEM panel can reconnect
        // remotely (remote_reactivate over
        // /siem-wordpress/v1/receive-mitigation) without the operator having to
        // come back to the WP admin and re-pair.
        //
        // unpair_plugin('manual') already:
        //   - notifies the SIEM via /unpair-plugin
        //   - sets siemwp_config['status'] = 'inactive' + unpaired_at + unpair_reason
        // That's enough to:
        //   - check_heartbeat() and heartbeat_safety_net() bail out on the
        //     status guard, so the plugin stops sending heartbeats.
        //   - verify_siem_request() keeps validating because it only checks
        //     for credentials existence, not status — REST endpoints stay
        //     reachable.
        // For a hard purge the operator can either delete the plugin entirely
        // (uninstall.php with siemwp_uninstall_full_purge=1) or have the SIEM
        // remove the site (perform_remote_disconnect wipes everything).
        // unpair_plugin() ALWAYS stores the local state, whether or not it
        // reaches Core, so 'success' here means "the plugin is disconnected"
        // and 'siem_notified' tells whether the panel already knows.
        $unpair_result = $this->unpair_plugin('manual');
        $siem_notified = !empty($unpair_result['siem_notified']);

        if (!$siem_notified) {
            siemwp_log('[SIEM WordPress] Warning: Could not notify SIEM of manual unpair: ' . ($unpair_result['error'] ?? 'Unknown error'));
        }

        // Notify SIEM of the offline transition so the panel reflects it now.
        $this->siem_connector->send_heartbeat('offline');

        // Stop crons that depend on an active pairing. Credentials and the
        // pairing-lock backup stay intact deliberately (see comment above).
        $this->inventory_sync->cleanup();
        $this->cancel_siem_crons();

        // Stop the panel-managed protections too: while disconnected the WP
        // admin shows the setup screen, so hardening and blocked IPs would
        // keep enforcing with no page left to switch them off.
        $this->shutdown_managed_protections();

        // The local state is authoritative for the operator; if the panel has
        // not been told, say so.
        wp_send_json_success(array(
            'message'       => $siem_notified
                ? __('Plugin disconnected from SIEM WordPress.', 'siem-wordpress')
                : __('Plugin disconnected on this site. We could not reach the SIEM WordPress panel, so it may take a few minutes to show there.', 'siem-wordpress'),
            'siem_notified' => $siem_notified,
        ));
    }
    
    public function ajax_mark_viewed() {
        if ( ! $this->verify_admin_ajax_request() ) {
            return;
        }

        // phpcs:disable WordPress.Security.NonceVerification.Missing -- Nonce is verified earlier in this handler via verify_admin_ajax_request().
        $alert_id = isset($_POST['alert_id']) ? sanitize_text_field(wp_unslash($_POST['alert_id'])) : '';
        $mark_all = isset($_POST['mark_all']) ? rest_sanitize_boolean(wp_unslash($_POST['mark_all'])) : false;
        // phpcs:enable WordPress.Security.NonceVerification.Missing

        if ( ! $mark_all && empty($alert_id) ) {
            wp_send_json_error('Alert ID required');
            return;
        }

        if ($mark_all) {
            $this->alert_manager->mark_all_as_viewed();
        } else {
            $this->alert_manager->mark_alert_as_viewed($alert_id);
        }
        
        wp_send_json_success('Alert marked as viewed');
    }
    
    public function ajax_clear_alerts() {
        if ( ! $this->verify_admin_ajax_request() ) {
            return;
        }
        
        $this->alert_manager->clear_all_alerts();
        wp_send_json_success('Alerts cleared');
    }
    
    public function ajax_test_connection() {
        if ( ! $this->verify_admin_ajax_request() ) {
            return;
        }
        
        $result = $this->siem_connector->test_connection();

        if ($result['success']) {
            $message = isset($result['message']) ? $this->sanitize_ajax_message($result['message']) : 'Connection successful!';
            wp_send_json_success($message);
        } else {
            $error = isset($result['error']) ? $this->sanitize_ajax_message($result['error']) : 'Unknown error';
            $error_message = sprintf('Connection failed: %s', $error);
            wp_send_json_error($error_message);
        }
    }
    
    public function ajax_get_alerts() {
        if ( ! $this->verify_admin_ajax_request() ) {
            return;
        }

        // phpcs:disable WordPress.Security.NonceVerification.Missing -- Nonce is verified earlier in this handler via verify_admin_ajax_request().
        $limit = isset($_POST['limit']) ? absint(wp_unslash($_POST['limit'])) : 50;
        $filter = isset($_POST['filter']) ? sanitize_text_field(wp_unslash($_POST['filter'])) : 'all';
        // phpcs:enable WordPress.Security.NonceVerification.Missing
        
        $alerts = $this->alert_manager->get_alerts($limit, $filter);
        wp_send_json_success($alerts);
    }

    public function ajax_sync_inventory() {
        if ( ! $this->verify_admin_ajax_request() ) {
            return;
        }
        
        $result = $this->inventory_sync->perform_sync('manual');

        if ($result['success']) {
            wp_send_json_success('Inventory synchronized successfully');
        } else {
            $error = isset($result['error']) ? $this->sanitize_ajax_message($result['error']) : 'Unknown error';
            wp_send_json_error(sprintf('Synchronization failed: %s', $error));
        }
    }

    public function ajax_retry_alert() {
        if ( ! $this->verify_admin_ajax_request() ) {
            return;
        }

        // phpcs:disable WordPress.Security.NonceVerification.Missing -- Nonce is verified earlier in this handler via verify_admin_ajax_request().
        $alert_id = isset($_POST['alert_id']) ? sanitize_text_field(wp_unslash($_POST['alert_id'])) : '';
        // phpcs:enable WordPress.Security.NonceVerification.Missing
        
        if (empty($alert_id)) {
            wp_send_json_error('Alert ID required');
            return;
        }
        
        // Load alert base class if needed
        if (!class_exists('SIEMWP_Alert_Base')) {
            $alerts_dir = siemwp_plugin_path('includes/alerts/');
            if (file_exists($alerts_dir . 'class-alert-base.php')) {
                require_once $alerts_dir . 'class-alert-base.php';
            }
        }
        
        $result = SIEMWP_Alert_Base::retry_single_alert($alert_id);

        if ($result['success']) {
            $message = isset($result['message']) ? $this->sanitize_ajax_message($result['message']) : 'Alert retried successfully';
            wp_send_json_success($message);
        } else {
            $error = isset($result['error']) ? $this->sanitize_ajax_message($result['error']) : 'Unknown error';
            wp_send_json_error($error);
        }
    }

    public function ajax_retry_all_failed() {
        if ( ! $this->verify_admin_ajax_request() ) {
            return;
        }
        
        // Load alert base class if needed
        if (!class_exists('SIEMWP_Alert_Base')) {
            $alerts_dir = siemwp_plugin_path('includes/alerts/');
            if (file_exists($alerts_dir . 'class-alert-base.php')) {
                require_once $alerts_dir . 'class-alert-base.php';
            }
        }
        
        $result = SIEMWP_Alert_Base::retry_all_failed_alerts();

        if ($result['success']) {
            $message = isset($result['message']) ? $this->sanitize_ajax_message($result['message']) : 'Alerts retried successfully';
            wp_send_json_success($message);
        } else {
            wp_send_json_error('Failed to retry alerts');
        }
    }
    
    // -------------------------------------------------------------------------
    // Push Trigger Update
    // -------------------------------------------------------------------------

    /**
     * Handle push_trigger_update: update specific or all plugins/themes on demand.
     *
     * @param array $body Decoded JSON payload from the SIEM.
     * @return array Structured response with per-component results.
     */
    private function apply_push_trigger_update( $body ) {
        require_once ABSPATH . 'wp-admin/includes/class-wp-upgrader.php';

        // Share WordPress's automatic-updater lock so a remote command cannot
        // replace plugin/theme files while native background updates run.
        if ( ! WP_Upgrader::create_lock( 'auto_updater' ) ) {
            $message = 'Another update is in progress. Retry after it finishes.';
            $results = array();
            // Report only real explicitly requested components. A whole-site
            // request has no resolved target list until the lock is acquired.
            $components = isset( $body['components'] ) && is_array( $body['components'] ) ? $body['components'] : array();
            foreach ( $components as $component ) {
                if ( ! is_array( $component ) || empty( $component['slug'] ) || ! is_string( $component['slug'] )
                    || ! isset( $component['type'] ) || ! in_array( $component['type'], array( 'plugin', 'theme' ), true ) ) {
                    continue;
                }
                $results[] = array(
                    'slug'      => sanitize_text_field( $component['slug'] ),
                    'type'      => $component['type'],
                    'status'    => 'failed',
                    'error'     => $message,
                    'code'      => 'update_in_progress',
                    'retryable' => true,
                );
            }
            return array(
                'success'        => false,
                'retryable'      => true,
                'error_code'     => 'update_in_progress',
                'error'          => $message,
                'message'        => $message,
                'results'        => $results,
                'updated_count'  => 0,
                'failed_count'   => max( 1, count( $results ) ),
                'skipped_count'  => 0,
                'sync_triggered' => false,
            );
        }

        try {
            return $this->perform_push_trigger_update( $body );
        } finally {
            // Only a request that acquired the lock reaches this block.
            WP_Upgrader::release_lock( 'auto_updater' );
            if ( class_exists( 'SIEMWP_Plugin_Change_Alert' ) ) {
                SIEMWP_Plugin_Change_Alert::set_siem_update_mode( false );
            }
            if ( class_exists( 'SIEMWP_Theme_Change_Alert' ) ) {
                SIEMWP_Theme_Change_Alert::set_siem_update_mode( false );
            }
        }
    }

    /** Execute a remote update only while apply_push_trigger_update owns the lock. */
    private function perform_push_trigger_update( $body ) {
        // Normalize boolean flags from the external payload.
        // filter_var handles JSON booleans (true/false), integers (1/0),
        // and defensive strings ("true"/"false") uniformly, so a SIEM that
        // mistakenly sends the string "false" is still interpreted correctly.
        $flag_auto_trigger  = filter_var( isset( $body['auto_trigger']  ) ? $body['auto_trigger']  : false, FILTER_VALIDATE_BOOLEAN );
        $flag_initial_scan  = filter_var( isset( $body['initial_scan']  ) ? $body['initial_scan']  : false, FILTER_VALIDATE_BOOLEAN );
        $flag_update_all    = filter_var( isset( $body['update_all']    ) ? $body['update_all']    : false, FILTER_VALIDATE_BOOLEAN );

        // Determine origin so events carry the right triggered_by value
        $triggered_by = $flag_auto_trigger ? 'siem_auto_update' : 'siem_manual';

        // 1. Persist exclusions so the auto-update cron also respects them
        $exclusions = isset( $body['exclusions'] ) && is_array( $body['exclusions'] )
            ? $body['exclusions']
            : array();
        update_option( 'siemwp_update_exclusions', $exclusions );

        // 2. Load WP upgrader infrastructure (required in REST API context)
        require_once ABSPATH . 'wp-admin/includes/plugin.php';
        require_once ABSPATH . 'wp-admin/includes/update.php';
        require_once ABSPATH . 'wp-admin/includes/file.php';
        require_once ABSPATH . 'wp-admin/includes/misc.php';
        require_once ABSPATH . 'wp-admin/includes/class-wp-upgrader.php';
        require_once ABSPATH . 'wp-admin/includes/theme.php';
        WP_Filesystem();

        // 3. Refresh update cache when requested
        if ( $flag_initial_scan ) {
            wp_update_plugins();
            wp_update_themes();
        }

        // 4. Build the work list [['slug' => ..., 'type' => 'plugin'|'theme']]
        $to_update = array();

        if ( $flag_update_all || $flag_auto_trigger ) {
            // Optional filter: restrict to a single component type
            $component_type = isset( $body['component_type'] ) ? sanitize_text_field( $body['component_type'] ) : '';

            if ( $component_type !== 'theme' ) {
                foreach ( get_plugin_updates() as $plugin_file => $data ) {
                    $slug = dirname( $plugin_file );
                    if ( $slug === '.' ) {
                        // Single-file plugin (e.g. hello-dolly.php) — use filename without extension
                        $slug = basename( $plugin_file, '.php' );
                    }
                    $to_update[] = array( 'slug' => $slug, 'type' => 'plugin' );
                }
            }

            if ( $component_type !== 'plugin' ) {
                foreach ( array_keys( get_theme_updates() ) as $theme_slug ) {
                    $to_update[] = array( 'slug' => $theme_slug, 'type' => 'theme' );
                }
            }
        } elseif ( ! empty( $body['components'] ) && is_array( $body['components'] ) ) {
            foreach ( $body['components'] as $component ) {
                if ( empty( $component['slug'] ) || empty( $component['type'] ) ) {
                    continue;
                }
                $to_update[] = array(
                    'slug' => sanitize_text_field( $component['slug'] ),
                    'type' => sanitize_text_field( $component['type'] ),
                );
            }
        }

        // 5. Build exclusion lookup set
        $excluded = array();
        foreach ( $exclusions as $ex ) {
            if ( ! empty( $ex['component_slug'] ) && ! empty( $ex['component_type'] ) ) {
                $excluded[ $ex['component_type'] . ':' . $ex['component_slug'] ] = true;
            }
        }

        // 6. Process updates
        // Suppress the generic plugin_change / theme_change alerts during SIEM-triggered upgrades
        if ( class_exists( 'SIEMWP_Plugin_Change_Alert' ) ) {
            SIEMWP_Plugin_Change_Alert::set_siem_update_mode( true );
        }
        if ( class_exists( 'SIEMWP_Theme_Change_Alert' ) ) {
            SIEMWP_Theme_Change_Alert::set_siem_update_mode( true );
        }

        $results  = array();
        $updated  = 0;
        $failed   = 0;
        $skipped  = 0;
        $skin     = new Automatic_Upgrader_Skin();

        // Save the update transients BEFORE the loop.
        // upgrader_process_complete fires wp_clean_plugins_cache() after each upgrade,
        // which deletes the update_plugins transient. Without restoring it, the second
        // Plugin_Upgrader::upgrade() call finds an empty transient and returns false.
        $saved_plugin_transient = get_site_transient( 'update_plugins' );
        $saved_theme_transient  = get_site_transient( 'update_themes' );

        foreach ( $to_update as $component ) {
            $slug = $component['slug'];
            $type = $component['type'];

            if ( isset( $excluded[ $type . ':' . $slug ] ) ) {
                $results[] = array( 'slug' => $slug, 'type' => $type, 'status' => 'skipped', 'reason' => 'excluded' );
                $skipped++;
                continue;
            }

            // This plugin must never update itself: its files are loaded in the current
            // request and replacing them mid-execution can cause fatal errors or leave
            // the firewall bootstrap in an inconsistent state.
            if ( $type === 'plugin' && $slug === dirname( plugin_basename( siemwp_plugin_path( 'siem-wordpress.php' ) ) ) ) {
                $results[] = array( 'slug' => $slug, 'type' => $type, 'status' => 'skipped', 'reason' => 'self' );
                $skipped++;
                continue;
            }

            if ( $type === 'plugin' ) {
                $plugin_file = $this->get_plugin_file_by_slug( $slug );

                if ( ! $plugin_file ) {
                    $results[] = array( 'slug' => $slug, 'type' => $type, 'status' => 'failed', 'error' => 'Plugin not found' );
                    $failed++;
                    continue;
                }

                // Restore transient so Plugin_Upgrader::upgrade() finds the entry
                // (a previous upgrade may have cleared it via wp_clean_plugins_cache)
                set_site_transient( 'update_plugins', $saved_plugin_transient );

                $plugin_data  = get_plugin_data( WP_PLUGIN_DIR . '/' . $plugin_file, false, false );
                $old_version  = isset( $plugin_data['Version'] ) ? $plugin_data['Version'] : 'unknown';

                $upgrader = new Plugin_Upgrader( $skin );
                $result   = $upgrader->upgrade( $plugin_file );

                if ( $result === true ) {
                    wp_cache_delete( 'plugins', 'plugins' );
                    $plugin_data_new = get_plugin_data( WP_PLUGIN_DIR . '/' . $plugin_file, false, false );
                    $new_version     = isset( $plugin_data_new['Version'] ) ? $plugin_data_new['Version'] : 'unknown';
                    $results[]       = array( 'slug' => $slug, 'type' => $type, 'status' => 'updated', 'old_version' => $old_version, 'new_version' => $new_version );
                    $updated++;
                    $this->send_manual_update_event( 'plugin', $slug, $plugin_file, $old_version, $new_version, $triggered_by );
                    $this->send_outdated_resolved_event( 'plugin', $slug, $triggered_by );
                } else {
                    $error = 'Update failed';
                    if ( is_wp_error( $result ) ) {
                        $error = $result->get_error_message();
                    } elseif ( $result === null ) {
                        $error = 'Filesystem not accessible';
                    }
                    $results[] = array( 'slug' => $slug, 'type' => $type, 'status' => 'failed', 'error' => $error );
                    $failed++;
                    $this->send_update_failed_event( 'plugin', $slug, $old_version, $error, $triggered_by );
                }

            } elseif ( $type === 'theme' ) {
                // Restore transient so Theme_Upgrader::upgrade() finds the entry
                set_site_transient( 'update_themes', $saved_theme_transient );

                $theme       = wp_get_theme( $slug );
                $old_version = $theme->exists() ? $theme->get( 'Version' ) : 'unknown';

                $upgrader = new Theme_Upgrader( $skin );
                $result   = $upgrader->upgrade( $slug );

                if ( $result === true ) {
                    wp_clean_themes_cache();
                    $theme_new   = wp_get_theme( $slug );
                    $new_version = $theme_new->exists() ? $theme_new->get( 'Version' ) : 'unknown';
                    $results[]   = array( 'slug' => $slug, 'type' => $type, 'status' => 'updated', 'old_version' => $old_version, 'new_version' => $new_version );
                    $updated++;
                    $this->send_manual_update_event( 'theme', $slug, $slug, $old_version, $new_version, $triggered_by );
                    $this->send_outdated_resolved_event( 'theme', $slug, $triggered_by );
                } else {
                    $error = 'Update failed';
                    if ( is_wp_error( $result ) ) {
                        $error = $result->get_error_message();
                    } elseif ( $result === null ) {
                        $error = 'Filesystem not accessible';
                    }
                    $results[] = array( 'slug' => $slug, 'type' => $type, 'status' => 'failed', 'error' => $error );
                    $failed++;
                    $this->send_update_failed_event( 'theme', $slug, $old_version, $error, $triggered_by );
                }
            }
        }

        // Restore normal alert behaviour
        if ( class_exists( 'SIEMWP_Plugin_Change_Alert' ) ) {
            SIEMWP_Plugin_Change_Alert::set_siem_update_mode( false );
        }
        if ( class_exists( 'SIEMWP_Theme_Change_Alert' ) ) {
            SIEMWP_Theme_Change_Alert::set_siem_update_mode( false );
        }

        // 7. Inventory sync — runs immediately so Supabase reflects new versions.
        // After doing it, cancel any deferred sync that handle_updates may have queued
        // for the same upgrade batch to avoid a duplicate request 60 s later.
        $sync_triggered = false;
        if ( $updated > 0 ) {
            $sync_result    = $this->inventory_sync->perform_sync( 'manual' );
            $sync_triggered = ! empty( $sync_result['success'] );
            wp_clear_scheduled_hook( SIEMWP_Inventory_Sync::DEFERRED_SYNC_HOOK );
        }

        return array(
            'success'        => true,
            'results'        => $results,
            'updated_count'  => $updated,
            'failed_count'   => $failed,
            'skipped_count'  => $skipped,
            'sync_triggered' => $sync_triggered,
        );
    }

    /**
     * Find the plugin file path (relative to WP_PLUGIN_DIR) from a plugin slug.
     *
     * @param string $slug Directory name / slug (e.g. "akismet")
     * @return string|null Plugin file path or null if not found.
     */
    private function get_plugin_file_by_slug( $slug ) {
        foreach ( get_plugins() as $plugin_file => $plugin_data ) {
            if ( dirname( $plugin_file ) === $slug ) {
                return $plugin_file;
            }
        }
        // Single-file plugin (e.g. hello-dolly.php)
        if ( file_exists( WP_PLUGIN_DIR . '/' . $slug . '.php' ) ) {
            return $slug . '.php';
        }
        return null;
    }

    /**
     * Build and send a canonical plugin_update/theme_update event to the SIEM.
     *
     * @param string $component_type 'plugin' or 'theme'
     * @param string $slug           Component slug
     * @param string $identifier     Plugin file path or theme slug (used in source.path)
     * @param string $old_version    Version before update
     * @param string $new_version    Version after update
     */
    private function send_manual_update_event( $component_type, $slug, $identifier, $old_version, $new_version, $triggered_by = 'siem_manual' ) {
        if ( $triggered_by === 'siem_auto_update' ) {
            $event_type  = $component_type === 'plugin' ? 'system_auto_update_plugin' : 'system_auto_update_theme';
            $update_mode = 'automatic';
        } else {
            $event_type  = $component_type === 'plugin' ? 'system_manual_update_plugin' : 'system_manual_update_theme';
            $update_mode = 'manual';
        }

        $config  = get_option( 'siemwp_config', array() );
        $site_id = isset( $config['site_id'] ) ? $config['site_id'] : '';
        $domain  = (string) wp_parse_url( home_url(), PHP_URL_HOST );

        $event = array(
            'type'           => $event_type,
            'schema_version' => '1.0',
            'event_version'  => '1.0',
            'event_uuid'     => wp_generate_uuid4(),
            'site_id'        => $site_id,
            'domain'         => $domain,
            'event_type'     => $event_type,
            'severity'       => 'info',
            'occurred_at'    => gmdate( 'c' ),
            'detected_at'    => gmdate( 'c' ),
            'dedup_key'      => $event_type . ':' . $site_id . ':' . $slug . ':' . $update_mode . ':' . gmdate( 'Y-m-d-H-i' ),
            'summary'        => sprintf(
                '%s %s updated from %s to %s',
                ucfirst( $component_type ), $slug, $old_version, $new_version
            ),
            'description'    => sprintf(
                '%s updated the %s "%s" from version %s to version %s on %s.',
                $triggered_by === 'siem_auto_update' ? 'Automatic updates' : 'The SIEM',
                $component_type, $slug, $old_version, $new_version, $domain
            ),
            'source'         => array( 'path' => $identifier ),
            'details'        => array(
                'component_type' => $component_type,
                'component_slug' => $slug,
                'version_old'    => $old_version,
                'version_new'    => $new_version,
                'auto_update'    => $update_mode === 'automatic',
                'update_mode'    => $update_mode,
                'triggered_by'   => $triggered_by,
            ),
            'remediation'    => array(
                'summary' => 'Check that the site works correctly after the update.',
                'steps'   => array(
                    'Review the website to confirm that it works normally',
                    'Read the changelog of the new version',
                ),
            ),
            'ui'    => array( 'group' => 'System', 'icon' => 'refresh-cw', 'color' => 'blue' ),
            'trace' => array(
                'plugin_version'    => defined( 'SIEMWP_VERSION' ) ? SIEMWP_VERSION : 'unknown',
                'wordpress_version' => get_bloginfo( 'version' ),
                'php_version'       => PHP_VERSION,
            ),
        );

        siemwp_log( '[SIEM WordPress] Sending update event: ' . $event_type . ' (' . $update_mode . ') for ' . $slug );
        SIEMWP_SIEM_Connector::get_instance()->send_alert( $event );
    }

    /**
     * Send a resolution event to close the open plugin_outdated / theme_outdated
     * alert in the SIEM after a successful update.
     *
     * @param string $component_type 'plugin' or 'theme'
     * @param string $slug           Component slug
     * @param string $triggered_by   Origin of the update ('siem_manual' | 'siem_auto_update')
     */
    private function send_outdated_resolved_event( $component_type, $slug, $triggered_by = 'siem_manual' ) {
        $internal_type   = $component_type === 'plugin' ? 'plugin_outdated_resolved' : 'theme_outdated_resolved';
        $siem_event_type = $component_type === 'plugin' ? 'plugin_outdated' : 'theme_outdated';

        $config  = get_option( 'siemwp_config', array() );
        $site_id = isset( $config['site_id'] ) ? $config['site_id'] : '';
        $domain  = (string) wp_parse_url( home_url(), PHP_URL_HOST );

        $event = array(
            'type'           => $internal_type,
            'schema_version' => '1.0',
            'event_version'  => '1.0',
            'event_uuid'     => wp_generate_uuid4(),
            'site_id'        => $site_id,
            'domain'         => $domain,
            'event_type'     => $siem_event_type,
            'status'         => 'resolved',
            'severity'       => 'info',
            'occurred_at'    => gmdate( 'c' ),
            'detected_at'    => gmdate( 'c' ),
            'dedup_key'      => $siem_event_type . ':' . $site_id . ':' . $slug,
            'summary'        => sprintf( '%s %s was updated and is no longer outdated.', ucfirst( $component_type ), $slug ),
            'source'         => array( 'path' => $slug ),
            'details'        => array(
                'component_type' => $component_type,
                'component_slug' => $slug,
                'resolved_by'    => $triggered_by,
            ),
            'ui' => array( 'group' => 'System', 'icon' => 'check-circle', 'color' => 'green' ),
        );

        siemwp_log( '[SIEM WordPress] Sending outdated-resolved event for ' . $component_type . ' ' . $slug );
        SIEMWP_SIEM_Connector::get_instance()->send_alert( $event );
    }

    /**
     * Send a failure event to the SIEM when an update could not be applied.
     *
     * @param string $component_type 'plugin' or 'theme'
     * @param string $slug           Component slug
     * @param string $old_version    Version that was installed when the update was attempted
     * @param string $error          Error message
     * @param string $triggered_by   Origin ('siem_auto_update' | 'siem_manual')
     */
    private function send_update_failed_event( $component_type, $slug, $old_version, $error, $triggered_by = 'siem_manual' ) {
        $event_type  = $component_type === 'plugin' ? 'system_auto_update_plugin' : 'system_auto_update_theme';
        $config      = get_option( 'siemwp_config', array() );
        $site_id     = isset( $config['site_id'] ) ? $config['site_id'] : '';
        $domain      = (string) wp_parse_url( home_url(), PHP_URL_HOST );

        $event = array(
            'type'           => $event_type,
            'schema_version' => '1.0',
            'event_version'  => '1.0',
            'event_uuid'     => wp_generate_uuid4(),
            'site_id'        => $site_id,
            'domain'         => $domain,
            'event_type'     => $event_type,
            'severity'       => 'medium',
            'occurred_at'    => gmdate( 'c' ),
            'detected_at'    => gmdate( 'c' ),
            'dedup_key'      => $event_type . ':failed:' . $site_id . ':' . $slug . ':' . gmdate( 'Y-m-d-H-i' ),
            'summary'        => sprintf( 'Failed to update %s "%s" from v%s', $component_type, $slug, $old_version ),
            'source'         => array( 'path' => $slug ),
            'details'        => array(
                'component_type' => $component_type,
                'component_slug' => $slug,
                'version_old'    => $old_version,
                'result'         => 'failed',
                'error'          => $error,
                'trigger'        => $triggered_by === 'siem_auto_update' ? 'siem_hourly_auto_check' : 'siem_manual',
            ),
            'ui'    => array( 'group' => 'System', 'icon' => 'alert-triangle', 'color' => 'orange' ),
            'trace' => array(
                'plugin_version'    => defined( 'SIEMWP_VERSION' ) ? SIEMWP_VERSION : 'unknown',
                'wordpress_version' => get_bloginfo( 'version' ),
                'php_version'       => PHP_VERSION,
            ),
        );

        siemwp_log( '[SIEM WordPress] Sending update-failed event for ' . $component_type . ' ' . $slug . ': ' . $error );
        SIEMWP_SIEM_Connector::get_instance()->send_alert( $event );
    }

    // -------------------------------------------------------------------------

    public function ajax_save_auto_update() {
        if ( ! $this->verify_admin_ajax_request() ) {
            return;
        }

        if ( ! current_user_can( 'manage_options' ) ) {
            wp_send_json_error( 'Insufficient permissions' );
            return;
        }

        // phpcs:disable WordPress.Security.NonceVerification.Missing -- Nonce is verified earlier in this handler via verify_admin_ajax_request().
        $plugins_on = isset( $_POST['auto_update_plugins'] ) && $_POST['auto_update_plugins'] === '1';
        $themes_on  = isset( $_POST['auto_update_themes'] )  && $_POST['auto_update_themes']  === '1';
        // phpcs:enable WordPress.Security.NonceVerification.Missing

        // Read previous state BEFORE saving so we know what changed
        $prev_plugins_on = get_option( 'siemwp_auto_update_plugins', '0' ) === '1';
        $prev_themes_on  = get_option( 'siemwp_auto_update_themes',  '0' ) === '1';

        update_option( 'siemwp_auto_update_plugins', $plugins_on ? '1' : '0' );
        update_option( 'siemwp_auto_update_themes',  $themes_on  ? '1' : '0' );

        siemwp_log( '[SIEM WordPress] Auto-update settings saved: plugins=' . ( $plugins_on ? '1' : '0' ) . ' themes=' . ( $themes_on ? '1' : '0' ) );

        $immediate_result = array(
            'updated'        => array(),
            'failed'         => array(),
            'skipped'        => array(),
            'updated_count'  => 0,
            'failed_count'   => 0,
            'skipped_count'  => 0,
            'sync_triggered' => false,
        );

        // Only trigger immediate updates for types that are NEWLY being enabled.
        // Disabling a type, or keeping an already-enabled type ON, does not re-run updates.
        $newly_plugins = $plugins_on && ! $prev_plugins_on;
        $newly_themes  = $themes_on  && ! $prev_themes_on;

        if ( $newly_plugins || $newly_themes ) {
            $component_type = ( $newly_plugins && $newly_themes ) ? null : ( $newly_plugins ? 'plugin' : 'theme' );
            $immediate_result = $this->apply_push_trigger_update( array(
                'update_all'     => true,
                'initial_scan'   => true,
                'auto_trigger'   => true,
                'component_type' => $component_type,
                'exclusions'     => array(),
            ) );
        }

        // Notify SIEM about the state change (Plugin → SIEM direction)
        $current_user = wp_get_current_user();
        $this->send_auto_update_state_event( $plugins_on, $themes_on, 'wordpress_admin', $current_user->user_login );

        wp_send_json_success( array(
            'auto_update_plugins' => $plugins_on ? '1' : '0',
            'auto_update_themes'  => $themes_on  ? '1' : '0',
            'immediate_update'    => $immediate_result,
        ) );
    }

    /**
     * Send a canonical event to the SIEM when auto-update state changes from the WP admin.
     * Not called when the change originates from the SIEM (to avoid loops).
     */
    private function send_auto_update_state_event( $plugins_on, $themes_on, $changed_by = 'wordpress_admin', $admin_user = '' ) {
        $config  = get_option( 'siemwp_config', array() );
        $site_id = isset( $config['site_id'] ) ? $config['site_id'] : '';
        $domain  = wp_parse_url( home_url(), PHP_URL_HOST );

        $active_scopes = array();
        if ( $plugins_on ) { $active_scopes[] = 'plugins'; }
        if ( $themes_on )  { $active_scopes[] = 'themes'; }
        $any_on = $plugins_on || $themes_on;

        // Use precise wording: "enabled" only when ALL scopes are ON,
        // "disabled" when ALL are OFF, "changed" for partial changes.
        if ( $plugins_on && $themes_on ) {
            $state = 'enabled';
        } elseif ( ! $plugins_on && ! $themes_on ) {
            $state = 'disabled';
        } else {
            $state = 'changed';
        }

        $summary = 'Automatic updates ' . $state . ' from the WordPress dashboard'
            . ( ! empty( $active_scopes ) ? ' (' . implode( ', ', $active_scopes ) . ')' : '' );

        $event = array(
            'type'           => 'auto_update_state_changed',
            'schema_version' => '1.0',
            'event_version'  => '1.0',
            'event_uuid'     => wp_generate_uuid4(),
            'site_id'        => $site_id,
            'domain'         => $domain,
            'event_type'     => 'system.auto_update_state_changed',
            'severity'       => 'info',
            'occurred_at'    => gmdate( 'c' ),
            'detected_at'    => gmdate( 'c' ),
            'dedup_key'      => 'system.auto_update_state_changed:' . $site_id . ':p=' . ( $plugins_on ? '1' : '0' ) . ':t=' . ( $themes_on ? '1' : '0' ) . ':' . gmdate( 'Y-m-d-H-i' ),
            'summary'        => $summary,
            'description'    => sprintf(
                'Administrator "%s" %s automatic updates on %s. Plugins: %s | Themes: %s.',
                $admin_user,
                $state,
                $domain,
                $plugins_on ? 'ON' : 'OFF',
                $themes_on  ? 'ON' : 'OFF'
            ),
            'details' => array(
                'auto_update_plugins' => $plugins_on,
                'auto_update_themes'  => $themes_on,
                'active_scopes'       => $active_scopes,
                'changed_by'          => $changed_by,
                'admin_user'          => $admin_user,
            ),
            'remediation' => array(
                'summary' => 'Informational event, no action required.',
                'steps'   => array(),
            ),
            'ui'    => array( 'group' => 'System', 'icon' => 'refresh-cw', 'color' => $any_on ? 'green' : 'slate' ),
            'trace' => array( 'plugin_version' => SIEMWP_VERSION, 'wp_version' => get_bloginfo( 'version' ) ),
        );

        siemwp_log( '[SIEM WordPress] Sending auto_update_state_changed event. plugins=' . ( $plugins_on ? '1' : '0' ) . ' themes=' . ( $themes_on ? '1' : '0' ) );
        SIEMWP_SIEM_Connector::get_instance()->send_alert( $event );
    }

    private function pair_plugin($site_id, $pair_code, $public_ip_whitelist = '') {
        if (!preg_match('/^[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i', $site_id)) {
            return array('success' => false, 'message' => 'Invalid Site ID format');
        }
        
        if (strlen($pair_code) !== 8) {
            return array('success' => false, 'message' => 'Pair Code must be 8 characters');
        }
        
        $whitelist_ips = array('127.0.0.1', '::1');
        if ($public_ip_whitelist !== '' && filter_var($public_ip_whitelist, FILTER_VALIDATE_IP)) {
            $whitelist_ips[] = $public_ip_whitelist;
        }
        $whitelist_ips = array_values(array_unique($whitelist_ips));

        $args = array(
            'body' => json_encode(array(
                'site_id' => $site_id,
                'pair_code' => $pair_code,
                'plugin_version' => SIEMWP_VERSION,
                'wordpress_version' => get_bloginfo('version'),
                'php_version' => PHP_VERSION,
                'site_url' => get_site_url(),
                'home_url' => home_url(),
                'whitelist_ips' => $whitelist_ips,
                'organization_whitelist_version' => 1,
            )),
            'headers' => array('Content-Type' => 'application/json'),
            'timeout' => 30,
            'redirection' => 0,
            'sslverify' => true
        );

        $response = wp_remote_post(siemwp_base_url() . '/pair-plugin', $args);

        if (is_wp_error($response)) {
            return array('success' => false, 'message' => $response->get_error_message());
        }

        $status = wp_remote_retrieve_response_code($response);
        $body = wp_remote_retrieve_body($response);

        siemwp_log('[SIEM WordPress] Pairing response status: ' . $status);
        siemwp_log('[SIEM WordPress] Pairing response body: ' . $this->redact_sensitive_fields($body));
        
        if ($status === 200) {
            $data = json_decode($body, true);

            if ($data && isset($data['success']) && $data['success']) {
                return $this->persist_pairing_success($site_id, $data, $public_ip_whitelist);
            } else {
                $error_code    = isset($data['error']) ? $data['error'] : 'Invalid response format';
                $error_message = $this->translate_pairing_error($error_code);
                return array('success' => false, 'message' => 'Pairing failed: ' . $error_message);
            }
        } else {
            $data       = json_decode($body, true);
            $error_code = isset($data['error']) ? $data['error'] : 'HTTP ' . $status;
            $error_message = $this->translate_pairing_error($error_code);
            return array('success' => false, 'message' => 'Pairing failed: ' . $error_message);
        }
    }

    /**
     * Assisted-connection sibling of pair_plugin(): exchanges a single-use
     * linking token for the pairing credentials. Unlike the manual flow, the
     * plugin does not know the site_id beforehand — the server resolves the
     * token and returns the site_id in the response.
     */
    private function pair_plugin_linking($linking_token, $public_ip_whitelist = '') {
        if (!preg_match('/^[A-Za-z0-9_-]{40,64}$/', (string) $linking_token)) {
            return array('success' => false, 'message' => 'Invalid linking token format');
        }

        $whitelist_ips = array('127.0.0.1', '::1');
        if ($public_ip_whitelist !== '' && filter_var($public_ip_whitelist, FILTER_VALIDATE_IP)) {
            $whitelist_ips[] = $public_ip_whitelist;
        }
        $whitelist_ips = array_values(array_unique($whitelist_ips));

        // site_url AND home_url: home is the public URL the panel registers;
        // site_url covers WordPress installed in a subdirectory (where
        // get_site_url() != home_url()). The server accepts a match with
        // either.
        $args = array(
            'body' => wp_json_encode(array(
                'linking_token' => $linking_token,
                'plugin_version' => SIEMWP_VERSION,
                'wordpress_version' => get_bloginfo('version'),
                'php_version' => PHP_VERSION,
                'site_url' => get_site_url(),
                'home_url' => home_url(),
                'whitelist_ips' => $whitelist_ips,
                'organization_whitelist_version' => 1,
            )),
            'headers' => array('Content-Type' => 'application/json'),
            'timeout' => 30,
            // Do not follow redirects: the bearer must never be resent to
            // another destination by an unexpected 3xx (treated as a failure).
            'redirection' => 0,
            'sslverify' => true,
        );

        // The exchange is IDEMPOTENT on the server for a short window: if the
        // first response is lost by a timeout (but the server did exchange), an
        // immediate retry with the same token recovers the credentials instead
        // of failing. So a network error is retried once, without "burning" the
        // one-time link.
        $response = wp_remote_post(siemwp_base_url() . '/pair-plugin', $args);
        if (is_wp_error($response)) {
            siemwp_log('[SIEM WordPress] Linking request error, retrying once: ' . $response->get_error_message());
            $response = wp_remote_post(siemwp_base_url() . '/pair-plugin', $args);
            if (is_wp_error($response)) {
                return array('success' => false, 'message' => $response->get_error_message());
            }
        }

        $status = wp_remote_retrieve_response_code($response);
        $body = wp_remote_retrieve_body($response);

        siemwp_log('[SIEM WordPress] Linking response status: ' . $status);
        siemwp_log('[SIEM WordPress] Linking response body: ' . $this->redact_sensitive_fields($body));

        // With redirection=0 a 3xx is not followed: any redirect is an
        // unexpected destination for a bearer, so it is rejected instead of
        // resent.
        if ($status >= 300 && $status < 400) {
            return array('success' => false, 'message' => 'Pairing failed: unexpected redirect from the pairing endpoint.');
        }

        if ($status === 200) {
            $data = json_decode($body, true);

            if (is_array($data) && isset($data['success']) && $data['success']) {
                // The site_id is only known server-side in this mode; it MUST
                // come back in the response for the pairing to be persisted.
                $site_id = isset($data['site_id']) ? trim((string) $data['site_id']) : '';
                if ($site_id === '') {
                    return array('success' => false, 'message' => 'Invalid pairing response - missing site_id');
                }
                return $this->persist_pairing_success($site_id, $data, $public_ip_whitelist);
            } else {
                $error_code    = (is_array($data) && isset($data['error'])) ? $data['error'] : 'Invalid response format';
                $error_message = $this->translate_pairing_error($error_code);
                return array('success' => false, 'message' => 'Pairing failed: ' . $error_message);
            }
        } else {
            $data       = json_decode($body, true);
            $error_code = (is_array($data) && isset($data['error'])) ? $data['error'] : 'HTTP ' . $status;
            $error_message = $this->translate_pairing_error($error_code);
            return array('success' => false, 'message' => 'Pairing failed: ' . $error_message);
        }
    }

    /**
     * Resolves the assisted-connection request identity (organization + the
     * domain the panel registered) from a linking token WITHOUT consuming it,
     * so the confirmation card can show the operator who is asking to connect
     * what. The server only answers when this WordPress's own URL matches the
     * registered domain, so the preview is neither an open oracle nor usable
     * to trick a different administrator into connecting their site.
     */
    private function preview_plugin_linking($linking_token) {
        if (!preg_match('/^[A-Za-z0-9_-]{40,64}$/', (string) $linking_token)) {
            return array('success' => false, 'message' => 'Invalid linking token format');
        }

        $args = array(
            'body' => wp_json_encode(array(
                'linking_token' => $linking_token,
                'preview'       => true,
                'plugin_version' => SIEMWP_VERSION,
                'site_url'      => get_site_url(),
                'home_url'      => home_url(),
            )),
            'headers'     => array('Content-Type' => 'application/json'),
            'timeout'     => 15,
            'redirection' => 0,
            'sslverify'   => true,
        );

        $response = wp_remote_post(siemwp_base_url() . '/pair-plugin', $args);
        if (is_wp_error($response)) {
            return array('success' => false, 'message' => $response->get_error_message());
        }

        $status = wp_remote_retrieve_response_code($response);
        $data   = json_decode(wp_remote_retrieve_body($response), true);

        if ($status === 200 && is_array($data) && !empty($data['success'])) {
            return array(
                'success'           => true,
                'org_name'          => isset($data['org_name']) ? (string) $data['org_name'] : '',
                'registered_domain' => isset($data['registered_domain']) ? (string) $data['registered_domain'] : '',
                'site_name'         => isset($data['site_name']) ? (string) $data['site_name'] : '',
                'in_progress'       => !empty($data['in_progress']),
            );
        }

        $error_code = (is_array($data) && isset($data['error'])) ? $data['error'] : 'linking_token_invalid';
        return array('success' => false, 'message' => $this->translate_pairing_error($error_code));
    }

    /**
     * Shared success-persistence for the manual and assisted pairing flows:
     * validates the credentials in the server response, stores siemwp_config
     * and writes the pairing-lock backup file.
     *
     * NOTE: pair_plugin_bulk() keeps its own persistence block on purpose —
     * it resolves the site_id with an extra config.site_id fallback and only
     * writes the lock file when a site_id was resolved.
     */
    private function persist_pairing_success($site_id, $data, $public_ip_whitelist = '') {
        // Validate the credentials from the response BEFORE declaring success.
        // token: for alert authentication. signing_secret: HMAC key (api_key).
        // Reject anything that is not a plausible non-empty string (arrays,
        // objects, booleans, absurd lengths) so a malformed response can never
        // be persisted as if it were a valid pairing.
        $site_id        = $this->sanitize_credential_string($site_id);
        $token          = isset($data['token']) ? $this->sanitize_credential_string($data['token']) : '';
        $signing_secret = isset($data['signing_secret']) ? $this->sanitize_credential_string($data['signing_secret']) : '';

        if (!preg_match('/^[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i', $site_id)) {
            return array('success' => false, 'message' => 'Invalid pairing response - malformed site_id');
        }
        if ($token === '' || $signing_secret === '') {
            return array('success' => false, 'message' => 'Invalid pairing response - missing credentials');
        }

        $config = array(
            'site_id'        => $site_id,
            'token'          => $token,
            'signing_secret' => $signing_secret, // This is the api_key for HMAC
            'paired_at'      => current_time('mysql'),
            'status'         => 'active',
        );

        update_option('siemwp_config', $config);

        // Verify the pairing config actually landed in the DATABASE before
        // declaring success. update_option() returns false when the stored
        // value is unchanged, so we cannot trust its return value; and with a
        // persistent object cache (Redis/Memcached) a plain get_option() can
        // read a stale cache. Bust both this option and the alloptions bucket,
        // then re-read: a mismatch means the write did not persist (e.g. disk
        // full, read-only DB) and we must NOT report success — otherwise the
        // panel would show the site active while the plugin has no usable
        // credentials.
        if (function_exists('wp_cache_delete')) {
            wp_cache_delete('siemwp_config', 'options');
            wp_cache_delete('alloptions', 'options');
        }
        $stored = get_option('siemwp_config');
        if (!is_array($stored)
            || !isset($stored['site_id'], $stored['token'], $stored['signing_secret'])
            || $stored['site_id'] !== $site_id
            || $stored['token'] !== $token
            || $stored['signing_secret'] !== $signing_secret
        ) {
            siemwp_log('[SIEM WordPress] Pairing persistence verification FAILED (siemwp_config did not persist)');
            return array('success' => false, 'message' => 'The connection could not be saved on this site (storage not writable). Fix storage permissions and try again.');
        }

        // Persist a backup of the pairing so a destructive reinstall can recover
        // it (uploads/siem-wordpress-data is not removed by uninstall.php unless the
        // full_purge flag is set). Best-effort: the DB-backed siemwp_config
        // above is the source of truth and is already verified.
        $this->write_pairing_lock_file($site_id, $token, $signing_secret);

        if (isset($data['organization_whitelist'])) { siemwp_apply_organization_whitelist($data['organization_whitelist']); }

        $success_message = 'Plugin successfully paired with SIEM WordPress Core';
        if ($public_ip_whitelist !== '' && $this->add_public_ip_to_whitelist($public_ip_whitelist)) {
            $success_message .= '. Public IP added to whitelist.';
        }

        siemwp_log('[SIEM WordPress] Plugin paired successfully with token and signing_secret (persistence verified)');
        return array('success' => true, 'message' => $success_message);
    }

    /**
     * Coerces a pairing-credential field to a trimmed string only when it is
     * genuinely a scalar string of plausible length. Arrays, objects, booleans,
     * null and out-of-range lengths collapse to '' so the caller rejects them.
     */
    private function sanitize_credential_string($value) {
        if (!is_string($value)) {
            return '';
        }
        $value = trim($value);
        $len = strlen($value);
        if ($len < 1 || $len > 4096) {
            return '';
        }
        // No control characters (a well-formed token/secret is printable).
        if (preg_match('/[\x00-\x1F\x7F]/', $value)) {
            return '';
        }
        return $value;
    }

    public function pair_plugin_bulk($bulk_pairing_key, $public_ip_whitelist = '', $allow_db_fallback = false, $dry_run = false) {
        $bulk_pairing_key = trim((string) $bulk_pairing_key);
        $public_ip_whitelist = trim((string) $public_ip_whitelist);

        if ($bulk_pairing_key === '' || !preg_match('/^siemwp_pair_[a-f0-9]{32,}$/i', $bulk_pairing_key)) {
            return array('success' => false, 'message' => 'Invalid bulk pairing key format.');
        }

        if ($public_ip_whitelist !== '' && !filter_var($public_ip_whitelist, FILTER_VALIDATE_IP)) {
            return array('success' => false, 'message' => 'Invalid public IP format.');
        }

        if (function_exists('is_multisite') && is_multisite()) {
            return array('success' => false, 'message' => 'WordPress Multisite is not supported by SIEM WordPress.');
        }

        if (function_exists('siemwp_is_unsupported_wp_version') && siemwp_is_unsupported_wp_version()) {
            return array('success' => false, 'message' => siemwp_unsupported_wp_message());
        }

        $effective_mode = null;
        if (class_exists('SIEMWP_Storage')) {
            $disk_ok = SIEMWP_Storage::is_disk_writable(true);
            if ($disk_ok) {
                $effective_mode = SIEMWP_Storage::MODE_DISK;
            } elseif ($allow_db_fallback) {
                $effective_mode = SIEMWP_Storage::MODE_DB;
            } else {
                return array(
                    'success' => false,
                    'message' => 'Storage precheck failed: /siem-wordpress-data is not writable. Fix permissions or run again with --allow-db-fallback.'
                );
            }
        }

        $config = get_option('siemwp_config', array());
        if (is_array($config) && !empty($config['site_id']) && !empty($config['token']) && !empty($config['signing_secret']) && empty($GLOBALS['siemwp_bulk_force_pairing'])) {
            return array('success' => true, 'skipped' => true, 'message' => 'Already paired; skipped to avoid overwriting an existing connection.');
        }

        if ($dry_run) {
            return array('success' => true, 'message' => 'Precheck passed. No changes were made.');
        }

        $whitelist_ips = array('127.0.0.1', '::1');
        if ($public_ip_whitelist !== '' && filter_var($public_ip_whitelist, FILTER_VALIDATE_IP)) {
            $whitelist_ips[] = $public_ip_whitelist;
        }

        $args = array(
            'body' => wp_json_encode(array(
                'bulk_pairing_key' => $bulk_pairing_key,
                'plugin_version' => SIEMWP_VERSION,
                'wordpress_version' => get_bloginfo('version'),
                'php_version' => PHP_VERSION,
                'site_url' => get_site_url(),
                'home_url' => home_url(),
                'whitelist_ips' => array_values(array_unique($whitelist_ips)),
                'organization_whitelist_version' => 1,
            )),
            'headers' => array('Content-Type' => 'application/json'),
            'timeout' => 30,
            'redirection' => 0,
            'sslverify' => true,
        );

        $response = wp_remote_post(siemwp_base_url() . '/pair-plugin', $args);

        if (is_wp_error($response)) {
            return array('success' => false, 'message' => $response->get_error_message());
        }

        $status = wp_remote_retrieve_response_code($response);
        $body = wp_remote_retrieve_body($response);

        siemwp_log('[SIEM WordPress] Bulk pairing response status: ' . $status);
        siemwp_log('[SIEM WordPress] Bulk pairing response body: ' . $this->redact_sensitive_fields($body));

        if ($status !== 200) {
            $data = json_decode($body, true);
            $error_code = isset($data['error']) ? $data['error'] : 'HTTP ' . $status;
            $error_message = isset($data['message']) ? $data['message'] : $this->translate_pairing_error($error_code);
            return array('success' => false, 'message' => 'Bulk pairing failed: ' . $error_message);
        }

        $data = json_decode($body, true);
        if (!$data || empty($data['success'])) {
            $error_code = isset($data['error']) ? $data['error'] : 'Invalid response format';
            return array('success' => false, 'message' => 'Bulk pairing failed: ' . $this->translate_pairing_error($error_code));
        }

        $token = isset($data['token']) ? $data['token'] : '';
        $signing_secret = isset($data['signing_secret']) ? $data['signing_secret'] : '';

        if (empty($token) || empty($signing_secret)) {
            return array('success' => false, 'message' => 'Invalid bulk pairing response - missing credentials.');
        }

        update_option('siemwp_config', array(
            'site_id' => isset($data['site_id']) ? trim((string) $data['site_id']) : '',
            'token' => trim($token),
            'signing_secret' => trim($signing_secret),
            'paired_at' => current_time('mysql'),
            'status' => 'active',
        ));

        $stored_config = get_option('siemwp_config', array());
        if (empty($stored_config['site_id']) && isset($data['config']['site_id'])) {
            $stored_config['site_id'] = sanitize_text_field((string) $data['config']['site_id']);
            update_option('siemwp_config', $stored_config);
        }

        if (!empty($stored_config['site_id'])) {
            $this->write_pairing_lock_file(trim((string) $stored_config['site_id']), trim($token), trim($signing_secret));
        }

        if ($effective_mode !== null && class_exists('SIEMWP_Storage')) {
            SIEMWP_Storage::set_mode($effective_mode);
        }

        if ($public_ip_whitelist !== '') {
            $this->add_public_ip_to_whitelist($public_ip_whitelist);
        }

        $this->inventory_sync->perform_sync('initial');
        if (isset($data['organization_whitelist'])) { siemwp_apply_organization_whitelist($data['organization_whitelist']); }
        $this->siem_connector->send_heartbeat('online');

        return array('success' => true, 'message' => 'Plugin successfully paired with SIEM WordPress by bulk pairing.');
    }

    private function add_public_ip_to_whitelist($ip) {
        $ip = trim((string) $ip);

        if ($ip === '' || !filter_var($ip, FILTER_VALIDATE_IP)) {
            return false;
        }

        $whitelist = get_option('siemwp_ip_whitelist', array());
        if (!is_array($whitelist)) {
            $whitelist = array();
        }

        $normalized = array();
        foreach ($whitelist as $entry) {
            if (!is_string($entry)) {
                continue;
            }

            $entry = trim($entry);
            if ($entry !== '') {
                $normalized[] = $entry;
            }
        }

        $normalized[] = $ip;
        $normalized[] = '127.0.0.1';
        $normalized[] = '::1';
        $normalized = array_values(array_unique($normalized));

        update_option('siemwp_ip_whitelist', $normalized);

        if (class_exists('SIEMWP_Firewall_Manager')) {
            SIEMWP_Firewall_Manager::get_instance()->sync_from_options();
        }

        return true;
    }

    private function translate_pairing_error($error_code) {
        // Defence against malformed responses: a non-string `error` (array,
        // object...) would break isset($map[$error_code]) and the message
        // concatenation. Core only returns string codes, but we do not rely on
        // it.
        if (!is_string($error_code)) {
            $error_code = 'unknown_error';
        }

        $map = array(
            'missing_home_url'            => __('The address of this WordPress site does not match the one registered in the panel. Compare it with the site in the panel and, if they differ, add the site again with this address.', 'siem-wordpress'),
            'domain_mismatch'             => __('This connection link is not for this WordPress site. Verify the domain registered in the panel, or pair manually below.', 'siem-wordpress'),
            'invalid_pair_credentials'    => __('The Site ID or Pair Code is incorrect.', 'siem-wordpress'),
            'linking_token_invalid'       => __('The connection link expired or was already used. Generate a new one from the panel or pair manually below.', 'siem-wordpress'),
            'site_disconnected'           => __('This site was disconnected in the panel. Generate a new connection link from the panel to pair it again.', 'siem-wordpress'),
            'site_not_found'              => __('The site associated with this connection link no longer exists. Generate a new one from the panel.', 'siem-wordpress'),
            'subscription_limit_reached'  => __('The domain limit configured in your Core has been reached. Deactivate a domain in the panel or ask your administrator.', 'siem-wordpress'),
            'invalid_request'             => __('The pairing request was rejected. Update the plugin and try again, or pair manually below.', 'siem-wordpress'),
            'internal_error'              => __('The pairing service had a temporary problem. Please try again in a moment.', 'siem-wordpress'),
        );

        return isset($map[$error_code]) ? $map[$error_code] : $error_code;
    }

    private function redact_sensitive_fields($body) {
        if (!is_string($body) || $body === '') {
            return $body;
        }

        $decoded = json_decode($body, true);
        if (is_array($decoded)) {
            $decoded = $this->redact_sensitive_array($decoded, array('token', 'signing_secret', 'api_key', 'secret', 'anon_key'));
            $encoded = wp_json_encode($decoded);
            if (is_string($encoded) && $encoded !== '') {
                return $encoded;
            }
        }

        $patterns = array(
            '/("token"\\s*:\\s*")[^"]*"/i',
            '/("signing_secret"\\s*:\\s*")[^"]*"/i',
            '/("api_key"\\s*:\\s*")[^"]*"/i',
            '/("secret"\\s*:\\s*")[^"]*"/i',
            '/("anon_key"\\s*:\\s*")[^"]*"/i'
        );

        return preg_replace($patterns, '$1[redacted]"', $body);
    }

    private function redact_sensitive_array($data, $keys) {
        if (!is_array($data)) {
            return $data;
        }

        $key_lookup = array();
        foreach ($keys as $key) {
            $key_lookup[strtolower((string) $key)] = true;
        }

        foreach ($data as $key => $value) {
            $key_lower = strtolower((string) $key);
            if (isset($key_lookup[$key_lower])) {
                $data[$key] = '[redacted]';
                continue;
            }

            if (is_array($value)) {
                $data[$key] = $this->redact_sensitive_array($value, $keys);
            }
        }

        return $data;
    }
    
    public function unpair_plugin($reason = 'manual') {
        $config = get_option('siemwp_config');
        if (!is_array($config)) {
            $config = array();
        }

        // Disconnecting is a LOCAL action of the operator; Core is an observer.
        // The local state is stored BEFORE talking to Core, and always: also if
        // Core does not answer, if the domain no longer exists in the panel
        // (404) or if there are no credentials to notify it.
        $config['status'] = 'inactive';
        $config['unpaired_at'] = current_time('mysql');
        $config['unpair_reason'] = $reason;
        update_option('siemwp_config', $config);

        // Without site_id or signing_secret (the api_key of the HMAC) the
        // notice to Core cannot be signed; the local disconnection is already
        // done.
        if (empty($config['site_id']) || empty($config['signing_secret'])) {
            siemwp_log('[SIEM WordPress] Unpaired locally; SIEM not notified (missing site_id or signing_secret)');
            return array(
                'success'       => true,
                'siem_notified' => false,
                'error'         => 'Missing configuration',
                'message'       => 'Plugin unpaired locally; SIEM not notified',
            );
        }

        global $wp_version;

        $payload = array(
            'site_id' => $config['site_id'],
            'reason' => $reason,
            'plugin_version' => SIEMWP_VERSION,
            'wordpress_version' => $wp_version,
            'php_version' => PHP_VERSION,
            'occurred_at' => current_time('c')
        );
        
        // Create JSON string for signing
        $body_json = wp_json_encode($payload);
        
        // Generate HMAC signature using the signing_secret
        $signature = base64_encode(hash_hmac('sha256', $body_json, $config['signing_secret'], true));
        
        $headers = array(
            'Content-Type' => 'application/json',
            'x-signature' => $signature
        );
        
        $args = array(
            'method' => 'POST',
            'headers' => $headers,
            'body' => $body_json,
            'timeout' => 10,
            'sslverify' => true
        );
        
        $response = wp_remote_post(siemwp_base_url() . '/unpair-plugin', $args);

        if (is_wp_error($response)) {
            siemwp_log('[SIEM WordPress] Unpaired locally, but could not notify SIEM: ' . $response->get_error_message());
            return array(
                'success'        => true,
                'siem_notified'  => false,
                'error'          => $response->get_error_message(),
                'message'        => 'Plugin unpaired locally; SIEM not notified',
            );
        }

        $status_code = wp_remote_retrieve_response_code($response);
        $body = wp_remote_retrieve_body($response);
        $response_data = json_decode($body, true);

        if ($status_code === 200 || $status_code === 201) {
            siemwp_log('[SIEM WordPress] Plugin unpaired successfully - Reason: ' . $reason);

            return array(
                'success'       => true,
                'siem_notified' => true,
                'data'          => $response_data,
                'message'       => 'Plugin unpaired successfully',
            );
        }

        // 404 = the domain no longer exists in the panel: for the operator the
        // disconnection is complete, not a failure.
        $already_gone = ($status_code === 404);
        siemwp_log('[SIEM WordPress] Unpair request returned status ' . $status_code . ' - Body: ' . $body);

        return array(
            'success'       => true,
            'siem_notified' => $already_gone,
            'error'         => $already_gone ? null : 'HTTP ' . $status_code,
            'data'          => $response_data,
            'message'       => $already_gone
                ? 'Plugin unpaired; the domain no longer exists in the panel'
                : 'Plugin unpaired locally; SIEM returned HTTP ' . $status_code,
        );
    }
    
    public function cleanup($reason = 'deactivation') {
        $reason = is_string($reason) ? strtolower($reason) : 'deactivation';
        $full_cleanup = ($reason === 'uninstall');

        if (!$full_cleanup) {
            // Conservative behavior: deactivation/runtime cleanup must not remove pairing/data.
            if ($this->inventory_sync instanceof SIEMWP_Inventory_Sync) {
                $this->inventory_sync->cleanup();
            }

            siemwp_log('[SIEM WordPress] Runtime cleanup completed without deleting data. Reason: ' . $reason);
            return;
        }

        // Best-effort unpair notification before uninstall cleanup.
        $unpair_result = $this->unpair_plugin($reason);

        // 'success' means "disconnected locally" (always true now); this log
        // records whether Core was told.
        if (!empty($unpair_result['siem_notified'])) {
            siemwp_log('[SIEM WordPress] Successfully notified SIEM before uninstall cleanup');
        } else {
            siemwp_log('[SIEM WordPress] Warning: Could not notify SIEM before uninstall cleanup: ' . ($unpair_result['error'] ?? 'Unknown error'));
        }
        
        // Full cleanup for uninstall only.
        delete_option('siemwp_config');
        delete_option('siemwp_alerts');
        delete_option('siemwp_alerts_unread');
        delete_option('siemwp_pending_disk_restore');

        // Pairing-lock backup file is preserved across uninstall by default so a
        // future reinstall can restore the pairing automatically. Only delete it
        // when the operator explicitly opts into a full purge.
        $full_purge = (bool) get_option('siemwp_uninstall_full_purge', false);
        if ($full_purge) {
            $this->delete_pairing_lock_file();
            siemwp_log('[SIEM WordPress] Full purge requested — pairing lock file deleted');
        } else {
            siemwp_log('[SIEM WordPress] Pairing lock file preserved (set siemwp_uninstall_full_purge=1 to delete)');
        }

        if ($this->inventory_sync instanceof SIEMWP_Inventory_Sync) {
            $this->inventory_sync->cleanup();
        }

        if ($this->mitigation_manager instanceof SIEMWP_Mitigation_Manager) {
            $this->mitigation_manager->cleanup();
        }

        siemwp_log('[SIEM WordPress] Full plugin cleanup completed');
    }

    public function force_logout($reason = 'heartbeat_failure') {
        siemwp_log('[SIEM WordPress] Forced logout requested - automatic disconnects are disabled. Reason: ' . $reason);

        $config = get_option('siemwp_config');

        if (is_array($config)) {
            $config['status'] = 'active';
            $config['last_forced_logout_attempt'] = array(
                'reason' => $reason,
                'recorded_at' => current_time('mysql')
            );
            unset($config['forced_logout_reason'], $config['forced_logout_at']);

            update_option('siemwp_config', $config);
        }

        do_action('siemwp_forced_logout_blocked', $reason);
    }

    public function get_status() {
        $config = get_option('siemwp_config');
        if (empty($config) || empty($config['site_id']) || empty($config['token'])) {
            return 'not_configured';
        }
        // Soft-unpaired: credentials are still on disk so the SIEM panel can
        // reactivate via remote_reactivate, but the WP admin UI must reflect
        // that the plugin is disconnected — otherwise the operator clicks
        // "Disconnect" and visually nothing happens.
        if (isset($config['status']) && $config['status'] !== 'active') {
            return 'disconnected';
        }
        return 'paired';
    }

    // -----------------------------------------------------------------------
    // Remote disconnect — triggered by SIEM or invalid-token detection
    // -----------------------------------------------------------------------

    /**
     * Display a one-time admin notice after a remote disconnect.
     * The notice is stored as an option so it survives until an admin sees it.
     */
    public function show_remote_disconnect_notice() {
        $notice = get_option('siemwp_remote_disconnect_notice');
        if (!$notice || !is_array($notice)) {
            return;
        }

        delete_option('siemwp_remote_disconnect_notice');
        ?>
        <div class="notice notice-warning is-dismissible siem-wordpress-visual-text">
            <p>
                <strong>SIEM WordPress:</strong>
                <?php echo esc_html__('This site was removed from the SIEM dashboard. The plugin disconnected automatically. You can pair it again whenever you need.', 'siem-wordpress'); ?>
            </p>
        </div>
        <?php
    }

    /**
     * Perform a remote disconnect.
     *
     * Two modes:
     *   - hard (default): wipe siemwp_config + pairing-lock. Triggered when
     *     the SIEM sends action=remote_disconnect (the operator deleted the
     *     site from the panel). Intentional and irreversible.
     *   - soft (when $body['soft'] is truthy): keep credentials and lock file
     *     intact, mark siemwp_config['status']='inactive' and stop the
     *     crons. Triggered by check_heartbeat() after 3 consecutive 401s, so
     *     transient blips don't tear down the pairing. The SIEM panel can
     *     reactivate later via push-mitigation/remote_reactivate.
     *
     * Both modes also shut down the panel-managed protections (hardening +
     * mitigation blocklist) — see shutdown_managed_protections(). After a
     * reactivate/re-pair they start from a clean slate and must be pushed
     * again from the panel.
     *
     * @param array $body Payload (may contain 'reason', 'message', 'soft').
     */
    public function perform_remote_disconnect($body = array()) {
        $reason  = isset($body['reason'])  ? sanitize_text_field($body['reason'])  : 'site_deleted_from_siem';
        $message = isset($body['message']) ? sanitize_text_field($body['message']) : '';
        $soft    = !empty($body['soft']);

        siemwp_log(sprintf('[SIEM WordPress] Remote disconnect triggered (mode=%s, reason=%s)', $soft ? 'soft' : 'hard', $this->sanitize_for_log($reason, 64, 'A-Za-z0-9_-')));

        // Store admin notice (no autoload — no perf cost on every request).
        update_option('siemwp_remote_disconnect_notice', array(
            'reason'      => $reason,
            'message'     => $message,
            'received_at' => current_time('mysql'),
            'soft'        => $soft,
        ), false);

        // Stop scheduled crons in both modes — heartbeats and other periodic
        // sync work make no sense while the plugin is "asleep".
        if ($this->inventory_sync instanceof SIEMWP_Inventory_Sync) {
            $this->inventory_sync->cleanup();
        }
        $this->cancel_siem_crons();

        // Both modes also stop the panel-managed protections (hardening +
        // blocked IPs). While disconnected the WP admin renders the setup
        // screen instead of those pages, so anything left enforcing would
        // have no off switch anywhere.
        $this->shutdown_managed_protections();

        if ($soft) {
            // Preserve credentials + lock file. Mark config inactive so
            // check_heartbeat()'s status guard keeps the plugin dormant
            // until the panel reactivates it remotely.
            $config = get_option('siemwp_config');
            if (is_array($config)) {
                $config['status']        = 'inactive';
                $config['unpaired_at']   = current_time('mysql');
                $config['unpair_reason'] = $reason ?: 'heartbeat_auth_failure';
                update_option('siemwp_config', $config);
            }
            siemwp_log('[SIEM WordPress] Soft remote-disconnect: credentials preserved, panel can reconnect remotely.');
            return;
        }

        // Hard path: SIEM-triggered, intentional, irreversible.
        delete_option('siemwp_config');
        $this->delete_pairing_lock_file();
        siemwp_log('[SIEM WordPress] Hard remote-disconnect: config deleted, lock file deleted.');
    }

    /**
     * Stop every SIEM-managed protection when the pairing ends: hardening
     * toggles (with their login entrypoint / .htaccess artifacts) and the
     * mitigation blocklist. Both are panel-owned state; once disconnected
     * there is no UI — panel or WP admin — left to manage them.
     *
     * Best-effort on purpose: a failure here must never abort the disconnect.
     */
    private function shutdown_managed_protections() {
        delete_option('siemwp_request_rules');
        delete_option('siemwp_organization_whitelist');
        delete_option('siemwp_auto_request_gitfinder-config-v1');
        try {
            if ($this->static_security instanceof SIEMWP_Static_Security) {
                $this->static_security->disable_all_hardening_on_disconnect();
            }
        } catch (\Throwable $e) {
            siemwp_log('[SIEM WordPress] Hardening shutdown on disconnect failed: ' . $e->getMessage());
        }

        try {
            if ($this->mitigation_manager instanceof SIEMWP_Mitigation_Manager) {
                $this->mitigation_manager->reset_local_state_on_disconnect();
            }
        } catch (\Throwable $e) {
            siemwp_log('[SIEM WordPress] Mitigation reset on disconnect failed: ' . $e->getMessage());
        }
    }

    /**
     * Reactivate the plugin remotely. Triggered by the SIEM panel "Reactivate" button
     * via /receive-mitigation when the operator wants to bring an idle/critical site
     * back without entering the WordPress admin.
     *
     * Requires the local pairing to still be present (siemwp_config with site_id+token).
     * If the pairing was wiped by a prior remote_disconnect, returns 'no_pairing' so
     * the SIEM can fall back to the manual re-pair flow.
     *
     * @param array $body Payload from SIEM (unused, kept for consistency).
     * @return array { success, action|error, heartbeat_sent, message }
     */
    public function perform_remote_reactivate($body = array()) {
        $config = get_option('siemwp_config');
        if (empty($config) || empty($config['site_id']) || empty($config['token'])) {
            return array(
                'success' => false,
                'error'   => 'no_pairing',
                'message' => 'No local pairing — manual re-pair required',
            );
        }

        // Mark active and clear any prior unpair/forced-logout markers.
        $config['status'] = 'active';
        unset($config['unpaired_at'], $config['unpair_reason'], $config['forced_logout_reason'], $config['forced_logout_at']);
        $config['reactivated_at'] = current_time('mysql');
        update_option('siemwp_config', $config);

        // Reset heartbeat failure counter so the next heartbeat is treated normally.
        $heartbeat_state = get_option('siemwp_heartbeat_status', array());
        if (!is_array($heartbeat_state)) {
            $heartbeat_state = array();
        }
        $heartbeat_state['failures'] = 0;
        $heartbeat_state['auth_failures'] = 0;
        unset($heartbeat_state['last_error']);
        update_option('siemwp_heartbeat_status', $heartbeat_state);

        // Re-schedule heartbeat cron in case it was cleared by a previous disconnect.
        if (!wp_next_scheduled('siemwp_check_heartbeat')) {
            wp_schedule_event(time() + 30, 'siemwp_6hours', 'siemwp_check_heartbeat');
        }

        // Trigger an immediate heartbeat so the SIEM sees the site online right away.
        $heartbeat_sent = false;
        if (class_exists('SIEMWP')) {
            $heartbeat_sent = (bool) SIEMWP::get_instance()->check_heartbeat();
        }

        return array(
            'success' => true,
            'action'  => 'remote_reactivate',
            'heartbeat_sent' => $heartbeat_sent,
            'message' => $heartbeat_sent
                ? 'Plugin reactivated and heartbeat sent'
                : 'Plugin reactivated locally, but the immediate heartbeat failed',
        );
    }

    /**
     * Cancel all cron hooks that require an active SIEM connection.
     * Called on both manual unpair and remote disconnect.
     */
    private function cancel_siem_crons() {
        $hooks = array(
            'siemwp_check_heartbeat',
            'siemwp_runtime_heartbeat_check',
            'siemwp_sync_mitigation_config',
            'siemwp_process_retry_queue',
            'siemwp_flush_alert_buffer',
        );
        foreach ($hooks as $hook) {
            wp_unschedule_hook($hook);
        }
    }

    // -----------------------------------------------------------------------
    // REST API — bidirectional SIEM ↔ Plugin endpoints
    // -----------------------------------------------------------------------

    public function register_rest_routes() {
        if (!$this->is_runtime_supported()) {
            return;
        }

        register_rest_route('siem-wordpress/v1', '/organization-whitelist', array(
            'methods' => 'POST', 'permission_callback' => array($this, 'verify_siem_request'),
            'callback' => array($this, 'receive_organization_whitelist'),
        ));
        register_rest_route('siem-wordpress/v1', '/connection-health', array(
            'methods' => 'POST', 'permission_callback' => array($this, 'verify_siem_request'),
            'callback' => array($this, 'connection_health'),
        ));

        // SIEM requests current site state
        register_rest_route('siem-wordpress/v1', '/on-demand-sync', array(
            'methods'             => 'POST',
            'callback'            => array($this, 'handle_on_demand_sync'),
            'permission_callback' => array($this, 'verify_siem_request'),
        ));
        // SIEM pushes mitigation changes to the plugin
        register_rest_route('siem-wordpress/v1', '/receive-mitigation', array(
            'methods'             => 'POST',
            'callback'            => array($this, 'handle_receive_mitigation'),
            'permission_callback' => array($this, 'verify_siem_request'),
        ));
        // SIEM requests current hardening state (lightweight sync)
        register_rest_route('siem-wordpress/v1', '/hardening-state', array(
            'methods'             => 'GET',
            'callback'            => array($this, 'handle_hardening_state'),
            'permission_callback' => array($this, 'verify_siem_request'),
        ));

        // Delegated login panel → wp-admin (routes with their own auth v2).
        if ( class_exists( 'SIEMWP_Delegated_Login' ) ) {
            SIEMWP_Delegated_Login::get_instance()->register_routes();
        }
    }

    public function receive_organization_whitelist($request) {
        $policy = $request->get_json_params();
        if (!siemwp_apply_organization_whitelist($policy)) {
            return new WP_Error('whitelist_not_applied', 'The organization policy has not been confirmed. Retry synchronization.', array('status'=>409));
        }
        return rest_ensure_response(array('success'=>true,'version'=>1,'organization_id'=>$policy['organization_id'],'applied_revision'=>$policy['revision']));
    }

    public function connection_health($request) {
        $body = $request->get_json_params();
        $config = get_option('siemwp_config', array());
        if (!isset($body['nonce'], $body['timestamp']) || !is_string($body['nonce']) || !preg_match('/^[0-9a-f]{32}$/', $body['nonce'])
            || !is_int($body['timestamp']) || abs(time() - $body['timestamp']) > 120 || empty($config['signing_secret'])) {
            return new WP_Error('invalid_health_challenge', 'Invalid or expired challenge.', array('status'=>400));
        }
        // Anti-replay: each challenge nonce is single-use per entry point.
        // Core sends the SAME signed body first to /wp-json/... and, only if
        // that attempt is not accepted (timeout, non-200, unparseable body),
        // to /?rest_route=...; a nonce consumed by an attempt whose response
        // Core never accepted must not make the fallback fail. So the nonce
        // is remembered per entry point ('p' pretty / 'q' query string): a
        // captured challenge can be answered at most once more, never again.
        // TTL 300 s > the 240 s a nonce can stay inside the ±120 s window.
        $query       = method_exists($request, 'get_query_params') ? $request->get_query_params() : array();
        $entry_point = (is_array($query) && isset($query['rest_route'])) ? 'q' : 'p';
        $replay_key  = 'siemwp_ch_nonce_' . $body['nonce'] . '_' . $entry_point;
        if (false !== get_transient($replay_key)) {
            siemwp_log('[SIEM WordPress] connection-health: replayed challenge rejected');
            return new WP_Error('health_challenge_replayed', 'Challenge already used.', array('status'=>409));
        }
        set_transient($replay_key, 1, 300);
        $active = isset($config['status']) && $config['status'] === 'active';
        $state = $active ? 'active' : 'inactive';
        // A fresh authenticated response proves PHP/plugin availability, not that every protection is healthy.
        $proof = hash_hmac('sha256', 'health-v1|' . $config['site_id'] . '|' . $body['nonce'] . '|' . $state, $config['signing_secret']);
        $response = rest_ensure_response(array('version'=>1,'site_id'=>$config['site_id'],'nonce'=>$body['nonce'],'state'=>$state,'proof'=>$proof));
        $response->header('Cache-Control', 'no-store, private');
        return $response;
    }

    public function verify_siem_request(WP_REST_Request $request) {
        if (!$this->is_runtime_supported()) {
            return false;
        }
        if (class_exists('SIEMWP_Storage') && method_exists('SIEMWP_Storage', 'has_unsecured_pairing_files')
            && SIEMWP_Storage::has_unsecured_pairing_files()) {
            return new WP_Error('siemwp_pairing_cleanup_required', 'Remote access is temporarily unavailable.', array('status' => 403));
        }

        $config = get_option('siemwp_config');
        if (!is_array($config)) {
            $config = array();
        }

        // Every credential must be a NON-EMPTY string: hash_equals('', '') is
        // true, so an empty stored secret plus an absent header must never
        // count as a match.
        $config_site_id = (isset($config['site_id']) && is_string($config['site_id'])) ? $config['site_id'] : '';
        $config_token   = (isset($config['token']) && is_string($config['token'])) ? $config['token'] : '';
        $config_secret  = (isset($config['signing_secret']) && is_string($config['signing_secret'])) ? $config['signing_secret'] : '';

        if ($config_site_id === '' || ($config_token === '' && $config_secret === '')) {
            siemwp_log('[SIEM WordPress] verify_siem_request: config missing (need site_id + token or signing_secret)');
            return false;
        }

        $incoming_token   = (string) $request->get_header('x-siemwp-token');
        $incoming_site_id = (string) $request->get_header('x-site-id');
        $incoming_sig     = (string) $request->get_header('x-signature');

        // Diagnostic log contains no credential contents or lengths, and the
        // only echoed header is reduced to [A-Za-z0-9-] (max 64) so a hostile
        // client cannot inject lines or markup into the log.
        siemwp_log(sprintf(
            '[SIEM WordPress] SIEM auth attempt: incoming_site_id=%s sig_present=%s',
            $this->sanitize_for_log($incoming_site_id),
            $incoming_sig !== '' ? 'yes' : 'no'
        ));

        $site_id_matches = $incoming_site_id !== '' && hash_equals($config_site_id, $incoming_site_id);

        // Method 1: Token-based auth (primary — x-siemwp-token + x-site-id).
        // Valid on every legacy route; it is the only method Core uses for
        // commands (receive-mitigation, on-demand-sync, hardening-state, …).
        if (
            $config_token !== '' &&
            $incoming_token !== '' &&
            hash_equals($config_token, $incoming_token) &&
            $site_id_matches
        ) {
            return true;
        }

        // Method 2: HMAC signature (x-signature + x-site-id using signing_secret).
        // It has no replay protection of its own, so it is accepted ONLY on
        // connection-health, whose handler is read-only and enforces a fresh,
        // single-use challenge. A captured signed request can never be replayed
        // against a state-changing route.
        if ($incoming_sig !== '' && !$this->is_connection_health_route($request)) {
            siemwp_log('[SIEM WordPress] verify_siem_request: HMAC signature not accepted on this route');
        } elseif (
            $incoming_sig !== '' &&
            $config_secret !== '' &&
            $site_id_matches
        ) {
            $body     = (string) $request->get_body();
            $expected = base64_encode(hash_hmac('sha256', $body, $config_secret, true));
            if (hash_equals($expected, $incoming_sig)) {
                siemwp_log('[SIEM WordPress] verify_siem_request: authenticated via HMAC signature');
                return true;
            }
            siemwp_log('[SIEM WordPress] verify_siem_request: HMAC mismatch');
        }

        siemwp_log('[SIEM WordPress] verify_siem_request: all auth methods failed');
        return false;
    }

    /**
     * True when the REST request targets /siem-wordpress/v1/connection-health (pretty
     * permalinks or ?rest_route=). WordPress matches routes case-insensitively
     * and ignores a trailing slash, so the comparison does the same.
     */
    private function is_connection_health_route($request) {
        if (!is_object($request) || !method_exists($request, 'get_route')) {
            return false;
        }
        $route  = strtolower(rtrim((string) $request->get_route(), '/'));
        $suffix = '/siem-wordpress/v1/connection-health';
        return strlen($route) >= strlen($suffix) && substr($route, -strlen($suffix)) === $suffix;
    }

    /**
     * Reduces an untrusted value (request header/body field) to a log-safe
     * token: only the characters of $allowed survive, at most $max_length of
     * them, with explicit markers when something was filtered or truncated.
     * $allowed is a regex character-class body and is only ever passed by
     * this class — never from input.
     */
    private function sanitize_for_log($value, $max_length = 64, $allowed = 'A-Za-z0-9-') {
        if (!is_scalar($value)) {
            return '(invalid)';
        }
        $raw = (string) $value;
        if ($raw === '') {
            return '(none)';
        }
        $clean = preg_replace('~[^' . $allowed . ']~', '', $raw);
        if (!is_string($clean)) {
            $clean = '';
        }
        $markers = '';
        if ($clean !== $raw) {
            $markers .= '[filtered]';
        }
        if (strlen($clean) > $max_length) {
            $clean    = substr($clean, 0, $max_length);
            $markers .= '[truncated]';
        }
        return $clean . $markers;
    }

    public function handle_on_demand_sync(WP_REST_Request $request) {
        $config = get_option('siemwp_config');

        // -- Inventory --
        $inventory = $this->inventory_sync->get_inventory_data('siem_pull');
        unset($inventory['site_id'], $inventory['scan_type']);

        // -- Mitigation --
        $raw_blocked = get_option('siemwp_blocked_ips', array());
        $blocked_ips = array();
        foreach ($raw_blocked as $ip => $data) {
            $blocked_ips[] = array(
                'ip'         => $ip,
                'reason'     => isset($data['reason'])     ? $data['reason']     : '',
                'blocked_at' => isset($data['blocked_at']) ? $data['blocked_at'] : '',
                'expires_at' => isset($data['expires_at']) ? $data['expires_at'] : ( isset($data['blocked_until']) ? $data['blocked_until'] : null ),
            );
        }
        $whitelist_ips = array_values(get_option('siemwp_ip_whitelist', array()));

        $hardening_settings = SIEMWP_Static_Security::get_instance()->get_settings();

        siemwp_log('[SIEM WordPress] on-demand-sync called by SIEM');

        $sync_data = array(
            'inventory' => $inventory,
            'mitigation' => array(
                'blocked_ips'   => $blocked_ips,
                'whitelist_ips' => $whitelist_ips,
            ),
            'hardening'  => $hardening_settings,
        );

        // Same IP resolution report as the heartbeat. Optional and best-effort
        // key: it must never break the sync.
        if (function_exists('siemwp_get_ip_resolution_report')) {
            try {
                $sync_data['ip_resolution'] = siemwp_get_ip_resolution_report();
            } catch (\Throwable $e) {
                siemwp_log('[SIEM WordPress] on-demand-sync ip_resolution failed: ' . $e->getMessage());
            }
        }

        return new WP_REST_Response(array(
            'success'      => true,
            'site_id'      => $config['site_id'],
            'requested_at' => current_time('mysql'),
            'data'         => $sync_data,
        ), 200);
    }

    public function handle_receive_mitigation(WP_REST_Request $request) {
        $body   = $request->get_json_params();
        $action = isset($body['action']) ? sanitize_text_field($body['action']) : '';
        $mm     = $this->mitigation_manager;
        $ip_trust_ack = null;

        switch ($action) {
            case 'push_rules':
            case 'push_full_config':
                $result = $mm->apply_push_rules($body);
                // Acknowledgement of the optional ip_trust that travels in the
                // push. It is applied in isolation inside apply_push_rules()
                // and never changes $result; here it is only collected for the
                // response.
                if (is_object($mm) && method_exists($mm, 'get_last_ip_trust_ack')) {
                    try {
                        $ip_trust_ack = $mm->get_last_ip_trust_ack();
                    } catch (\Throwable $e) {
                        $ip_trust_ack = null;
                    }
                }
                break;

            case 'push_block':
                $ip         = isset($body['ip'])         ? sanitize_text_field($body['ip'])         : '';
                $reason     = isset($body['reason'])     ? sanitize_text_field($body['reason'])     : 'SIEM block';
                $duration   = isset($body['duration'])   ? sanitize_text_field($body['duration'])   : null;
                $expires_at = isset($body['expires_at']) ? sanitize_text_field($body['expires_at']) : null;
                $result     = $mm->apply_push_block($ip, $reason, $duration, $expires_at);
                break;

            case 'push_unblock':
                $ip     = isset($body['ip']) ? sanitize_text_field($body['ip']) : '';
                $result = $mm->apply_push_unblock($ip);
                break;

            case 'push_whitelist_add':
                $ip     = isset($body['ip']) ? sanitize_text_field($body['ip']) : '';
                $result = $mm->apply_whitelist_add($ip);
                break;

            case 'push_whitelist_remove':
                $ip     = isset($body['ip']) ? sanitize_text_field($body['ip']) : '';
                $result = $mm->apply_whitelist_remove($ip);
                break;

            case 'push_hardening':
                $settings_data = isset( $body['settings'] ) && is_array( $body['settings'] )
                    ? $body['settings']
                    : array();
                if ( empty( $settings_data ) ) {
                    return new WP_REST_Response( array(
                        'success' => false,
                        'message' => 'Missing or invalid settings payload',
                    ), 400 );
                }
                $result = $this->apply_push_hardening( $settings_data );
                break;

            case 'push_trigger_update':
                $update_result = $this->apply_push_trigger_update( $body );

                // Enrich the response so the SIEM can act without parsing individual results:
                // - partial: true  → some updated, some failed (success stays true)
                // - success: false → nothing updated and at least one failure
                $u_updated = $update_result['updated_count'];
                $u_failed  = $update_result['failed_count'];
                $update_result['partial'] = ( $u_failed > 0 && $u_updated > 0 );
                if ( $u_failed > 0 && $u_updated === 0 ) {
                    $update_result['success'] = false;
                }

                siemwp_log( '[SIEM WordPress] receive-mitigation action=push_trigger_update updated=' . $u_updated . ' failed=' . $u_failed . ' skipped=' . $update_result['skipped_count'] . ' partial=' . ( $update_result['partial'] ? '1' : '0' ) );
                return new WP_REST_Response( $update_result, 200 );

            case 'push_auto_update':
                // Normalize: handles JSON booleans, integers, and defensive strings ("false"/"true").
                $plugins_on = filter_var( isset( $body['auto_update_plugins'] ) ? $body['auto_update_plugins'] : false, FILTER_VALIDATE_BOOLEAN );
                $themes_on  = filter_var( isset( $body['auto_update_themes']  ) ? $body['auto_update_themes']  : false, FILTER_VALIDATE_BOOLEAN );

                // Read previous state BEFORE saving to detect which scopes are newly enabled.
                $prev_plugins_on = get_option( 'siemwp_auto_update_plugins', '0' ) === '1';
                $prev_themes_on  = get_option( 'siemwp_auto_update_themes',  '0' ) === '1';

                update_option( 'siemwp_auto_update_plugins', $plugins_on ? '1' : '0' );
                update_option( 'siemwp_auto_update_themes',  $themes_on  ? '1' : '0' );
                siemwp_log( '[SIEM WordPress] receive-mitigation action=push_auto_update plugins=' . ( $plugins_on ? '1' : '0' ) . ' themes=' . ( $themes_on ? '1' : '0' ) );

                $immediate_result = array(
                    'updated'       => array(),
                    'failed'        => array(),
                    'skipped'       => array(),
                    'updated_count' => 0,
                    'failed_count'  => 0,
                    'skipped_count' => 0,
                    'sync_triggered'=> false,
                );

                // Only trigger immediate updates for scopes that are NEWLY being enabled.
                // Disabling a scope, or keeping an already-enabled scope ON, must NOT re-run updates.
                $newly_plugins = $plugins_on && ! $prev_plugins_on;
                $newly_themes  = $themes_on  && ! $prev_themes_on;

                if ( $newly_plugins || $newly_themes ) {
                    $component_type = ( $newly_plugins && $newly_themes ) ? null : ( $newly_plugins ? 'plugin' : 'theme' );
                    $trigger_body   = array(
                        'update_all'     => true,
                        'initial_scan'   => true,
                        'auto_trigger'   => true,
                        'component_type' => $component_type,
                        'exclusions'     => isset( $body['exclusions'] ) ? $body['exclusions'] : array(),
                    );
                    $immediate_result = $this->apply_push_trigger_update( $trigger_body );
                }

                return new WP_REST_Response( array(
                    'success'             => true,
                    'auto_updates_active' => $plugins_on || $themes_on,
                    'auto_update_plugins' => $plugins_on,
                    'auto_update_themes'  => $themes_on,
                    'message'             => ! empty( $immediate_result['retryable'] )
                                                ? 'Auto-update settings saved. Another update is in progress; retry the immediate update after it finishes.'
                                                : ( ( $newly_plugins || $newly_themes )
                                                ? 'Auto-updates activated and immediate update triggered.'
                                                : ( ( $plugins_on || $themes_on )
                                                    ? 'Auto-updates state synchronized (no change detected).'
                                                    : 'Auto-updates deactivated.' ) ),
                    'immediate_update'    => $immediate_result,
                ), 200 );

            case 'quarantine_restore_file':
            case 'quarantine_delete_file':
                if ( ! class_exists( 'SIEMWP_PHP_Upload_Alert' ) ) {
                    $alert_file = siemwp_plugin_path( 'includes/alerts/class-php-upload-alert.php' );
                    if ( file_exists( $alert_file ) ) {
                        require_once $alert_file;
                    }
                }

                if ( ! class_exists( 'SIEMWP_PHP_Upload_Alert' ) ) {
                    return new WP_REST_Response( array(
                        'success' => false,
                        'message' => 'PHP upload alert handler unavailable',
                    ), 500 );
                }

                $quarantine_result = ( $action === 'quarantine_restore_file' )
                    ? SIEMWP_PHP_Upload_Alert::restore_quarantined_file( $body )
                    : SIEMWP_PHP_Upload_Alert::delete_quarantined_file( $body );

                $quarantine_status = is_wp_error( $quarantine_result )
                    ? 'error:' . $quarantine_result->get_error_code()
                    : 'ok';
                siemwp_log( '[SIEM WordPress] receive-mitigation action=' . $action . ' result=' . $quarantine_status );

                if ( is_wp_error( $quarantine_result ) ) {
                    return new WP_REST_Response( array(
                        'success' => false,
                        'message' => $quarantine_result->get_error_message(),
                        'code'    => $quarantine_result->get_error_code(),
                    ), 400 );
                }

                return new WP_REST_Response( array(
                    'success' => true,
                    'action'  => $action,
                    'result'  => $quarantine_result,
                ), 200 );

            case 'remote_disconnect':
                $this->perform_remote_disconnect($body);
                siemwp_log('[SIEM WordPress] receive-mitigation action=remote_disconnect result=ok');
                return new WP_REST_Response(array(
                    'success' => true,
                    'action'  => 'remote_disconnect',
                    'message' => 'Plugin disconnected successfully',
                ), 200);

            case 'rotate_credentials':
                $rotation = $this->perform_credential_rotation($body);
                $http_status = isset($rotation['http_status']) ? (int) $rotation['http_status'] : 500;
                unset($rotation['http_status']);
                siemwp_log('[SIEM WordPress] receive-mitigation action=rotate_credentials result=' . (!empty($rotation['success']) ? 'ok' : 'fail reason=' . (isset($rotation['error']) ? $rotation['error'] : 'unknown')));
                return new WP_REST_Response($rotation, $http_status);

            case 'remote_reactivate':
                $reactivate_result = $this->perform_remote_reactivate($body);
                if (empty($reactivate_result['success'])) {
                    $error_code = isset($reactivate_result['error']) ? $reactivate_result['error'] : 'reactivate_failed';
                    siemwp_log('[SIEM WordPress] receive-mitigation action=remote_reactivate result=fail reason=' . $error_code);
                    $http_status = ($error_code === 'no_pairing') ? 409 : 400;
                    return new WP_REST_Response($reactivate_result, $http_status);
                }
                siemwp_log('[SIEM WordPress] receive-mitigation action=remote_reactivate result=ok');
                return new WP_REST_Response($reactivate_result, 200);

            default:
                return new WP_REST_Response(array(
                    'success' => false,
                    'message' => 'Unknown action: ' . $action,
                ), 400);
        }

        $result_status = is_wp_error($result)
            ? 'error:' . $result->get_error_code()
            : ($result ? 'ok' : 'error');

        siemwp_log( '[SIEM WordPress] receive-mitigation action=' . $action . ' result=' . $result_status );

        if (is_wp_error($result)) {
            return new WP_REST_Response(array(
                'success' => false,
                'applied' => false,
                'message' => $result->get_error_message(),
                'code' => $result->get_error_code(),
            ), 400);
        }

        if ($result) {
            $response = array(
                'success' => true,
                'applied' => true,
                'block_target_format' => 'cidr-v1',
                'message' => 'Configuration updated',
            );

            // Push receipt for the panel ("Last applied push"). Only new keys:
            // the previous response contract does not change.
            if ($action === 'push_rules' || $action === 'push_full_config') {
                $response['applied_at'] = gmdate('c');
                if (is_array($ip_trust_ack)) {
                    foreach (array('ip_trust_format', 'ip_trust_status', 'ip_trust_applied_revision') as $ack_key) {
                        if (array_key_exists($ack_key, $ip_trust_ack)) {
                            $response[$ack_key] = $ip_trust_ack[$ack_key];
                        }
                    }
                }
            }

            return new WP_REST_Response($response, 200);
        }

        return new WP_REST_Response(array(
            'success' => false,
            'applied' => false,
            'message' => 'Failed to apply configuration',
        ), 500);
    }

    public function handle_hardening_state( WP_REST_Request $request ) {
        $config   = get_option( 'siemwp_config' );
        $settings = SIEMWP_Static_Security::get_instance()->get_settings();

        siemwp_log( '[SIEM WordPress] hardening-state requested by SIEM' );

        return new WP_REST_Response( array(
            'success'      => true,
            'site_id'      => isset( $config['site_id'] ) ? $config['site_id'] : '',
            'requested_at' => current_time( 'mysql' ),
            'hardening'    => $settings,
        ), 200 );
    }

    private function apply_push_hardening( array $settings_data ) {
        $static_security = SIEMWP_Static_Security::get_instance();
        $applied         = $static_security->apply_remote_settings( $settings_data );

        if ( is_wp_error( $applied ) ) {
            siemwp_log(
                '[SIEM WordPress] Hardening settings push rejected: ' .
                $applied->get_error_code() .
                ' - ' .
                $applied->get_error_message()
            );
            return $applied;
        }

        if ( $applied !== false ) {
            // apply_remote_settings() defers .htaccess sync to the next admin_init visit
            // (maybe_sync_server_hardening_rules requires is_admin() context).
            // In REST context is_admin() is false, so we call the sync methods directly
            // to ensure .htaccess is written immediately and not left in a partial state.
            $static_security->maybe_sync_login_htaccess_rule( $applied );
            $static_security->maybe_sync_common_paths_htaccess_rule( $applied );

            siemwp_log( '[SIEM WordPress] Hardening settings updated by SIEM: ' . wp_json_encode( $applied ) );
            return true;
        }

        siemwp_log( '[SIEM WordPress] Hardening settings push failed or no changes detected' );
        return false;
    }

    // -----------------------------------------------------------------------
    // Database-only pairing backup (method names retained for compatibility)
    //
    // We persist a copy of the pairing credentials in a non-autoloaded option
    // so the pairing
    // survives a destructive plugin reinstall (delete + reinstall) when the
    // operator did not opt into a full purge.
    //
    // The backup never depends on web-server deny rules or filesystem modes.
    // Pairing files found in public directories are migrated and removed by
    // SIEMWP_Storage.
    // -----------------------------------------------------------------------

    /**
     * Silent credential rotation. Core replaces the channel token and the
     * signing secret without the site owner doing anything: the command arrives
     * on the authenticated control channel and must ALSO carry an Ed25519
     * signature made with Core's private key, so whoever holds a copy of the
     * current credentials cannot rotate them to values of their own. Applied
     * once per rotation_id;
     * a retry of the same rotation returns the same acknowledgement.
     *
     * @param array $body Decoded JSON body of receive-mitigation.
     * @return array Response payload plus 'http_status'.
     */
    public function perform_credential_rotation($body) {
        $fail = function ($error, $status) {
            return array('success' => false, 'rotated' => false, 'error' => $error, 'http_status' => $status);
        };

        $config = get_option('siemwp_config');
        if (!is_array($config) || empty($config['site_id']) || !is_string($config['site_id'])) {
            return $fail('no_pairing', 409);
        }

        $rotation_id = isset($body['rotation_id']) && is_string($body['rotation_id']) ? strtolower(trim($body['rotation_id'])) : '';
        $site_id     = isset($body['site_id']) && is_string($body['site_id']) ? trim($body['site_id']) : '';
        $new_token   = isset($body['new_token']) ? $this->sanitize_credential_string($body['new_token']) : '';
        $new_secret  = isset($body['new_signing_secret']) ? $this->sanitize_credential_string($body['new_signing_secret']) : '';
        $issued_at   = isset($body['issued_at']) && is_int($body['issued_at']) ? $body['issued_at'] : 0;
        $signature   = isset($body['signature']) && is_string($body['signature']) ? base64_decode($body['signature'], true) : false;

        if (!preg_match('/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/', $rotation_id)
            || $site_id === '' || $new_token === '' || $new_secret === ''
            || strlen($new_token) < 32 || strlen($new_secret) < 32
            || $issued_at <= 0 || !is_string($signature) || strlen($signature) !== 64) {
            return $fail('invalid_request', 400);
        }
        if (!hash_equals($config['site_id'], $site_id)) {
            return $fail('site_mismatch', 403);
        }
        if (abs(time() - $issued_at) > 600) {
            return $fail('stale_request', 409);
        }

        $public_key = base64_decode(siemwp_rotation_public_key(), true);
        if (!is_string($public_key) || strlen($public_key) !== 32 || !function_exists('sodium_crypto_sign_verify_detached')) {
            return $fail('verification_unavailable', 500);
        }
        $message = implode("\n", array('siem-wordpress-rotate-v1', $rotation_id, $site_id, $new_token, $new_secret, (string) $issued_at));
        try {
            $valid = sodium_crypto_sign_verify_detached($signature, $message, $public_key);
        } catch (\Throwable $e) {
            $valid = false;
        }
        if (!$valid) {
            return $fail('bad_signature', 403);
        }

        $ack = array(
            'success'     => true,
            'rotated'     => true,
            'rotation_id' => $rotation_id,
            'proof'       => base64_encode(hash_hmac('sha256', 'siem-wordpress-rotate-ack-v1|' . $rotation_id . '|' . $site_id, $new_secret, true)),
            'http_status' => 200,
        );

        $current_token  = isset($config['token']) && is_string($config['token']) ? $config['token'] : '';
        $current_secret = isset($config['signing_secret']) && is_string($config['signing_secret']) ? $config['signing_secret'] : '';
        $applied = get_option('siemwp_applied_rotations', array());
        if (!is_array($applied)) {
            $applied = array();
        }
        if (isset($applied[$rotation_id])) {
            // Same rotation delivered again (Core lost our answer): acknowledge
            // only if these are still the credentials in use.
            if (hash_equals($current_token, $new_token) && hash_equals($current_secret, $new_secret)) {
                return $ack;
            }
            return $fail('rotation_already_used', 409);
        }
        if (hash_equals($current_token, $new_token) || hash_equals($current_secret, $new_secret)) {
            return $fail('credentials_not_new', 409);
        }

        $previous = $config;
        $config['token']                  = $new_token;
        $config['signing_secret']         = $new_secret;
        $config['credentials_rotated_at'] = current_time('mysql');
        update_option('siemwp_config', $config);
        if (function_exists('wp_cache_delete')) {
            wp_cache_delete('siemwp_config', 'options');
            wp_cache_delete('alloptions', 'options');
        }
        $stored = get_option('siemwp_config');
        if (!is_array($stored) || !isset($stored['token'], $stored['signing_secret'])
            || $stored['token'] !== $new_token || $stored['signing_secret'] !== $new_secret) {
            update_option('siemwp_config', $previous);
            siemwp_log('[SIEM WordPress] Credential rotation could not be persisted; previous credentials kept');
            return $fail('persist_failed', 500);
        }

        // Keep the database backup of the pairing in step with the new values.
        $this->write_pairing_lock_file($config['site_id'], $new_token, $new_secret);

        $applied[$rotation_id] = time();
        if (count($applied) > 20) {
            asort($applied);
            $applied = array_slice($applied, -20, null, true);
        }
        update_option('siemwp_applied_rotations', $applied, false);

        siemwp_log('[SIEM WordPress] Credentials rotated by SIEM WordPress Core (rotation ' . $rotation_id . ')');
        return $ack;
    }

    public function write_pairing_lock_file($site_id, $token, $signing_secret) {
        if ( ! class_exists( 'SIEMWP_Storage' ) ) {
            return false;
        }
        $payload = array(
            'site_id'        => $site_id,
            'token'          => $token,
            'signing_secret' => $signing_secret,
            'paired_at'      => current_time('mysql'),
            'site_url'       => get_site_url(),
        );
        $where = SIEMWP_Storage::write_persistent( 'pairing_lock', $payload );
        if ( $where ) {
            siemwp_log( '[SIEM WordPress] Pairing lock written (location=' . $where . ')' );
            return true;
        }
        siemwp_log( '[SIEM WordPress] Pairing backup write failed (database persistence)' );
        return false;
    }

    public function read_pairing_lock_file() {
        if ( ! class_exists( 'SIEMWP_Storage' ) ) {
            return null;
        }
        $data = SIEMWP_Storage::read_persistent( 'pairing_lock' );
        if ( ! is_array( $data ) || empty( $data['site_id'] ) || empty( $data['token'] ) ) {
            return null;
        }
        return $data;
    }

    public function delete_pairing_lock_file() {
        if ( ! class_exists( 'SIEMWP_Storage' ) ) {
            return;
        }
        SIEMWP_Storage::delete_persistent( 'pairing_lock' );
        siemwp_log( '[SIEM WordPress] Pairing lock deleted (disk + db)' );
    }

    /**
     * If siemwp_config is missing/empty (e.g. after a destructive reinstall),
     * try to restore it from the database-only pairing backup.
     *
     * Skips restore if the lock file's stored site_url does not match the
     * current site_url — protects against accidental restore on a cloned WP.
     *
     * @return bool true if restore happened.
     */
    public function restore_pairing_from_lock_if_missing() {
        $config = get_option('siemwp_config');
        $needs_restore = empty($config) || empty($config['site_id']) || empty($config['token']);
        if (!$needs_restore) {
            return false;
        }
        $lock = $this->read_pairing_lock_file();
        if (!$lock) {
            return false;
        }
        $current_site_url = get_site_url();
        if (!empty($lock['site_url']) && $lock['site_url'] !== $current_site_url) {
            siemwp_log('[SIEM WordPress] Pairing lock site_url mismatch (lock=' . $lock['site_url'] . ' current=' . $current_site_url . ') — skipping restore');
            return false;
        }
        update_option('siemwp_config', array(
            'site_id'            => $lock['site_id'],
            'token'              => $lock['token'],
            'signing_secret'     => isset($lock['signing_secret']) ? $lock['signing_secret'] : '',
            'paired_at'          => isset($lock['paired_at']) ? $lock['paired_at'] : current_time('mysql'),
            'status'             => 'active',
            'restored_from_lock' => current_time('mysql'),
        ));
        siemwp_log('[SIEM WordPress] siemwp_config restored from pairing lock file');
        return true;
    }
}
