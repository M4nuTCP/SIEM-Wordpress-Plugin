<?php
if (!defined('ABSPATH')) { exit; }
require_once __DIR__ . '/request-rules.php';
require_once __DIR__ . '/automatic-request-protection.php';
require_once __DIR__ . '/organization-whitelist.php';

class SIEMWP_Request_Rules {
    public function __construct() {
        add_action('rest_api_init', array($this, 'register_routes'));
        add_action('init', array($this, 'enforce'), -999);
    }

    public function register_routes() {
        register_rest_route('siem-wordpress/v1', '/request-rules', array(
            'methods' => 'POST',
            'permission_callback' => array(SIEMWP_Core::get_instance(), 'verify_siem_request'),
            'callback' => array($this, 'receive'),
        ));
    }

    public function receive($request) {
        $body = $request->get_json_params();
        $rules = isset($body['rules']) ? siemwp_validate_request_rules($body['rules']) : null;
        if ($rules === null || !isset($body['version'], $body['revision']) || $body['version'] !== 1 || !is_int($body['revision']) || $body['revision'] < 1 || $body['revision'] > 2147483647) {
            return new WP_Error('invalid_request_rules', 'Invalid request rule configuration.', array('status' => 400));
        }
        // Serialize delivery across concurrent PHP workers. A delayed older push
        // must never overwrite a newer revision. These rules run inside WordPress;
        // they do not mutate the independent IP firewall state or webserver config.
        global $wpdb;
        $lock = 'siem-wordpress-rules-' . substr(hash('sha256', $wpdb->prefix . ABSPATH), 0, 40);
        // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- MySQL advisory locks serialize workers; caching this result would bypass the lock.
        if ((string) $wpdb->get_var($wpdb->prepare('SELECT GET_LOCK(%s, 5)', $lock)) !== '1') {
            return new WP_Error('request_rules_busy', 'Please retry synchronization.', array('status' => 409));
        }
        try {
            wp_cache_delete('siemwp_request_rules', 'options');
            $previous = get_option('siemwp_request_rules', array('version' => 1, 'revision' => 0, 'rules' => array()));
            $revision = isset($previous['revision']) ? (int) $previous['revision'] : 0;
            if ($body['revision'] < $revision || ($body['revision'] === $revision && $rules !== $previous['rules'])) {
                return new WP_Error('stale_request_rules', 'A newer configuration is already installed.', array('status' => 409));
            }
            $next = array('version' => 1, 'revision' => $body['revision'], 'rules' => $rules);
            update_option('siemwp_request_rules', $next, false);
            wp_cache_delete('siemwp_request_rules', 'options');
            if (get_option('siemwp_request_rules') !== $next) {
                // Keep the desired revision available for a retry; report pending,
                // never claim application when persistence cannot be confirmed.
                return new WP_Error('request_rules_persistence', 'Configuration persistence could not be confirmed. Retry synchronization.', array('status' => 503));
            }
            return rest_ensure_response(array('success' => true, 'version' => 1, 'applied_revision' => $body['revision'], 'coverage' => 'wordpress_requests'));
        } finally {
            // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- Release the advisory lock on this connection; this operation must execute immediately.
            $wpdb->get_var($wpdb->prepare('SELECT RELEASE_LOCK(%s)', $lock));
        }
    }

    public function enforce() {
        if ((defined('WP_CLI') && WP_CLI) || (defined('DOING_CRON') && DOING_CRON)) { return; }
        $config = get_option('siemwp_config', array());
        if (empty($config['site_id']) || (isset($config['status']) && in_array($config['status'], array('inactive', 'disconnected'), true))) { return; }
        $stored = get_option('siemwp_request_rules', array());
        $rules = isset($stored['rules']) ? siemwp_validate_request_rules($stored['rules']) : null;
        $ip = function_exists('siemwp_resolve_client_ip') ? siemwp_resolve_client_ip() : '';
        // Whitelist exempts only when EVERY plausible client identity is
        // whitelisted (see siemwp_resolve_client_ip_candidates()): a spoofed
        // forwarded header must never borrow a whitelisted IP.
        $candidates = function_exists('siemwp_resolve_client_ip_candidates')
            ? siemwp_resolve_client_ip_candidates()
            : array(function_exists('siemwp_normalize_ip_value') ? siemwp_normalize_ip_value($ip) : (string) $ip);
        $candidates = array_values(array_filter(array_map('strval', (array) $candidates), 'strlen'));
        $allowed_ips = array();
        foreach (siemwp_get_effective_whitelist() as $allowed) {
            $allowed_ips[] = siemwp_normalize_ip_value($allowed);
        }
        if (!empty($candidates) && array_diff($candidates, $allowed_ips) === array()) { return; }
        // Read the request only for bounded matching; never store query or body.
        // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- The bounded matcher validates the raw path; stripping malicious bytes here could hide an attack signature.
        $uri = isset($_SERVER['REQUEST_URI']) && is_string($_SERVER['REQUEST_URI']) ? wp_unslash($_SERVER['REQUEST_URI']) : '';
        // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- The bounded matcher validates the raw user agent; output is separately escaped by the alert renderer.
        $ua = isset($_SERVER['HTTP_USER_AGENT']) && is_string($_SERVER['HTTP_USER_AGENT']) ? wp_unslash($_SERVER['HTTP_USER_AGENT']) : '';
        // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- The matcher accepts only exact methods in its validated allowlist; preserve case and reject malformed values without rewriting them.
        $method = isset($_SERVER['REQUEST_METHOD']) && is_string($_SERVER['REQUEST_METHOD']) ? wp_unslash($_SERVER['REQUEST_METHOD']) : '';
        // Automatic protection follows the site's existing scanner policy. A
        // changed IP never resets the counter of a curated request signature.
        $signature = siemwp_automatic_request_signature($uri, $ua, $method);
        if ($signature !== null && filter_var($ip, FILTER_VALIDATE_IP) && !in_array($ip, array('127.0.0.1', '::1'), true)
            && !headers_sent() && !is_user_logged_in() && apply_filters('siemwp_should_block_ip', true, $ip)) {
            $decision = $this->automatic_decision($signature['id']);
            if ($decision !== null && $decision['block']) {
                if ($decision['started'] && class_exists('SIEMWP_Alert_Base')) {
                    require_once __DIR__ . '/alerts/class-automatic-request-alert.php';
                    try {
                        (new SIEMWP_Automatic_Request_Alert())->record($signature, $ip, $ua, $method, $decision['state']);
                    } catch (Throwable $error) {
                        siemwp_log('[SIEM WordPress] Automatic request protection could not queue its alert.');
                    }
                }
                siemwp_request_rule_response($signature);
            }
        }
        if (!$rules) { return; }
        $rule = siemwp_match_request_rule($rules, $uri, $ua, $method);
        if ($rule !== null) { siemwp_request_rule_response($rule); }
    }

    private function automatic_decision($signature_id) {
        $policy = siemwp_automatic_request_policy(get_option('siemwp_mitigation_rules', array()));
        if ($policy === null) { return null; }
        global $wpdb;
        $key = 'siemwp_auto_request_' . $signature_id;
        $lock = 'siem-wordpress-auto-' . substr(hash('sha256', $wpdb->prefix . ABSPATH . $key), 0, 40);
        // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- MySQL advisory locks serialize counters across workers; a cached result is unsafe.
        if ((string) $wpdb->get_var($wpdb->prepare('SELECT GET_LOCK(%s, 1)', $lock)) !== '1') { return null; }
        try {
            wp_cache_delete($key, 'options');
            $previous = get_option($key, array());
            $decision = siemwp_automatic_request_transition($previous, $policy, time());
            if ($previous !== $decision['state']) {
                update_option($key, $decision['state'], false);
                wp_cache_delete($key, 'options');
                if (get_option($key) !== $decision['state']) { return null; }
            }
            return $decision;
        } finally {
            // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- The current connection must release its advisory lock immediately.
            $wpdb->get_var($wpdb->prepare('SELECT RELEASE_LOCK(%s)', $lock));
        }
    }
}
