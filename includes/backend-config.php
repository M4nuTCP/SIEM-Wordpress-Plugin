<?php
/**
 * Backend configuration and resilience helpers.
 *
 * The plugin ships with NO default backend. The base URL of the Core API and
 * the Ed25519 public key used to verify signed credential-rotation commands
 * are configured either with constants in wp-config.php or with stored options
 * (SIEM WordPress > Settings). Constants win over options.
 *
 *   define('SIEMWP_BASE_URL', 'https://YOUR-PROJECT.supabase.co/functions/v1');
 *   define('SIEMWP_ROTATION_PUBLIC_KEY', 'base64-of-the-32-byte-ed25519-public-key');
 *
 * Also hosts the circuit breaker that stops remote calls for a cool-down window
 * after several consecutive failures, and the exponential-backoff helper used
 * by the retry queues.
 */

if (!defined('ABSPATH')) exit;

/** Consecutive failures that open the circuit breaker. */
if (!defined('SIEMWP_BREAKER_THRESHOLD')) {
    define('SIEMWP_BREAKER_THRESHOLD', 5);
}
/** Seconds the breaker stays open (no remote calls) once tripped. */
if (!defined('SIEMWP_BREAKER_COOLDOWN')) {
    define('SIEMWP_BREAKER_COOLDOWN', 900);
}
/** Hard ceiling of delivery attempts for any queued item. */
if (!defined('SIEMWP_RETRY_MAX_ATTEMPTS')) {
    define('SIEMWP_RETRY_MAX_ATTEMPTS', 10);
}
/** Maximum number of entries kept in the alert retry queue. */
if (!defined('SIEMWP_RETRY_QUEUE_MAX')) {
    define('SIEMWP_RETRY_QUEUE_MAX', 50);
}

if (!function_exists('siemwp_normalize_base_url')) {
    /**
     * Validate a backend base URL. Returns the URL without trailing slash, or
     * an empty string when it is not a usable http(s) URL.
     */
    function siemwp_normalize_base_url($url) {
        if (!is_string($url)) {
            return '';
        }
        $url = trim($url);
        if ($url === '' || preg_match('/\s/', $url)) {
            return '';
        }
        $parts = parse_url($url);
        if (!is_array($parts) || empty($parts['host']) || empty($parts['scheme'])
            || !in_array(strtolower($parts['scheme']), array('http', 'https'), true)
            || isset($parts['user']) || isset($parts['pass'])) {
            return '';
        }
        return rtrim($url, '/');
    }
}

if (!function_exists('siemwp_base_url')) {
    /** Configured backend base URL (constant first, then option), '' if none. */
    function siemwp_base_url() {
        $url = defined('SIEMWP_BASE_URL') ? constant('SIEMWP_BASE_URL') : '';
        $url = siemwp_normalize_base_url($url);
        if ($url === '' && function_exists('get_option')) {
            $url = siemwp_normalize_base_url(get_option('siemwp_base_url', ''));
        }
        return $url;
    }
}

if (!function_exists('siemwp_backend_configured')) {
    function siemwp_backend_configured() {
        return siemwp_base_url() !== '';
    }
}

if (!function_exists('siemwp_normalize_rotation_key')) {
    /** A valid key is base64 of exactly 32 bytes; anything else becomes ''. */
    function siemwp_normalize_rotation_key($key) {
        if (!is_string($key)) {
            return '';
        }
        $key = trim($key);
        $raw = base64_decode($key, true);
        return (is_string($raw) && strlen($raw) === 32) ? $key : '';
    }
}

if (!function_exists('siemwp_rotation_public_key')) {
    /**
     * Ed25519 public key (base64) that signs credential-rotation commands.
     * Empty string => signed-command features are disabled.
     */
    function siemwp_rotation_public_key() {
        $key = defined('SIEMWP_ROTATION_PUBLIC_KEY') ? siemwp_normalize_rotation_key(constant('SIEMWP_ROTATION_PUBLIC_KEY')) : '';
        if ($key === '' && function_exists('get_option')) {
            $key = siemwp_normalize_rotation_key(get_option('siemwp_rotation_public_key', ''));
        }
        return $key;
    }
}

/* ---------------------------------------------------------------------- */
/* Circuit breaker                                                        */
/* ---------------------------------------------------------------------- */

if (!function_exists('siemwp_circuit_state')) {
    function siemwp_circuit_state() {
        $state = function_exists('get_option') ? get_option('siemwp_circuit_breaker', array()) : array();
        if (!is_array($state)) {
            $state = array();
        }
        return array(
            'failures'   => isset($state['failures']) ? max(0, (int) $state['failures']) : 0,
            'open_until' => isset($state['open_until']) ? (int) $state['open_until'] : 0,
        );
    }
}

if (!function_exists('siemwp_circuit_is_open')) {
    /** True while remote calls must be skipped (cool-down window running). */
    function siemwp_circuit_is_open() {
        $state = siemwp_circuit_state();
        return $state['open_until'] > time();
    }
}

if (!function_exists('siemwp_circuit_record')) {
    /**
     * Record the outcome of a backend call. After SIEMWP_BREAKER_THRESHOLD
     * consecutive failures the breaker opens for SIEMWP_BREAKER_COOLDOWN
     * seconds; the first call after that is a probe (a failure re-opens it
     * immediately, a success resets it).
     */
    function siemwp_circuit_record($success) {
        if (!function_exists('update_option')) {
            return;
        }
        $state = siemwp_circuit_state();
        if ($success) {
            if ($state['failures'] > 0 || $state['open_until'] > 0) {
                update_option('siemwp_circuit_breaker', array('failures' => 0, 'open_until' => 0), false);
            }
            return;
        }
        $state['failures']++;
        if ($state['failures'] >= (int) SIEMWP_BREAKER_THRESHOLD) {
            $state['open_until'] = time() + (int) SIEMWP_BREAKER_COOLDOWN;
            if (function_exists('siemwp_log')) {
                siemwp_log('[SIEM WordPress] Circuit breaker open for ' . (int) SIEMWP_BREAKER_COOLDOWN . 's after ' . $state['failures'] . ' consecutive failures');
            }
        }
        update_option('siemwp_circuit_breaker', $state, false);
    }
}

if (!function_exists('siemwp_remote_allowed')) {
    /** Gate for batch jobs: backend configured and breaker closed. */
    function siemwp_remote_allowed() {
        return siemwp_backend_configured() && !siemwp_circuit_is_open();
    }
}

if (!function_exists('siemwp_retry_backoff')) {
    /** Seconds to wait before attempt number $attempt+1: 5 min, 10 min, ... capped at 6 h. */
    function siemwp_retry_backoff($attempt) {
        $attempt = max(1, (int) $attempt);
        return (int) min(300 * pow(2, min($attempt - 1, 10)), 6 * 3600);
    }
}

if (!function_exists('siemwp_is_backend_url')) {
    function siemwp_is_backend_url($url) {
        $base = siemwp_base_url();
        return $base !== '' && is_string($url) && strpos($url, $base) === 0;
    }
}

if (!function_exists('siemwp_http_gate')) {
    /**
     * pre_http_request: no request leaves the site when the backend is not
     * configured (relative URLs built from an empty base) or while the circuit
     * breaker is open.
     */
    function siemwp_http_gate($pre, $args, $url) {
        if ($pre !== false || !is_string($url) || !class_exists('WP_Error')) {
            return $pre;
        }
        if (!siemwp_backend_configured() && $url !== '' && $url[0] === '/') {
            return new WP_Error('siemwp_not_configured', 'SIEM WordPress backend URL is not configured.');
        }
        if (siemwp_is_backend_url($url) && siemwp_circuit_is_open()) {
            return new WP_Error('siemwp_circuit_open', 'SIEM WordPress backend calls are paused (circuit breaker open).');
        }
        return $pre;
    }
}

if (!function_exists('siemwp_http_observe')) {
    /** http_api_debug: feed the circuit breaker with real backend responses. */
    function siemwp_http_observe($response, $context, $class, $args, $url) {
        if ($context !== 'response' || !siemwp_is_backend_url($url)) {
            return;
        }
        $failed = true;
        if (is_array($response) && isset($response['response']['code'])) {
            $code   = (int) $response['response']['code'];
            $failed = ($code >= 500 || $code === 429 || $code === 0);
        }
        // Non-blocking requests return no usable response: not an outcome.
        if (is_array($args) && isset($args['blocking']) && $args['blocking'] === false) {
            return;
        }
        siemwp_circuit_record(!$failed);
    }
}

if (function_exists('add_filter')) {
    add_filter('pre_http_request', 'siemwp_http_gate', 1, 3);
}
if (function_exists('add_action')) {
    add_action('http_api_debug', 'siemwp_http_observe', 10, 5);
}
