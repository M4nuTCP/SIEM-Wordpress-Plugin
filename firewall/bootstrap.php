<?php
// auto_prepend_file needs to run before ABSPATH exists; a direct request must stop before any includes.
if (!defined('ABSPATH')) {
    if (realpath((string) filter_input(INPUT_SERVER, 'SCRIPT_FILENAME', FILTER_UNSAFE_RAW)) === __FILE__) { exit; }
}
// During a plugin replacement the companion file may briefly be absent.
if (is_readable(__DIR__ . '/../includes/ip-target.php')) {
    require_once __DIR__ . '/../includes/ip-target.php';
}
// Cloudflare ranges (self-contained). Missing or half-copied during a plugin
// replacement => every CF helper call is behind function_exists() and the
// firewall runs without the Cloudflare branch.
if (is_readable(__DIR__ . '/../includes/cloudflare-ranges.php')) {
    try {
        require_once __DIR__ . '/../includes/cloudflare-ranges.php';
    } catch (\Throwable $siemwp_cf_ranges_error) {
        unset($siemwp_cf_ranges_error);
    }
}

if (!function_exists('siemwp_firewall_server_input')) {
    /**
     * Read one $_SERVER entry before WordPress loads.
     *
     * filter_input(INPUT_SERVER) returns null for every key under some SAPIs
     * (several FastCGI/CGI builds), so fall back to $_SERVER with the same
     * filter. Under a SAPI where the key is genuinely absent both are empty.
     *
     * @param string $key    $_SERVER key.
     * @param int    $filter filter_var() filter id.
     * @return mixed Filtered value, or null when the key is not present.
     */
    function siemwp_firewall_server_input($key, $filter = FILTER_UNSAFE_RAW) {
        $value = filter_input(INPUT_SERVER, $key, $filter);
        if (null !== $value) {
            return $value;
        }

        // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotValidated -- isset() is checked on this same line.
        if (!isset($_SERVER[$key]) || !is_scalar($_SERVER[$key])) {
            return null;
        }

        // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.MissingUnslash, WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- Runs before WordPress (no slashing yet); filtered with the same filter filter_input() applies.
        return filter_var((string) $_SERVER[$key], $filter);
    }
}
// This file can be executed via auto_prepend_file before WordPress loads.
// Resolve the WordPress root without defining ABSPATH. WordPress entrypoints use
// ABSPATH as the signal that wp-load.php has already run; defining it from an
// auto_prepend_file would make wp-cron.php (and similar entrypoints) skip the
// WordPress bootstrap entirely.
$siemwp_firewall_root = defined('ABSPATH') ? rtrim((string) ABSPATH, '/\\') . '/' : '';
$siemwp_firewall_script_filename = siemwp_firewall_server_input('SCRIPT_FILENAME', FILTER_UNSAFE_RAW);
if (basename((string) $siemwp_firewall_script_filename) === 'bootstrap.php') {
    exit;
}

// The WordPress that is actually executing is the nearest one above the
// executed script: with a second WordPress installed at DOCUMENT_ROOT (nested
// installs, /blog/ inside another site) DOCUMENT_ROOT/wp-load.php would be the
// WRONG root and every route exemption would be computed against it.
if ($siemwp_firewall_root === '' && is_string($siemwp_firewall_script_filename) && $siemwp_firewall_script_filename !== '') {
    $siemwp_script_dir = dirname((string) preg_replace('#^proxy:[a-z]+://[^/]*#i', '', $siemwp_firewall_script_filename));
    for ($siemwp_i = 0; $siemwp_i < 6; $siemwp_i++) {
        if (file_exists($siemwp_script_dir . '/wp-load.php')) {
            $siemwp_firewall_root = rtrim($siemwp_script_dir, '/\\') . '/';
            break;
        }
        $siemwp_parent = dirname($siemwp_script_dir);
        if ($siemwp_parent === $siemwp_script_dir) {
            break;
        }
        $siemwp_script_dir = $siemwp_parent;
    }
}

if ($siemwp_firewall_root === '') {
    $siemwp_doc_root_input = siemwp_firewall_server_input('DOCUMENT_ROOT', FILTER_UNSAFE_RAW);
    $siemwp_doc_root = is_string($siemwp_doc_root_input) ? $siemwp_doc_root_input : '';
    if (function_exists('wp_unslash')) {
        $siemwp_doc_root = wp_unslash($siemwp_doc_root);
    }
    $siemwp_doc_root = preg_replace('/[^A-Za-z0-9:\\/._\\-\\\\]/', '', (string) $siemwp_doc_root);
    $siemwp_doc_root = rtrim($siemwp_doc_root, '/\\');
    if ($siemwp_doc_root !== '') {
        $siemwp_doc_root .= '/';
        if (file_exists($siemwp_doc_root . 'wp-load.php')) {
            $siemwp_firewall_root = $siemwp_doc_root;
        } elseif (file_exists($siemwp_doc_root . 'wp/wp-load.php')) {
            $siemwp_firewall_root = $siemwp_doc_root . 'wp/';
        }
    }

    if ($siemwp_firewall_root === '') {
        $siemwp_candidate_root = dirname(__DIR__, 4);
        $siemwp_candidate_root = rtrim((string) $siemwp_candidate_root, '/\\') . '/';
        if (is_dir($siemwp_candidate_root . 'wp-includes')) {
            $siemwp_firewall_root = $siemwp_candidate_root;
        }
    }
}

if ($siemwp_firewall_root === '') {
    // Fail-open: a prepend that cannot resolve WordPress must not abort the
    // requested entrypoint. The runtime firewall will still enforce blocks.
    return;
}

if (!function_exists('siemwp_firewall_sanitize_text')) {
    function siemwp_firewall_sanitize_text($value) {
        if (function_exists('wp_unslash')) {
            $value = wp_unslash($value);
        }

        if (function_exists('sanitize_text_field')) {
            return sanitize_text_field($value);
        }

        $value = (string) $value;

        return preg_replace('/[^A-Za-z0-9:\.\-_, ]/', '', $value);
    }
}

if (!function_exists('siemwp_firewall_trailingslashit')) {
    function siemwp_firewall_trailingslashit($path) {
        return rtrim((string) $path, "/\\") . '/';
    }
}

if (!function_exists('siemwp_firewall_normalize_ip')) {
    function siemwp_firewall_normalize_ip($value) {
        if (is_array($value)) {
            $value = reset($value);
        }

        if (!is_scalar($value) && !(is_object($value) && method_exists($value, '__toString'))) {
            return '';
        }

        $value = trim((string) $value);
        if ($value === '') {
            return '';
        }

        $value = trim($value, "\"' \t\n\r\0\x0B");

        if (strlen($value) > 2 && $value[0] === '[' && substr($value, -1) === ']') {
            $value = substr($value, 1, -1);
        }

        if (filter_var($value, FILTER_VALIDATE_IP)) {
            $binary = @inet_pton($value);
            $normalized = $binary !== false ? @inet_ntop($binary) : false;

            $mapped_prefix = str_repeat("\0", 10) . "\xff\xff";
            if (is_string($binary) && strlen($binary) === 16 && substr($binary, 0, 12) === $mapped_prefix) {
                $mapped_ipv4 = @inet_ntop(substr($binary, 12, 4));
                if (is_string($mapped_ipv4)) {
                    return $mapped_ipv4;
                }
            }

            return is_string($normalized) ? strtolower($normalized) : strtolower($value);
        }

        if (strpos($value, ':') !== false && substr_count($value, ':') === 1) {
            $parts = explode(':', $value, 2);
            if (isset($parts[0]) && filter_var($parts[0], FILTER_VALIDATE_IP, FILTER_FLAG_IPV4)) {
                return $parts[0];
            }
        }

        return '';
    }
}

if (!function_exists('siemwp_firewall_ip_matches_cidr')) {
    function siemwp_firewall_ip_matches_cidr($ip, $entry) {
        if (!is_string($ip) || !is_string($entry) || strpos($entry, '/') === false) {
            return false;
        }

        list($raw_subnet, $prefix_length) = array_pad(explode('/', trim($entry), 2), 2, '');
        $raw_subnet = trim($raw_subnet);
        $raw_subnet_bin = @inet_pton($raw_subnet);
        $subnet = siemwp_firewall_normalize_ip($raw_subnet);

        if ($subnet === '' || $prefix_length === '' || !is_numeric($prefix_length)) {
            return false;
        }

        $ip_bin = @inet_pton($ip);
        $subnet_bin = @inet_pton($subnet);

        if ($ip_bin === false || $subnet_bin === false || strlen($ip_bin) !== strlen($subnet_bin)) {
            return false;
        }

        $prefix_length = (int) $prefix_length;
        if ($raw_subnet_bin !== false && strlen($raw_subnet_bin) === 16 && strlen($subnet_bin) === 4) {
            if ($prefix_length < 96) {
                return false;
            }
            $prefix_length -= 96;
        }
        $max_bits = strlen($ip_bin) * 8;

        if ($prefix_length < 0 || $prefix_length > $max_bits) {
            return false;
        }

        $full_bytes = intdiv($prefix_length, 8);
        $remaining_bits = $prefix_length % 8;

        if ($full_bytes > 0 && substr($ip_bin, 0, $full_bytes) !== substr($subnet_bin, 0, $full_bytes)) {
            return false;
        }

        if ($remaining_bits === 0) {
            return true;
        }

        $mask = (0xFF << (8 - $remaining_bits)) & 0xFF;

        return (ord($ip_bin[$full_bytes]) & $mask) === (ord($subnet_bin[$full_bytes]) & $mask);
    }
}

if (!function_exists('siemwp_firewall_ip_matches_proxy_entries')) {
    function siemwp_firewall_ip_matches_proxy_entries($ip, $entries) {
        if (!is_string($ip) || $ip === '' || !is_array($entries)) {
            return false;
        }

        foreach ($entries as $entry) {
            if (!is_string($entry)) {
                continue;
            }

            $entry = trim($entry);
            if ($entry === '') {
                continue;
            }

            $normalized_entry = siemwp_firewall_normalize_ip($entry);
            if ($normalized_entry !== '' && $normalized_entry === $ip) {
                return true;
            }

            if (strpos($entry, '/') !== false && siemwp_firewall_ip_matches_cidr($ip, $entry)) {
                return true;
            }
        }

        return false;
    }
}

if (!function_exists('siemwp_firewall_is_private_or_reserved_ip')) {
    function siemwp_firewall_is_private_or_reserved_ip($ip) {
        $normalized_ip = siemwp_firewall_normalize_ip($ip);

        if ($normalized_ip === '') {
            return false;
        }

        return filter_var(
            $normalized_ip,
            FILTER_VALIDATE_IP,
            FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE
        ) === false;
    }
}

if (!function_exists('siemwp_firewall_parse_forwarded_list_header')) {
    function siemwp_firewall_parse_forwarded_list_header($header_value) {
        if (!is_string($header_value) || $header_value === '') {
            return array();
        }

        $ips = array();
        $parts = preg_split('/\s*,\s*/', $header_value, -1, PREG_SPLIT_NO_EMPTY);

        foreach ($parts as $part) {
            $ip = siemwp_firewall_normalize_ip($part);
            if ($ip !== '') {
                $ips[] = $ip;
            }
        }

        return $ips;
    }
}

if (!function_exists('siemwp_firewall_parse_forwarded_header_ips')) {
    function siemwp_firewall_parse_forwarded_header_ips($header_value) {
        if (!is_string($header_value) || $header_value === '') {
            return array();
        }

        $ips = array();
        if (preg_match_all('/for=(?:"?\[?)([A-Fa-f0-9:\.]+)(?:\]?)(?::\d+)?/i', $header_value, $matches)) {
            foreach ($matches[1] as $match) {
                $ip = siemwp_firewall_normalize_ip($match);
                if ($ip !== '') {
                    $ips[] = $ip;
                }
            }
        }

        return $ips;
    }
}

if (!function_exists('siemwp_firewall_resolve_forwarded_chain_ip')) {
    function siemwp_firewall_resolve_forwarded_chain_ip($chain, $trusted_proxy_entries, $trust_private_hops = false) {
        if (!is_array($chain) || empty($chain)) {
            return '';
        }

        $normalized_chain = array();
        foreach ($chain as $entry) {
            $ip = siemwp_firewall_normalize_ip($entry);
            if ($ip !== '') {
                $normalized_chain[] = $ip;
            }
        }

        if (empty($normalized_chain)) {
            return '';
        }

        $leftmost_ip = $normalized_chain[0];

        for ($index = count($normalized_chain) - 1; $index >= 0; $index--) {
            $candidate_ip = $normalized_chain[$index];
            $is_trusted_hop = siemwp_firewall_ip_matches_proxy_entries($candidate_ip, $trusted_proxy_entries);

            if (
                !$is_trusted_hop &&
                $trust_private_hops &&
                siemwp_firewall_is_private_or_reserved_ip($candidate_ip)
            ) {
                $is_trusted_hop = true;
            }

            if (!$is_trusted_hop) {
                return $candidate_ip;
            }
        }

        return $leftmost_ip;
    }
}

if (!function_exists('siemwp_firewall_remote_addr')) {
    /**
     * REMOTE_ADDR as the early firewall has always read it (sanitized, not
     * yet normalized). Shared by the principal resolver and the candidates.
     *
     * @return string
     */
    function siemwp_firewall_remote_addr() {
        $remote_addr     = '';
        $remote_addr_raw = siemwp_firewall_server_input( 'REMOTE_ADDR', FILTER_SANITIZE_FULL_SPECIAL_CHARS );

        if ( null !== $remote_addr_raw ) {
            if ( function_exists( 'wp_unslash' ) ) {
                $remote_addr_raw = wp_unslash( $remote_addr_raw );
            }

            if ( is_array( $remote_addr_raw ) ) {
                $remote_addr_raw = reset( $remote_addr_raw );
            }

            if ( function_exists( 'sanitize_text_field' ) ) {
                $remote_addr = sanitize_text_field( $remote_addr_raw );
            } else {
                $remote_addr = siemwp_firewall_sanitize_text( $remote_addr_raw );
            }
        }

        return $remote_addr;
    }
}

if (!function_exists('siemwp_firewall_header_input')) {
    /**
     * One forwarded header as the early firewall has always read it.
     *
     * @param string $header $_SERVER key (HTTP_*).
     * @return string
     */
    function siemwp_firewall_header_input($header) {
        // Raw on purpose: FILTER_SANITIZE_FULL_SPECIAL_CHARS turns the quotes
        // of an RFC 7239 Forwarded header into entities, and the early layer
        // must parse the same IP as ip-utils.php. Every value is validated
        // with FILTER_VALIDATE_IP afterwards; the length is capped so a huge
        // header cannot turn the parsing into measurable work.
        $header_raw_value = siemwp_firewall_server_input($header, FILTER_UNSAFE_RAW);
        if (is_string($header_raw_value) && strlen($header_raw_value) > 4096) {
            $header_raw_value = substr($header_raw_value, 0, 4096);
        }
        if (null !== $header_raw_value) {
            if (function_exists('wp_unslash')) {
                $header_raw_value = wp_unslash($header_raw_value);
            }

            if (is_array($header_raw_value)) {
                $header_raw_value = reset($header_raw_value);
            }
        }

        return is_string($header_raw_value) ? $header_raw_value : '';
    }
}

if (!function_exists('siemwp_firewall_ip_trust')) {
    /**
     * IP trust settings exported by the runtime (class-firewall-manager.php).
     * A state file without the key means: 'auto', no panel proxies, not
     * latched behind Cloudflare.
     *
     * @param array $firewall_data Firewall state.
     * @return array {mode:'auto'|'on'|'off', proxies:string[], behind_cloudflare:bool}
     */
    function siemwp_firewall_ip_trust(array $firewall_data) {
        $trust = array('mode' => 'auto', 'proxies' => array(), 'behind_cloudflare' => false);
        if (!isset($firewall_data['ip_trust']) || !is_array($firewall_data['ip_trust'])) {
            return $trust;
        }
        $raw = $firewall_data['ip_trust'];
        if (isset($raw['mode']) && in_array($raw['mode'], array('auto', 'on', 'off'), true)) {
            $trust['mode'] = $raw['mode'];
        }
        if (isset($raw['proxies']) && is_array($raw['proxies'])) {
            foreach ($raw['proxies'] as $proxy) {
                if (is_string($proxy) && trim($proxy) !== '' && count($trust['proxies']) < 32) {
                    $trust['proxies'][] = trim($proxy);
                }
            }
        }
        $trust['behind_cloudflare'] = isset($raw['behind_cloudflare']) && $raw['behind_cloudflare'] === true;
        return $trust;
    }
}

if (!function_exists('siemwp_firewall_client_ip_proxy_entries')) {
    /**
     * Twin of siemwp_get_client_ip_proxy_entries(): declared trusted proxies
     * plus the panel proxies (ip_trust.proxies, ignored in 'off' mode). Only
     * used to resolve the client IP.
     *
     * @param array $firewall_data   Firewall state.
     * @param array $trusted_proxies Declared trusted proxies.
     * @return array
     */
    function siemwp_firewall_client_ip_proxy_entries(array $firewall_data, $trusted_proxies) {
        if (!is_array($trusted_proxies)) {
            $trusted_proxies = array();
        }
        $trust = siemwp_firewall_ip_trust($firewall_data);
        if ($trust['mode'] !== 'off' && !empty($trust['proxies'])) {
            $trusted_proxies = array_values(array_unique(array_merge($trusted_proxies, $trust['proxies'])));
        }
        return $trusted_proxies;
    }
}

if (!function_exists('siemwp_firewall_cloudflare_worker_request')) {
    /** Twin of siemwp_cloudflare_worker_request(): a CF-Worker header is present. */
    function siemwp_firewall_cloudflare_worker_request() {
        if (siemwp_firewall_header_input('HTTP_CF_WORKER') !== '') {
            return true;
        }
        return isset($_SERVER) && is_array($_SERVER) && array_key_exists('HTTP_CF_WORKER', $_SERVER);
    }
}

if (!function_exists('siemwp_firewall_cloudflare_connecting_ip')) {
    /**
     * Twin of siemwp_cloudflare_connecting_ip(): CF-Connecting-IP, or
     * CF-Connecting-IPv6 when CF sends a pseudo-IPv4 (240.0.0.0/4). Never a
     * private, loopback or reserved address.
     *
     * @return string
     */
    function siemwp_firewall_cloudflare_connecting_ip() {
        $ip = siemwp_firewall_normalize_ip(siemwp_firewall_header_input('HTTP_CF_CONNECTING_IP'));
        if ($ip === '') {
            return '';
        }
        if (strpos($ip, ':') === false) {
            $octets = explode('.', $ip);
            if ((int) $octets[0] >= 240) {
                $ipv6 = siemwp_firewall_normalize_ip(siemwp_firewall_header_input('HTTP_CF_CONNECTING_IPV6'));
                if ($ipv6 !== '' && strpos($ipv6, ':') !== false && !siemwp_firewall_is_private_or_reserved_ip($ipv6)) {
                    return $ipv6;
                }
                return '';
            }
        }
        return siemwp_firewall_is_private_or_reserved_ip($ip) ? '' : $ip;
    }
}

if (!function_exists('siemwp_firewall_resolve_cloudflare_client_ip')) {
    /**
     * Twin of siemwp_resolve_cloudflare_client_ip() (includes/ip-utils.php):
     * separate, strict Cloudflare branch. Active when mode != 'off', there is
     * no CF-Worker header and REMOTE_ADDR is a Cloudflare edge, or REMOTE_ADDR
     * is an already trusted hop whose first untrusted X-Forwarded-For hop is
     * a Cloudflare edge. Only CF-Connecting-IP counts (never XFF, X-Real-IP,
     * True-Client-IP or Forwarded). '' means "branch not applicable": the
     * caller uses the generic resolution.
     *
     * @param array  $firewall_data           Firewall state.
     * @param string $remote_ip               Normalized REMOTE_ADDR.
     * @param array  $proxy_entries           Proxy entries for client-IP resolution.
     * @param bool   $trust_private_hops      REMOTE_ADDR is private and trusted.
     * @param bool   $remote_is_trusted_proxy REMOTE_ADDR is a trusted hop.
     * @return string
     */
    function siemwp_firewall_resolve_cloudflare_client_ip(array $firewall_data, $remote_ip, $proxy_entries, $trust_private_hops, $remote_is_trusted_proxy) {
        if (!function_exists('siemwp_ip_is_cloudflare') || !is_string($remote_ip) || $remote_ip === '' || $remote_ip === 'unknown') {
            return '';
        }
        $trust = siemwp_firewall_ip_trust($firewall_data);
        if ($trust['mode'] === 'off' || siemwp_firewall_cloudflare_worker_request()) {
            return '';
        }
        if (!siemwp_ip_is_cloudflare($remote_ip)) {
            if (!$remote_is_trusted_proxy) {
                return '';
            }
            // header_input() keeps the left 4096 bytes (the client's part) and
            // would drop the hop the proxy appended: such a chain never enables
            // the Cloudflare branch (twin of siemwp_cloudflare_chain_hop()).
            $raw_chain = siemwp_firewall_server_input('HTTP_X_FORWARDED_FOR', FILTER_UNSAFE_RAW);
            if (is_string($raw_chain) && strlen($raw_chain) > 4096) {
                return '';
            }
            $chain = siemwp_firewall_parse_forwarded_list_header(siemwp_firewall_header_input('HTTP_X_FORWARDED_FOR'));
            $hop = siemwp_firewall_resolve_forwarded_chain_ip($chain, $proxy_entries, $trust_private_hops);
            if ($hop === '' || !siemwp_ip_is_cloudflare($hop)) {
                return '';
            }
        }
        return siemwp_firewall_cloudflare_connecting_ip();
    }
}

if (!function_exists('siemwp_firewall_resolve_client_ip')) {
    /**
     * Principal client IP before WordPress loads. Security decisions use
     * siemwp_firewall_resolve_client_ip_candidates() instead.
     *
     * @param array $firewall_data Firewall state (trusted_proxies, trust_private_proxies).
     * @return string Normalized IP or 'unknown'.
     */
    function siemwp_firewall_resolve_client_ip(array $firewall_data) {
        $remote_addr = siemwp_firewall_remote_addr();

        $client_ip = siemwp_firewall_normalize_ip($remote_addr);
        if ($client_ip === '') {
            $client_ip = 'unknown';
        }

        $trusted_proxies = array();
        if (isset($firewall_data['trusted_proxies']) && is_array($firewall_data['trusted_proxies'])) {
            $trusted_proxies = $firewall_data['trusted_proxies'];
        }
        // Panel proxies (ip_trust.proxies) count for the client IP only.
        $trusted_proxies = siemwp_firewall_client_ip_proxy_entries($firewall_data, $trusted_proxies);

        // This is captured when the runtime writes the firewall state so the
        // early bootstrap and WordPress runtime apply exactly the same policy.
        // A state file without the key means true.
        $trust_private_proxies = !array_key_exists('trust_private_proxies', $firewall_data)
            || $firewall_data['trust_private_proxies'] === true;

        $remote_is_private_proxy = ($client_ip !== 'unknown') && siemwp_firewall_is_private_or_reserved_ip($client_ip);
        $trust_private_hops = $remote_is_private_proxy && $trust_private_proxies;
        $remote_is_trusted_proxy = $trust_private_hops || siemwp_firewall_ip_matches_proxy_entries($client_ip, $trusted_proxies);

        // Strict Cloudflare branch, evaluated before the generic walk.
        $cloudflare_ip = siemwp_firewall_resolve_cloudflare_client_ip($firewall_data, $client_ip, $trusted_proxies, $trust_private_hops, $remote_is_trusted_proxy);
        if ($cloudflare_ip !== '') {
            return $cloudflare_ip;
        }

        if ($client_ip !== 'unknown' && $remote_is_trusted_proxy) {
            $chain_headers = array(
                'HTTP_X_FORWARDED_FOR',
                'HTTP_X_FORWARDED',
                'HTTP_X_CLUSTER_CLIENT_IP',
                'HTTP_FORWARDED_FOR',
            );

            foreach ($chain_headers as $header) {
                $header_raw_value = siemwp_firewall_server_input($header, FILTER_SANITIZE_FULL_SPECIAL_CHARS);
                if (null !== $header_raw_value) {
                    if (function_exists('wp_unslash')) {
                        $header_raw_value = wp_unslash($header_raw_value);
                    }

                    if (is_array($header_raw_value)) {
                        $header_raw_value = reset($header_raw_value);
                    }
                }

                $chain = siemwp_firewall_parse_forwarded_list_header(
                    is_string($header_raw_value) ? $header_raw_value : ''
                );
                $resolved_ip = siemwp_firewall_resolve_forwarded_chain_ip(
                    $chain,
                    $trusted_proxies,
                    $trust_private_hops
                );

                if ($resolved_ip !== '') {
                    $client_ip = $resolved_ip;
                    break;
                }
            }
        }

        if ($client_ip !== 'unknown' && $remote_is_trusted_proxy) {
            $forwarded_raw_value = siemwp_firewall_server_input('HTTP_FORWARDED', FILTER_SANITIZE_FULL_SPECIAL_CHARS);
            if (null !== $forwarded_raw_value) {
                if (function_exists('wp_unslash')) {
                    $forwarded_raw_value = wp_unslash($forwarded_raw_value);
                }

                if (is_array($forwarded_raw_value)) {
                    $forwarded_raw_value = reset($forwarded_raw_value);
                }
            }

            $forwarded_chain = siemwp_firewall_parse_forwarded_header_ips(
                is_string($forwarded_raw_value) ? $forwarded_raw_value : ''
            );
            $resolved_forwarded_ip = siemwp_firewall_resolve_forwarded_chain_ip(
                $forwarded_chain,
                $trusted_proxies,
                $trust_private_hops
            );

            if ($resolved_forwarded_ip !== '') {
                $client_ip = $resolved_forwarded_ip;
            }
        }

        if (
            $client_ip !== 'unknown' &&
            $client_ip === $remote_addr &&
            $remote_is_trusted_proxy
        ) {
            foreach (array('HTTP_CF_CONNECTING_IP', 'HTTP_X_REAL_IP') as $header) {
                $header_raw_value = siemwp_firewall_server_input($header, FILTER_SANITIZE_FULL_SPECIAL_CHARS);
                if (null !== $header_raw_value) {
                    if (function_exists('wp_unslash')) {
                        $header_raw_value = wp_unslash($header_raw_value);
                    }

                    if (is_array($header_raw_value)) {
                        $header_raw_value = reset($header_raw_value);
                    }
                }

                $candidate_ip = siemwp_firewall_normalize_ip(
                    is_string($header_raw_value) ? $header_raw_value : ''
                );
                if ($candidate_ip !== '') {
                    $client_ip = $candidate_ip;
                    break;
                }
            }
        }

        return $client_ip;
    }
}

if (!function_exists('siemwp_firewall_resolve_client_ip_candidates')) {
    /**
     * Pre-WordPress twin of siemwp_resolve_client_ip_candidates()
     * (includes/ip-utils.php): every plausible client identity, so blocks
     * apply if ANY candidate is blocked and the whitelist exempts only if ALL
     * are whitelisted. See that docblock for the threat model: behind a
     * trusted proxy only one forwarded header is written by the proxy and PHP
     * cannot tell which, so no header is "chosen". With coherent headers the
     * result is exactly array(principal). No logging here (no transients yet).
     *
     * @param array $firewall_data Firewall state (trusted_proxies, trust_private_proxies).
     * @return string[] Normalized IPs without duplicates; empty when unknown.
     */
    function siemwp_firewall_resolve_client_ip_candidates(array $firewall_data) {
        $principal = siemwp_firewall_resolve_client_ip($firewall_data);
        $principal = $principal === 'unknown' ? '' : $principal;
        $remote_ip = siemwp_firewall_normalize_ip(siemwp_firewall_remote_addr());
        if ($remote_ip === '') {
            return $principal !== '' ? array($principal) : array();
        }

        $trusted_proxies = array();
        if (isset($firewall_data['trusted_proxies']) && is_array($firewall_data['trusted_proxies'])) {
            $trusted_proxies = $firewall_data['trusted_proxies'];
        }
        $trusted_proxies = siemwp_firewall_client_ip_proxy_entries($firewall_data, $trusted_proxies);
        $trust_private_proxies = !array_key_exists('trust_private_proxies', $firewall_data)
            || $firewall_data['trust_private_proxies'] === true;
        $trust_private_hops = $trust_private_proxies && siemwp_firewall_is_private_or_reserved_ip($remote_ip);
        $remote_is_trusted_proxy = $trust_private_hops || siemwp_firewall_ip_matches_proxy_entries($remote_ip, $trusted_proxies);

        // Cloudflare branch: with REMOTE_ADDR in Cloudflare, CF-Connecting-IP is
        // the only identity (see siemwp_resolve_client_ip_candidates_uncached()
        // in ip-utils.php).
        $cloudflare_ip = siemwp_firewall_resolve_cloudflare_client_ip($firewall_data, $remote_ip, $trusted_proxies, $trust_private_hops, $remote_is_trusted_proxy);
        if ($cloudflare_ip !== '' && siemwp_ip_is_cloudflare($remote_ip)) {
            return array($cloudflare_ip);
        }

        if (!$remote_is_trusted_proxy) {
            return array($principal !== '' ? $principal : $remote_ip);
        }

        // Trusted hop in front of Cloudflare: the local proxy may pass the
        // client's XFF through untouched, so the generic fail-closed union
        // stays and only Cloudflare hops are walked as trusted.
        $walk_entries = $trusted_proxies;
        if ($cloudflare_ip !== '') {
            $walk_entries = array_merge($walk_entries, siemwp_cloudflare_ip_ranges());
        }
        $header_candidates = array();
        $headers = array(
            'HTTP_X_FORWARDED_FOR',
            'HTTP_X_FORWARDED',
            'HTTP_X_CLUSTER_CLIENT_IP',
            'HTTP_FORWARDED_FOR',
            'HTTP_FORWARDED',
            'HTTP_CF_CONNECTING_IP',
            'HTTP_X_REAL_IP',
            'HTTP_TRUE_CLIENT_IP',
        );
        // Mode 'off' = no Cloudflare handling (no CF-Connecting-IPv6 family).
        $ip_trust_mode = siemwp_firewall_ip_trust($firewall_data);
        if ($ip_trust_mode['mode'] !== 'off') {
            $headers[] = 'HTTP_CF_CONNECTING_IPV6';
        }
        foreach ($headers as $header) {
            $raw_value = siemwp_firewall_header_input($header);
            if ($raw_value === '') {
                continue;
            }
            $chain = $header === 'HTTP_FORWARDED'
                ? siemwp_firewall_parse_forwarded_header_ips($raw_value)
                : siemwp_firewall_parse_forwarded_list_header($raw_value);
            $resolved_ip = siemwp_firewall_resolve_forwarded_chain_ip($chain, $walk_entries, $trust_private_hops);
            if ($resolved_ip !== '') {
                $header_candidates[] = $resolved_ip;
            }
        }

        $candidates = array();
        // REMOTE_ADDR (the proxy itself) only counts when no header produced a candidate.
        if ($principal !== '' && ($principal !== $remote_ip || empty($header_candidates))) {
            $candidates[] = $principal;
        }
        foreach ($header_candidates as $header_candidate) {
            $candidates[] = $header_candidate;
        }
        $candidates = array_values(array_unique($candidates));

        if (empty($candidates)) {
            return array($remote_ip);
        }

        $public_candidates = array();
        foreach ($candidates as $candidate) {
            if (!siemwp_firewall_is_private_or_reserved_ip($candidate)) {
                $public_candidates[] = $candidate;
            }
        }

        return empty($public_candidates) ? $candidates : $public_candidates;
    }
}

if (!function_exists('siemwp_firewall_esc_html')) {
    function siemwp_firewall_esc_html($value) {
        if (function_exists('esc_html')) {
            return esc_html($value);
        }

        return htmlspecialchars((string) $value, ENT_QUOTES, 'UTF-8');
    }
}

if (!function_exists('siemwp_firewall_esc_url')) {
    function siemwp_firewall_esc_url($value) {
        if (function_exists('esc_url')) {
            return esc_url($value);
        }

        $sanitized = filter_var((string) $value, FILTER_SANITIZE_URL);
        return is_string($sanitized) ? $sanitized : '';
    }
}

if (!function_exists('siemwp_firewall_wp_kses')) {
    function siemwp_firewall_wp_kses($value, $allowed = array()) {
        if (function_exists('wp_kses')) {
            return wp_kses($value, $allowed);
        }

        return $value;
    }
}

if (!function_exists('siemwp_firewall_plugins_url')) {
    function siemwp_firewall_plugins_url($relative_path, $file) {
        if (function_exists('plugins_url')) {
            return plugins_url($relative_path, $file);
        }

        $relative_path = ltrim((string) $relative_path, '/\\');
        $file_dir = dirname($file);
        $target = realpath($file_dir . DIRECTORY_SEPARATOR . $relative_path);

        if ($target === false) {
            return '';
        }

        $doc_root_input = siemwp_firewall_server_input('DOCUMENT_ROOT', FILTER_UNSAFE_RAW);
        $doc_root_raw = is_string($doc_root_input) ? $doc_root_input : '';
        if (function_exists('wp_unslash')) {
            $doc_root_raw = wp_unslash($doc_root_raw);
        }
        $doc_root = rtrim(siemwp_firewall_sanitize_text($doc_root_raw), '/\\');
        if ($doc_root === '') {
            return '';
        }

        $doc_root_norm = str_replace('\\', '/', $doc_root);
        $target_norm = str_replace('\\', '/', $target);

        if (strpos($target_norm, $doc_root_norm) !== 0) {
            return '';
        }

        $path = '/' . ltrim(substr($target_norm, strlen($doc_root_norm)), '/');

        $host_input = filter_input(INPUT_SERVER, 'HTTP_HOST', FILTER_UNSAFE_RAW);
        $host_raw = is_string($host_input) ? $host_input : '';
        if (function_exists('wp_unslash')) {
            $host_raw = wp_unslash($host_raw);
        }
        $host = siemwp_firewall_sanitize_text($host_raw);
        if ($host === '') {
            return $path;
        }

        $https_value = filter_input(INPUT_SERVER, 'HTTPS', FILTER_UNSAFE_RAW);
        $scheme = (!empty($https_value) && $https_value !== 'off') ? 'https' : 'http';
        return $scheme . '://' . $host . $path;
    }
}

if (!function_exists('siemwp_firewall_get_uploads_dir')) {
    function siemwp_firewall_get_uploads_dir() {
        if (function_exists('wp_upload_dir')) {
            $uploads = wp_upload_dir(null, false);
            if (is_array($uploads) && !empty($uploads['basedir'])) {
                return siemwp_firewall_trailingslashit($uploads['basedir']);
            }
        }

        if (defined('WP_CONTENT_DIR')) {
            return siemwp_firewall_trailingslashit(WP_CONTENT_DIR) . 'uploads/';
        }

        $content_dir = dirname(__DIR__, 3);
        return siemwp_firewall_trailingslashit($content_dir) . 'uploads/';
    }
}

if (!function_exists('siemwp_firewall_get_content_dir')) {
    function siemwp_firewall_get_content_dir() {
        if (defined('WP_CONTENT_DIR')) {
            return siemwp_firewall_trailingslashit(WP_CONTENT_DIR);
        }

        $content_dir = dirname(__DIR__, 3);
        return siemwp_firewall_trailingslashit($content_dir);
    }
}

if (!function_exists('siemwp_validate_style_path')) {
    function siemwp_validate_style_path($style_path) {
        $real_path = realpath($style_path);

        if (false === $real_path) {
            return false;
        }

        $plugin_base = defined('SIEMWP_PLUGIN_DIR') ? SIEMWP_PLUGIN_DIR : siemwp_firewall_trailingslashit(dirname(__DIR__));

        if (strpos($real_path, siemwp_firewall_trailingslashit($plugin_base)) !== 0) {
            return false;
        }

        return $real_path;
    }
}

if (!function_exists('siemwp_firewall_get_style_markup')) {
    function siemwp_firewall_get_style_markup($style_url, $style_path = '') {
        // Use a plain <link> or inline <style> instead of the WordPress enqueue API.
        // The firewall bootstrap runs via auto_prepend_file BEFORE WordPress loads,
        // so wp_register_style/wp_enqueue_style/wp_print_styles are either unavailable
        // or trigger "called incorrectly" notices.
        $safe_url = siemwp_firewall_esc_url($style_url);

        if ($safe_url !== '') {
            $version = defined('SIEMWP_VERSION') ? SIEMWP_VERSION : '';
            if ($version !== '') {
                $safe_url .= (strpos($safe_url, '?') !== false ? '&' : '?') . 'ver=' . urlencode($version);
            }
            // phpcs:ignore WordPress.WP.EnqueuedResources.NonEnqueuedStylesheet -- auto_prepend_file runs before WordPress and exits on denial, so the enqueue API cannot render this page.
            return '<link rel="stylesheet" href="' . $safe_url . '" />';
        }

        if ($style_path === '') {
            return '';
        }

        $validated_path = siemwp_validate_style_path($style_path);
        if ($validated_path === false || !is_readable($validated_path)) {
            return '';
        }

        $css = file_get_contents($validated_path);
        if ($css === false) {
            return '';
        }

        $css = trim($css);
        if ($css === '') {
            return '';
        }

        return '<style>' . htmlspecialchars($css, ENT_QUOTES, 'UTF-8') . '</style>';
    }
}

/*
 * Route exemptions for blocked IPs.
 *
 * Exemptions are decided by the IDENTITY OF THE SCRIPT PHP IS EXECUTING
 * (SCRIPT_FILENAME relative to the WordPress root) and by ANCHORED URL paths,
 * never by substrings of REQUEST_URI: "/wp-login.php/wp-admin" (PATH_INFO) and
 * "/any-page/wp-admin" are not admin requests and get no exemption.
 */

if (!function_exists('siemwp_firewall_normalize_fs_path')) {
    function siemwp_firewall_normalize_fs_path($path) {
        if (!is_string($path) || $path === '' || strpos($path, "\0") !== false) {
            return '';
        }

        // Apache mod_proxy_fcgi may hand over "proxy:fcgi://host:port/abs/path".
        $path = (string) preg_replace('#^proxy:[a-z]+://[^/]*#i', '', $path);
        $real = @realpath($path); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged -- open_basedir may reject the probe.
        if (is_string($real) && $real !== '') {
            $path = $real;
        }

        $path = str_replace('\\', '/', $path);

        return (string) preg_replace('#/{2,}#', '/', $path);
    }
}

if (!function_exists('siemwp_firewall_script_relative_path')) {
    /**
     * Executed script relative to the WordPress root ("wp-cron.php",
     * "wp-admin/admin-ajax.php", "index.php"...), or null when it is not
     * inside the root or cannot be determined. PATH_INFO never alters
     * SCRIPT_FILENAME, so "/wp-login.php/wp-admin" resolves to "wp-login.php".
     */
    function siemwp_firewall_script_relative_path($script_filename, $wp_root) {
        $script = siemwp_firewall_normalize_fs_path($script_filename);
        $root = rtrim(siemwp_firewall_normalize_fs_path($wp_root), '/');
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
}

if (!function_exists('siemwp_firewall_is_front_controller_above_root')) {
    /**
     * WordPress in its own directory (or Bedrock): the front controller is an
     * index.php in an ancestor directory of the WordPress root.
     */
    function siemwp_firewall_is_front_controller_above_root($script_filename, $wp_root) {
        $script = siemwp_firewall_normalize_fs_path($script_filename);
        $root = rtrim(siemwp_firewall_normalize_fs_path($wp_root), '/') . '/';
        if ($script === '' || $root === '/' || basename($script) !== 'index.php') {
            return false;
        }

        $script_dir = rtrim(dirname($script), '/') . '/';

        return $script_dir !== $root && strpos($root, $script_dir) === 0;
    }
}

if (!function_exists('siemwp_firewall_request_path')) {
    /**
     * Path of REQUEST_URI without query, decoded once, slashes collapsed.
     *
     * @return string|null|false Path; null when there is no REQUEST_URI; false
     *                           when it carries a "." or ".." segment.
     */
    function siemwp_firewall_request_path($request_uri) {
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
}

if (!function_exists('siemwp_firewall_path_remainders')) {
    /**
     * Path relative to the WordPress URL prefix, for anchored comparisons.
     *
     * The prefix is SCRIPT_NAME minus the executed script relative to the root
     * (SCRIPT_NAME "/blog/wp-cron.php" + script "wp-cron.php" => "/blog").
     * When it cannot be computed (rewritten SCRIPT_NAME, script outside the
     * root, CGI quirks) the heuristic accepts an empty prefix OR exactly one
     * leading segment ("/blog"), and that segment must not name a PHP script,
     * so "/wp-login.php/wp-json/..." is never read as "prefix + wp-json".
     *
     * @return string[] Candidate remainders without a leading slash.
     */
    function siemwp_firewall_path_remainders($path, $prefix) {
        if (!is_string($path)) {
            return array();
        }

        if (is_string($prefix)) {
            if ($prefix === '') {
                return array(substr($path, 1));
            }
            if ($path === $prefix || strpos($path, $prefix . '/') === 0) {
                return array(ltrim((string) substr($path, strlen($prefix)), '/'));
            }

            return array();
        }

        $remainders = array(substr($path, 1));
        $segments = explode('/', substr($path, 1), 2);
        if (count($segments) === 2 && $segments[0] !== '' && !preg_match('/\.php$/i', $segments[0])) {
            $remainders[] = $segments[1];
        }

        return $remainders;
    }
}

if (!function_exists('siemwp_firewall_remainder_is_under')) {
    function siemwp_firewall_remainder_is_under($remainder, $base) {
        return $remainder === $base || strpos($remainder, $base . '/') === 0;
    }
}

if (!function_exists('siemwp_firewall_is_control_route')) {
    /** Core's SIEM channel: "/siem-wordpress/v1" or "/siem-wordpress/v1/..." (leading slash optional). */
    function siemwp_firewall_is_control_route($route) {
        return is_string($route)
            && preg_match('~^/?siem-wordpress/v1(?:/|$)~', $route)
            && !preg_match('~(?:^|/)\.{1,2}(?:/|$)~', $route);
    }
}

if (!function_exists('siemwp_firewall_request_exemption')) {
    /**
     * Decide which exemption, if any, applies to a request from a BLOCKED IP.
     *
     * Pure: it only reads the $server array it receives (and realpath()).
     *
     *   'cron'             executed script is exactly wp-cron.php.
     *   'control_channel'  front controller serving Core's /siem-wordpress/v1/ routes
     *                      (pretty /wp-json/siem-wordpress/v1/... or ?rest_route=).
     *                      They authenticate with the site token and are how
     *                      the panel unblocks; they always pass.
     *   'rest'             any other REST request: JSON 403.
     *   'defer_to_runtime' executed script under wp-admin/: the WordPress
     *                      layer decides with the session cookie.
     *   'none'             everything else, including wp-login.php,
     *                      xmlrpc.php and the front-end: HTML 403.
     *
     * WordPress gives a rest_route parameter precedence over the pretty path
     * (POST over GET; GET != POST aborts with 400), so when one is present it
     * alone decides the route; it only matters when the front controller runs,
     * so "/wp-login.php?rest_route=/siem-wordpress/v1/x" is still blocked.
     *
     * @param array      $server          REQUEST_URI, QUERY_STRING, SCRIPT_FILENAME, SCRIPT_NAME.
     * @param string     $wp_root         Absolute WordPress root.
     * @param mixed|null $post_rest_route $_POST['rest_route'] when present, else null.
     * @return string
     */
    function siemwp_firewall_request_exemption(array $server, $wp_root, $post_rest_route = null) {
        $request_uri = isset($server['REQUEST_URI']) && is_string($server['REQUEST_URI']) ? $server['REQUEST_URI'] : '';
        $path = siemwp_firewall_request_path($request_uri);
        if ($path === false) {
            return 'none';
        }

        $script_filename = isset($server['SCRIPT_FILENAME']) && is_string($server['SCRIPT_FILENAME']) ? $server['SCRIPT_FILENAME'] : '';
        $script_known = $script_filename !== '';
        $relative_script = $script_known ? siemwp_firewall_script_relative_path($script_filename, $wp_root) : null;
        $front_above_root = $relative_script === null && $script_known
            && siemwp_firewall_is_front_controller_above_root($script_filename, $wp_root);
        $is_front = $relative_script === 'index.php' || $front_above_root;

        $prefix = null;
        $prefix_script = $front_above_root ? 'index.php' : $relative_script;
        $script_name = isset($server['SCRIPT_NAME']) && is_string($server['SCRIPT_NAME'])
            ? (string) preg_replace('#/{2,}#', '/', str_replace('\\', '/', $server['SCRIPT_NAME']))
            : '';
        if ($prefix_script !== null && $script_name !== '') {
            $suffix = '/' . $prefix_script;
            if (substr($script_name, -strlen($suffix)) === $suffix) {
                $prefix = rtrim((string) substr($script_name, 0, -strlen($suffix)), '/');
            }
        }
        $remainders = siemwp_firewall_path_remainders($path, $prefix);

        if ($relative_script === 'wp-cron.php') {
            return 'cron';
        }
        if ($relative_script !== null && strpos($relative_script, 'wp-admin/') === 0) {
            return 'defer_to_runtime';
        }

        // Without SCRIPT_FILENAME fall back to anchored URL paths only.
        if (!$script_known) {
            foreach ($remainders as $remainder) {
                if ($remainder === 'wp-cron.php') {
                    return 'cron';
                }
                if (siemwp_firewall_remainder_is_under($remainder, 'wp-admin')) {
                    return 'defer_to_runtime';
                }
            }
        }

        if (!$is_front && $script_known) {
            return 'none';
        }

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
        $post_present = null !== $post_rest_route;

        if ($get_present || $post_present) {
            if ($get_present && $post_present && $query['rest_route'] !== $post_rest_route) {
                return 'rest';
            }
            $route = $post_present ? $post_rest_route : $query['rest_route'];

            return siemwp_firewall_is_control_route($route) ? 'control_channel' : 'rest';
        }

        foreach ($remainders as $remainder) {
            if (siemwp_firewall_remainder_is_under($remainder, 'wp-json')) {
                return siemwp_firewall_is_control_route((string) substr($remainder, strlen('wp-json')))
                    ? 'control_channel'
                    : 'rest';
            }
        }

        return 'none';
    }
}

if (!function_exists('siemwp_firewall_render_block_page')) {
    function siemwp_firewall_render_block_page($wp_root = null) {
        if (defined('SIEMWP_FIREWALL_BYPASS')) {
            return;
        }

        if (PHP_SAPI === 'cli') {
            return;
        }

        $content_dir = siemwp_firewall_get_content_dir();

        // SIEMWP_Storage (disk mode, the normal case) writes the state under
        // uploads/siem-wordpress-data/; the firewall manager's direct fallback writes
        // it under wp-content/siem-wordpress-data/. When both exist, the most recently
        // written one wins (ties keep the uploads copy): a stale copy left in
        // the other location must not resurrect lifted blocks or hide new ones.
        $candidate_files = array(
            siemwp_firewall_trailingslashit(siemwp_firewall_get_uploads_dir()) . 'siem-wordpress-data/firewall/blocks.php',
            siemwp_firewall_trailingslashit($content_dir) . 'siem-wordpress-data/firewall/blocks.php',
        );

        $data_file = '';
        $data_file_mtime = -1;

        foreach ($candidate_files as $candidate_file) {
            if (!file_exists($candidate_file)) {
                continue;
            }
            $candidate_mtime = @filemtime($candidate_file); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged -- open_basedir/stat races must fail open.
            $candidate_mtime = $candidate_mtime === false ? 0 : (int) $candidate_mtime;
            if ($data_file === '' || $candidate_mtime > $data_file_mtime) {
                $data_file = $candidate_file;
                $data_file_mtime = $candidate_mtime;
            }
        }

        $firewall_data = null;

        if ($data_file !== '') {
            $firewall_data = @include $data_file; // phpcs:ignore -- Internal plugin data file.
        }

        // No DB fallback at this stage on purpose. We CANNOT define SHORTINIT
        // here to load wpdb minimally, because auto_prepend_file runs before
        // wp-load.php on every request — defining SHORTINIT would also stop
        // the regular WordPress request from loading plugins and themes,
        // leaving the site blank.
        //
        // When the firewall is in DB-fallback mode the blocks file does not
        // exist on disk; we fail-open at the auto_prepend_file layer and let
        // the runtime firewall (initialised on the WP plugins_loaded hook)
        // do the blocking. Cost: a few hundred microseconds extra per blocked
        // request — invisible compared to a broken site.

        if (!is_array($firewall_data)) {
            return;
        }

        $client_ips = siemwp_firewall_resolve_client_ip_candidates($firewall_data);
        if (empty($client_ips)) {
            return;
        }

        // Fail closed with several candidate identities: the whitelist
        // exempts only when EVERY candidate is whitelisted, and a block
        // applies when ANY candidate is blocked.
        $whitelist = isset($firewall_data['whitelist']) && is_array($firewall_data['whitelist']) ? $firewall_data['whitelist'] : array();
        $whitelisted_ips = array();
        foreach ($whitelist as $whitelisted_ip) {
            $normalized_whitelisted_ip = siemwp_firewall_normalize_ip($whitelisted_ip);
            if ($normalized_whitelisted_ip !== '') {
                $whitelisted_ips[$normalized_whitelisted_ip] = true;
            }
        }
        $all_whitelisted = true;
        foreach ($client_ips as $candidate_ip) {
            if (!isset($whitelisted_ips[$candidate_ip])) {
                $all_whitelisted = false;
                break;
            }
        }
        if ($all_whitelisted) {
            return;
        }

        $blocked_ips = isset($firewall_data['blocked_ips']) && is_array($firewall_data['blocked_ips']) ? $firewall_data['blocked_ips'] : array();
        if (!function_exists('siemwp_ip_target_contains')) { return; }
        // On a site latched behind Cloudflare, a request arriving from
        // a Cloudflare edge must not be denied by a block on an edge (it would
        // lock out every visitor routed through it). Only the target that
        // MATCHED is checked, and only when it lies entirely inside the
        // Cloudflare ranges; the search goes on with the remaining targets.
        $siemwp_skip_edge_targets = false;
        if (function_exists('siemwp_ip_is_cloudflare') && function_exists('siemwp_ip_target_within_cloudflare')) {
            $siemwp_ip_trust = siemwp_firewall_ip_trust($firewall_data);
            if ($siemwp_ip_trust['behind_cloudflare']) {
                $siemwp_remote_ip = siemwp_firewall_normalize_ip(siemwp_firewall_remote_addr());
                $siemwp_skip_edge_targets = $siemwp_remote_ip !== '' && siemwp_ip_is_cloudflare($siemwp_remote_ip);
            }
        }
        $block = null;
        $client_ip = '';
        foreach ($client_ips as $candidate_ip) {
            foreach ($blocked_ips as $target => $candidate_block) {
                $candidate_expiry = isset($candidate_block['expires_at']) ? (int) $candidate_block['expires_at'] : 0;
                if (($candidate_expiry === 0 || $candidate_expiry > time()) && siemwp_ip_target_contains($target, $candidate_ip)) {
                    if ($siemwp_skip_edge_targets && siemwp_ip_target_within_cloudflare((string) $target)) {
                        continue;
                    }
                    $block = $candidate_block;
                    $client_ip = $candidate_ip;
                    break 2;
                }
            }
        }
        if ($block === null) { return; }

        $expires_at = isset($block['expires_at']) ? (int) $block['expires_at'] : 0;

        if ($expires_at !== 0 && $expires_at <= time()) {
            return;
        }

        // Recovery and integration routes for blocked IPs, decided by the
        // executed script and anchored paths (siemwp_firewall_request_exemption):
        //
        // - wp-cron.php: scheduled tasks.
        // - wp-admin/*: deferred to the WordPress layer, which only lets a
        //   VALID logged-in session through (a blocked admin can still use
        //   the dashboard to review blocks, whitelist or disable the firewall).
        // - /siem-wordpress/v1/ (the SIEM channel): how Core reaches this site
        //   (mitigation pushes, remote disconnect, remote reactivate). It
        //   authenticates with the site token, so it is not a public surface.
        //   Without this exemption, an egress IP of the edge functions landing
        //   in the blocklist — a shared datacenter IP, or a mis-resolved
        //   X-Forwarded-For — would cut Core off from the site, with no way to
        //   unblock it from the panel. Both forms:
        //     pretty permalinks  -> /wp-json/siem-wordpress/v1/...        (in the path)
        //     plain permalinks   -> /?rest_route=/siem-wordpress/v1/...   (in the QUERY)
        // - any other REST request: JSON 403 instead of the HTML block page.
        //
        // wp-login.php and xmlrpc.php are blocked here like everywhere else,
        // the same as in the WordPress layer.
        if ($wp_root === null) {
            $wp_root = isset($GLOBALS['siemwp_firewall_root']) ? $GLOBALS['siemwp_firewall_root'] : '';
        }
        $siemwp_exemption_server = array();
        foreach (array('REQUEST_URI', 'QUERY_STRING', 'SCRIPT_FILENAME', 'SCRIPT_NAME') as $siemwp_server_key) {
            $siemwp_server_value = siemwp_firewall_server_input($siemwp_server_key, FILTER_UNSAFE_RAW);
            if (is_string($siemwp_server_value)) {
                $siemwp_exemption_server[$siemwp_server_key] = $siemwp_server_value;
            }
        }
        // phpcs:ignore WordPress.Security.NonceVerification.Missing, WordPress.Security.ValidatedSanitizedInput -- Only compared against the SIEM route prefix; WordPress itself routes REST by this value.
        $siemwp_post_rest_route = isset($_POST['rest_route']) ? $_POST['rest_route'] : null;
        $siemwp_exemption = siemwp_firewall_request_exemption($siemwp_exemption_server, (string) $wp_root, $siemwp_post_rest_route);

        if ($siemwp_exemption === 'cron' || $siemwp_exemption === 'control_channel' || $siemwp_exemption === 'defer_to_runtime') {
            return;
        }
        // REST from a browser that carries a WordPress login cookie (Gutenberg,
        // site editor, admin screens built on REST): this layer cannot validate
        // the cookie, so it defers to the WordPress layer, which only lets a
        // VALID session with edit_posts through and answers JSON otherwise. A
        // forged cookie name buys nothing: the next layer rejects it.
        if ($siemwp_exemption === 'rest' && is_array($_COOKIE)) {
            foreach (array_keys($_COOKIE) as $siemwp_cookie_name) {
                if (is_string($siemwp_cookie_name) && strpos($siemwp_cookie_name, 'wordpress_logged_in_') === 0) {
                    return;
                }
            }
        }
        if ($siemwp_exemption === 'rest') {
            if (!headers_sent()) {
                header('HTTP/1.1 403 Forbidden');
                header('Content-Type: application/json; charset=UTF-8');
                header('X-Blocked-By: SIEM WordPress Firewall');
                header('Cache-Control: no-cache, no-store, must-revalidate');
            }
            echo '{"code":"ip_blocked","message":"Access denied by SIEM WordPress Firewall","data":{"status":403}}';
            exit;
        }

        $reason = isset($block['reason']) ? $block['reason'] : 'Security block';
        $blocked_at = isset($block['blocked_at']) ? $block['blocked_at'] : '';
        $display_expires = isset($block['display_expires']) ? $block['display_expires'] : null;

        if (!headers_sent()) {
            header('HTTP/1.1 403 Forbidden');
            header('X-Blocked-By: SIEM WordPress Firewall');
            header('Cache-Control: no-cache, no-store, must-revalidate');
            header("Content-Security-Policy: default-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; frame-ancestors 'none'");
            header('X-Content-Type-Options: nosniff');
            header('X-Frame-Options: DENY');
        }

        $reason_escaped = siemwp_firewall_esc_html($reason);
        $ip_escaped = siemwp_firewall_esc_html($client_ip);
        $blocked_at_escaped = siemwp_firewall_esc_html($blocked_at);

        $expires_message = '';
        if (!empty($display_expires) || !empty($block['permanent'])) {
            $expires_message = '<div class="d"><div class="l">Status</div><div class="v">Blocked</div></div>';
        }

        $logo_url = siemwp_firewall_plugins_url('../assets/logo.svg', __FILE__);
        $style_url = siemwp_firewall_plugins_url('../assets/block-page.css', __FILE__);
        $style_path = dirname(__DIR__) . '/assets/block-page.css';
        $logo_url_escaped = siemwp_firewall_esc_url($logo_url);
        $style_markup = siemwp_firewall_get_style_markup($style_url, $style_path);
        $expires_message_escaped = siemwp_firewall_wp_kses(
            $expires_message,
            array(
                'div' => array(
                    'class' => true,
                ),
            )
        );

        $reference = substr(md5($client_ip . $blocked_at . $reason), 0, 8);
        $reference_escaped = siemwp_firewall_esc_html($reference);

        $html_template = implode('', array(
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

        $final_output = sprintf(
            $html_template,
            $style_markup,
            $logo_url_escaped,
            $ip_escaped,
            $reason_escaped,
            $blocked_at_escaped,
            $expires_message_escaped,
            $reference_escaped
        );

        $safe_final_output = siemwp_firewall_wp_kses(
            $final_output,
            array(
                'html'   => array(),
                'head'   => array(),
                'meta'   => array(
                    'charset' => true,
                    'name'    => true,
                    'content' => true,
                ),
                'title'  => array(),
                'link'   => array(
                    'rel'  => true,
                    'href' => true,
                ),
                'body'   => array(),
                'div'    => array(
                    'class' => true,
                ),
                'img'    => array(
                    'src' => true,
                    'alt' => true,
                ),
                'h1'     => array(),
                'strong' => array(),
                'br'     => array(),
            )
        );
        echo '<!DOCTYPE html>';
        // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- Sanitized above with siemwp_firewall_wp_kses (wp_kses wrapper with bootstrap-safe fallback).
        echo $safe_final_output;

        exit;
    }
}

siemwp_firewall_render_block_page($siemwp_firewall_root);
