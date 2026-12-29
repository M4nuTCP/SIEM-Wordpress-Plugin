<?php
/**
 * SIEM WordPress IP / trusted-proxy utilities.
 *
 * Resolves the real visitor IP and validates trusted proxies (entries of
 * `siemwp_trusted_proxies` + private hops), walking the forwarded chains from
 * right to left. It is a separate file so that tests can load it alone. The
 * standalone firewall keeps its own copies in firewall/bootstrap.php (it runs
 * without WordPress).
 */
if (!defined('ABSPATH')) exit;

// Cloudflare ranges. Self-contained file also loaded by the pre-WordPress
// bootstrap; if it is missing or half copied (plugin being replaced), each
// caller checks function_exists() and goes on without Cloudflare handling.
if (is_readable(__DIR__ . '/cloudflare-ranges.php')) {
    try {
        require_once __DIR__ . '/cloudflare-ranges.php';
    } catch (\Throwable $siemwp_cf_ranges_error) {
        unset($siemwp_cf_ranges_error);
    }
}

if (!function_exists('siemwp_ip_trust_cache_generation')) {
    /**
     * Generation of the static IP trust caches (declared proxies, ip_trust
     * setting and candidates memo). Increasing it invalidates all of them at
     * once: siemwp_reset_ip_trust_cache().
     *
     * @param bool $bump Increase the generation.
     * @return int
     */
    function siemwp_ip_trust_cache_generation($bump = false) {
        static $generation = 0;
        if ($bump) {
            $generation++;
        }
        return $generation;
    }
}

if (!function_exists('siemwp_get_server_var')) {
    /**
     * Safely retrieve $_SERVER variable using filter_input with fallback.
     *
     * This function follows WordPress Plugin Check standards by using
     * filter_input() instead of direct $_SERVER access.
     *
     * @param string $key    The $_SERVER key to retrieve.
     * @param int    $filter The filter to apply (default: FILTER_SANITIZE_FULL_SPECIAL_CHARS).
     *
     * @return string The sanitized server variable value, or empty string if not found.
     */
    function siemwp_get_server_var($key, $filter = FILTER_SANITIZE_FULL_SPECIAL_CHARS) {
        if (!is_string($key) || $key === '') {
            return '';
        }

        // Use filter_input as primary method (Plugin Check compliant)
        $value = filter_input(INPUT_SERVER, $key, $filter);

        // Fallback for CLI/test environments where filter_input may return null
        if ($value === null || $value === false) {
            // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotValidated, WordPress.Security.ValidatedSanitizedInput.MissingUnslash, WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- Validation and sanitization handled below
            if (isset($_SERVER[$key])) {
                // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotValidated, WordPress.Security.ValidatedSanitizedInput.MissingUnslash, WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- Sanitization applied immediately below
                $raw_value = $_SERVER[$key];

                if (is_string($raw_value)) {
                    // Apply WordPress sanitization as fallback
                    if (function_exists('wp_unslash')) {
                        $raw_value = wp_unslash($raw_value);
                    }

                    if (function_exists('sanitize_text_field')) {
                        $value = sanitize_text_field($raw_value);
                    } else {
                        $value = $raw_value;
                    }
                } else {
                    $value = '';
                }
            } else {
                $value = '';
            }
        }

        return is_string($value) ? $value : '';
    }
}

if (!function_exists('siemwp_normalize_ip_value')) {
    /**
     * Normalize a single IP value extracted from server headers.
     *
     * @param mixed $value Raw IP value.
     *
     * @return string Normalized IP or empty string.
     */
    function siemwp_normalize_ip_value($value) {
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

            // IPv4-mapped IPv6 is the same endpoint as its native IPv4 form.
            // Collapse both notations to one identity for whitelist and block
            // comparisons (for example ::ffff:192.0.2.128 -> 192.0.2.128).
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

if (!function_exists('siemwp_is_private_or_reserved_ip')) {
    /**
     * Check whether an IP belongs to private or reserved ranges.
     *
     * @param string $ip IP address.
     *
     * @return bool
     */
    function siemwp_is_private_or_reserved_ip($ip) {
        if (!is_string($ip) || $ip === '' || !filter_var($ip, FILTER_VALIDATE_IP)) {
            return false;
        }

        return false === filter_var(
            $ip,
            FILTER_VALIDATE_IP,
            FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE
        );
    }
}

if (!function_exists('siemwp_ip_matches_cidr')) {
    /**
     * Check whether an IP belongs to the given CIDR range.
     *
     * @param string $ip    IP address.
     * @param string $entry CIDR entry.
     *
     * @return bool
     */
    function siemwp_ip_matches_cidr($ip, $entry) {
        if (!is_string($ip) || !is_string($entry) || strpos($entry, '/') === false) {
            return false;
        }

        list($raw_subnet, $prefix_length) = array_pad(explode('/', trim($entry), 2), 2, '');
        $raw_subnet = trim($raw_subnet);
        $raw_subnet_bin = @inet_pton($raw_subnet);
        $subnet = siemwp_normalize_ip_value($raw_subnet);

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

if (!function_exists('siemwp_ip_matches_proxy_entries')) {
    /**
     * Check whether an IP matches any trusted proxy entry.
     *
     * @param string $ip      IP address.
     * @param array  $entries Trusted proxy entries.
     *
     * @return bool
     */
    function siemwp_ip_matches_proxy_entries($ip, $entries) {
        $ip = siemwp_normalize_ip_value($ip);
        if ($ip === '' || !is_array($entries)) {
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

            $normalized_entry = siemwp_normalize_ip_value($entry);
            if ($normalized_entry !== '' && $normalized_entry === $ip) {
                return true;
            }

            if (strpos($entry, '/') !== false && siemwp_ip_matches_cidr($ip, $entry)) {
                return true;
            }
        }

        return false;
    }
}

if (!function_exists('siemwp_get_trusted_proxy_entries')) {
    /**
     * Retrieve sanitized trusted proxy entries from local configuration.
     *
     * @return array
     */
    function siemwp_get_trusted_proxy_entries() {
        static $cached_entries = null;
        static $cached_generation = -1;

        $generation = function_exists('siemwp_ip_trust_cache_generation') ? siemwp_ip_trust_cache_generation() : 0;
        if (is_array($cached_entries) && $cached_generation === $generation) {
            return $cached_entries;
        }
        $cached_generation = $generation;

        $stored_entries = function_exists('get_option')
            ? get_option('siemwp_trusted_proxies', array())
            : array();
        if (!is_array($stored_entries)) {
            $stored_entries = array();
        }

        $entries = array();
        foreach ($stored_entries as $entry) {
            if (!is_string($entry)) {
                continue;
            }

            $entry = trim($entry);
            if ($entry === '') {
                continue;
            }

            $normalized_entry = siemwp_normalize_ip_value($entry);
            if ($normalized_entry !== '') {
                $entries[] = $normalized_entry;
                continue;
            }

            if (strpos($entry, '/') !== false) {
                $parts = explode('/', $entry, 2);
                $raw_subnet = trim($parts[0]);
                $raw_subnet_bin = @inet_pton($raw_subnet);
                $subnet = siemwp_normalize_ip_value($raw_subnet);
                $prefix = isset($parts[1]) ? trim($parts[1]) : '';

                if ($subnet !== '' && $prefix !== '' && is_numeric($prefix)) {
                    $prefix = (int) $prefix;
                    $subnet_bin = @inet_pton($subnet);
                    if ($raw_subnet_bin !== false && $subnet_bin !== false && strlen($raw_subnet_bin) === 16 && strlen($subnet_bin) === 4) {
                        if ($prefix < 96) {
                            continue;
                        }
                        $prefix -= 96;
                    }
                    $max_bits = strlen((string) $subnet_bin) * 8;

                    if ($max_bits > 0 && $prefix >= 0 && $prefix <= $max_bits) {
                        $entries[] = $subnet . '/' . $prefix;
                    }
                }
            }
        }

        $entries = array_values(array_unique($entries));

        /**
         * Filter trusted proxy entries before resolving visitor IPs.
         *
         * @param array $entries Trusted proxy IPs/CIDRs.
         */
        $cached_entries = function_exists('apply_filters')
            ? apply_filters('siemwp_trusted_proxy_entries', $entries)
            : $entries;

        if (!is_array($cached_entries)) {
            $cached_entries = $entries;
        }

        return $cached_entries;
    }
}

if (!function_exists('siemwp_parse_forwarded_list_header')) {
    /**
     * Parse comma-separated forwarded header values into valid IPs.
     *
     * @param string $header_value Header value.
     *
     * @return array
     */
    function siemwp_parse_forwarded_list_header($header_value) {
        if (!is_string($header_value) || $header_value === '') {
            return array();
        }

        $ips = array();
        $parts = preg_split('/\s*,\s*/', $header_value, -1, PREG_SPLIT_NO_EMPTY);

        foreach ($parts as $part) {
            $ip = siemwp_normalize_ip_value($part);
            if ($ip !== '') {
                $ips[] = $ip;
            }
        }

        return $ips;
    }
}

if (!function_exists('siemwp_parse_forwarded_header_ips')) {
    /**
     * Parse RFC 7239 Forwarded headers into valid IPs.
     *
     * @param string $header_value Header value.
     *
     * @return array
     */
    function siemwp_parse_forwarded_header_ips($header_value) {
        if (!is_string($header_value) || $header_value === '') {
            return array();
        }

        $ips = array();
        if (preg_match_all('/for=(?:"?\[?)([A-Fa-f0-9:\.]+)(?:\]?)(?::\d+)?/i', $header_value, $matches)) {
            foreach ($matches[1] as $match) {
                $ip = siemwp_normalize_ip_value($match);
                if ($ip !== '') {
                    $ips[] = $ip;
                }
            }
        }

        return $ips;
    }
}

if (!function_exists('siemwp_resolve_forwarded_chain_ip')) {
    /**
     * Resolve the client IP from a proxy chain using right-to-left validation.
     *
     * @param array $chain                 IP chain from left (client) to right (nearest proxy).
     * @param array $trusted_proxy_entries Trusted proxy IPs/CIDRs.
     * @param bool  $trust_private_hops    Whether private/reserved proxy hops should be skipped.
     *
     * @return string
     */
    function siemwp_resolve_forwarded_chain_ip($chain, $trusted_proxy_entries, $trust_private_hops = false) {
        if (!is_array($chain) || empty($chain)) {
            return '';
        }

        $normalized_chain = array();
        foreach ($chain as $entry) {
            $ip = siemwp_normalize_ip_value($entry);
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
            $is_trusted_hop = siemwp_ip_matches_proxy_entries($candidate_ip, $trusted_proxy_entries);

            if (!$is_trusted_hop && $trust_private_hops && siemwp_is_private_or_reserved_ip($candidate_ip)) {
                $is_trusted_hop = true;
            }

            if (!$is_trusted_hop) {
                return $candidate_ip;
            }
        }

        return $leftmost_ip;
    }
}

if (!function_exists('siemwp_trust_private_proxy_hops')) {
    /**
     * Are private/reserved hops automatically trusted proxies? Default true
     * (compatibility with local reverse proxies: nginx/Apache on the same host,
     * containers, etc.). Hostings where a client can reach the origin from the
     * private network should return false from a mu-plugin and declare their
     * real proxies in siemwp_trusted_proxies; the trust model is documented in
     * readme.txt.
     *
     * @return bool
     */
    function siemwp_trust_private_proxy_hops() {
        $trusted = true;
        if (function_exists('apply_filters')) {
            $trusted = (bool) apply_filters('siemwp_trust_private_proxies', $trusted);
        }
        return $trusted;
    }
}

if (!function_exists('siemwp_immediate_hop_is_trusted_proxy')) {
    /**
     * Is REMOTE_ADDR (the only network value that cannot be forged at this
     * level) a trusted proxy? Same criterion as siemwp_resolve_client_ip():
     * entries of siemwp_trusted_proxies or a private/reserved range (the latter
     * can be disabled with the siemwp_trust_private_proxies filter).
     *
     * @return bool
     */
    function siemwp_immediate_hop_is_trusted_proxy() {
        $remote_addr = siemwp_normalize_ip_value(siemwp_get_server_var('REMOTE_ADDR'));
        if ($remote_addr === '') {
            return false;
        }

        return (siemwp_trust_private_proxy_hops() && siemwp_is_private_or_reserved_ip($remote_addr))
            || siemwp_ip_matches_proxy_entries($remote_addr, siemwp_get_trusted_proxy_entries());
    }
}

if (!function_exists('siemwp_forwarded_request_declares_https')) {
    /**
     * Do the forwarded headers declare end-to-end HTTPS? It only makes sense
     * after checking that the immediate hop is a trusted proxy: any client can
     * write these headers.
     *
     * X-Forwarded-Proto is the AUTHORITATIVE signal when present: with chained
     * proxies it counts as HTTPS only if ALL declared hops are https (fail
     * closed), and X-Forwarded-SSL CANNOT contradict it. A leftover XFSSL:on
     * (from the client or an earlier hop) must not reopen the gate over an
     * XFP:http explicitly declared by the proxy; XFSSL is read only if XFP is
     * missing.
     *
     * @return bool
     */
    function siemwp_forwarded_request_declares_https() {
        if (isset($_SERVER['HTTP_X_FORWARDED_PROTO'])) {
            if (!is_string($_SERVER['HTTP_X_FORWARDED_PROTO'])) { return false; }
            // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.MissingUnslash, WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- Unslashed below; each raw comma-separated token must equal https, so sanitization must not turn invalid input into a trusted scheme.
            $raw = $_SERVER['HTTP_X_FORWARDED_PROTO'];
            $raw = function_exists('wp_unslash') ? wp_unslash($raw) : $raw;
            $protos = explode(',', strtolower((string) $raw));
            foreach ($protos as $proto) {
                if (trim($proto) !== 'https') {
                    return false;
                }
            }
            return true;
        }

        if (isset($_SERVER['HTTP_X_FORWARDED_SSL'])) {
            if (!is_string($_SERVER['HTTP_X_FORWARDED_SSL'])) { return false; }
            // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.MissingUnslash, WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- Unslashed below and strictly compared with on; do not sanitize a malformed declaration into a trusted one.
            $raw = $_SERVER['HTTP_X_FORWARDED_SSL'];
            $raw = function_exists('wp_unslash') ? wp_unslash($raw) : $raw;
            if (strtolower(trim((string) $raw)) === 'on') {
                return true;
            }
        }

        return false;
    }
}

if (!function_exists('siemwp_https_proxy_shim_enabled')) {
    /**
     * Kill switch of the HTTPS shim: option (database) and filter (code, e.g.
     * from a mu-plugin) share the name, like siemwp_delegated_login_enabled.
     *
     * @return bool
     */
    function siemwp_https_proxy_shim_enabled() {
        $enabled = true;
        if (function_exists('get_option')) {
            $enabled = get_option('siemwp_https_proxy_shim', '1') === '1';
        }
        if (function_exists('apply_filters')) {
            $enabled = (bool) apply_filters('siemwp_https_proxy_shim', $enabled);
        }
        return $enabled;
    }
}

if (!function_exists('siemwp_maybe_enable_https_proxy_shim')) {
    /**
     * HTTPS shim behind a trusted proxy: if the immediate hop is a trusted
     * proxy and the forwarded headers declare end-to-end https (same fail
     * closed as the /sso exchange gate), it sets $_SERVER['HTTPS'] so that
     * is_ssl() is consistent in the WHOLE request, both when WRITING the
     * session cookies (Secure flag, secure_auth scheme) and when READING them
     * in later wp-admin requests. It is the standard shim WordPress documents
     * for wp-config.php, hardened: it never believes forwarded headers of an
     * untrusted direct client.
     *
     * @return bool True only if it enabled the shim in this request.
     */
    function siemwp_maybe_enable_https_proxy_shim() {
        if (function_exists('is_ssl') && is_ssl()) {
            return false; // native TLS or earlier wp-config shim: nothing to do
        }
        if (!siemwp_https_proxy_shim_enabled()) {
            return false;
        }
        if (!siemwp_immediate_hop_is_trusted_proxy()) {
            return false;
        }
        if (!siemwp_forwarded_request_declares_https()) {
            return false;
        }

        $_SERVER['HTTPS'] = 'on';
        return true;
    }
}

if (!function_exists('siemwp_resolve_client_ip')) {
    /**
     * Resolve the most reliable client IP without trusting spoofable headers by default.
     *
     * @return string
     */
    function siemwp_resolve_client_ip() {
        $remote_addr = siemwp_normalize_ip_value(siemwp_get_server_var('REMOTE_ADDR'));
        if ($remote_addr === '') {
            return 'unknown';
        }

        // Declared proxies + those of the panel (ip_trust.proxies, only for the
        // IP).
        $trusted_proxy_entries = siemwp_get_client_ip_proxy_entries();
        $remote_is_private_proxy = siemwp_trust_private_proxy_hops() && siemwp_is_private_or_reserved_ip($remote_addr);
        $remote_is_trusted_proxy = $remote_is_private_proxy || siemwp_ip_matches_proxy_entries($remote_addr, $trusted_proxy_entries);

        // Separate and strict Cloudflare branch (only CF-Connecting-IP).
        $cloudflare_ip = siemwp_resolve_cloudflare_client_ip($remote_addr, $trusted_proxy_entries, $remote_is_private_proxy, $remote_is_trusted_proxy);
        if ($cloudflare_ip !== '') {
            return $cloudflare_ip;
        }

        if (!$remote_is_trusted_proxy) {
            return $remote_addr;
        }

        $chain_headers = array(
            'HTTP_X_FORWARDED_FOR',
            'HTTP_X_FORWARDED',
            'HTTP_X_CLUSTER_CLIENT_IP',
            'HTTP_FORWARDED_FOR',
        );

        foreach ($chain_headers as $header) {
            $chain = siemwp_parse_forwarded_list_header(siemwp_get_server_var($header));
            $resolved_ip = siemwp_resolve_forwarded_chain_ip($chain, $trusted_proxy_entries, $remote_is_private_proxy);
            if ($resolved_ip !== '') {
                return $resolved_ip;
            }
        }

        $forwarded_header = siemwp_get_server_var('HTTP_FORWARDED');
        $forwarded_chain = siemwp_parse_forwarded_header_ips($forwarded_header);
        $resolved_forwarded_ip = siemwp_resolve_forwarded_chain_ip(
            $forwarded_chain,
            $trusted_proxy_entries,
            $remote_is_private_proxy
        );

        if ($resolved_forwarded_ip !== '') {
            return $resolved_forwarded_ip;
        }

        if (siemwp_ip_matches_proxy_entries($remote_addr, $trusted_proxy_entries)) {
            foreach (array('HTTP_CF_CONNECTING_IP', 'HTTP_X_REAL_IP') as $header) {
                $candidate_ip = siemwp_normalize_ip_value(siemwp_get_server_var($header));
                if ($candidate_ip !== '') {
                    return $candidate_ip;
                }
            }
        }

        return $remote_addr;
    }
}

if (!function_exists('siemwp_resolve_client_ip_candidates')) {
    /**
     * All plausible client identities for security DECISIONS (blocking /
     * whitelist), as opposed to siemwp_resolve_client_ip(), which is still the
     * "main" IP for alerts, SSO, rate limits and logging.
     *
     * Threat model: behind a trusted proxy (declared in siemwp_trusted_proxies,
     * or a private/reserved hop with siemwp_trust_private_proxies) the proxy
     * writes only ONE of the forwarded headers; the rest arrive exactly as the
     * client sent them. PHP cannot know which one the proxy sets (nginx that
     * only sets X-Real-IP, ALB that only appends to X-Forwarded-For, Cloudflare
     * with CF-Connecting-IP...), so "choosing the right header" is not
     * reliable: with the fixed order of siemwp_resolve_client_ip(), a client
     * that sends a forged X-Forwarded-For behind a proxy that only sets
     * X-Real-IP can impersonate any IP (evading blocks or posing as a
     * whitelisted IP). Instead of choosing, ALL candidates are returned and the
     * callers decide fail closed:
     *   - block if ANY candidate is blocked (the real IP set by the proxy is
     *     always among them, whatever the header);
     *   - exempt (whitelist, localhost) only if ALL candidates are exempt (a
     *     forged header never grants trust).
     * Forging headers can only harm the attacker (blocking their request or
     * removing an exemption), never third parties.
     *
     * Composition:
     *   - UNTRUSTED immediate hop: only REMOTE_ADDR (headers are ignored);
     *   - trusted hop: the main IP + the result of EACH header family on its
     *     own (X-Forwarded-For, X-Forwarded, X-Cluster-Client-IP,
     *     Forwarded-For, Forwarded, CF-Connecting-IP, X-Real-IP,
     *     True-Client-IP), each with the same right-to-left walk that skips
     *     trusted hops. REMOTE_ADDR counts only if there is no other
     *     candidate;
     *   - with at least one public candidate, the private/reserved ones are
     *     dropped (e.g. an X-Real-IP that points to the internal balancer).
     *     Private hops are already trusted by the siemwp_trust_private_proxies
     *     model: they are not client identities that an IP block can or should
     *     tell apart.
     * With consistent headers (a single source, or all equal) the result is
     * exactly array(main).
     *
     * @return string[] Normalized IPs without duplicates; empty if there is no usable IP (REMOTE_ADDR missing).
     */
    function siemwp_resolve_client_ip_candidates() {
        // Memoized per request: the firewall, the request rules and the login
        // lockout all ask for the same answer. Keyed by the inputs so tests
        // (and anything that rewrites $_SERVER mid-request) stay correct.
        static $cache = array();
        // Also CF-Connecting-IPv6, the presence of CF-Worker and the
        // fingerprint of the ip_trust setting (+ cache generation).
        $cache_key = md5(siemwp_get_server_var('REMOTE_ADDR') . "\n" . implode("\n", array_map('siemwp_get_server_var', array(
            'HTTP_X_FORWARDED_FOR', 'HTTP_X_FORWARDED', 'HTTP_X_CLUSTER_CLIENT_IP', 'HTTP_FORWARDED_FOR',
            'HTTP_FORWARDED', 'HTTP_CF_CONNECTING_IP', 'HTTP_X_REAL_IP', 'HTTP_TRUE_CLIENT_IP',
            'HTTP_CF_CONNECTING_IPV6', 'HTTP_CF_WORKER',
        ))) . "\n" . (siemwp_cloudflare_worker_request() ? 'w1' : 'w0')
            . "\n" . md5((string) json_encode(siemwp_get_ip_trust()))
            . "\n" . siemwp_ip_trust_cache_generation());
        if (isset($cache[$cache_key])) {
            return $cache[$cache_key];
        }
        if (count($cache) > 8) {
            $cache = array();
        }
        $cache[$cache_key] = siemwp_resolve_client_ip_candidates_uncached();
        return $cache[$cache_key];
    }
}

if (!function_exists('siemwp_resolve_client_ip_candidates_uncached')) {
    function siemwp_resolve_client_ip_candidates_uncached() {
        $principal = siemwp_normalize_ip_value(siemwp_resolve_client_ip());
        $remote_addr = siemwp_normalize_ip_value(siemwp_get_server_var('REMOTE_ADDR'));
        if ($remote_addr === '') {
            return $principal !== '' ? array($principal) : array();
        }

        $trusted_proxy_entries = siemwp_get_client_ip_proxy_entries();
        $remote_is_private_proxy = siemwp_trust_private_proxy_hops() && siemwp_is_private_or_reserved_ip($remote_addr);
        $remote_is_trusted_proxy = $remote_is_private_proxy || siemwp_ip_matches_proxy_entries($remote_addr, $trusted_proxy_entries);

        // Cloudflare branch: with REMOTE_ADDR in Cloudflare, Cloudflare
        // overwrites CF-Connecting-IP on every proxied request, so it is the
        // ONLY identity; the other headers (XFF is APPENDED, the client can
        // fill it) do not count. It is never private/loopback: an exemption
        // does not come from a header.
        $cloudflare_ip = siemwp_resolve_cloudflare_client_ip($remote_addr, $trusted_proxy_entries, $remote_is_private_proxy, $remote_is_trusted_proxy);
        if ($cloudflare_ip !== '' && siemwp_ip_is_cloudflare($remote_addr)) {
            return array($cloudflare_ip);
        }

        if (!$remote_is_trusted_proxy) {
            return array($principal !== '' ? $principal : $remote_addr);
        }

        // Trusted hop in front of Cloudflare: the local proxy may pass the
        // client's XFF without adding anything, so the fail-closed union of the
        // generic path is kept here and only the Cloudflare hops are walked as
        // trusted (their IP is not the visitor's).
        $walk_entries = $trusted_proxy_entries;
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
        // Mode 'off' = no Cloudflare handling (no CF-Connecting-IPv6 either).
        if (siemwp_get_ip_trust()['cloudflare'] !== 'off') {
            $headers[] = 'HTTP_CF_CONNECTING_IPV6';
        }
        foreach ($headers as $header) {
            $raw_value = siemwp_get_server_var($header);
            if ($raw_value === '') {
                continue;
            }
            if (strlen($raw_value) > 4096) {
                $raw_value = substr($raw_value, 0, 4096); // bounded parsing: headers are client-controlled
            }
            $chain = $header === 'HTTP_FORWARDED'
                ? siemwp_parse_forwarded_header_ips($raw_value)
                : siemwp_parse_forwarded_list_header($raw_value);
            $resolved_ip = siemwp_resolve_forwarded_chain_ip($chain, $walk_entries, $remote_is_private_proxy);
            if ($resolved_ip !== '') {
                $header_candidates[] = $resolved_ip;
            }
        }

        $candidates = array();
        // The principal falls back to REMOTE_ADDR (the proxy itself) when the
        // header it prefers is absent: that address only counts when no
        // header produced a candidate.
        if ($principal !== '' && ($principal !== $remote_addr || empty($header_candidates))) {
            $candidates[] = $principal;
        }
        foreach ($header_candidates as $header_candidate) {
            $candidates[] = $header_candidate;
        }
        $candidates = array_values(array_unique($candidates));

        if (empty($candidates)) {
            return array($remote_addr);
        }

        $public_candidates = array();
        foreach ($candidates as $candidate) {
            if (!siemwp_is_private_or_reserved_ip($candidate)) {
                $public_candidates[] = $candidate;
            }
        }

        if (!empty($public_candidates)) {
            $candidates = $public_candidates;
            if (count($public_candidates) > 1) {
                siemwp_log_client_ip_candidate_mismatch($principal, $public_candidates);
            }
        }

        return $candidates;
    }
}

if (!function_exists('siemwp_log_client_ip_candidate_mismatch')) {
    /**
     * One log line when the forwarded headers give different public IPs. No
     * spam: once per combination and request, and between requests a single
     * 5-minute transient with at most 20 combinations (the client controls the
     * headers: one transient per pair would let an attacker write a wp_options
     * row per request). Without transients (before WordPress) it logs nothing.
     *
     * @param string   $principal  Main IP (siemwp_resolve_client_ip()).
     * @param string[] $candidates Public candidates that differ.
     * @return void
     */
    function siemwp_log_client_ip_candidate_mismatch($principal, $candidates) {
        static $seen = array();

        if (!function_exists('siemwp_log') || !function_exists('get_transient') || !function_exists('set_transient')) {
            return;
        }

        $sorted = array_values($candidates);
        sort($sorted, SORT_STRING);
        $key = md5(implode('|', $sorted));
        if (isset($seen[$key])) {
            return;
        }
        $seen[$key] = true;

        $transient = 'siemwp_ip_candidate_mismatch';
        $logged = get_transient($transient);
        if (!is_array($logged)) {
            $logged = array();
        }
        if (isset($logged[$key]) || count($logged) >= 20) {
            return;
        }
        $logged[$key] = 1;
        set_transient($transient, $logged, 300);

        siemwp_log(
            '[SIEM WordPress] Forwarded headers disagree on the client IP (principal ' . ($principal !== '' ? $principal : 'unknown')
            . '; candidates ' . implode(', ', $sorted) . '): blocks apply if any candidate is blocked, whitelist only if all are whitelisted.'
        );
    }
}

/* ------------------------------------------------------------------ */
/* IP trust model (Cloudflare + panel proxies)                          */
/* ------------------------------------------------------------------ */
/*
 * Local setting `siemwp_ip_trust` (autoload) sent by Core:
 *   {version:1, site_id, revision, cloudflare:'auto'|'on'|'off', proxies:[...]}
 * Missing = 'auto'. 'off' = generic trusted proxy path (neither the Cloudflare
 * branch nor the panel proxies).
 *
 * Invariants:
 *   - HTTPS untouched: neither the Cloudflare ranges nor the panel proxies
 *     enter siemwp_get_trusted_proxy_entries() or
 *     siemwp_immediate_hop_is_trusted_proxy() (HTTPS shim and /sso gate).
 *   - Separate Cloudflare branch: only with REMOTE_ADDR in Cloudflare (or an
 *     already trusted hop whose first untrusted hop in XFF is Cloudflare) and
 *     without CF-Worker. The only identity is CF-Connecting-IP (or
 *     CF-Connecting-IPv6 with pseudo-IPv4 240.0.0.0/4); never XFF, X-Real-IP,
 *     True-Client-IP or Forwarded. Without a valid CF-Connecting-IP the
 *     generic path applies.
 *   - Exact twin in firewall/bootstrap.php (tests/cloudflare-trust.php).
 */

if (!function_exists('siemwp_ip_trust_defaults')) {
    /** @return array Default ip_trust setting ('auto', no proxies). */
    function siemwp_ip_trust_defaults() {
        return array(
            'version' => 1,
            'site_id' => '',
            'revision' => 0,
            'cloudflare' => 'auto',
            'proxies' => array(),
        );
    }
}

if (!function_exists('siemwp_ip_trust_normalize_proxy')) {
    /**
     * Normalize an entry of the panel proxy list (IP or CIDR). IPv4 >= /16 and
     * IPv6 >= /32 (rejects 0.0.0.0/0 and ::/0); host bits are zeroed and
     * IPv4-mapped is reduced to IPv4.
     *
     * @param mixed $entry
     * @return string Normalized entry, or '' if it is not valid.
     */
    function siemwp_ip_trust_normalize_proxy($entry) {
        if (!is_string($entry)) {
            return '';
        }
        $entry = trim($entry);
        if ($entry === '' || strlen($entry) > 64) {
            return '';
        }
        $parts = explode('/', $entry);
        if (count($parts) > 2) {
            return '';
        }
        $address = trim($parts[0]);
        if (!filter_var($address, FILTER_VALIDATE_IP)) {
            return '';
        }
        $packed = @inet_pton($address);
        if (!is_string($packed) || $packed === '') {
            return '';
        }
        $bits = strlen($packed) * 8;
        $prefix = $bits;
        if (count($parts) === 2) {
            $raw_prefix = trim($parts[1]);
            if (!preg_match('/^(0|[1-9][0-9]{0,2})$/D', $raw_prefix)) {
                return '';
            }
            $prefix = (int) $raw_prefix;
            if ($prefix > $bits) {
                return '';
            }
        }
        if ($bits === 128 && substr($packed, 0, 12) === str_repeat("\0", 10) . "\xff\xff") {
            if ($prefix < 96) {
                return '';
            }
            $packed = substr($packed, 12);
            $prefix -= 96;
            $bits = 32;
        }
        if (($bits === 32 && $prefix < 16) || ($bits === 128 && $prefix < 32)) {
            return '';
        }
        $masked = '';
        $length = strlen($packed);
        for ($i = 0; $i < $length; $i++) {
            $bits_here = $prefix - ($i * 8);
            if ($bits_here >= 8) {
                $masked .= $packed[$i];
            } elseif ($bits_here <= 0) {
                $masked .= "\0";
            } else {
                $masked .= chr(ord($packed[$i]) & ((0xFF << (8 - $bits_here)) & 0xFF));
            }
        }
        $host = @inet_ntop($masked);
        if (!is_string($host) || $host === '') {
            return '';
        }
        $host = strtolower($host);
        return $prefix === $bits ? $host : $host . '/' . $prefix;
    }
}

if (!function_exists('siemwp_validate_ip_trust_payload')) {
    /**
     * Validate and normalize an ip_trust (from Core or the stored one).
     *
     * @param mixed $payload
     * @return array|null Normalized setting, or null if it is not valid.
     */
    function siemwp_validate_ip_trust_payload($payload) {
        if (!is_array($payload)) {
            return null;
        }
        if (!isset($payload['version']) || $payload['version'] !== 1) {
            return null;
        }
        $mode = isset($payload['cloudflare']) ? $payload['cloudflare'] : null;
        if (!is_string($mode) || !in_array($mode, array('auto', 'on', 'off'), true)) {
            return null;
        }
        if (!array_key_exists('revision', $payload)) {
            return null;
        }
        $revision = $payload['revision'];
        // On 32-bit PHP, JSON can give the revision (ms) as a float: it is kept
        // as a whole float (exact up to 2^53) if it does not fit in an int.
        if (is_float($revision)) {
            if (!is_finite($revision) || floor($revision) !== $revision || $revision < 0 || $revision > 9007199254740991) {
                return null;
            }
            if ($revision <= PHP_INT_MAX) {
                $revision = (int) $revision;
            }
        } elseif (!is_int($revision) || $revision < 0) {
            return null;
        }
        $site_id = '';
        if (isset($payload['site_id'])) {
            if (!is_string($payload['site_id'])) {
                return null;
            }
            $site_id = trim($payload['site_id']);
            if (strlen($site_id) > 191 || preg_match('/[^A-Za-z0-9._:\-]/', $site_id)) {
                return null;
            }
        }
        $proxies = array();
        if (isset($payload['proxies'])) {
            if (!is_array($payload['proxies']) || count($payload['proxies']) > 32) {
                return null;
            }
            foreach ($payload['proxies'] as $entry) {
                $normalized = siemwp_ip_trust_normalize_proxy($entry);
                if ($normalized === '') {
                    return null;
                }
                $proxies[] = $normalized;
            }
            $proxies = array_values(array_unique($proxies));
            sort($proxies, SORT_STRING);
        }
        return array(
            'version' => 1,
            'site_id' => $site_id,
            'revision' => $revision,
            'cloudflare' => $mode,
            'proxies' => array_values($proxies),
        );
    }
}

if (!function_exists('siemwp_ip_trust_stored_value')) {
    /** @return array|null The stored (validated) ip_trust, or null if there is no valid one. */
    function siemwp_ip_trust_stored_value() {
        if (!function_exists('get_option')) {
            return null;
        }
        $raw = get_option('siemwp_ip_trust', null);
        if (!is_array($raw)) {
            return null;
        }
        return siemwp_validate_ip_trust_payload($raw);
    }
}

if (!function_exists('siemwp_get_ip_trust')) {
    /**
     * Effective ip_trust setting (missing or invalid => 'auto' defaults).
     *
     * @return array {version, site_id, revision, cloudflare, proxies}
     */
    function siemwp_get_ip_trust() {
        static $cached = null;
        static $cached_generation = -1;
        $generation = siemwp_ip_trust_cache_generation();
        if (is_array($cached) && $cached_generation === $generation) {
            return $cached;
        }
        $stored = siemwp_ip_trust_stored_value();
        $cached = is_array($stored) ? $stored : siemwp_ip_trust_defaults();
        $cached_generation = $generation;
        return $cached;
    }
}

if (!function_exists('siemwp_reset_ip_trust_cache')) {
    /**
     * Invalidate the static IP trust caches (declared proxies, ip_trust and
     * candidates memo). Call it after changing the setting and before
     * rebuilding the firewall state.
     *
     * @return void
     */
    function siemwp_reset_ip_trust_cache() {
        siemwp_ip_trust_cache_generation(true);
    }
}

if (!function_exists('siemwp_get_client_ip_proxy_entries')) {
    /**
     * Proxy entries used to RESOLVE the client IP: the declared ones
     * (siemwp_trusted_proxies) + those of the panel (ip_trust.proxies, except
     * in mode 'off'). Never used for HTTPS: the shim and /sso still read only
     * siemwp_get_trusted_proxy_entries().
     *
     * @return array
     */
    function siemwp_get_client_ip_proxy_entries() {
        $entries = siemwp_get_trusted_proxy_entries();
        if (!is_array($entries)) {
            $entries = array();
        }
        $trust = siemwp_get_ip_trust();
        if ($trust['cloudflare'] !== 'off' && !empty($trust['proxies'])) {
            $entries = array_values(array_unique(array_merge($entries, $trust['proxies'])));
        }
        return $entries;
    }
}

if (!function_exists('siemwp_cloudflare_worker_request')) {
    /**
     * Is the request a subrequest of a Cloudflare Worker (CF-Worker header)? A
     * Worker can set CF-Connecting-IP in its own zone: then the hop is not
     * trusted and the main IP is REMOTE_ADDR.
     *
     * @return bool
     */
    function siemwp_cloudflare_worker_request() {
        if (siemwp_get_server_var('HTTP_CF_WORKER') !== '') {
            return true;
        }
        return isset($_SERVER) && is_array($_SERVER) && array_key_exists('HTTP_CF_WORKER', $_SERVER);
    }
}

if (!function_exists('siemwp_cloudflare_connecting_ip')) {
    /**
     * CF-Connecting-IP usable as the client identity. With pseudo-IPv4
     * (240.0.0.0/4) CF-Connecting-IPv6 is used if valid. Never returns a
     * private, loopback or reserved IP (an exemption never comes from headers).
     *
     * @return string Normalized IP or ''.
     */
    function siemwp_cloudflare_connecting_ip() {
        $ip = siemwp_normalize_ip_value(siemwp_get_server_var('HTTP_CF_CONNECTING_IP'));
        if ($ip === '') {
            return '';
        }
        if (strpos($ip, ':') === false) {
            $octets = explode('.', $ip);
            if ((int) $octets[0] >= 240) {
                $ipv6 = siemwp_normalize_ip_value(siemwp_get_server_var('HTTP_CF_CONNECTING_IPV6'));
                if ($ipv6 !== '' && strpos($ipv6, ':') !== false && !siemwp_is_private_or_reserved_ip($ipv6)) {
                    return $ipv6;
                }
                return '';
            }
        }
        return siemwp_is_private_or_reserved_ip($ip) ? '' : $ip;
    }
}

if (!function_exists('siemwp_cloudflare_chain_hop')) {
    /**
     * First UNTRUSTED hop of X-Forwarded-For (right to left, skipping
     * declared/panel proxies, and private ones if they are trusted).
     *
     * @param array $proxy_entries      Proxy entries for the client IP.
     * @param bool  $trust_private_hops Skip private/reserved hops.
     * @return string
     */
    function siemwp_cloudflare_chain_hop($proxy_entries, $trust_private_hops) {
        // The RAW header, like siemwp_firewall_header_input() in the bootstrap:
        // the sanitizing of siemwp_get_server_var() changes the length and the
        // content (quotes), and the twins would diverge. Each hop is validated
        // as an IP afterwards.
        $raw = filter_input(INPUT_SERVER, 'HTTP_X_FORWARDED_FOR', FILTER_UNSAFE_RAW);
        if (!is_string($raw)) {
            // phpcs:ignore WordPress.Security.ValidatedSanitizedInput -- Raw on purpose; every hop is validated with FILTER_VALIDATE_IP.
            $raw = isset($_SERVER['HTTP_X_FORWARDED_FOR']) && is_scalar($_SERVER['HTTP_X_FORWARDED_FOR']) ? (string) $_SERVER['HTTP_X_FORWARDED_FOR'] : '';
            if ($raw !== '' && function_exists('wp_unslash')) {
                $raw = wp_unslash($raw);
            }
        }
        if ($raw === '') {
            return '';
        }
        // Truncating would keep the left (the client's part) and lose the hop
        // added by the proxy: such a long chain does not activate the CF
        // branch.
        if (strlen($raw) > 4096) {
            return '';
        }
        return siemwp_resolve_forwarded_chain_ip(siemwp_parse_forwarded_list_header($raw), $proxy_entries, $trust_private_hops);
    }
}

if (!function_exists('siemwp_resolve_cloudflare_client_ip')) {
    /**
     * Cloudflare branch of the IP resolution (twin of
     * siemwp_firewall_resolve_cloudflare_client_ip() in the bootstrap).
     *
     * Active with mode != 'off', without CF-Worker and with REMOTE_ADDR in
     * Cloudflare, or with an already trusted immediate hop (private LB,
     * declared or panel proxy) whose first untrusted hop in XFF is Cloudflare.
     *
     * @param string $remote_addr             Normalized REMOTE_ADDR.
     * @param array  $proxy_entries           Proxy entries for the client IP.
     * @param bool   $trust_private_hops      REMOTE_ADDR is private and trusted.
     * @param bool   $remote_is_trusted_proxy REMOTE_ADDR is a trusted hop.
     * @return string Client IP, or '' if the branch does not apply (=> generic path).
     */
    function siemwp_resolve_cloudflare_client_ip($remote_addr, $proxy_entries, $trust_private_hops, $remote_is_trusted_proxy) {
        if (!function_exists('siemwp_ip_is_cloudflare') || !is_string($remote_addr) || $remote_addr === '') {
            return '';
        }
        $trust = siemwp_get_ip_trust();
        if ($trust['cloudflare'] === 'off' || siemwp_cloudflare_worker_request()) {
            return '';
        }
        if (!siemwp_ip_is_cloudflare($remote_addr)) {
            if (!$remote_is_trusted_proxy) {
                return '';
            }
            $hop = siemwp_cloudflare_chain_hop($proxy_entries, $trust_private_hops);
            if ($hop === '' || !siemwp_ip_is_cloudflare($hop)) {
                return '';
            }
        }
        return siemwp_cloudflare_connecting_ip();
    }
}

if (!function_exists('siemwp_ip_trust_log')) {
    /** @param string $message */
    function siemwp_ip_trust_log($message) {
        if (function_exists('siemwp_log')) {
            siemwp_log('[SIEM WordPress] IP trust: ' . $message);
        }
    }
}

if (!function_exists('siemwp_ip_trust_sync_firewall')) {
    /**
     * Rewrite the pre-WP firewall state (exported ip_trust). Never throws.
     *
     * @return bool
     */
    function siemwp_ip_trust_sync_firewall() {
        try {
            if (!class_exists('SIEMWP_Firewall_Manager') || !method_exists('SIEMWP_Firewall_Manager', 'get_instance')) {
                return false;
            }
            $manager = SIEMWP_Firewall_Manager::get_instance();
            if (!is_object($manager) || !method_exists($manager, 'sync_from_options')) {
                return false;
            }
            return $manager->sync_from_options() === true;
        } catch (\Throwable $e) {
            siemwp_ip_trust_log('firewall sync failed: ' . $e->getMessage());
            return false;
        }
    }
}

if (!function_exists('siemwp_ip_trust_acquire_lock')) {
    /**
     * MySQL advisory lock (same pattern as organization-whitelist.php).
     *
     * @return string|false Lock name, '' without $wpdb (no lock), false if busy.
     */
    function siemwp_ip_trust_acquire_lock() {
        global $wpdb;
        if (!is_object($wpdb) || !method_exists($wpdb, 'get_var') || !method_exists($wpdb, 'prepare')) {
            return '';
        }
        $prefix = isset($wpdb->prefix) ? (string) $wpdb->prefix : '';
        $lock = 'siem-wordpress-ip-trust-' . substr(hash('sha256', $prefix . (defined('ABSPATH') ? ABSPATH : '')), 0, 32);
        // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- Connection-scoped advisory lock prevents a stale push overwriting a newer ip_trust; it cannot be cached.
        if ((string) $wpdb->get_var($wpdb->prepare('SELECT GET_LOCK(%s, 5)', $lock)) !== '1') {
            return false;
        }
        return $lock;
    }
}

if (!function_exists('siemwp_ip_trust_release_lock')) {
    /** @param string $lock */
    function siemwp_ip_trust_release_lock($lock) {
        global $wpdb;
        if (!is_string($lock) || $lock === '' || !is_object($wpdb)) {
            return;
        }
        // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- Release this connection's advisory lock immediately, without a cached result.
        $wpdb->get_var($wpdb->prepare('SELECT RELEASE_LOCK(%s)', $lock));
    }
}

if (!function_exists('siemwp_apply_ip_trust')) {
    /**
     * Apply an ip_trust received from Core (push_rules or heartbeat).
     * Best-effort and isolated: it never throws and must never fail the push
     * that carries it.
     *
     * Revisions (only with the same site_id; a new pairing always wins): lower
     * => 'stale_revision'; equal with the same value => 'unchanged'; equal with
     * a different value => 'stale_revision' (logged). The firewall is rewritten
     * only if the effective value (mode + proxies) changed.
     *
     * @param mixed  $payload ip_trust from Core.
     * @param string $source  'push' | 'heartbeat'.
     * @return array {status, revision:int|null} revision = the one applied after the call.
     */
    function siemwp_apply_ip_trust($payload, $source = 'push') {
        $source = is_string($source) && preg_match('/^[a-z_]{1,32}$/', $source) ? $source : 'push';
        $result = array('status' => 'invalid', 'revision' => null);
        $changed = false;
        try {
            $stored = siemwp_ip_trust_stored_value();
            $result['revision'] = is_array($stored) ? $stored['revision'] : null;

            $next = siemwp_validate_ip_trust_payload($payload);
            if (!is_array($next)) {
                siemwp_ip_trust_log('ip_trust from ' . $source . ' rejected (invalid payload)');
                return $result;
            }

            $config = function_exists('get_option') ? get_option('siemwp_config', array()) : array();
            $site_id = is_array($config) && isset($config['site_id']) && is_string($config['site_id']) ? $config['site_id'] : '';
            if ($next['site_id'] !== '' && $site_id !== '' && $next['site_id'] !== $site_id) {
                $result['status'] = 'site_mismatch';
                siemwp_ip_trust_log('ip_trust from ' . $source . ' ignored (payload for another site)');
                return $result;
            }

            if (!function_exists('update_option')) {
                $result['status'] = 'sync_failed';
                return $result;
            }

            $lock = siemwp_ip_trust_acquire_lock();
            if ($lock === false) {
                $result['status'] = 'lock_busy';
                siemwp_ip_trust_log('ip_trust from ' . $source . ' not applied (lock busy)');
                return $result;
            }

            try {
                if (function_exists('wp_cache_delete')) {
                    wp_cache_delete('siemwp_ip_trust', 'options');
                }
                $previous = siemwp_ip_trust_stored_value();
                if (is_array($previous)) {
                    $result['revision'] = $previous['revision'];
                    // The revision order is skipped only with a new pairing
                    // (both site_id present and different).
                    if ($previous['site_id'] === '' || $next['site_id'] === '' || $previous['site_id'] === $next['site_id']) {
                        if ($next['revision'] < $previous['revision']) {
                            $result['status'] = 'stale_revision';
                            siemwp_ip_trust_log('ip_trust from ' . $source . ' ignored (revision ' . $next['revision'] . ' < ' . $previous['revision'] . ')');
                            return $result;
                        }
                        if ($next['revision'] == $previous['revision']) {
                            // Same effective value: a payload without site_id
                            // does not change it.
                            if ($next['cloudflare'] === $previous['cloudflare'] && $next['proxies'] === $previous['proxies']
                                && ($next['site_id'] === $previous['site_id'] || $next['site_id'] === '')) {
                                $result['status'] = 'unchanged';
                                return $result;
                            }
                            $result['status'] = 'stale_revision';
                            siemwp_ip_trust_log('ip_trust from ' . $source . ' ignored (same revision ' . $next['revision'] . ' with a different value)');
                            return $result;
                        }
                    }
                }

                update_option('siemwp_ip_trust', $next, true);
                if (function_exists('wp_cache_delete')) {
                    wp_cache_delete('siemwp_ip_trust', 'options');
                }
                if (siemwp_ip_trust_stored_value() !== $next) {
                    $result['status'] = 'sync_failed';
                    siemwp_ip_trust_log('ip_trust from ' . $source . ' could not be persisted');
                    return $result;
                }

                $before = is_array($previous) ? $previous : siemwp_ip_trust_defaults();
                $changed = $before['cloudflare'] !== $next['cloudflare'] || $before['proxies'] !== $next['proxies'];
                $result['status'] = 'applied';
                $result['revision'] = $next['revision'];
                // Back to 'auto' from 'on'/'off': outside 'auto' the DNS is not
                // checked again, so an old confirmation must not count.
                if ($next['cloudflare'] === 'auto' && $before['cloudflare'] !== 'auto') {
                    $observation = siemwp_get_cloudflare_observation();
                    $observation['dns'] = '';
                    $observation['dns_checked_at'] = 0;
                    $observation['behind_cloudflare'] = false;
                    $observation['latched_at'] = 0;
                    update_option('siemwp_ip_trust_observed', $observation, true);
                }
            } finally {
                siemwp_ip_trust_release_lock($lock);
            }

            siemwp_reset_ip_trust_cache();
            if ($changed) {
                if (!siemwp_ip_trust_sync_firewall()) {
                    $result['status'] = 'sync_failed';
                    siemwp_ip_trust_log('ip_trust revision ' . $next['revision'] . ' stored but the firewall state was not rewritten');
                    return $result;
                }
                siemwp_ip_trust_log('ip_trust revision ' . $next['revision'] . ' applied from ' . $source . ' (cloudflare=' . $next['cloudflare'] . ', proxies=' . count($next['proxies']) . ')');
            }
            return $result;
        } catch (\Throwable $e) {
            siemwp_ip_trust_log('ip_trust from ' . $source . ' failed: ' . $e->getMessage());
            $result['status'] = $result['status'] === 'applied' ? 'sync_failed' : 'invalid';
            return $result;
        }
    }
}

if (!function_exists('siemwp_normalize_cloudflare_observation')) {
    /**
     * Normalize the `siemwp_ip_trust_observed` option (counters of the "this
     * site is behind Cloudflare" detection).
     *
     * @param mixed $raw
     * @return array
     */
    function siemwp_normalize_cloudflare_observation($raw) {
        $observation = array(
            'version' => 1,
            'window_start' => 0,
            'cf' => 0,
            'other' => 0,
            'last_write' => 0,
            'last_cf_at' => 0,
            'behind_cloudflare' => false,
            'latched_at' => 0,
            // DNS confirmation: 'cf' if the host of home_url() resolves only to
            // Cloudflare ranges, 'other' if not, '' if still unknown.
            'dns' => '',
            'dns_checked_at' => 0,
        );
        if (!is_array($raw)) {
            return $observation;
        }
        if (isset($raw['dns']) && in_array($raw['dns'], array('cf', 'other'), true)) {
            $observation['dns'] = $raw['dns'];
        }
        foreach (array('window_start', 'cf', 'other', 'last_write', 'last_cf_at', 'latched_at', 'dns_checked_at') as $key) {
            if (isset($raw[$key]) && is_numeric($raw[$key]) && (int) $raw[$key] >= 0) {
                $observation[$key] = (int) $raw[$key];
            }
        }
        $observation['behind_cloudflare'] = isset($raw['behind_cloudflare']) && $raw['behind_cloudflare'] === true;
        return $observation;
    }
}

if (!function_exists('siemwp_get_cloudflare_observation')) {
    /** @return array Stored observation (normalized). */
    function siemwp_get_cloudflare_observation() {
        $raw = function_exists('get_option') ? get_option('siemwp_ip_trust_observed', array()) : array();
        return siemwp_normalize_cloudflare_observation($raw);
    }
}

if (!function_exists('siemwp_cloudflare_observation_step')) {
    /**
     * One pure step of the sampling: 24 h window, latch with >= 20 Cloudflare
     * samples ONLY if the DNS confirms it (dns = 'cf'); it is released if the
     * DNS stops pointing to Cloudflare or after 7 days without CF traffic.
     * Traffic alone is not enough: a third party can send requests through
     * Cloudflare (own zone) or straight to the origin; the site's DNS they
     * cannot change.
     *
     * @param array  $observation Previous observation.
     * @param string $kind        'cf' | 'other'.
     * @param int    $now         Timestamp.
     * @return array New observation.
     */
    function siemwp_cloudflare_observation_step($observation, $kind, $now) {
        $observation = siemwp_normalize_cloudflare_observation($observation);
        $now = (int) $now;
        if ($observation['window_start'] === 0 || $observation['window_start'] > $now || ($now - $observation['window_start']) >= 86400) {
            $observation['window_start'] = $now;
            $observation['cf'] = 0;
            $observation['other'] = 0;
        }
        if ($kind === 'cf') {
            $observation['cf']++;
            $observation['last_cf_at'] = $now;
        } elseif ($kind === 'other') {
            $observation['other']++;
        }
        $sample = $observation['cf'] + $observation['other'];
        if (!$observation['behind_cloudflare']) {
            // With the DNS confirming Cloudflare, >= 20 CF samples in the
            // window are enough: requiring a proportion too would let direct
            // traffic to the origin (from anyone) prevent the latch
            // indefinitely.
            if ($observation['dns'] === 'cf' && $observation['cf'] >= 20) {
                $observation['behind_cloudflare'] = true;
                $observation['latched_at'] = $now;
            }
        } elseif ($observation['dns'] === 'other' || $observation['last_cf_at'] === 0 || ($now - $observation['last_cf_at']) > 7 * 86400) {
            $observation['behind_cloudflare'] = false;
            $observation['latched_at'] = 0;
        }
        $observation['last_write'] = $now;
        return $observation;
    }
}

if (!function_exists('siemwp_cloudflare_dns_state')) {
    /**
     * Does the host of home_url() resolve ONLY to Cloudflare ranges? It is the
     * latch signal that a third party cannot fabricate (requests can be: an own
     * Cloudflare zone pointing to the origin, or direct traffic to it). The
     * `siemwp_cloudflare_dns_addresses` filter allows setting the addresses
     * (tests, environments without outgoing DNS).
     *
     * @return string 'cf' | 'other' | '' (could not resolve).
     */
    function siemwp_cloudflare_dns_state() {
        if (!function_exists('home_url') || !function_exists('wp_parse_url') || !function_exists('siemwp_ip_is_cloudflare')) {
            return '';
        }
        $normalize_host = function ($url) {
            $host = is_string($url) ? wp_parse_url($url, PHP_URL_HOST) : null;
            if (!is_string($host) || $host === '') {
                return '';
            }
            $host = rtrim(strtolower(trim($host, '[]')), '.');
            if (preg_match('/[^\x20-\x7e]/', $host) && function_exists('idn_to_ascii')) {
                $ascii = defined('INTL_IDNA_VARIANT_UTS46') ? idn_to_ascii($host, 0, INTL_IDNA_VARIANT_UTS46) : idn_to_ascii($host);
                if (is_string($ascii) && $ascii !== '') {
                    $host = strtolower($ascii);
                }
            }
            return $host;
        };
        $host = $normalize_host(home_url());
        if ($host === '') {
            return '';
        }
        // home_url() may depend on the request (WP_HOME built from HTTP_HOST,
        // domain plugins): it is resolved only if it matches the value stored
        // in the database, which a third party does not control.
        if (function_exists('wp_load_alloptions')) {
            $alloptions = wp_load_alloptions();
            $stored_host = is_array($alloptions) && isset($alloptions['home']) ? $normalize_host($alloptions['home']) : '';
            if ($stored_host === '' || $stored_host !== $host) {
                return '';
            }
        }
        $only_confirm = false;
        $addresses = function_exists('apply_filters') ? apply_filters('siemwp_cloudflare_dns_addresses', null, $host) : null;
        if (!is_array($addresses)) {
            $addresses = array();
            if (filter_var($host, FILTER_VALIDATE_IP)) {
                $addresses[] = $host;
            } else {
                // Public DNS (not /etc/hosts): many hostings pin their own
                // domain to the origin for local requests. A dns_get_record()
                // failure (also a transient one) leaves '' and is retried.
                if (function_exists('dns_get_record') && defined('DNS_A') && defined('DNS_AAAA')) {
                    $records = @dns_get_record($host, DNS_A | DNS_AAAA);
                    if (!is_array($records)) {
                        // The whole query fails if AAAA fails: retry with A
                        // only.
                        $records = @dns_get_record($host, DNS_A);
                    }
                    if (is_array($records)) {
                        foreach ($records as $record) {
                            if (is_array($record) && isset($record['ip']) && is_string($record['ip'])) {
                                $addresses[] = $record['ip'];
                            } elseif (is_array($record) && isset($record['ipv6']) && is_string($record['ipv6'])) {
                                $addresses[] = $record['ipv6'];
                            }
                        }
                    }
                } elseif (function_exists('gethostbynamel')) {
                    // Without dns_get_record() only NSS is left (includes
                    // /etc/hosts): good to confirm Cloudflare, never to deny
                    // it.
                    $ipv4 = @gethostbynamel($host);
                    if (is_array($ipv4)) {
                        $addresses = $ipv4;
                        $only_confirm = true;
                    }
                }
            }
        }
        $seen = 0;
        foreach ($addresses as $address) {
            $address = siemwp_normalize_ip_value($address);
            // Private/loopback answers (split-horizon, hosts) decide nothing.
            if ($address === '' || siemwp_is_private_or_reserved_ip($address)) {
                continue;
            }
            $seen++;
            if (!siemwp_ip_is_cloudflare($address)) {
                return $only_confirm ? '' : 'other';
            }
        }
        return $seen > 0 ? 'cf' : '';
    }
}

if (!function_exists('siemwp_classify_cloudflare_observation')) {
    /**
     * Classify the current request for the sampling:
     *   'cf'    comes from a Cloudflare edge (REMOTE_ADDR, or first untrusted
     *           hop behind a trusted private LB/proxy), without CF-Worker and
     *           with a valid CF-Connecting-IP outside the CF ranges;
     *   'other' comes from a public IP that is not Cloudflare;
     *   ''      does not count (no REMOTE_ADDR, loopback/private without a CF
     *           chain, Workers, CF without CF-Connecting-IP...).
     *
     * @return string
     */
    function siemwp_classify_cloudflare_observation() {
        if (!function_exists('siemwp_ip_is_cloudflare')) {
            return '';
        }
        $remote_addr = siemwp_normalize_ip_value(siemwp_get_server_var('REMOTE_ADDR'));
        if ($remote_addr === '') {
            return '';
        }
        if (siemwp_is_private_or_reserved_ip($remote_addr)) {
            // Local LB/proxy in front of PHP: counts only if it is trusted and
            // its first untrusted hop is a Cloudflare edge.
            $entries = siemwp_get_client_ip_proxy_entries();
            $trust_private_hops = siemwp_trust_private_proxy_hops();
            if (!$trust_private_hops && !siemwp_ip_matches_proxy_entries($remote_addr, $entries)) {
                return '';
            }
            $edge = siemwp_cloudflare_chain_hop($entries, $trust_private_hops);
            if ($edge === '' || siemwp_is_private_or_reserved_ip($edge)) {
                return '';
            }
            // Public visitor that arrives without Cloudflare through the local
            // proxy: counts too, or a third party could set the latch alone.
            if (!siemwp_ip_is_cloudflare($edge)) {
                return 'other';
            }
        } elseif (!siemwp_ip_is_cloudflare($remote_addr)) {
            return 'other';
        }
        if (siemwp_cloudflare_worker_request()) {
            return '';
        }
        $client_ip = siemwp_cloudflare_connecting_ip();
        if ($client_ip === '' || siemwp_ip_is_cloudflare($client_ip)) {
            return '';
        }
        return 'cf';
    }
}

if (!function_exists('siemwp_record_cloudflare_observation')) {
    /**
     * Sampling of "this site is behind Cloudflare". Once per request (hooked by
     * siem-wordpress.php in plugins_loaded); writes the autoload option
     * `siemwp_ip_trust_observed` at most once every 60 s (requests in between
     * are not counted: it is a sampling). If the latch changes, it rewrites the
     * pre-WP firewall state. Never throws.
     *
     * @return void
     */
    function siemwp_record_cloudflare_observation() {
        static $recorded = false;
        if ($recorded) {
            return;
        }
        $recorded = true;
        try {
            if (!function_exists('get_option') || !function_exists('update_option') || !function_exists('siemwp_ip_is_cloudflare')) {
                return;
            }
            if ((defined('WP_CLI') && WP_CLI) || (function_exists('wp_doing_cron') && wp_doing_cron())) {
                return;
            }
            $kind = siemwp_classify_cloudflare_observation();
            if ($kind === '') {
                return;
            }
            $now = time();
            $previous = siemwp_get_cloudflare_observation();
            // Throttle per kind: Cloudflare samples have their own slot per
            // minute (last_cf_at), so direct traffic to the origin cannot take
            // it all and prevent the latch.
            $last = $kind === 'cf' ? $previous['last_cf_at'] : $previous['last_write'];
            if ($last > 0 && $last <= $now && ($now - $last) < 60) {
                return;
            }
            // An 'other' sample without a latch and without Cloudflare traffic
            // in the window changes nothing: sites without Cloudflare do not
            // write.
            if ($kind === 'other' && !$previous['behind_cloudflare']
                && ($previous['cf'] === 0 || $previous['window_start'] === 0 || $previous['window_start'] > $now || ($now - $previous['window_start']) >= 86400)) {
                return;
            }
            // DNS at most once a day, and only on sites that see Cloudflare
            // traffic or are already marked (the others never resolve). The
            // query goes to a cron event, never in the visitor's request; the
            // reservation (retry in 1 h) is written right here so that
            // concurrent requests do not repeat it.
            $observed = $previous;
            $resolve_inline = false;
            // Only in mode 'auto': 'on' and 'off' do not use the latch.
            if (siemwp_get_ip_trust()['cloudflare'] === 'auto'
                && ($previous['behind_cloudflare'] || $kind === 'cf')
                && ($previous['dns_checked_at'] === 0 || $previous['dns_checked_at'] > $now || ($now - $previous['dns_checked_at']) >= 86400)) {
                $observed['dns_checked_at'] = $now - 86400 + 3600;
                if (function_exists('wp_schedule_single_event') && function_exists('wp_next_scheduled')) {
                    if (!wp_next_scheduled('siemwp_cloudflare_dns_check')) {
                        wp_schedule_single_event($now, 'siemwp_cloudflare_dns_check');
                    }
                } else {
                    $resolve_inline = true;
                }
            }
            if ($resolve_inline) {
                $observed = siemwp_apply_cloudflare_dns_state($observed, siemwp_cloudflare_dns_state(), $now);
            }
            $next = siemwp_cloudflare_observation_step($observed, $kind, $now);
            update_option('siemwp_ip_trust_observed', $next, true);
            if ($next['behind_cloudflare'] !== $previous['behind_cloudflare']) {
                if ($next['behind_cloudflare']) {
                    $reason = 'site detected behind Cloudflare (' . $next['cf'] . ' of ' . ($next['cf'] + $next['other']) . ' sampled requests, DNS confirmed)';
                } elseif ($next['dns'] === 'other') {
                    $reason = 'the site host no longer resolves to Cloudflare: Cloudflare detection released';
                } else {
                    $reason = 'no Cloudflare traffic for 7 days: Cloudflare detection released';
                }
                siemwp_ip_trust_log($reason);
                siemwp_reset_ip_trust_cache();
                if (function_exists('add_action') && function_exists('did_action') && !did_action('init')) {
                    add_action('init', 'siemwp_ip_trust_sync_firewall', 99);
                } else {
                    siemwp_ip_trust_sync_firewall();
                }
            }
        } catch (\Throwable $e) {
            siemwp_ip_trust_log('Cloudflare observation failed: ' . $e->getMessage());
        }
    }
}

if (!function_exists('siemwp_apply_cloudflare_dns_state')) {
    /**
     * Pure step: adds the DNS result to the observation. With '' (could not
     * resolve) it keeps what it had and retries in 1 h; with 'other' it
     * releases a latch at once (the latch with 'cf' is set by the sampling).
     *
     * @param array  $observation
     * @param string $dns  'cf' | 'other' | ''.
     * @param int    $now
     * @return array
     */
    function siemwp_apply_cloudflare_dns_state($observation, $dns, $now) {
        $observation = siemwp_normalize_cloudflare_observation($observation);
        $now = (int) $now;
        if ($dns === 'cf' || $dns === 'other') {
            $observation['dns'] = $dns;
            $observation['dns_checked_at'] = $now;
        } else {
            $observation['dns_checked_at'] = $now - 86400 + 3600;
        }
        if ($observation['behind_cloudflare'] && $observation['dns'] === 'other') {
            $observation['behind_cloudflare'] = false;
            $observation['latched_at'] = 0;
        }
        return $observation;
    }
}

if (!function_exists('siemwp_run_cloudflare_dns_check')) {
    /**
     * Cron event `siemwp_cloudflare_dns_check`: resolves the site host outside
     * the visitor's request and stores the result. If it releases the latch, it
     * rewrites the firewall state. Never throws.
     *
     * @return void
     */
    function siemwp_run_cloudflare_dns_check() {
        try {
            if (!function_exists('get_option') || !function_exists('update_option')) {
                return;
            }
            if (siemwp_get_ip_trust()['cloudflare'] !== 'auto') {
                return;
            }
            $now = time();
            $dns = siemwp_cloudflare_dns_state();
            // Fresh read after the query: wp-cron may have held the initial
            // copy of alloptions for a while and would overwrite newer samples.
            if (function_exists('wp_cache_delete')) {
                wp_cache_delete('alloptions', 'options');
                wp_cache_delete('siemwp_ip_trust_observed', 'options');
            }
            $previous = siemwp_get_cloudflare_observation();
            $next = siemwp_apply_cloudflare_dns_state($previous, $dns, $now);
            update_option('siemwp_ip_trust_observed', $next, true);
            $window_live = $previous['window_start'] > 0 && $previous['window_start'] <= $now && ($now - $previous['window_start']) < 86400;
            $strong_cf = $previous['behind_cloudflare'] || ($window_live && $previous['cf'] >= 20);
            if ($dns === '' && $strong_cf) {
                siemwp_ip_trust_log('could not resolve the site host to confirm Cloudflare; if the site is behind Cloudflare, set the Cloudflare mode to "Always Cloudflare" in the SIEM WordPress panel');
            } elseif ($dns === 'other' && $strong_cf) {
                siemwp_ip_trust_log('the site host resolves outside Cloudflare (check /etc/hosts or the local resolver) although its traffic arrives through Cloudflare; if the site is behind Cloudflare, set the Cloudflare mode to "Always Cloudflare" in the SIEM WordPress panel');
            }
            if ($previous['behind_cloudflare'] && !$next['behind_cloudflare']) {
                siemwp_ip_trust_log('the site host no longer resolves to Cloudflare: Cloudflare detection released');
                siemwp_reset_ip_trust_cache();
                siemwp_ip_trust_sync_firewall();
            }
        } catch (\Throwable $e) {
            siemwp_ip_trust_log('Cloudflare DNS check failed: ' . $e->getMessage());
        }
    }
}

if (!function_exists('siemwp_site_behind_cloudflare')) {
    /**
     * Is the site behind Cloudflare? Mode 'on' => yes; 'off' => no; 'auto' =>
     * observed latch, which expires after 7 days without Cloudflare traffic.
     *
     * @return bool
     */
    function siemwp_site_behind_cloudflare() {
        $trust = siemwp_get_ip_trust();
        if ($trust['cloudflare'] === 'on') {
            return true;
        }
        if ($trust['cloudflare'] === 'off') {
            return false;
        }
        $observation = siemwp_get_cloudflare_observation();
        return $observation['behind_cloudflare']
            && $observation['dns'] !== 'other'
            && $observation['last_cf_at'] > 0
            && (time() - $observation['last_cf_at']) <= 7 * 86400;
    }
}

if (!function_exists('siemwp_ip_is_proxy_edge')) {
    /**
     * Is $ip a Cloudflare edge or a panel proxy on a site behind Cloudflare?
     * Blocking it automatically would lock out every visitor that goes through
     * that edge. It depends on the site, not on the request: brute-force blocks
     * are closed from cron.
     *
     * @param string $ip
     * @return bool
     */
    function siemwp_ip_is_proxy_edge($ip) {
        $ip = siemwp_normalize_ip_value($ip);
        if ($ip === '' || !siemwp_site_behind_cloudflare()) {
            return false;
        }
        if (function_exists('siemwp_ip_is_cloudflare') && siemwp_ip_is_cloudflare($ip)) {
            return true;
        }
        $trust = siemwp_get_ip_trust();
        return !empty($trust['proxies']) && siemwp_ip_matches_proxy_entries($ip, $trust['proxies']);
    }
}

if (!function_exists('siemwp_get_ip_resolution_report')) {
    /**
     * Summary for the heartbeat / on-demand-sync (`ip_resolution`).
     *
     * @return array
     */
    function siemwp_get_ip_resolution_report() {
        $trust = siemwp_get_ip_trust();
        $observation = siemwp_get_cloudflare_observation();
        $sample = $observation['cf'] + $observation['other'];
        if ($observation['window_start'] === 0 || (time() - $observation['window_start']) >= 86400) {
            $sample = 0;
        }
        return array(
            'version' => 1,
            'mode' => $trust['cloudflare'],
            'behind_cloudflare' => siemwp_site_behind_cloudflare(),
            'cf_share' => $sample > 0 ? round($observation['cf'] / $sample, 4) : null,
            'sample' => $sample,
            'cf_ranges_version' => defined('SIEMWP_CF_RANGES_VERSION') && function_exists('siemwp_ip_is_cloudflare') ? (string) SIEMWP_CF_RANGES_VERSION : null,
            'proxies_count' => count($trust['proxies']),
            'ip_trust_revision' => $trust['revision'],
        );
    }
}
