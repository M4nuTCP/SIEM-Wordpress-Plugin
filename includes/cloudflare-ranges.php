<?php
// Keep standalone firewall includes working before WordPress, while denying direct web execution.
if (!defined('ABSPATH')) {
    if (realpath((string) filter_input(INPUT_SERVER, 'SCRIPT_FILENAME', FILTER_UNSAFE_RAW)) === __FILE__) { exit; }
}
/**
 * Official Cloudflare ranges (https://www.cloudflare.com/ips/).
 *
 * Self-contained on purpose: loaded by includes/ip-utils.php (WordPress) and
 * firewall/bootstrap.php (auto_prepend_file, BEFORE WordPress). It depends on
 * no other plugin helper (neither siemwp_ip_matches_cidr nor
 * siemwp_firewall_*): they do not exist in the bootstrap, and a call to an
 * undefined function would be a fatal error on every request. Each function is
 * wrapped in function_exists() and the constant in defined(), in case the file
 * is loaded twice from different paths; every caller checks function_exists()
 * and, if missing, goes on without Cloudflare handling.
 */
if (!defined('SIEMWP_CF_RANGES_VERSION')) {
    define('SIEMWP_CF_RANGES_VERSION', '2026-11-03');
}

if (!function_exists('siemwp_cloudflare_ip_ranges')) {
    /**
     * Official Cloudflare edge ranges (IPv4 + IPv6).
     *
     * @return string[] CIDR strings.
     */
    function siemwp_cloudflare_ip_ranges() {
        return array(
            '173.245.48.0/20',
            '103.21.244.0/22',
            '103.22.200.0/22',
            '103.31.4.0/22',
            '141.101.64.0/18',
            '108.162.192.0/18',
            '190.93.240.0/20',
            '188.114.96.0/20',
            '197.234.240.0/22',
            '198.41.128.0/17',
            '162.158.0.0/15',
            '104.16.0.0/13',
            '104.24.0.0/14',
            '172.64.0.0/13',
            '131.0.72.0/22',
            '2400:cb00::/32',
            '2606:4700::/32',
            '2803:f800::/32',
            '2405:b500::/32',
            '2405:8100::/32',
            '2a06:98c0::/29',
            '2c0f:f248::/32',
        );
    }
}

if (!function_exists('siemwp_cf_mask_packed')) {
    /**
     * Keep the first $prefix bits of a packed address and zero the rest.
     *
     * @param string $packed inet_pton() output (4 or 16 bytes).
     * @param int    $prefix Prefix length in bits.
     * @return string
     */
    function siemwp_cf_mask_packed($packed, $prefix) {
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
        return $masked;
    }
}

if (!function_exists('siemwp_cf_packed_ip')) {
    /**
     * Packed form of a single IP. IPv4-mapped IPv6 (::ffff:a.b.c.d) collapses
     * to its native IPv4 so both notations are the same endpoint.
     *
     * @param mixed $ip
     * @return string 4/16 bytes, or '' when the value is not an IP.
     */
    function siemwp_cf_packed_ip($ip) {
        if (!is_string($ip)) {
            return '';
        }
        $ip = trim($ip);
        if (strlen($ip) > 2 && $ip[0] === '[' && substr($ip, -1) === ']') {
            $ip = substr($ip, 1, -1);
        }
        if ($ip === '' || strlen($ip) > 64 || !filter_var($ip, FILTER_VALIDATE_IP)) {
            return '';
        }
        $packed = @inet_pton($ip);
        if (!is_string($packed) || ($packed === '')) {
            return '';
        }
        if (strlen($packed) === 16 && substr($packed, 0, 12) === str_repeat("\0", 10) . "\xff\xff") {
            $packed = substr($packed, 12);
        }
        return $packed;
    }
}

if (!function_exists('siemwp_cf_parse_cidr')) {
    /**
     * Parse "ip" or "ip/prefix" into its masked network and prefix.
     *
     * @param mixed $entry
     * @return array|null array(packed network, prefix) or null when invalid.
     */
    function siemwp_cf_parse_cidr($entry) {
        if (!is_string($entry)) {
            return null;
        }
        $entry = trim($entry);
        if ($entry === '' || strlen($entry) > 64) {
            return null;
        }
        $parts = explode('/', $entry);
        if (count($parts) > 2) {
            return null;
        }
        $address = trim($parts[0]);
        if (!filter_var($address, FILTER_VALIDATE_IP)) {
            return null;
        }
        $packed = @inet_pton($address);
        if (!is_string($packed) || $packed === '') {
            return null;
        }
        $bits = strlen($packed) * 8;
        $prefix = $bits;
        if (count($parts) === 2) {
            $raw_prefix = trim($parts[1]);
            if (!preg_match('/^[0-9]{1,3}$/D', $raw_prefix)) {
                return null;
            }
            $prefix = (int) $raw_prefix;
            if ($prefix > $bits) {
                return null;
            }
        }
        if ($bits === 128 && substr($packed, 0, 12) === str_repeat("\0", 10) . "\xff\xff") {
            if ($prefix < 96) {
                return null;
            }
            $packed = substr($packed, 12);
            $prefix -= 96;
        }
        return array(siemwp_cf_mask_packed($packed, $prefix), $prefix);
    }
}

if (!function_exists('siemwp_ip_in_cidr_list')) {
    /**
     * Does $ip fall inside any entry (single IP or CIDR) of $cidrs?
     *
     * @param string $ip
     * @param array  $cidrs
     * @return bool
     */
    function siemwp_ip_in_cidr_list($ip, $cidrs) {
        if (!is_array($cidrs) || empty($cidrs)) {
            return false;
        }
        $packed = siemwp_cf_packed_ip($ip);
        if ($packed === '') {
            return false;
        }
        foreach ($cidrs as $cidr) {
            $parsed = siemwp_cf_parse_cidr($cidr);
            if ($parsed === null || strlen($parsed[0]) !== strlen($packed)) {
                continue;
            }
            if (siemwp_cf_mask_packed($packed, $parsed[1]) === $parsed[0]) {
                return true;
            }
        }
        return false;
    }
}

if (!function_exists('siemwp_cf_parsed_ranges')) {
    /**
     * Cloudflare ranges parsed once per request.
     *
     * @return array List of array(packed network, prefix).
     */
    function siemwp_cf_parsed_ranges() {
        static $parsed = null;
        if (is_array($parsed)) {
            return $parsed;
        }
        $parsed = array();
        foreach (siemwp_cloudflare_ip_ranges() as $range) {
            $entry = siemwp_cf_parse_cidr($range);
            if ($entry !== null) {
                $parsed[] = $entry;
            }
        }
        return $parsed;
    }
}

if (!function_exists('siemwp_ip_is_cloudflare')) {
    /**
     * Is $ip a Cloudflare edge address? Handles ::ffff:a.b.c.d as IPv4.
     *
     * @param string $ip
     * @return bool
     */
    function siemwp_ip_is_cloudflare($ip) {
        static $memo = array();
        if (!is_string($ip) || $ip === '') {
            return false;
        }
        if (isset($memo[$ip])) {
            return $memo[$ip];
        }
        if (count($memo) > 32) {
            $memo = array();
        }
        $result = false;
        $packed = siemwp_cf_packed_ip($ip);
        if ($packed !== '') {
            foreach (siemwp_cf_parsed_ranges() as $range) {
                if (strlen($range[0]) === strlen($packed) && siemwp_cf_mask_packed($packed, $range[1]) === $range[0]) {
                    $result = true;
                    break;
                }
            }
        }
        $memo[$ip] = $result;
        return $result;
    }
}

if (!function_exists('siemwp_ip_target_within_cloudflare')) {
    /**
     * Is a block target (single IP or CIDR) entirely inside one Cloudflare
     * range? Its prefix must be at least as long as the range's and the range
     * must contain its network address. A wider block that merely overlaps
     * Cloudflare (e.g. 104.0.0.0/8) is NOT inside: it was meant to cover more.
     *
     * @param string $target
     * @return bool
     */
    function siemwp_ip_target_within_cloudflare($target) {
        $parsed = siemwp_cf_parse_cidr($target);
        if ($parsed === null) {
            return false;
        }
        foreach (siemwp_cf_parsed_ranges() as $range) {
            if (strlen($range[0]) !== strlen($parsed[0]) || $parsed[1] < $range[1]) {
                continue;
            }
            if (siemwp_cf_mask_packed($parsed[0], $range[1]) === $range[0]) {
                return true;
            }
        }
        return false;
    }
}
