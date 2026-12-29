<?php
// Keep standalone firewall includes working before WordPress, while denying direct web execution.
if (!defined('ABSPATH')) {
    if (realpath((string) filter_input(INPUT_SERVER, 'SCRIPT_FILENAME', FILTER_UNSAFE_RAW)) === __FILE__) { exit; }
}
/** Strict block identities shared by WordPress and the standalone firewall. */
if (!function_exists('siemwp_normalize_ip_target')) {
    function siemwp_normalize_ip_target($value) {
        if (!is_string($value)) { return ''; }
        $parts = explode('/', trim($value));
        if (count($parts) > 2 || !filter_var($parts[0], FILTER_VALIDATE_IP)) { return ''; }
        $packed = inet_pton($parts[0]);
        $bits = strlen($packed) * 8;
        $prefix = $bits;
        if (count($parts) === 2) {
            if (!preg_match('/^(0|[1-9][0-9]{0,2})$/D', $parts[1])) { return ''; }
            $prefix = (int) $parts[1];
            if ($prefix > $bits) { return ''; }
        }
        if ($bits === 128 && substr($packed, 0, 12) === str_repeat(chr(0), 10) . chr(255) . chr(255)) {
            if ($prefix < 96) { return ''; }
            $packed = substr($packed, 12); $prefix -= 96; $bits = 32;
        }
        for ($i = 0; $i < strlen($packed); $i++) {
            $packed[$i] = chr(ord($packed[$i]) & (255 << max(0, min(8, 8 - $prefix + $i * 8))));
        }
        $host = inet_ntop($packed);
        if ($bits === 128) {
            $hex = array_map('dechex', array_values(unpack('n8', $packed)));
            $best_start = -1; $best_length = 1;
            for ($i = 0; $i < 8; $i++) {
                if ($hex[$i] !== '0') { continue; }
                $start = $i;
                while ($i < 8 && $hex[$i] === '0') { $i++; }
                if ($i - $start > $best_length) { $best_start = $start; $best_length = $i - $start; }
            }
            $host = $best_start < 0 ? implode(':', $hex) :
                implode(':', array_slice($hex, 0, $best_start)) . '::' . implode(':', array_slice($hex, $best_start + $best_length));
        }
        return $prefix === $bits ? $host : $host . '/' . $prefix;
    }

    function siemwp_ip_target_contains($target, $address) {
        $target = siemwp_normalize_ip_target($target);
        $address = siemwp_normalize_ip_target($address);
        if ($target === '' || $address === '' || strpos($address, '/') !== false) { return false; }
        if (strpos($target, '/') === false) { return $target === $address; }
        list($network, $prefix) = explode('/', $target);
        if ((strpos($network, ':') === false) !== (strpos($address, ':') === false)) { return false; }
        return siemwp_normalize_ip_target($address . '/' . $prefix) === $target;
    }
}
