<?php
if (!defined('ABSPATH')) { exit; }

/** Exact, bounded duration contract shared conceptually with Core. */
class SIEMWP_Block_Duration {
    public static function minutes($duration, $custom_minutes = null) {
        if ($duration === 'permanent') { return null; }
        $map = array('1min'=>1, '10min'=>10, '15min'=>15, '30min'=>30, '1h'=>60, '1hour'=>60,
            '6h'=>360, '24h'=>1440, '1day'=>1440, '7d'=>10080, '7days'=>10080, '1week'=>10080,
            '30d'=>43200, '30days'=>43200, '1month'=>43200, '1year'=>525600);
        if (is_string($duration) && isset($map[$duration])) { return $map[$duration]; }
        if (is_string($duration) && preg_match('/^custom:(\d+)$/D', $duration, $match)) {
            $custom_minutes = (int) $match[1];
            $duration = 'custom';
        }
        if ($duration === 'custom' && is_int($custom_minutes) && $custom_minutes >= 1 && $custom_minutes <= 525600) { return $custom_minutes; }
        return false;
    }

    public static function count_window_minutes($rule) {
        if (isset($rule['countWindowMinutes'])) {
            $minutes = $rule['countWindowMinutes'];
            return is_int($minutes) && $minutes >= 1 && $minutes <= 525600 ? $minutes : false;
        }
        // Rules stored without an explicit window: derive it from the block
        // duration. Permanent and unknown aliases use one hour.
        $duration = isset($rule['duration']) ? $rule['duration'] : '1h';
        if ($duration === 'custom') { return max(1, abs((int) (isset($rule['customMinutes']) ? $rule['customMinutes'] : 0))); }
        if (preg_match('/(\d+)([hmd])/', $duration, $match)) {
            $factor = array('h'=>60, 'm'=>1, 'd'=>1440);
            return max(1, (int) $match[1] * $factor[$match[2]]);
        }
        return 60;
    }
}
