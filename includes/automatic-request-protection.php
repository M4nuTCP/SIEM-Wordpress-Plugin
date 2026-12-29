<?php
if (!defined('ABSPATH')) { exit; }
require_once __DIR__ . '/request-rules.php';
require_once __DIR__ . '/class-block-duration.php';

/** Curated conjunctions, shipped with the plugin; never learned from arbitrary traffic. */
function siemwp_automatic_request_signature($uri, $ua, $method) {
    $catalog = array(array(
        'id' => 'gitfinder-config-v1', 'name' => 'Git configuration scan',
        'enabled' => true, 'mode' => 'block',
        'path' => array('match' => 'exact', 'value' => '/.git/config'),
        'userAgent' => array('match' => 'contains', 'value' => 'GitFinder/'),
        'methods' => array('GET', 'HEAD'),
    ));
    return siemwp_match_request_rule($catalog, $uri, $ua, $method);
}

/** Reuse the existing scanner policy, including its opt-out, severity and duration. */
function siemwp_automatic_request_policy($rules) {
    if (!is_array($rules)) { return null; }
    foreach ($rules as $rule) {
        if (!is_array($rule)) { continue; }
        $type = isset($rule['alertType']) ? $rule['alertType'] : (isset($rule['alert_type']) ? $rule['alert_type'] : '');
        if (!in_array($type, array('scanner_detected', 'scanner_detection', 'scanner_detected_alert'), true)) { continue; }
        if (!isset($rule['enabled']) || !in_array($rule['enabled'], array(true, 1, '1'), true)) { return null; }
        $severity = isset($rule['minSeverity']) ? $rule['minSeverity'] : (isset($rule['min_severity']) ? $rule['min_severity'] : 'low');
        if (!in_array($severity, array('info', 'low', 'medium', 'high'), true)) { return null; }
        $threshold = isset($rule['threshold']) ? $rule['threshold'] : 5;
        if (!is_numeric($threshold) || (float) $threshold !== (float) (int) $threshold || $threshold < 1 || $threshold > 100) { return null; }
        if (!empty($rule['immediate_block'])) { $threshold = 1; }
        $window = SIEMWP_Block_Duration::count_window_minutes($rule);
        $minutes = SIEMWP_Block_Duration::minutes(isset($rule['duration']) ? $rule['duration'] : '24h', isset($rule['customMinutes']) ? $rule['customMinutes'] : null);
        if ($window === false || $minutes === false) { return null; }
        return array('threshold' => (int) $threshold, 'window' => $window * 60, 'duration' => $minutes === null ? null : $minutes * 60);
    }
    return null;
}

/** A bounded counter per curated signature and site, independent of the source IP. */
function siemwp_automatic_request_transition($state, $policy, $now) {
    $key = hash('sha256', json_encode($policy));
    if (!is_array($state) || !isset($state['policy']) || $state['policy'] !== $key) { $state = array(); }
    if (!empty($state['active']) && array_key_exists('expires', $state) && ($state['expires'] === null || $state['expires'] > $now)) {
        return array('block' => true, 'started' => false, 'state' => $state);
    }
    if (!empty($state['active']) || !isset($state['started'], $state['count']) || $state['started'] + $policy['window'] <= $now || $state['started'] > $now) {
        $state = array('policy' => $key, 'started' => $now, 'count' => 0, 'active' => false);
    }
    $state['count'] = min($policy['threshold'], $state['count'] + 1);
    $block = $state['count'] >= $policy['threshold'];
    if ($block) { $state['active'] = true; $state['expires'] = $policy['duration'] === null ? null : $now + $policy['duration']; }
    return array('block' => $block, 'started' => $block, 'state' => $state);
}
