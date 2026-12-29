<?php
if (!defined('ABSPATH')) { exit; }

/** Keep inherited trust separate from local exceptions; removing one never erases the other. */
function siemwp_get_effective_whitelist() {
    $local = get_option('siemwp_ip_whitelist', array());
    $policy = get_option('siemwp_organization_whitelist', array());
    $config = get_option('siemwp_config', array());
    $inherited = isset($policy['site_id'], $config['site_id']) && $policy['site_id'] === $config['site_id'] && isset($policy['ips']) && is_array($policy['ips']) ? $policy['ips'] : array();
    return array_values(array_unique(array_merge(is_array($local) ? $local : array(), $inherited)));
}

function siemwp_apply_organization_whitelist($policy) {
    $config = get_option('siemwp_config', array());
    if (!is_array($policy) || !isset($policy['version'], $policy['revision'], $policy['site_id'], $policy['organization_id'], $policy['ips'])
        || $policy['version'] !== 1 || !is_int($policy['revision']) || $policy['revision'] < 0 || $policy['revision'] > 9007199254740991
        || !isset($config['site_id']) || $policy['site_id'] !== $config['site_id']
        || !is_string($policy['organization_id']) || !preg_match('/^[0-9a-f-]{36}$/i', $policy['organization_id'])
        || !is_array($policy['ips']) || count($policy['ips']) > 200) { return false; }
    $ips = array();
    foreach ($policy['ips'] as $ip) {
        if (!is_string($ip) || !filter_var($ip, FILTER_VALIDATE_IP)) { return false; }
        $ip = function_exists('siemwp_normalize_ip_value') ? siemwp_normalize_ip_value($ip) : inet_ntop(inet_pton($ip));
        $ips[] = $ip;
    }
    $ips = array_values(array_unique($ips)); sort($ips, SORT_STRING);
    $next = array('version'=>1, 'revision'=>$policy['revision'], 'site_id'=>$policy['site_id'], 'organization_id'=>$policy['organization_id'], 'ips'=>$ips);
    global $wpdb;
    $lock = 'siem-wordpress-org-whitelist-' . substr(hash('sha256', $wpdb->prefix . ABSPATH), 0, 32);
    // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- Connection-scoped advisory lock prevents stale pushes overwriting newer policy; it cannot be cached.
    if ((string) $wpdb->get_var($wpdb->prepare('SELECT GET_LOCK(%s, 5)', $lock)) !== '1') { return false; }
    try {
        wp_cache_delete('siemwp_organization_whitelist', 'options');
        $previous = get_option('siemwp_organization_whitelist', array());
        if (isset($previous['site_id']) && $previous['site_id'] === $next['site_id'] && isset($previous['revision'])) {
            if ($next['revision'] < $previous['revision'] || ($next['revision'] === $previous['revision'] && $next !== $previous)) { return false; }
        }
        update_option('siemwp_organization_whitelist', $next, false);
        wp_cache_delete('siemwp_organization_whitelist', 'options');
        if (get_option('siemwp_organization_whitelist') !== $next) { return false; }
        // A persisted option alone does not prove that the early firewall has applied it.
        return class_exists('SIEMWP_Firewall_Manager') && SIEMWP_Firewall_Manager::get_instance()->sync_from_options() === true;
    } finally {
        // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- Release this connection's advisory lock immediately, without a cached result.
        $wpdb->get_var($wpdb->prepare('SELECT RELEASE_LOCK(%s)', $lock));
    }
}
