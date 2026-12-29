<?php
if (!defined('WP_UNINSTALL_PLUGIN')) {
    exit;
}

// The database-only pairing backup is preserved
// by default so a future reinstall can restore the SIEM pairing automatically.
// Operators that want a true clean uninstall set siemwp_uninstall_full_purge=1 first.
// Read the flag here, before option cleanup wipes it.
if (!defined('SIEMWP_UNINSTALL_FULL_PURGE')) {
    define('SIEMWP_UNINSTALL_FULL_PURGE', (bool) get_option('siemwp_uninstall_full_purge', false));
}

if (!defined('SIEMWP_UNINSTALL_MULTISITE_BLOCKED')) {
    define('SIEMWP_UNINSTALL_MULTISITE_BLOCKED', function_exists('is_multisite') && is_multisite());
}

// Uninstall can run without loading the main plugin. Secure any legacy files
// before removing configuration; never leave a public credential backup.
if (!SIEMWP_UNINSTALL_MULTISITE_BLOCKED) {
    require_once __DIR__ . '/includes/class-storage.php';
    if (SIEMWP_UNINSTALL_FULL_PURGE) {
        SIEMWP_Storage::delete_persistent('pairing_lock');
    } else {
        SIEMWP_Storage::migrate_legacy_pairing_lock();
    }
}

/**
 * Return the home .htaccess path using WordPress helpers when available.
 */
function siemwp_uninstall_get_htaccess_path() {
    if (!function_exists('get_home_path')) {
        $file_include = ABSPATH . 'wp-admin/includes/file.php';
        if (file_exists($file_include)) {
            require_once $file_include;
        }
    }

    $home_path = function_exists('get_home_path') ? get_home_path() : ABSPATH;
    return trailingslashit($home_path) . '.htaccess';
}

/**
 * Get an initialized WP_Filesystem instance when possible.
 *
 * @return object|false
 */
function siemwp_uninstall_get_wp_filesystem() {
    global $wp_filesystem;

    if (is_object($wp_filesystem) && method_exists($wp_filesystem, 'delete')) {
        return $wp_filesystem;
    }

    if (!function_exists('WP_Filesystem')) {
        $file_include = ABSPATH . 'wp-admin/includes/file.php';
        if (file_exists($file_include)) {
            require_once $file_include;
        }
    }

    if (function_exists('WP_Filesystem')) {
        WP_Filesystem(false, '', true);
        if (is_object($wp_filesystem) && method_exists($wp_filesystem, 'delete')) {
            return $wp_filesystem;
        }
    }

    return false;
}

/**
 * WordPress-aware writable check for files/dirs.
 *
 * @param string $path Path to check.
 *
 * @return bool
 */
function siemwp_uninstall_is_writable($path) {
    if (!is_string($path) || $path === '') {
        return false;
    }

    if (function_exists('wp_is_writable')) {
        return wp_is_writable($path);
    }

    $wp_filesystem = siemwp_uninstall_get_wp_filesystem();
    if ($wp_filesystem && method_exists($wp_filesystem, 'is_writable')) {
        return (bool) $wp_filesystem->is_writable($path);
    }

    return false;
}

/**
 * Best-effort chmod through WP_Filesystem.
 *
 * @param string $path Path to chmod.
 * @param int    $mode Target mode.
 *
 * @return void
 */
function siemwp_uninstall_maybe_chmod($path, $mode) {
    if (!is_string($path) || $path === '') {
        return;
    }

    $wp_filesystem = siemwp_uninstall_get_wp_filesystem();
    if ($wp_filesystem && method_exists($wp_filesystem, 'chmod')) {
        $wp_filesystem->chmod($path, (int) $mode);
    }
}

/**
 * Delete a path using WordPress file APIs.
 *
 * @param string     $path      Path to delete.
 * @param bool       $recursive Recursive delete when supported.
 * @param bool|mixed $type      Optional type hint for WP_Filesystem::delete.
 *
 * @return void
 */
function siemwp_uninstall_delete_path($path, $recursive = false, $type = false) {
    if (!is_string($path) || $path === '') {
        return;
    }

    if (is_file($path) || is_link($path)) {
        if (function_exists('wp_delete_file')) {
            wp_delete_file($path);
            return;
        }

        $wp_filesystem = siemwp_uninstall_get_wp_filesystem();
        if ($wp_filesystem && method_exists($wp_filesystem, 'delete')) {
            $wp_filesystem->delete($path, false, 'f');
        }
        return;
    }

    $wp_filesystem = siemwp_uninstall_get_wp_filesystem();
    if ($wp_filesystem && method_exists($wp_filesystem, 'delete')) {
        $wp_filesystem->delete($path, (bool) $recursive, $type);
    }
}

/**
 * Remove a plugin marker block from .htaccess without touching unrelated rules.
 */
function siemwp_uninstall_remove_htaccess_marker($marker) {
    if (!is_string($marker) || $marker === '') {
        return;
    }

    $htaccess_path = siemwp_uninstall_get_htaccess_path();
    if (
        !$htaccess_path ||
        !file_exists($htaccess_path) ||
        !is_readable($htaccess_path) ||
        !siemwp_uninstall_is_writable($htaccess_path)
    ) {
        return;
    }

    $contents = file_get_contents($htaccess_path);
    if ($contents === false) {
        return;
    }

    list($updated, $changed) = siemwp_uninstall_strip_marker_blocks_from_contents($contents, $marker);
    if ($changed) {
        file_put_contents($htaccess_path, $updated, LOCK_EX);
    }
}

/**
 * Strip all marker blocks for a marker from content without touching other lines.
 *
 * @param string $contents File content.
 * @param string $marker   Marker name (without BEGIN/END).
 *
 * @return array{0:string,1:bool}
 */
function siemwp_uninstall_strip_marker_blocks_from_contents($contents, $marker) {
    if (!is_string($contents) || !is_string($marker) || $marker === '') {
        return array((string) $contents, false);
    }

    $begin_marker = '# BEGIN ' . $marker;
    $end_marker = '# END ' . $marker;
    $changed = false;
    $offset = 0;

    while (($begin_pos = strpos($contents, $begin_marker, $offset)) !== false) {
        $prefix = substr($contents, 0, $begin_pos);
        $line_start = strrpos($prefix, "\n");
        $line_start = ($line_start === false) ? 0 : ($line_start + 1);

        $end_pos = strpos($contents, $end_marker, $begin_pos);
        if ($end_pos === false) {
            break;
        }

        $line_end = strpos($contents, "\n", $end_pos);
        $line_end = ($line_end === false) ? strlen($contents) : ($line_end + 1);

        $contents = substr($contents, 0, $line_start) . substr($contents, $line_end);
        $changed = true;
        $offset = $line_start;
    }

    return array($contents, $changed);
}

/**
 * Delete a file if it exists and is writable.
 */
function siemwp_uninstall_delete_file($path) {
    if (!is_string($path) || $path === '') {
        return;
    }

    if (!file_exists($path)) {
        return;
    }

    if (!siemwp_uninstall_is_writable($path)) {
        siemwp_uninstall_maybe_chmod($path, 0644);
    }

    siemwp_uninstall_delete_path($path, false, 'f');
}

/**
 * Recursively delete a directory tree for plugin-owned folders.
 */
function siemwp_uninstall_delete_dir_tree($dir) {
    if (!is_string($dir) || $dir === '') {
        return;
    }

    if (!file_exists($dir)) {
        return;
    }

    if (is_link($dir) || is_file($dir)) {
        siemwp_uninstall_delete_file($dir);
        return;
    }

    if (!is_dir($dir)) {
        return;
    }

    $items = scandir($dir);
    if (!is_array($items)) {
        return;
    }

    foreach ($items as $item) {
        if ($item === '.' || $item === '..') {
            continue;
        }

        $path = $dir . '/' . $item;
        if (is_link($path) || is_file($path)) {
            siemwp_uninstall_delete_file($path);
            continue;
        }

        if (is_dir($path)) {
            siemwp_uninstall_delete_dir_tree($path);
        }
    }

    if (!siemwp_uninstall_is_writable($dir)) {
        siemwp_uninstall_maybe_chmod($dir, 0755);
    }

    siemwp_uninstall_delete_path($dir, false, 'd');
}

/**
 * Remove firewall state files created by SIEM WordPress.
 */
function siemwp_uninstall_remove_firewall_files() {
    $candidate_dirs = array();

    if (function_exists('wp_upload_dir')) {
        $uploads = wp_upload_dir(null, false);
        if (is_array($uploads) && !empty($uploads['basedir'])) {
            $candidate_dirs[] = trailingslashit($uploads['basedir']) . 'siem-wordpress-firewall';
            // SIEMWP_Storage (disk mode) keeps blocks.php here; the root
            // uploads/siem-wordpress-data is not touched (it may hold the
            // pairing backup).
            $candidate_dirs[] = trailingslashit($uploads['basedir']) . 'siem-wordpress-data/firewall';
        }
    }

    if (defined('WP_CONTENT_DIR')) {
        $candidate_dirs[] = trailingslashit(WP_CONTENT_DIR) . 'siem-wordpress-data/firewall';
        $candidate_dirs[] = trailingslashit(WP_CONTENT_DIR) . 'uploads/siem-wordpress-firewall';
        $candidate_dirs[] = trailingslashit(WP_CONTENT_DIR) . 'uploads/siem-wordpress-data/firewall';
        $candidate_dirs[] = trailingslashit(WP_CONTENT_DIR) . 'siem-wordpress-firewall';
    }

    if (defined('ABSPATH')) {
        $candidate_dirs[] = trailingslashit(ABSPATH) . 'wp-content/siem-wordpress-data/firewall';
    }

    $candidate_dirs = array_values(array_unique(array_filter($candidate_dirs, 'is_string')));

    foreach ($candidate_dirs as $dir) {
        $dir = untrailingslashit($dir);
        siemwp_uninstall_delete_dir_tree($dir);
    }
}

/**
 * Remove SIEM WordPress rotating log files.
 *
 * The siem-wordpress-data root directories are NOT removed here — they may hold
 * the .siem-wordpress-pairing.lock backup. The root cleanup is handled at the
 * bottom of this script and skipped when SIEMWP_UNINSTALL_FULL_PURGE is false.
 */
function siemwp_uninstall_remove_log_files() {
    $candidate_dirs = array();

    if (function_exists('wp_upload_dir')) {
        $uploads = wp_upload_dir(null, false);
        if (is_array($uploads) && !empty($uploads['basedir']) && is_string($uploads['basedir'])) {
            $candidate_dirs[] = trailingslashit($uploads['basedir']) . 'siem-wordpress-logs';
        }
    }

    if (defined('WP_CONTENT_DIR')) {
        $candidate_dirs[] = trailingslashit(WP_CONTENT_DIR) . 'siem-wordpress-data/logs';
        $candidate_dirs[] = trailingslashit(WP_CONTENT_DIR) . 'uploads/siem-wordpress-logs';
        $candidate_dirs[] = trailingslashit(WP_CONTENT_DIR) . 'siem-wordpress-logs';
    }

    if (defined('ABSPATH')) {
        $candidate_dirs[] = trailingslashit(ABSPATH) . 'wp-content/siem-wordpress-data/logs';
        $candidate_dirs[] = trailingslashit(ABSPATH) . 'wp-content/siem-wordpress-logs';
        $candidate_dirs[] = trailingslashit(ABSPATH) . 'wp-content/uploads/siem-wordpress-logs';
    }

    $candidate_dirs = array_values(array_unique(array_filter($candidate_dirs, 'is_string')));

    foreach ($candidate_dirs as $dir) {
        $dir = untrailingslashit($dir);
        siemwp_uninstall_delete_dir_tree($dir);
    }
}

/**
 * Delete all options in current site that start with siemwp_.
 */
function siemwp_uninstall_delete_prefixed_options() {
    global $wpdb;
    if (!isset($wpdb) || !($wpdb instanceof wpdb)) {
        return;
    }

    $pattern = $wpdb->esc_like('siemwp_') . '%';
    $option_names = $wpdb->get_col( // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching -- Uninstall cleanup requires direct table scan.
        $wpdb->prepare(
            "SELECT option_name FROM {$wpdb->options} WHERE option_name LIKE %s",
            $pattern
        )
    );

    if (!is_array($option_names)) {
        return;
    }

    foreach ($option_names as $option_name) {
        if (is_string($option_name) && $option_name !== '') {
            if ($option_name === 'siemwp_config' && !SIEMWP_UNINSTALL_FULL_PURGE
                && class_exists('SIEMWP_Storage') && SIEMWP_Storage::has_unsecured_pairing_files()) {
                continue; // Preserve the authoritative DB config if backup migration could not finish.
            }
            if ($option_name === 'siemwp_storage_pairing_lock'
                && (!SIEMWP_UNINSTALL_FULL_PURGE || (class_exists('SIEMWP_Storage') && SIEMWP_Storage::has_unsecured_pairing_files()))) {
                // On a failed full purge retain only the revocation marker,
                // preventing later recovery from an undeletable old file.
                continue;
            }
            delete_option($option_name);
        }
    }
}

/**
 * Remove transient rows that belong to SIEM WordPress for current site.
 */
function siemwp_uninstall_delete_prefixed_transients() {
    global $wpdb;
    if (!isset($wpdb) || !($wpdb instanceof wpdb)) {
        return;
    }

    $transient_patterns = array(
        $wpdb->esc_like('_transient_siemwp_') . '%',
        $wpdb->esc_like('_transient_timeout_siemwp_') . '%',
    );

    foreach ($transient_patterns as $pattern) {
        $wpdb->query( // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching -- Uninstall cleanup requires direct delete by wildcard.
            $wpdb->prepare(
                "DELETE FROM {$wpdb->options} WHERE option_name LIKE %s",
                $pattern
            )
        );
    }
}

/**
 * Cleanup current blog data.
 */
function siemwp_uninstall_cleanup_current_site() {
    global $wpdb;

    // Delete known plugin options.
    $option_keys = array(
        'siemwp_config',
        'siemwp_alerts',
        'siemwp_alerts_unread',
        'siemwp_retry_queue',
        'siemwp_base_url',
        'siemwp_rotation_public_key',
        'siemwp_panel_origin',
        'siemwp_circuit_breaker',
        'siemwp_failed_alerts',
        'siemwp_scanner_log',
        'siemwp_alert_settings',
        'siemwp_blocked_ips',
        'siemwp_ip_whitelist',
        'siemwp_inventory_summary',
        'siemwp_last_sync',
        'siemwp_previous_state',
        'siemwp_last_config_sync',
        'siemwp_last_mitigation_sync',
        'siemwp_mitigation_rules',
        'siemwp_request_rules',
        'siemwp_organization_whitelist',
        'siemwp_pending_block_notices',
        'siemwp_critical_events_count',
        'siemwp_lockdown_mode',
        'siemwp_compromised',
        'siemwp_heartbeat_status',
        'siemwp_hardening_settings',
        'siemwp_login_htaccess_sync_signature',
        'siemwp_login_route_verified_signature',
        'siemwp_common_paths_htaccess_sync_signature',
        'siemwp_block_transients',
        'siemwp_suppress_blocked_alerts',
        'siemwp_delegated_login_enabled',
        'siemwp_https_proxy_shim',
        'siemwp_ip_trust',
        'siemwp_ip_trust_observed',
    );

    // Ephemeral tokens/nonces/buckets of the delegated login (autoload=no).
    // They purge themselves at runtime, but any leftover is deleted on
    // uninstall.
    if (isset($wpdb) && ($wpdb instanceof wpdb)) {
        foreach (array('siemwp_dlt_', 'siemwp_dlnonce_', 'siemwp_dlused_', 'siemwp_dl_rl_', 'siemwp_dl_cbq_', 'siemwp_dl_callback_retry_queue') as $prefix) {
            $wpdb->query( // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching -- Uninstall cleanup requires direct delete by wildcard.
                $wpdb->prepare(
                    "DELETE FROM {$wpdb->options} WHERE option_name LIKE %s",
                    $wpdb->esc_like($prefix) . '%'
                )
            );
        }
    }

    foreach ($option_keys as $option_key) {
        if ($option_key === 'siemwp_config' && !SIEMWP_UNINSTALL_FULL_PURGE
            && class_exists('SIEMWP_Storage') && SIEMWP_Storage::has_unsecured_pairing_files()) {
            continue;
        }
        delete_option($option_key);
    }

    // Then clean any residual option/transient by prefix.
    siemwp_uninstall_delete_prefixed_options();
    siemwp_uninstall_delete_prefixed_transients();
}

// Clear scheduled hooks.
$siemwp_cron_hooks = array(
    'siemwp_sync_inventory',
    'siemwp_sync_inventory_deferred',
    'siemwp_process_retry_queue',
    'siemwp_process_retry_queue_async',
    'siemwp_flush_alert_buffer',
    'siemwp_check_heartbeat',
    'siemwp_runtime_heartbeat_check',
    'siemwp_run_native_auto_updates',
    'siemwp_sync_mitigation_config',
    'siemwp_cleanup_flood_data',
    'siemwp_process_brute_force_windows',
    'siemwp_triggered_inventory_sync',
    'siemwp_cloudflare_dns_check',
);

foreach ($siemwp_cron_hooks as $siemwp_hook) {
    wp_unschedule_hook($siemwp_hook);
}

// Cleanup only the current blog. Multisite is not supported, so uninstall
// must never iterate other blogs or delete network-level SIEMWP-looking data.
siemwp_uninstall_cleanup_current_site();

// Remove only plugin marker blocks from .htaccess.
siemwp_uninstall_remove_htaccess_marker('SIEM WordPress Login URL');
siemwp_uninstall_remove_htaccess_marker('SIEM WordPress Common Paths');
siemwp_uninstall_remove_htaccess_marker('SIEM WordPress Firewall');

// Force-clean with native PHP as fallback (same fix as deactivation).
// WP_Filesystem can fail silently in PHP-FPM web context.
$siemwp_force_htaccess_path = siemwp_uninstall_get_htaccess_path();
if ($siemwp_force_htaccess_path && file_exists($siemwp_force_htaccess_path)) {
    $siemwp_force_contents = @file_get_contents($siemwp_force_htaccess_path); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents
    if ($siemwp_force_contents !== false && strpos($siemwp_force_contents, 'SIEM WordPress') !== false) {
        $siemwp_force_markers = array('SIEM WordPress Firewall', 'SIEM WordPress Login URL', 'SIEM WordPress Common Paths');
        $siemwp_force_changed = false;
        foreach ($siemwp_force_markers as $siemwp_force_marker) {
            $siemwp_force_pattern = '/# BEGIN ' . preg_quote($siemwp_force_marker, '/') . '.*?# END ' . preg_quote($siemwp_force_marker, '/') . '\s*/s';
            $siemwp_force_updated = preg_replace($siemwp_force_pattern, '', $siemwp_force_contents);
            if ($siemwp_force_updated !== null && $siemwp_force_updated !== $siemwp_force_contents) {
                $siemwp_force_contents = $siemwp_force_updated;
                $siemwp_force_changed = true;
            }
        }
        if ($siemwp_force_changed) {
            @file_put_contents($siemwp_force_htaccess_path, $siemwp_force_contents, LOCK_EX); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_file_put_contents
        }
    }
}

// Safety check: if .htaccess still references SIEM WordPress Firewall (removal failed due to
// permissions), we must NOT delete bootstrap.php — otherwise auto_prepend_file points to
// a missing file and every request returns HTTP 500.
$siemwp_htaccess_still_dirty = false;
$siemwp_htaccess_path = siemwp_uninstall_get_htaccess_path();
if ($siemwp_htaccess_path && file_exists($siemwp_htaccess_path) && is_readable($siemwp_htaccess_path)) {
    $siemwp_htaccess_contents = file_get_contents($siemwp_htaccess_path);
    if ($siemwp_htaccess_contents !== false && strpos($siemwp_htaccess_contents, '# BEGIN SIEM WordPress Firewall') !== false) {
        $siemwp_htaccess_still_dirty = true;
        // Create a safe no-op stub so auto_prepend_file doesn't fatal.
        $siemwp_bootstrap_path = defined('WP_CONTENT_DIR')
            ? trailingslashit(WP_CONTENT_DIR) . 'plugins/siem-wordpress/firewall/bootstrap.php'
            : '';
        if ($siemwp_bootstrap_path !== '' && defined('ABSPATH')) {
            $siemwp_stub_dir = dirname($siemwp_bootstrap_path);
            if (!is_dir($siemwp_stub_dir)) {
                wp_mkdir_p($siemwp_stub_dir);
            }
            file_put_contents( // phpcs:ignore PluginCheck.CodeAnalysis.WriteFile.PluginDirectoryWrite -- Emergency no-op stub at the existing auto_prepend_file target prevents site-wide fatal errors when uninstall cannot clean .htaccess; no persistent user data is stored here.
                $siemwp_bootstrap_path,
                "<?php\n// SIEM WordPress was uninstalled but .htaccess cleanup failed.\n// This stub prevents HTTP 500 from auto_prepend_file.\n// Remove the 'SIEM WordPress Firewall' block from .htaccess, then delete this file.\n"
            );
        }
    }
}

// Remove firewall state files (but preserve bootstrap stub if .htaccess is still dirty).
// In multisite, storage paths are shared and SIEM WordPress is explicitly unsupported,
// so do not delete shared storage from one blog's uninstall context.
if (!SIEMWP_UNINSTALL_MULTISITE_BLOCKED && !$siemwp_htaccess_still_dirty) {
    siemwp_uninstall_remove_firewall_files();
} elseif (!SIEMWP_UNINSTALL_MULTISITE_BLOCKED) {
    // Only remove data files, not the bootstrap stub.
    $siemwp_data_dirs = array();
    if (defined('WP_CONTENT_DIR')) {
        $siemwp_data_dirs[] = trailingslashit(WP_CONTENT_DIR) . 'siem-wordpress-data/firewall';
        $siemwp_data_dirs[] = trailingslashit(WP_CONTENT_DIR) . 'uploads/siem-wordpress-data/firewall';
    }
    if (function_exists('wp_upload_dir')) {
        $siemwp_uploads_fw = wp_upload_dir(null, false);
        if (is_array($siemwp_uploads_fw) && !empty($siemwp_uploads_fw['basedir']) && is_string($siemwp_uploads_fw['basedir'])) {
            $siemwp_data_dirs[] = trailingslashit($siemwp_uploads_fw['basedir']) . 'siem-wordpress-data/firewall';
        }
    }
    $siemwp_data_dirs = array_values(array_unique($siemwp_data_dirs));
    foreach ($siemwp_data_dirs as $siemwp_data_dir) {
        if (is_dir($siemwp_data_dir)) {
            siemwp_uninstall_delete_dir_tree($siemwp_data_dir);
        }
    }
}

// Remove plugin-owned rotating logs.
if (!SIEMWP_UNINSTALL_MULTISITE_BLOCKED) {
    siemwp_uninstall_remove_log_files();
}

// Remove the siem-wordpress-data root directories ONLY when the operator opted into a
// full purge. Normal reinstall recovery uses the retained database option;
// legacy credential files have already been removed or neutralized above.
if (!SIEMWP_UNINSTALL_MULTISITE_BLOCKED && SIEMWP_UNINSTALL_FULL_PURGE) {
    $siemwp_purge_roots = array();
    if (defined('WP_CONTENT_DIR')) {
        $siemwp_purge_roots[] = trailingslashit(WP_CONTENT_DIR) . 'siem-wordpress-data';
        $siemwp_purge_roots[] = trailingslashit(WP_CONTENT_DIR) . 'uploads/siem-wordpress-data';
    }
    if (function_exists('wp_upload_dir')) {
        $siemwp_uploads = wp_upload_dir(null, false);
        if (is_array($siemwp_uploads) && !empty($siemwp_uploads['basedir']) && is_string($siemwp_uploads['basedir'])) {
            $siemwp_purge_roots[] = trailingslashit($siemwp_uploads['basedir']) . 'siem-wordpress-data';
        }
    }
    foreach (array_unique(array_filter($siemwp_purge_roots, 'is_string')) as $siemwp_purge_root) {
        if (is_dir($siemwp_purge_root)) {
            siemwp_uninstall_delete_dir_tree($siemwp_purge_root);
        }
    }
}

// If the 'SIEM WordPress Firewall' block is still in .htaccess, its auto_prepend_file may
// point at the WAF loader inside siem-wordpress-data (newer installs). Recreate a no-op
// loader so the server never prepends a missing file — the mirror of the bootstrap
// stub above, which covers older installs that point directly into the plugin dir.
if ($siemwp_htaccess_still_dirty && defined('WP_CONTENT_DIR')) {
    $siemwp_loader_dir = trailingslashit(WP_CONTENT_DIR) . 'siem-wordpress-data/firewall';
    $siemwp_loader_file = $siemwp_loader_dir . '/siem-wordpress-waf-loader.php';
    if (!is_dir($siemwp_loader_dir)) {
        wp_mkdir_p($siemwp_loader_dir);
    }
    if (is_dir($siemwp_loader_dir) && !file_exists($siemwp_loader_file)) {
        @file_put_contents( // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_file_put_contents,PluginCheck.CodeAnalysis.WriteFile.PluginDirectoryWrite -- Emergency no-op at the configured external WAF loader prevents site-wide fatal errors when .htaccess cleanup fails; not plugin-folder user data.
            $siemwp_loader_file,
            "<?php\n// SIEM WordPress WAF Loader stub. SIEM WordPress was uninstalled but the 'SIEM WordPress Firewall'\n// block could not be removed from .htaccess. This no-op file prevents HTTP 500\n// from auto_prepend_file. Remove that block from .htaccess, then delete this file.\n"
        );
    }
}

if (function_exists('flush_rewrite_rules')) {
    flush_rewrite_rules(false);
}
