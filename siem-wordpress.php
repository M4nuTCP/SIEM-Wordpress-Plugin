<?php
/**
 * Plugin Name: SIEM WordPress
 * Plugin URI: https://github.com/M4nuTCP/SIEM-Wordpress-Plugin
 * Description: Security monitoring and SIEM integration for WordPress
 * Version: 1.4.7
 * Requires at least: 6.2
 * Requires PHP: 7.4
 * Author: SIEM WordPress contributors
 * License: GPL-2.0-or-later
 * License URI: https://www.gnu.org/licenses/gpl-2.0.html
 * Text Domain: siem-wordpress
 * Domain Path: /languages
 * Update URI: https://github.com/M4nuTCP/SIEM-Wordpress-Plugin
 */

if (!defined('ABSPATH')) exit;

define('SIEMWP_VERSION', '1.4.7');

// Classes in includes/ cannot use __FILE__ to identify the plugin (it would
// point to their own file), and several need the SIEM WordPress basename to
// exclude it: the auto-update filter, the plugin change alerts and the
// self-update guard.
if (!defined('SIEMWP_PLUGIN_BASENAME')) {
    define('SIEMWP_PLUGIN_BASENAME', plugin_basename(__FILE__));
}

$siemwp_plugin_dir = plugin_dir_path(__FILE__);

if (!defined('SIEMWP_PLUGIN_DIR')) {
    define('SIEMWP_PLUGIN_DIR', $siemwp_plugin_dir);
}

if (!function_exists('siemwp_plugin_path')) {
    function siemwp_plugin_path($relative = '') {
        $base = plugin_dir_path(__FILE__);
        if ($relative === '') {
            return $base;
        }

        return rtrim($base, '/\\') . '/' . ltrim($relative, '/\\');
    }
}

if (!function_exists('siemwp_minimum_wp_version')) {
    function siemwp_minimum_wp_version() {
        return '6.2';
    }
}

if (!function_exists('siemwp_current_wp_version')) {
    function siemwp_current_wp_version() {
        global $wp_version;

        if (is_string($wp_version) && $wp_version !== '') {
            return $wp_version;
        }

        if (function_exists('get_bloginfo')) {
            $version = get_bloginfo('version');
            if (is_string($version) && $version !== '') {
                return $version;
            }
        }

        return '';
    }
}

if (!function_exists('siemwp_is_supported_wp_version')) {
    function siemwp_is_supported_wp_version($version = null) {
        $version = $version === null ? siemwp_current_wp_version() : (string) $version;

        if ($version === '') {
            return false;
        }

        return version_compare($version, siemwp_minimum_wp_version(), '>=');
    }
}

if (!function_exists('siemwp_is_unsupported_wp_version')) {
    function siemwp_is_unsupported_wp_version() {
        return !siemwp_is_supported_wp_version();
    }
}

if (!function_exists('siemwp_unsupported_wp_message')) {
    function siemwp_unsupported_wp_message() {
        $current = siemwp_current_wp_version();
        if ($current === '') {
            $current = 'unknown';
        }

        return sprintf(
            'SIEM WordPress requires WordPress %s or newer. Your site is running WordPress %s. The plugin has been disabled/inactive to avoid breaking the site.',
            siemwp_minimum_wp_version(),
            $current
        );
    }
}

if (!function_exists('siemwp_unsupported_wp_notice')) {
    function siemwp_unsupported_wp_notice() {
        if (function_exists('current_user_can') && !current_user_can('manage_options') && !current_user_can('manage_network_plugins')) {
            return;
        }
        ?>
        <div class="notice notice-error">
            <p><strong>SIEM WordPress:</strong> <?php echo esc_html(siemwp_unsupported_wp_message()); ?></p>
        </div>
        <?php
    }
}

if (!function_exists('siemwp_multisite_is_supported')) {
    function siemwp_multisite_is_supported() {
        return false;
    }
}

if (!function_exists('siemwp_is_multisite_unsupported')) {
    function siemwp_is_multisite_unsupported() {
        return function_exists('is_multisite') && is_multisite() && !siemwp_multisite_is_supported();
    }
}

if (!function_exists('siemwp_multisite_unsupported_message')) {
    function siemwp_multisite_unsupported_message() {
        return 'WordPress Multisite is not supported by SIEM WordPress. The plugin is inactive on this network to avoid mixing site configuration, firewall storage, cron jobs, or uninstall cleanup between subsites. Use a single-site WordPress install.';
    }
}

if (!function_exists('siemwp_multisite_unsupported_notice')) {
    function siemwp_multisite_unsupported_notice() {
        $can_manage_site = function_exists('current_user_can') && current_user_can('manage_options');
        $can_manage_network = function_exists('current_user_can') && current_user_can('manage_network_plugins');

        if (!$can_manage_site && !$can_manage_network) {
            return;
        }
        ?>
        <div class="notice notice-error">
            <p><strong>SIEM WordPress:</strong> <?php echo esc_html(siemwp_multisite_unsupported_message()); ?></p>
        </div>
        <?php
    }
}

if (!function_exists('siemwp_cleanup_current_blog_crons')) {
    function siemwp_cleanup_current_blog_crons() {
        if (!function_exists('_get_cron_array') || !function_exists('_set_cron_array')) {
            return;
        }

        $crons = _get_cron_array();
        if (!is_array($crons)) {
            return;
        }

        $changed = false;
        foreach ($crons as $timestamp => $hooks) {
            if (!is_array($hooks)) {
                continue;
            }

            foreach ($hooks as $hook => $events) {
                if (strpos((string) $hook, 'siemwp_') === 0) {
                    unset($crons[$timestamp][$hook]);
                    $changed = true;
                }
            }

            if (empty($crons[$timestamp])) {
                unset($crons[$timestamp]);
            }
        }

        if ($changed) {
            _set_cron_array($crons);
        }
    }
}

if (!function_exists('siemwp_activate_plugin')) {
    function siemwp_activate_plugin($network_wide = false) {
        if (siemwp_is_unsupported_wp_version()) {
            if (!function_exists('deactivate_plugins')) {
                $plugin_include = ABSPATH . 'wp-admin/includes/plugin.php';
                if (file_exists($plugin_include)) {
                    require_once $plugin_include;
                }
            }

            if (function_exists('deactivate_plugins')) {
                deactivate_plugins(plugin_basename(__FILE__), true, function_exists('is_multisite') && is_multisite() && $network_wide);
            }

            wp_die(
                esc_html(siemwp_unsupported_wp_message()),
                'SIEM WordPress WordPress Version Unsupported',
                array('back_link' => true)
            );
        }

        if (siemwp_is_multisite_unsupported()) {
            if (!function_exists('deactivate_plugins')) {
                $plugin_include = ABSPATH . 'wp-admin/includes/plugin.php';
                if (file_exists($plugin_include)) {
                    require_once $plugin_include;
                }
            }

            if (function_exists('deactivate_plugins')) {
                deactivate_plugins(plugin_basename(__FILE__), true, is_multisite() && $network_wide);
            }

            wp_die(
                esc_html(siemwp_multisite_unsupported_message()),
                'SIEM WordPress Multisite Unsupported',
                array('back_link' => true)
            );
        }

        if (class_exists('SIEMWP')) {
            SIEMWP::get_instance()->activate();
        }
    }
}

if (!function_exists('siemwp_deactivate_plugin')) {
    function siemwp_deactivate_plugin($network_wide = false) {
        // Environment guards go FIRST: on those installs the SIEMWP class is
        // not even declared and siemwp_log() is not defined either (the file
        // returns earlier), so anything before them would be a fatal error at
        // the worst moment.
        if (siemwp_is_unsupported_wp_version()) {
            siemwp_cleanup_current_blog_crons();
            return;
        }

        if (siemwp_is_multisite_unsupported()) {
            siemwp_cleanup_current_blog_crons();
            return;
        }

        // An update is not a deactivation by the administrator. The native
        // WordPress updater reactivates silently and does not get here, but
        // multi-site managers, hosting panels that deactivate before replacing
        // files and some WP-CLI flows do. In those cases Core is not notified
        // and the protection is not removed.
        if (siemwp_is_self_update_in_progress()) {
            siemwp_log('[SIEM WordPress] Deactivation during self-update: skipping teardown and offline notice');
            return;
        }

        if (class_exists('SIEMWP')) {
            SIEMWP::get_instance()->deactivate();
        }
    }
}

if (!function_exists('siemwp_is_self_update_in_progress')) {
    /**
     * Is this plugin being replaced right now?
     *
     * @return bool
     */
    function siemwp_is_self_update_in_progress() {
        if (get_transient('siemwp_self_update')) {
            return true;
        }

        // Safety net for updaters that skip upgrader_pre_install: the automatic
        // WordPress updater in cron.
        if (function_exists('wp_doing_cron') && wp_doing_cron() && did_action('pre_auto_update') > 0) {
            return true;
        }

        return false;
    }
}

if (!function_exists('siemwp_flag_self_update')) {
    /**
     * Mark that WordPress is about to replace the SIEM WordPress files.
     *
     * Priority 1 on purpose: Plugin_Upgrader hooks its
     * deactivate_plugin_before_upgrade() on upgrader_pre_install at priority
     * 10, so the flag must be set before that.
     *
     * @param mixed $response   Value passed through the filter.
     * @param array $hook_extra Upgrader context.
     *
     * @return mixed
     */
    function siemwp_flag_self_update($response, $hook_extra) {
        $targets = array();
        if (is_array($hook_extra)) {
            // upgrade() passes singular 'plugin'; bulk_upgrade(), 'plugins'.
            if (!empty($hook_extra['plugin'])) {
                $targets[] = $hook_extra['plugin'];
            }
            if (!empty($hook_extra['plugins']) && is_array($hook_extra['plugins'])) {
                $targets = array_merge($targets, $hook_extra['plugins']);
            }
        }

        if (in_array(SIEMWP_PLUGIN_BASENAME, $targets, true)) {
            // Short TTL on purpose. The deactivation and reactivation of an
            // update happen in the SAME request, so 2 minutes are plenty; and
            // it limits to 2 minutes the window in which a REAL deactivation
            // could be suppressed if the update dies halfway (timeout, 504,
            // fatal error of another plugin of the batch) and
            // 'upgrader_process_complete' never fires.
            set_transient('siemwp_self_update', 1, 2 * MINUTE_IN_SECONDS);
        }

        return $response;
    }
}

if (!function_exists('siemwp_clear_self_update_flag')) {
    function siemwp_clear_self_update_flag() {
        delete_transient('siemwp_self_update');
    }
}

add_filter('upgrader_pre_install', 'siemwp_flag_self_update', 1, 2);
add_action('upgrader_process_complete', 'siemwp_clear_self_update_flag', 5, 0);
// Second net: after the updater's silent reactivation the flag is no longer
// needed, so it does not outlive the request even if the upgrader does not
// finish.
add_action('activated_plugin', 'siemwp_clear_self_update_flag', 5, 0);

register_activation_hook(__FILE__, 'siemwp_activate_plugin');
register_deactivation_hook(__FILE__, 'siemwp_deactivate_plugin');

if (!function_exists('siemwp_maybe_upgrade')) {
    /**
     * Hook point for "I have just been updated": the native WordPress updater
     * does not run the activation or deactivation hooks, so the migrations, the
     * artifact resync (firewall, hardening) and the notice to Core start here.
     *
     * Cost per request on almost every load: reading one autoloaded option and
     * comparing two strings.
     *
     * The migration CANNOT hang from upgrader_process_complete: in that request
     * the files are already new but SIEMWP_VERSION in memory is still the old
     * version, so it would run with the previous code.
     */
    function siemwp_maybe_upgrade() {
        $installed = get_option('siemwp_version');

        if ($installed === SIEMWP_VERSION) {
            return;
        }

        // The class does not exist on installs with an unsupported WordPress or
        // multisite: there the file returns before declaring it. Without this
        // guard siemwp_version would be sealed without migrating anything, and
        // the routine would never run again if the site later updated WordPress
        // to a supported version.
        if (!class_exists('SIEMWP')) {
            return;
        }

        // Mutex against the stampede of concurrent requests right after an
        // update. A TRANSIENT and not an option: with `add_option` +
        // `delete_option` in a `finally`, an uncatchable fatal error
        // (memory_limit, max_execution_time, a killed worker) would leave the
        // lock written forever. The TTL cleans it up.
        if (get_transient('siemwp_upgrade_lock')) {
            return;
        }
        set_transient('siemwp_upgrade_lock', time(), 5 * MINUTE_IN_SECONDS);

        try {
            SIEMWP::get_instance()->run_upgrade($installed ? (string) $installed : '0');
            update_option('siemwp_version', SIEMWP_VERSION, false);
        } catch (Throwable $e) {
            // Seal anyway: if the routine always fails on this host, retrying
            // it on EVERY request (two option writes and one .htaccess write
            // attempt per request) is worse than skipping it. The log keeps a
            // record.
            siemwp_log('[SIEM WordPress] Upgrade routine failed: ' . $e->getMessage());
            update_option('siemwp_version', SIEMWP_VERSION, false);
        } finally {
            delete_transient('siemwp_upgrade_lock');
        }
    }
}

// Single-site credentials must be secured independently of activation/upgrade
// hooks. Multisite is unsupported: do not touch potentially shared storage or
// another blog's backup from a disabled plugin context.
if (!siemwp_is_multisite_unsupported()) {
    if (!class_exists('SIEMWP_Storage')) {
        require_once siemwp_plugin_path('includes/class-storage.php');
    }
    SIEMWP_Storage::migrate_legacy_pairing_lock();
    // Themes and later-loading plugins can change upload_dir after bootstrap.
    // Re-resolve before version upgrades/restoration (init:1) and REST dispatch.
    add_action('init', array('SIEMWP_Storage', 'migrate_legacy_pairing_lock'), 0);
    add_action('admin_notices', array('SIEMWP_Storage', 'pairing_security_notice'));
}

if (siemwp_is_unsupported_wp_version()) {
    add_action('admin_notices', 'siemwp_unsupported_wp_notice');
    add_action('network_admin_notices', 'siemwp_unsupported_wp_notice');
    return;
}

if (siemwp_is_multisite_unsupported()) {
    add_action('admin_notices', 'siemwp_multisite_unsupported_notice');
    add_action('network_admin_notices', 'siemwp_multisite_unsupported_notice');
    return;
}

// After the environment guards: on an unsupported install the SIEMWP class is
// never declared, and registering the hook there would only seal siemwp_version
// without migrating anything (the function also has its own class_exists
// guard).
//
// In 'init' and not in 'plugins_loaded': the upgrade routine goes through code
// that translates strings, and doing it before 'init' triggers the
// _load_textdomain_just_in_time notice of WordPress 6.7+ ("Translation loading
// was triggered too early"). Running a little later in the same request changes
// nothing: the routine is idempotent and runs once per version.
add_action('init', 'siemwp_maybe_upgrade', 1);

if (!function_exists('siemwp_get_secure_storage_paths')) {
    /**
     * Resolve secure SIEM WordPress storage paths under wp-content.
     *
     * @param string $subdir   Optional subdirectory.
     * @param string $filename Optional filename.
     *
     * @return string[]
     */
    function siemwp_get_secure_storage_paths($subdir = '', $filename = '') {
        $roots = array();

        if (defined('WP_CONTENT_DIR')) {
            $roots[] = rtrim(WP_CONTENT_DIR, '/\\') . '/siem-wordpress-data';
        }

        if (defined('ABSPATH')) {
            $roots[] = rtrim(ABSPATH, '/\\') . '/wp-content/siem-wordpress-data';
        }

        $paths = array();
        foreach (array_values(array_unique($roots)) as $root) {
            if (!is_string($root) || $root === '') {
                continue;
            }

            $path = rtrim($root, '/\\');
            if ($subdir !== '') {
                $path .= '/' . trim($subdir, '/\\');
            }

            if ($filename !== '') {
                $path .= '/' . ltrim($filename, '/\\');
            }

            $paths[] = $path;
        }

        return array_values(array_unique($paths));
    }
}

if (!function_exists('siemwp_get_legacy_log_file_candidates')) {
    /**
     * Return previous public log file locations for migration.
     *
     * @return string[]
     */
    function siemwp_get_legacy_log_file_candidates() {
        $candidate_paths = array();

        if (function_exists('wp_upload_dir')) {
            $uploads = wp_upload_dir(null, false);
            if (is_array($uploads) && !empty($uploads['basedir']) && is_string($uploads['basedir'])) {
                $candidate_paths[] = rtrim($uploads['basedir'], '/\\') . '/siem-wordpress-logs/siem-wordpress.log';
            }
        }

        if (defined('WP_CONTENT_DIR')) {
            $candidate_paths[] = rtrim(WP_CONTENT_DIR, '/\\') . '/uploads/siem-wordpress-logs/siem-wordpress.log';
            $candidate_paths[] = rtrim(WP_CONTENT_DIR, '/\\') . '/siem-wordpress-logs/siem-wordpress.log';
        }

        if (defined('ABSPATH')) {
            $candidate_paths[] = rtrim(ABSPATH, '/\\') . '/wp-content/uploads/siem-wordpress-logs/siem-wordpress.log';
            $candidate_paths[] = rtrim(ABSPATH, '/\\') . '/wp-content/siem-wordpress-logs/siem-wordpress.log';
        }

        return array_values(array_unique(array_filter($candidate_paths, 'is_string')));
    }
}

if (!function_exists('siemwp_get_legacy_log_dir_candidates')) {
    /**
     * Return legacy log directories previously used by SIEM WordPress.
     *
     * @return string[]
     */
    function siemwp_get_legacy_log_dir_candidates() {
        $dirs = array();

        foreach (siemwp_get_legacy_log_file_candidates() as $path) {
            if (is_string($path) && $path !== '') {
                $dirs[] = dirname($path);
            }
        }

        return array_values(array_unique(array_filter($dirs, 'is_string')));
    }
}

if (!function_exists('siemwp_cleanup_legacy_runtime_directory')) {
    /**
     * Remove plugin-owned legacy files and delete the directory if it becomes empty.
     *
     * @param string $dir          Directory path.
     * @param array  $owned_files  Known plugin-owned filenames.
     *
     * @return void
     */
    function siemwp_cleanup_legacy_runtime_directory($dir, $owned_files = array()) {
        if (!is_string($dir) || $dir === '' || !is_dir($dir)) {
            return;
        }

        $owned_files = is_array($owned_files) ? $owned_files : array();
        foreach ($owned_files as $filename) {
            if (!is_string($filename) || $filename === '') {
                continue;
            }

            $file = rtrim($dir, '/\\') . '/' . ltrim($filename, '/\\');
            if (file_exists($file) && is_file($file)) {
                siemwp_delete_file($file);
            }
        }

        $remaining_entries = @scandir($dir); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged
        if (!is_array($remaining_entries)) {
            return;
        }

        $remaining_entries = array_values(array_diff($remaining_entries, array('.', '..')));
        if (!empty($remaining_entries)) {
            return;
        }

        $filesystem = siemwp_get_wp_filesystem();
        if ($filesystem) {
            if (method_exists($filesystem, 'rmdir') && $filesystem->rmdir($dir, false)) {
                return;
            }

            if (method_exists($filesystem, 'delete')) {
                $filesystem->delete($dir, false, 'd');
            }
        }
    }
}

if (!function_exists('siemwp_get_log_archive_path')) {
    /**
     * Build a rotated archive path that keeps the .php extension last.
     *
     * @param string $base_path Base log file path.
     * @param int    $index     Archive index.
     *
     * @return string
     */
    function siemwp_get_log_archive_path($base_path, $index) {
        $base_path = (string) $base_path;
        $index = max(1, (int) $index);

        $dir = dirname($base_path);
        $filename = basename($base_path);
        $extension = pathinfo($filename, PATHINFO_EXTENSION);

        if ($extension !== '') {
            $basename = substr($filename, 0, -1 * (strlen($extension) + 1));
            return rtrim($dir, '/\\') . '/' . $basename . '.' . $index . '.' . $extension;
        }

        return rtrim($dir, '/\\') . '/' . $filename . '.' . $index;
    }
}

if (!function_exists('siemwp_get_log_file_header')) {
    /**
     * Header that prevents direct access to log contents over HTTP.
     *
     * @return string
     */
    function siemwp_get_log_file_header() {
        return "<?php exit; ?>\n";
    }
}

if (!function_exists('siemwp_prepare_guarded_log_contents')) {
    /**
     * Normalize log file contents so they always start with the PHP guard.
     *
     * @param string $contents Raw file contents.
     *
     * @return string
     */
    function siemwp_prepare_guarded_log_contents($contents) {
        $header = siemwp_get_log_file_header();
        $contents = is_string($contents) ? $contents : '';

        if (strpos($contents, $header) === 0) {
            return $contents;
        }

        if (strpos($contents, '<?php exit; ?>') === 0) {
            $newline_pos = strpos($contents, "\n");
            if ($newline_pos !== false) {
                $contents = substr($contents, $newline_pos + 1);
            } else {
                $contents = '';
            }
        }

        return $header . ltrim($contents, "\r\n");
    }
}

if (!function_exists('siemwp_ensure_guarded_log_file')) {
    /**
     * Ensure a SIEM WordPress log file exists and is protected by a PHP header.
     *
     * @param string $path Log file path.
     *
     * @return bool
     */
    function siemwp_ensure_guarded_log_file($path) {
        if (!is_string($path) || $path === '') {
            return false;
        }

        if (!file_exists($path)) {
            return siemwp_write_file_contents($path, siemwp_get_log_file_header());
        }

        $header = siemwp_get_log_file_header();
        $first_line = '';

        $handle = @fopen($path, 'r'); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fopen
        if ($handle !== false) {
            $first_line = fgets($handle);
            fclose($handle); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fclose
        }

        if (is_string($first_line) && strpos($first_line, trim($header)) === 0) {
            return true;
        }

        $contents = file_get_contents($path);
        if ($contents === false) {
            return false;
        }

        $guarded = siemwp_prepare_guarded_log_contents($contents);
        if ($guarded === $contents) {
            return true;
        }

        return siemwp_write_file_contents($path, $guarded);
    }
}

if (!function_exists('siemwp_maybe_migrate_legacy_log_files')) {
    /**
     * Best-effort migration from legacy public log paths to guarded PHP files.
     *
     * @param string $target_path New secure log file path.
     *
     * @return void
     */
    function siemwp_maybe_migrate_legacy_log_files($target_path) {
        static $processed_targets = array();

        if (!is_string($target_path) || $target_path === '') {
            return;
        }

        if (isset($processed_targets[$target_path])) {
            return;
        }
        $processed_targets[$target_path] = true;

        if (!siemwp_ensure_guarded_log_file($target_path)) {
            return;
        }

        $max_files = max(2, (int) apply_filters('siemwp_log_max_files', 3));
        $owned_legacy_files = array('.htaccess', 'index.php');
        for ($index = 0; $index < $max_files; $index++) {
            $owned_legacy_files[] = $index === 0 ? 'siem-wordpress.log' : 'siem-wordpress.log.' . $index;
        }

        foreach (siemwp_get_legacy_log_file_candidates() as $legacy_base_path) {
            if ($legacy_base_path === '' || $legacy_base_path === $target_path) {
                continue;
            }

            for ($index = 0; $index < $max_files; $index++) {
                $source_path = ($index === 0) ? $legacy_base_path : $legacy_base_path . '.' . $index;
                $target_archive_path = ($index === 0) ? $target_path : siemwp_get_log_archive_path($target_path, $index);

                if (!file_exists($source_path)) {
                    continue;
                }

                if (file_exists($target_archive_path)) {
                    siemwp_delete_file($source_path);
                    continue;
                }

                $contents = file_get_contents($source_path);
                if ($contents === false) {
                    continue;
                }

                if (!siemwp_write_file_contents($target_archive_path, siemwp_prepare_guarded_log_contents($contents))) {
                    continue;
                }

                siemwp_delete_file($source_path);
            }

            siemwp_cleanup_legacy_runtime_directory(dirname($legacy_base_path), $owned_legacy_files);
        }
    }
}

if (!function_exists('siemwp_append_log_entry')) {
    /**
     * Append a line to the guarded SIEM WordPress log file.
     *
     * @param string $path  Log file path.
     * @param string $entry Line to append.
     *
     * @return bool
     */
    function siemwp_append_log_entry($path, $entry) {
        if (!siemwp_ensure_guarded_log_file($path)) {
            return false;
        }

        $result = @file_put_contents($path, $entry, FILE_APPEND | LOCK_EX); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged
        return $result !== false;
    }
}

if (!function_exists('siemwp_get_log_path')) {
    /**
     * Resolve the secure SIEM WordPress log path under wp-content.
     *
     * @return string
     */
    function siemwp_get_log_path() {
        static $resolved_path = null;

        if (is_string($resolved_path) && $resolved_path !== '') {
            return $resolved_path;
        }

        $candidate_paths = siemwp_get_secure_storage_paths('logs', 'siem-wordpress-log.php');

        $last_status = 'unknown';
        foreach ($candidate_paths as $candidate_path) {
            $status = 'unknown';
            if (!siemwp_ensure_log_dir_with_status($candidate_path, $status)) {
                $last_status = $status;
                continue;
            }

            siemwp_maybe_migrate_legacy_log_files($candidate_path);
            if (!siemwp_ensure_guarded_log_file($candidate_path)) {
                continue;
            }

            $max_files = max(2, (int) apply_filters('siemwp_log_max_files', 3));
            $owned_legacy_files = array('.htaccess', 'index.php');
            for ($index = 0; $index < $max_files; $index++) {
                $owned_legacy_files[] = $index === 0 ? 'siem-wordpress.log' : 'siem-wordpress.log.' . $index;
            }
            foreach (siemwp_get_legacy_log_dir_candidates() as $legacy_dir) {
                siemwp_cleanup_legacy_runtime_directory($legacy_dir, $owned_legacy_files);
            }

            $resolved_path = $candidate_path;
            return $resolved_path;
        }

        if (!empty($candidate_paths)) {
            $dirs = array_map('dirname', $candidate_paths);
            siemwp_set_log_access_notice(
                siemwp_get_log_storage_notice_message($last_status),
                $dirs,
                $last_status
            );
            $resolved_path = $candidate_paths[0];
            return $resolved_path;
        }

        return '';
    }
}

if (!function_exists('siemwp_ensure_log_dir')) {
    /**
     * Ensure log directory exists and is writable.
     *
     * @param string $path Log file path.
     *
     * @return bool
     */
    function siemwp_ensure_log_dir($path) {
        return siemwp_ensure_log_dir_with_status($path);
    }
}

if (!function_exists('siemwp_set_log_access_notice')) {
    /**
     * Store a short-lived admin notice about log directory protection.
     *
     * @param string $message Notice message.
     * @param array  $paths   Relevant paths.
     *
     * @return void
     */
    function siemwp_set_log_access_notice($message, $paths = array(), $status = 'unknown') {
        if (!function_exists('set_transient')) {
            return;
        }

        $message = is_string($message) ? trim($message) : '';
        if ($message === '') {
            return;
        }

        $safe_paths = array();
        if (is_array($paths)) {
            foreach ($paths as $path) {
                if (is_string($path) && $path !== '') {
                    $safe_paths[] = $path;
                }
            }
        }

        $expiration = defined('HOUR_IN_SECONDS') ? HOUR_IN_SECONDS : 3600;
        set_transient(
            'siemwp_log_access_notice',
            array(
                'message' => $message,
                'status'  => is_string($status) ? $status : 'unknown',
                'paths'   => array_values(array_unique($safe_paths)),
                'time'    => time(),
            ),
            $expiration
        );
    }
}

if (!function_exists('siemwp_get_log_storage_notice_message')) {
    /**
     * Build a user-facing log storage notice for the detected failure mode.
     *
     * @param string $status Failure status code.
     *
     * @return string
     */
    function siemwp_get_log_storage_notice_message($status) {
        switch ((string) $status) {
            case 'cannot_create_directory':
                return 'SIEM WordPress could not create its secure log storage directory. Allow the web server or PHP process to create the path below inside wp-content to enable local logging.';
            case 'directory_not_writable':
                return 'SIEM WordPress found its secure log storage directory, but it could not write files inside it. Allow the web server or PHP process to write to the path below to enable local logging.';
            default:
                return 'SIEM WordPress could not create its secure log storage. Allow the web server or PHP process to write to one of the paths below to enable local logging.';
        }
    }
}

if (!function_exists('siemwp_get_secure_storage_notice_doc_url')) {
    /**
     * Resolve the public documentation URL for a storage warning.
     *
     * @param string $status Failure status code.
     *
     * @return string
     */
    function siemwp_get_secure_storage_notice_doc_url($status) {
        if (!class_exists('SIEMWP_Health_Warnings')) {
            return '';
        }

        return SIEMWP_Health_Warnings::get_doc_url(
            $status === 'cannot_create_directory' ? 'firewall_storage_cannot_create' : 'firewall_storage_not_writable'
        );
    }
}

if (!function_exists('siemwp_ensure_log_dir_with_status')) {
    /**
     * Ensure the secure log directory exists and report why it failed.
     *
     * @param string      $path   Log file path.
     * @param string|null $status Output status code.
     *
     * @return bool
     */
    function siemwp_ensure_log_dir_with_status($path, &$status = null) {
        $status = 'unknown';

        if (!is_string($path) || $path === '') {
            return false;
        }

        $dir = dirname($path);
        if ($dir === '' || $dir === '.' || $dir === DIRECTORY_SEPARATOR) {
            return false;
        }

        $dir_existed = is_dir($dir);

        if (!$dir_existed) {
            if (!function_exists('wp_mkdir_p') || !wp_mkdir_p($dir)) {
                $filesystem = siemwp_get_wp_filesystem();
                $chmod = defined('FS_CHMOD_DIR') ? FS_CHMOD_DIR : 0755;
                if (
                    !$filesystem ||
                    !method_exists($filesystem, 'mkdir') ||
                    !$filesystem->mkdir($dir, $chmod)
                ) {
                    $status = 'cannot_create_directory';
                    return false;
                }
            }

            if (!is_dir($dir)) {
                $status = 'cannot_create_directory';
                return false;
            }
        }

        if (!siemwp_path_is_writable($dir)) {
            $filesystem = siemwp_get_wp_filesystem();
            if ($filesystem && method_exists($filesystem, 'chmod')) {
                $mode = defined('FS_CHMOD_DIR') ? FS_CHMOD_DIR : 0755;
                $filesystem->chmod($dir, $mode);
            }
        }

        if (!siemwp_path_is_writable($dir)) {
            $status = 'directory_not_writable';
            return false;
        }

        siemwp_ensure_directory_index($dir);
        siemwp_ensure_log_access_protection($dir);

        $status = 'writable';
        return true;
    }
}

if (!function_exists('siemwp_refresh_log_storage_notice')) {
    /**
     * Refresh the admin notice for secure log storage availability.
     *
     * @return bool True when a writable secure log directory exists.
     */
    function siemwp_refresh_log_storage_notice() {
        if (!function_exists('delete_transient')) {
            return false;
        }

        $candidate_paths = siemwp_get_secure_storage_paths('logs', 'siem-wordpress-log.php');
        if (empty($candidate_paths)) {
            return false;
        }

        $last_status = 'unknown';
        foreach ($candidate_paths as $candidate_path) {
            $status = 'unknown';
            if (siemwp_ensure_log_dir_with_status($candidate_path, $status)) {
                delete_transient('siemwp_log_access_notice');
                return true;
            }
            $last_status = $status;
        }

        $dirs = array_values(array_unique(array_filter(array_map('dirname', $candidate_paths), 'is_string')));
        siemwp_set_log_access_notice(
            siemwp_get_log_storage_notice_message($last_status),
            $dirs,
            $last_status
        );

        return false;
    }
}

if (!function_exists('siemwp_write_file_contents')) {
    /**
     * Write file contents using WordPress filesystem API.
     *
     * @param string $path     File path.
     * @param string $contents Contents.
     *
     * @return bool
     */
    function siemwp_write_file_contents($path, $contents) {
        if (!is_string($path) || $path === '') {
            return false;
        }

        if (!is_string($contents)) {
            $contents = (string) $contents;
        }

        $filesystem = siemwp_get_wp_filesystem();
        if (!$filesystem || !method_exists($filesystem, 'put_contents')) {
            $result = @file_put_contents($path, $contents, LOCK_EX); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged
            return $result !== false;
        }

        $mode = defined('FS_CHMOD_FILE') ? FS_CHMOD_FILE : 0644;
        $result = $filesystem->put_contents($path, $contents, $mode);
        if ($result !== false) {
            return true;
        }

        $fallback = @file_put_contents($path, $contents, LOCK_EX); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged
        return $fallback !== false;
    }
}

if (!function_exists('siemwp_ensure_directory_index')) {
    /**
     * Ensure an index.php guard exists in the target directory.
     *
     * @param string $dir Directory path.
     *
     * @return void
     */
    function siemwp_ensure_directory_index($dir) {
        if (!is_string($dir) || $dir === '' || !is_dir($dir)) {
            return;
        }

        if (!siemwp_path_is_writable($dir)) {
            return;
        }

        $index_file = rtrim($dir, '/\\') . '/index.php';
        if (file_exists($index_file)) {
            return;
        }

        siemwp_write_file_contents($index_file, "<?php\n// Silence is golden.\n");
    }
}

if (!function_exists('siemwp_ensure_log_access_protection')) {
    /**
     * Ensure log directory has Apache deny rules and provide Nginx guidance.
     *
     * @param string $dir Log directory.
     *
     * @return void
     */
    function siemwp_ensure_log_access_protection($dir) {
        if (!is_string($dir) || $dir === '' || !is_dir($dir)) {
            return;
        }

        if (!siemwp_path_is_writable($dir)) {
            siemwp_set_log_access_notice(
                'SIEM WordPress could not write log protection rules. Restrict access to the SIEM WordPress log directory in your server configuration.',
                array($dir)
            );
            return;
        }

        $htaccess_path = rtrim($dir, '/\\') . '/.htaccess';
        if (!file_exists($htaccess_path)) {
            $rules = array(
                '# SIEM WordPress Logs',
                '<IfModule mod_authz_core.c>',
                'Require all denied',
                '</IfModule>',
                '<IfModule !mod_authz_core.c>',
                'Deny from all',
                '</IfModule>',
                '<IfModule mod_autoindex.c>',
                'Options -Indexes',
                '</IfModule>',
            );

            $written = siemwp_write_file_contents($htaccess_path, implode("\n", $rules) . "\n");
            if (!$written) {
                siemwp_set_log_access_notice(
                    'SIEM WordPress could not write log protection rules. Restrict access to the SIEM WordPress log directory in your server configuration.',
                    array($dir)
                );
            }
        }

    }
}

if (!function_exists('siemwp_get_wp_filesystem')) {
    /**
     * Resolve WordPress filesystem API instance.
     *
     * @return object|null
     */
    function siemwp_get_wp_filesystem() {
        global $wp_filesystem;

        if (is_object($wp_filesystem) && isset($wp_filesystem->method) && $wp_filesystem->method === 'direct') {
            return $wp_filesystem;
        }

        $file_include = ABSPATH . 'wp-admin/includes/file.php';
        if (file_exists($file_include)) {
            require_once $file_include;
        } else {
            return null;
        }

        $base_include = ABSPATH . 'wp-admin/includes/class-wp-filesystem-base.php';
        if (!class_exists('WP_Filesystem_Base') && file_exists($base_include)) {
            require_once $base_include;
        }

        $direct_include = ABSPATH . 'wp-admin/includes/class-wp-filesystem-direct.php';
        if (!class_exists('WP_Filesystem_Direct') && file_exists($direct_include)) {
            require_once $direct_include;
        }

        if (class_exists('WP_Filesystem_Direct')) {
            return new WP_Filesystem_Direct(false);
        }

        if (!function_exists('WP_Filesystem')) {
            return null;
        }

        if (!WP_Filesystem()) {
            return null;
        }

        return is_object($wp_filesystem) ? $wp_filesystem : null;
    }
}

if (!function_exists('siemwp_path_is_writable')) {
    /**
     * Determine if a path is writable using WordPress filesystem helpers.
     *
     * @param string $path Path to validate.
     *
     * @return bool
     */
    function siemwp_path_is_writable($path) {
        if (!is_string($path) || $path === '') {
            return false;
        }

        if (function_exists('wp_is_writable')) {
            return wp_is_writable($path);
        }

        return false;
    }
}

if (!function_exists('siemwp_move_file')) {
    /**
     * Move file using WordPress filesystem API.
     *
     * @param string $source      Source file path.
     * @param string $destination Destination file path.
     *
     * @return bool
     */
    function siemwp_move_file($source, $destination) {
        if (
            !is_string($source) || $source === '' ||
            !is_string($destination) || $destination === ''
        ) {
            return false;
        }

        $filesystem = siemwp_get_wp_filesystem();
        if ($filesystem && method_exists($filesystem, 'move')) {
            return (bool) $filesystem->move($source, $destination, true);
        }

        return false;
    }
}

if (!function_exists('siemwp_delete_file')) {
    /**
     * Delete a file using WordPress API.
     *
     * @param string $path File path.
     *
     * @return bool
     */
    function siemwp_delete_file($path) {
        if (!is_string($path) || $path === '') {
            return false;
        }

        if (!file_exists($path)) {
            return true;
        }

        if (function_exists('wp_delete_file')) {
            wp_delete_file($path);
            return !file_exists($path);
        }

        $filesystem = siemwp_get_wp_filesystem();
        if ($filesystem && method_exists($filesystem, 'delete')) {
            return (bool) $filesystem->delete($path, false, 'f');
        }

        return false;
    }
}

if (!function_exists('siemwp_log_line_count_exceeds')) {
    /**
     * Check if line count exceeds a limit without loading full file in memory.
     *
     * @param string $path  File path.
     * @param int    $limit Max lines allowed.
     *
 * @return bool
 */
    function siemwp_log_line_count_exceeds($path, $limit) {
        if (!is_string($path) || $path === '' || !file_exists($path)) {
            return false;
        }

        $limit = max(1, (int) $limit);

        // Use streaming to avoid memory exhaustion with large files
        // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fopen -- Required for streaming large files without memory exhaustion
        $fp = fopen($path, 'r');
        if (!$fp) {
            // Conservative fallback: assume limit not exceeded when file is unreadable.
            return false;
        }

        $line_count = 0;
        while (!feof($fp) && $line_count < $limit) {
            if (fgets($fp) !== false) {
                $line_count++;
            }
        }
        // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fclose -- Closing stream opened above
        fclose($fp);

        return $line_count >= $limit;
    }
}

if (!function_exists('siemwp_rotate_log_files')) {
    /**
     * Rotate log files to keep a bounded number of line-limited files.
     *
     * @param string $base_path Base log path.
     * @param int    $max_files Total files including base file.
     * @param int    $max_lines Maximum lines in base file before rotation.
     */
    function siemwp_rotate_log_files($base_path, $max_files, $max_lines) {
        if (!is_string($base_path) || $base_path === '') {
            return;
        }

        $max_files = max(2, (int) $max_files);
        $max_lines = max(1, (int) $max_lines);

        if (!siemwp_log_line_count_exceeds($base_path, $max_lines)) {
            return;
        }

        // Use file locking to prevent race conditions
        $lock_file = $base_path . '.lock';
        // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fopen -- Required for flock() atomic locking
        $lock_fp = fopen($lock_file, 'c');

        if (!$lock_fp) {
            siemwp_log('[SIEM WordPress] Failed to create lock file for log rotation');
            return;
        }

        // Try to get exclusive lock with timeout
        $lock_acquired = flock($lock_fp, LOCK_EX | LOCK_NB);

        if (!$lock_acquired) {
            // Another process is rotating, skip
            // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fclose -- Closing lock file
            fclose($lock_fp);
            return;
        }

        try {
            // Double-check line count after acquiring lock
            if (!siemwp_log_line_count_exceeds($base_path, $max_lines)) {
                return;
            }

            $max_archive = $max_files - 1;

            for ($i = $max_archive; $i >= 1; $i--) {
                $dst = siemwp_get_log_archive_path($base_path, $i);
                $src = ($i === 1) ? $base_path : siemwp_get_log_archive_path($base_path, $i - 1);

                if (file_exists($dst)) {
                    siemwp_delete_file($dst);
                }

                if (file_exists($src)) {
                    siemwp_move_file($src, $dst);
                }
            }
        } finally {
            // Always release lock and cleanup
            flock($lock_fp, LOCK_UN);
            // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fclose -- Closing lock file in finally block
            fclose($lock_fp);

            if (file_exists($lock_file)) {
                siemwp_delete_file($lock_file);
            }
        }
    }
}

if (!function_exists('siemwp_safe_rand')) {
    /**
     * Safe random integer generator that does NOT rely on wp_rand().
     *
     * wp_rand() is a pluggable function (loaded after plugins) and we use
     * jitter values during plugin load (cron scheduling in the constructor),
     * so we cannot assume it is available yet. Falls back to random_int and
     * finally to mt_rand if neither WP nor random_int are available.
     */
    function siemwp_safe_rand($min, $max) {
        $min = (int) $min;
        $max = (int) $max;
        if ($max < $min) { $tmp = $min; $min = $max; $max = $tmp; }
        if (function_exists('wp_rand')) {
            return wp_rand($min, $max);
        }
        if (function_exists('random_int')) {
            try {
                return random_int($min, $max);
            } catch (Exception $e) {
                // fall through
            }
        }
        return mt_rand($min, $max); // phpcs:ignore WordPress.WP.AlternativeFunctions.rand_mt_rand -- Last-resort cron jitter before WP pluggables load; never used for credentials or authorization.
    }
}

if (!function_exists('siemwp_log')) {
    /**
     * Write SIEM WordPress logs to guarded rotating PHP files under wp-content.
     *
     * - Current file: siem-wordpress-log.php
     * - Archives: siem-wordpress-log.1.php, siem-wordpress-log.2.php
     * - Default limits: 3 files total, 1000 lines per file.
     *
     * @param mixed  $message Message to log.
     * @param string $prefix  Optional prefix for the message.
     */
    function siemwp_log($message, $prefix = '') {
        if (is_array($message) || is_object($message)) {
            $message = wp_json_encode($message);
        }

        $message = (string) $message;
        if ($message === '') {
            return;
        }

        if ($prefix !== '') {
            $message = $prefix . $message;
        }

        // Keep one line per entry for deterministic line-based rotation.
        $message = str_replace(array("\r\n", "\r", "\n"), ' ', $message);

        $log_path = siemwp_get_log_path();
        if (!siemwp_ensure_log_dir($log_path)) {
            return;
        }

        $max_files = (int) apply_filters('siemwp_log_max_files', 3);
        $max_lines = (int) apply_filters('siemwp_log_max_lines', 1000);
        siemwp_rotate_log_files($log_path, $max_files, $max_lines);

        $timestamp = gmdate('Y-m-d H:i:s');
        $entry = '[' . $timestamp . ' UTC] ' . $message . PHP_EOL;

        siemwp_append_log_entry($log_path, $entry);
    }
}

// IP and trusted proxy helpers (separate file, so tests can load it alone).
require_once __DIR__ . '/includes/ip-utils.php';

// Backend URL / rotation key configuration, circuit breaker and backoff helpers.
// The plugin has no default backend: until one is configured it makes no remote calls.
require_once __DIR__ . '/includes/backend-config.php';

// HTTPS shim behind a trusted proxy: makes is_ssl() consistent when WRITING and
// READING the session cookies if TLS ends at a validated proxy (same
// fail-closed logic as the /sso exchange gate: trusted immediate hop +
// X-Forwarded-Proto https on every hop). Without it, the delegated login would
// emit the admin cookie without Secure, or an unreadable Secure one with a
// login loop. Can be disabled with the siemwp_https_proxy_shim option or
// filter.
if (function_exists('siemwp_maybe_enable_https_proxy_shim')) {
    siemwp_maybe_enable_https_proxy_shim();
}

if (!function_exists('siemwp_maybe_record_cloudflare_observation')) {
    /**
     * Sampling of "this site is behind Cloudflare".
     *
     * Once per web request, never in cron or WP-CLI: there REMOTE_ADDR is the
     * server itself (or does not exist) and would only dilute the proportion.
     * The counter lives in ip-utils.php, which accumulates in memory and writes
     * the option at most once a minute. The pre-WP bootstrap never writes.
     * Best-effort: a failure here must never break the site.
     */
    function siemwp_maybe_record_cloudflare_observation() {
        if (!function_exists('siemwp_record_cloudflare_observation')) {
            return;
        }
        if (function_exists('wp_doing_cron') && wp_doing_cron()) {
            return;
        }
        if ((defined('WP_CLI') && WP_CLI) || PHP_SAPI === 'cli') {
            return;
        }

        try {
            siemwp_record_cloudflare_observation();
        } catch (\Throwable $e) {
            siemwp_log('[SIEM WordPress] Cloudflare observation failed: ' . $e->getMessage());
        }
    }
}
add_action('plugins_loaded', 'siemwp_maybe_record_cloudflare_observation', 1);
// DNS confirmation of the latch: scheduled by the sampling, runs in cron.
if (function_exists('siemwp_run_cloudflare_dns_check')) {
    add_action('siemwp_cloudflare_dns_check', 'siemwp_run_cloudflare_dns_check');
}

if (!defined('SIEMWP_WP_CRON_DOC_URL')) {
    define('SIEMWP_WP_CRON_DOC_URL', 'https://m4nutcp.github.io/SIEM-Wordpress-DOCS/troubleshooting/wp-cron/');
}

$siemwp_storage_file = siemwp_plugin_path('includes/class-storage.php');
$siemwp_core_file = siemwp_plugin_path('includes/class-core.php');
$siemwp_cli_file = siemwp_plugin_path('includes/class-cli.php');
$siemwp_anti_collapse_file = siemwp_plugin_path('includes/class-anti-collapse.php');

// Storage helper must load before Core: pairing-lock and firewall both rely on it.
if (file_exists($siemwp_storage_file)) {
    if (!class_exists('SIEMWP_Storage')) {
        require_once $siemwp_storage_file;
    }
} else {
    siemwp_log('[SIEM WordPress] Storage helper missing at: ' . $siemwp_storage_file);
}

if (file_exists($siemwp_core_file)) {
    require_once $siemwp_core_file;
} else {
    siemwp_log('[SIEM WordPress] Core file missing at: ' . $siemwp_core_file);
}

$siemwp_heartbeat_monitor_file = siemwp_plugin_path('includes/class-heartbeat-monitor.php');
if (file_exists($siemwp_heartbeat_monitor_file)) {
    require_once $siemwp_heartbeat_monitor_file;
} else {
    siemwp_log('[SIEM WordPress] Heartbeat monitor file missing at: ' . $siemwp_heartbeat_monitor_file);
}

$siemwp_health_warnings_file = siemwp_plugin_path('includes/class-health-warnings.php');
if (file_exists($siemwp_health_warnings_file)) {
    require_once $siemwp_health_warnings_file;
} else {
    siemwp_log('[SIEM WordPress] Health warnings file missing at: ' . $siemwp_health_warnings_file);
}

if (defined('WP_CLI') && WP_CLI) {
    if (file_exists($siemwp_cli_file)) {
        require_once $siemwp_cli_file;
        if (class_exists('WP_CLI') && class_exists('SIEMWP_CLI_Command')) {
            WP_CLI::add_command('siem-wordpress', 'SIEMWP_CLI_Command');
        }
    } else {
        siemwp_log('[SIEM WordPress] CLI file missing at: ' . $siemwp_cli_file);
    }
}

if (file_exists($siemwp_anti_collapse_file)) {
    require_once $siemwp_anti_collapse_file;
} else {
    siemwp_log('[SIEM WordPress] Anti-collapse file missing at: ' . $siemwp_anti_collapse_file);
}

// Start the anti-collapse system automatically
add_action('init', function() {
    if (class_exists('SIEMWP_Anti_Collapse_System')) {
        SIEMWP_Anti_Collapse_System::get_instance();
    }
});

class SIEMWP {
    private static $instance = null;
    private $core = null;
    
    public static function get_instance() {
        if (self::$instance === null) {
            self::$instance = new self();
        }
        return self::$instance;
    }
    
    private function __construct() {
        if (siemwp_is_unsupported_wp_version()) {
            return;
        }

        // Final cron cleanup at very low priority — other hooks (e.g. alert
        // dispatchers) may re-schedule cron events after deactivate() runs,
        // so we clear them once more after everything else has fired.
        add_action('deactivated_plugin', array($this, 'final_deactivation_cleanup'), 9999);

        // Consumer of the pending restore flag set by install_or_upgrade() when
        // it runs without a reliable disk path. Priority 5: after
        // siemwp_maybe_upgrade (init, 1), which in admin/cron already restores
        // directly and removes the flag.
        add_action('init', array($this, 'maybe_restore_pending_disk_artifacts'), 5);

        // Add cron action for retry queue processing
        add_action('siemwp_process_retry_queue', array($this, 'process_retry_queue'));
        add_action('siemwp_process_retry_queue_async', array($this, 'process_retry_queue'));

        // Add action for triggered inventory sync
        add_action('siemwp_triggered_inventory_sync', array($this, 'handle_triggered_inventory_sync'));

        // Add heartbeat check action
        add_action('siemwp_check_heartbeat', array($this, 'check_heartbeat'));

        // Daily safety-net: forces a heartbeat if wp-cron has been lazy for >12h
        // (typical on low-traffic WordPress installs where wp-cron only runs on
        // page visits). Prevents false "disconnected" UI without spamming the SIEM.
        add_action('siemwp_heartbeat_safety_net', array($this, 'heartbeat_safety_net'));

        // Heartbeat health + self-healing (traffic fallback, confirming runner
        // and cron-health admin notice) live in SIEMWP_Heartbeat_Monitor; the
        // blocking check_heartbeat() stays here and is injected as its runner.
        if (class_exists('SIEMWP_Heartbeat_Monitor')) {
            $heartbeat_monitor = SIEMWP_Heartbeat_Monitor::get_instance();
            $heartbeat_monitor->set_check_runner(array($this, 'check_heartbeat'));
            $heartbeat_monitor->register_hooks();
        }

        // Daily storage recovery: when the operator opted into disk but the host
        // briefly broke perms (so we fell back to wp_options), this cron migrates
        // rows back to disk as soon as perms are restored.
        add_action('siemwp_storage_recovery', array($this, 'storage_recovery'));

        // Admin notice when operating in DB fallback under disk_required mode.
        add_action('admin_notices', array($this, 'storage_fallback_admin_notice'));

        // Add cron action for hourly auto-update check
        add_action('siemwp_run_native_auto_updates', array($this, 'run_native_auto_updates'));

        // Register custom cron interval — must be before ensure_native_auto_update_schedule()
        // so that siemwp_1hour is available when wp_schedule_event() validates the interval.
        add_filter('cron_schedules', array($this, 'add_cron_intervals'));

        // Ensure the cron is scheduled whenever the plugin loads (idempotent check).
        // Runs after cron_schedules is registered to guarantee siemwp_1hour exists.
        $this->ensure_native_auto_update_schedule();

        // Add admin notices for critical failures
        add_action('admin_notices', array($this, 'show_critical_alert_failures'));
        add_action('admin_init', array($this, 'refresh_runtime_storage_notices'));

        // Schedule retry queue processing if not already scheduled
        if (!wp_next_scheduled('siemwp_process_retry_queue')) {
            wp_schedule_event(time(), 'siemwp_1hour', 'siemwp_process_retry_queue');
        }

        // Ensure heartbeat check is scheduled every six hours
        $this->ensure_heartbeat_schedule();

        $this->core = SIEMWP_Core::get_instance();
    }

    public function refresh_runtime_storage_notices() {
        if (!is_admin() || (function_exists('wp_doing_ajax') && wp_doing_ajax())) {
            return;
        }

        if (function_exists('current_user_can') && !current_user_can('manage_options')) {
            return;
        }

        if (class_exists('SIEMWP_Firewall_Manager')) {
            SIEMWP_Firewall_Manager::get_instance()->refresh_storage_notice();
        }

        siemwp_refresh_log_storage_notice();
    }

    public function activate() {
        $this->install_or_upgrade();

        update_option('siemwp_alerts_unread', 0);

        // Version seal for new installs: without it, the first load after
        // activation would trigger run_upgrade() needlessly.
        update_option('siemwp_version', SIEMWP_VERSION, false);

        // Counterpart of the revoke in deactivate(): if a deactivation was
        // interrupted AFTER issuing SSO links but BEFORE revoking them, those
        // tokens would come back to life on reactivation. Revoking them here
        // closes that window; on a normal activation the sweep is empty (1
        // SELECT).
        try {
            if (class_exists('SIEMWP_Delegated_Login')) {
                SIEMWP_Delegated_Login::get_instance()->revoke_pending_tokens();
            }
        } catch (\Throwable $e) { // phpcs:ignore Generic.CodeAnalysis.EmptyStatement.DetectedCatch
        }

        // Defer unsent alert processing to avoid blocking activation if the
        // SIEM is slow or unreachable (10 alerts x 10s timeout = 100s).
        wp_schedule_single_event(time() + 30, 'siemwp_process_retry_queue');

        // REAL reactivation (not a silent update): notify Core at once, without
        // waiting for the next heartbeat cron.
        if (!siemwp_is_self_update_in_progress()) {
            $this->notify_core_online('plugin_activated');
        }
    }

    /**
     * Everything that must be in place both on install and on update.
     *
     * Idempotent on purpose: activate() calls it, and so does run_upgrade(),
     * because the native WordPress updater does NOT run the activation hook.
     */
    private function install_or_upgrade() {
        // ip_trust setting present (empty = 'auto') so it is autoloaded and
        // does not cost a query per request.
        add_option('siemwp_ip_trust', array(), '', 'yes');
        // Same for the Cloudflare observation, read on every public request.
        // Empty = initial state (siemwp_normalize_cloudflare_observation).
        add_option('siemwp_ip_trust_observed', array(), '', 'yes');

        // If a previous install left a pairing-lock backup but the WP option was wiped
        // (destructive reinstall, manual delete-and-reinstall, etc.), restore it now
        // BEFORE seeding an empty config so the plugin reconnects automatically.
        if (class_exists('SIEMWP_Core')) {
            try {
                SIEMWP_Core::get_instance()->restore_pairing_from_lock_if_missing();
            } catch (Throwable $e) {
                // Activation must never fail because of a recovery attempt.
                if (function_exists('siemwp_log')) {
                    siemwp_log('[SIEM WordPress] Pairing-lock restore on activate failed: ' . $e->getMessage());
                }
            }
        }

        // No storage mode chosen yet: run the probe and bias toward disk_required
        // when permissions allow, otherwise leave as 'auto' so the helper still
        // falls back gracefully and the admin notice points to the storage status
        // page.
        if (class_exists('SIEMWP_Storage') && get_option(SIEMWP_Storage::OPTION_MODE) === false) {
            $disk_writable = SIEMWP_Storage::is_disk_writable(true);
            SIEMWP_Storage::set_mode(
                $disk_writable ? SIEMWP_Storage::MODE_DISK : SIEMWP_Storage::MODE_AUTO
            );
        }

        if (!get_option('siemwp_config')) {
            update_option('siemwp_config', array(
                'site_id' => '',
                'token' => '',
                'signing_secret' => '',
                'paired_at' => '',
                'status' => 'inactive'
            ));
        }
        
        if (!get_option('siemwp_alerts')) {
            update_option('siemwp_alerts', array());
        }
        
        if (!get_option('siemwp_retry_queue')) {
            update_option('siemwp_retry_queue', array());
        }
        
        if (!get_option('siemwp_failed_alerts')) {
            update_option('siemwp_failed_alerts', array());
        }

        // NOTE: 'siemwp_alerts_unread' is NOT reset here. Activation and update
        // share this body, and resetting it on every release would clear the "N
        // unread alerts" counter. Only activate() does it.

        if (!get_option('siemwp_heartbeat_status')) {
            update_option('siemwp_heartbeat_status', array(
                'failures' => 0,
                'last_success' => null
            ));
        }

        // Ensure heavy options are not autoloaded (saves memory on every page load).
        // wp_set_option_autoload is available since WP 6.4; fall-back to direct update.
        $no_autoload_options = array('siemwp_blocked_ips', 'siemwp_alerts', 'siemwp_retry_queue', 'siemwp_mitigation_rules');
        foreach ($no_autoload_options as $opt_name) {
            if (function_exists('wp_set_option_autoload')) {
                wp_set_option_autoload($opt_name, false);
            } else {
                global $wpdb;
                if (isset($wpdb) && $wpdb instanceof wpdb) {
                    $wpdb->update($wpdb->options, array('autoload' => 'no'), array('option_name' => $opt_name)); // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching -- Activation-only fallback for WP < 6.4 that lacks wp_set_option_autoload().
                }
            }
        }

        // The disk artifacts (.htaccess, WAF loader, login entrypoint) are
        // resolved with get_home_path(), which derives the path from
        // $_SERVER['SCRIPT_FILENAME']. With WordPress in its own directory and
        // a FRONTEND request, that function returns '/': it would write in the
        // wrong root or fail silently, deleting the sync signatures on the way.
        //
        // As siemwp_maybe_upgrade() hangs from init, the first request after an
        // update is usually a frontend visit. Outside admin/cron an
        // add_action('admin_init', ...) is useless: the hook would be
        // registered in THIS request, where admin_init never fires, and hooks
        // do not persist between requests, so with siemwp_version sealed the
        // restore would never run. A flag is stored instead (same pattern as
        // the deferred flush of SIEMWP_Static_Security) and
        // maybe_restore_pending_disk_artifacts() consumes it in the next admin
        // or cron request.
        $can_touch_disk = is_admin() || (function_exists('wp_doing_cron') && wp_doing_cron());

        if ($can_touch_disk) {
            delete_option('siemwp_pending_disk_restore');
            $this->restore_disk_artifacts();
        } else {
            update_option('siemwp_pending_disk_restore', 1, true);
        }

        // Schedule cron events
        if (!wp_next_scheduled('siemwp_process_retry_queue')) {
            wp_schedule_event(time(), 'siemwp_1hour', 'siemwp_process_retry_queue');
        }

        $this->ensure_heartbeat_schedule();
    }

    /**
     * Reinstall the firewall and rebuild the hardening artifacts on disk.
     *
     * Separate from install_or_upgrade() because it can only run where
     * get_home_path() resolves correctly: admin or cron. Idempotent and cheap
     * when there is nothing to restore.
     */
    public function restore_disk_artifacts() {
        try {
            if (class_exists('SIEMWP_Firewall_Manager')) {
                SIEMWP_Firewall_Manager::get_instance()->install_firewall();
            }
        } catch (\Throwable $e) {
            siemwp_log('[SIEM WordPress] Firewall install failed: ' . $e->getMessage());
        }

        // The physical entrypoint of the custom login URL is deleted on
        // deactivation: it is created again here so that the panel matches the
        // disk.
        try {
            if (class_exists('SIEMWP_Static_Security')) {
                SIEMWP_Static_Security::get_instance()->restore_after_activation();
            }
        } catch (\Throwable $e) {
            siemwp_log('[SIEM WordPress] Hardening restore failed: ' . $e->getMessage());
        }
    }

    /**
     * Consume the flag left by install_or_upgrade() when it runs in a request
     * without a reliable disk path (frontend, WP-CLI). Hooked on init in the
     * constructor: the first visit to wp-admin or the next cron (for sites
     * where nobody enters wp-admin) completes the pending restore.
     */
    public function maybe_restore_pending_disk_artifacts() {
        if (!is_admin() && !(function_exists('wp_doing_cron') && wp_doing_cron())) {
            return;
        }
        if (!get_option('siemwp_pending_disk_restore')) {
            return;
        }
        // Delete BEFORE restoring: restore_disk_artifacts() catches its own
        // Throwable, and a flag that survived a repeatable failure would turn
        // every admin request into a disk write attempt.
        delete_option('siemwp_pending_disk_restore');
        $this->restore_disk_artifacts();
    }

    /**
     * Runs once per version, on the first load after an update.
     *
     * @param string $from Previous version ('0' if never sealed).
     */
    public function run_upgrade($from) {
        siemwp_log(sprintf('[SIEM WordPress] Upgrade %s -> %s', $from, SIEMWP_VERSION));

        // Clear the static IP trust caches before install_or_upgrade() can
        // rewrite the firewall state (restore_disk_artifacts), so that the
        // ip_trust export comes from the new code. Nothing else to migrate: a
        // missing option means 'auto'.
        if (version_compare($from, '1.4.7', '<') && function_exists('siemwp_reset_ip_trust_cache')) {
            siemwp_reset_ip_trust_cache();
        }

        // Restore what the native updater does not rebuild, since it skips
        // activate().
        $this->install_or_upgrade();

        // Migrations per version. Hook any future data migration here. None is
        // pending: the plugin has no tables of its own (no dbDelta or CREATE
        // TABLE) and the existing migrations depend on the presence of the
        // option, not on the version, so they are idempotent and
        // install_or_upgrade() covers them.
        //
        // if (version_compare($from, 'X.Y.Z', '<')) { ... }

        // Tell Core the new version.
        //
        // sites.plugin_version is only written when a heartbeat arrives, and
        // the cron runs every 6 h. The panel enables features by that column
        // (the delegated login requires >= 1.4.0), so it is sent without
        // waiting for the cron.
        $this->notify_core_online('plugin_updated');
    }

    /**
     * Immediate heartbeat so the panel shows the real state now.
     *
     * The send is non-blocking (it adds no latency to the current request), so
     * it does not record last_success; the complementary single event does.
     *
     * @param string $reason Reason, only for the log.
     */
    private function notify_core_online($reason) {
        $config = get_option('siemwp_config');
        if (empty($config['site_id']) || empty($config['token'])) {
            return;
        }
        if (isset($config['status']) && $config['status'] !== 'active') {
            // Unpaired or in soft disconnect: do not reconnect through the back
            // door.
            return;
        }

        // SIEMWP_SIEM_Connector is its own singleton: this class does not hold
        // it as a property (SIEMWP_Core does). Same way
        // SIEMWP_Heartbeat_Monitor uses for its traffic dispatch.
        try {
            if (class_exists('SIEMWP_SIEM_Connector')) {
                SIEMWP_SIEM_Connector::get_instance()->send_heartbeat('online');
            }
        } catch (\Throwable $e) {
            siemwp_log('[SIEM WordPress] Immediate heartbeat failed (' . $reason . '): ' . $e->getMessage());
        }

        // The non-blocking send does not see the response, so it cannot update
        // siemwp_heartbeat_status. This deferred heartbeat does. WordPress
        // already deduplicates identical events within a 10-minute window, so
        // no extra guard is needed.
        wp_schedule_single_event(time() + 10, 'siemwp_check_heartbeat');
    }

    public function deactivate() {
        $this->send_deactivation_notice();

        // FIRST: Remove all WordPress hooks registered by SIEM WordPress classes.
        // This prevents alert classes from re-scheduling crons when WordPress
        // fires 'deactivated_plugin' (which triggers plugin_change alerts
        // → inventory sync → new cron events — defeating our cleanup).
        $this->remove_all_siemwp_hooks();

        // Now clean up safely — no hooks can re-trigger.
        try {
            if (class_exists('SIEMWP_Anti_Collapse_System')) {
                SIEMWP_Anti_Collapse_System::get_instance()->cleanup();
            }
        } catch (\Throwable $e) { // phpcs:ignore Generic.CodeAnalysis.EmptyStatement.DetectedCatch
        }

        try {
            if (class_exists('SIEMWP_Static_Security')) {
                SIEMWP_Static_Security::get_instance()->cleanup_on_deactivation();
            }
        } catch (\Throwable $e) { // phpcs:ignore Generic.CodeAnalysis.EmptyStatement.DetectedCatch
        }

        try {
            if (class_exists('SIEMWP_Firewall_Manager')) {
                SIEMWP_Firewall_Manager::get_instance()->remove_firewall();
            }
        } catch (\Throwable $e) { // phpcs:ignore Generic.CodeAnalysis.EmptyStatement.DetectedCatch
        }

        try {
            $this->remove_plugin_htaccess_markers();
        } catch (\Throwable $e) { // phpcs:ignore Generic.CodeAnalysis.EmptyStatement.DetectedCatch
        }
        $this->force_clean_htaccess_markers();

        // An SSO link issued before the deactivation must not survive a
        // reactivation: revoke pending delegated tokens ('revoked' tombstone).
        try {
            if (class_exists('SIEMWP_Delegated_Login')) {
                SIEMWP_Delegated_Login::get_instance()->revoke_pending_tokens();
            }
        } catch (\Throwable $e) { // phpcs:ignore Generic.CodeAnalysis.EmptyStatement.DetectedCatch
        }

        flush_rewrite_rules(false);
        delete_option('siemwp_heartbeat_status');
        $this->clear_all_siemwp_crons();
    }

    private function send_deactivation_notice() {
        $config = get_option('siemwp_config');
        if (empty($config) || empty($config['site_id']) || empty($config['token'])) {
            return false;
        }

        $user = function_exists('wp_get_current_user') ? wp_get_current_user() : null;
        $user_id = ($user && isset($user->ID)) ? (int) $user->ID : 0;
        $user_login = ($user && !empty($user->user_login)) ? $user->user_login : 'system';
        $user_email = ($user && !empty($user->user_email)) ? $user->user_email : null;
        $ip = isset($_SERVER['REMOTE_ADDR']) ? sanitize_text_field(wp_unslash($_SERVER['REMOTE_ADDR'])) : null;

        $body = array(
            'status'            => 'offline',
            'plugin_version'    => SIEMWP_VERSION,
            'wordpress_version' => get_bloginfo('version'),
            'php_version'       => PHP_VERSION,
            'latency_ms'        => null,
            'system_info'       => array(
                'site_id'           => $config['site_id'],
                'site_url'          => get_site_url(),
                'home_url'          => home_url(),
                'timestamp'         => current_time('c'),
                'disconnect_reason' => 'plugin_deactivated_by_user',
                'disconnect_source' => 'wordpress_deactivation_hook',
                'user_id'           => $user_id,
                'user_login'        => $user_login,
                'user_email'        => $user_email,
                'user_ip'           => $ip,
            ),
        );

        $response = wp_remote_post(siemwp_base_url() . '/heartbeat', array(
            'method'      => 'POST',
            'headers'     => array(
                'Content-Type'    => 'application/json',
                'x-siemwp-token' => $config['token'],
                'x-site-id'       => $config['site_id'],
            ),
            'body'        => wp_json_encode($body),
            'timeout'     => 2,
            'sslverify'   => true,
            'redirection' => 2,
        ));

        if (is_wp_error($response)) {
            siemwp_log('[SIEM WordPress] Deactivation notice failed: ' . $response->get_error_message());
            return false;
        }

        $status_code = wp_remote_retrieve_response_code($response);
        if ($status_code < 200 || $status_code >= 300) {
            siemwp_log('[SIEM WordPress] Deactivation notice rejected with HTTP ' . $status_code);
            return false;
        }

        siemwp_log('[SIEM WordPress] Deactivation notice sent to SIEM');
        return true;
    }

    /**
     * Remove all hooks registered by SIEM WordPress classes so they can't re-trigger
     * during deactivation (e.g. plugin_change alerts re-scheduling crons).
     */
    private function remove_all_siemwp_hooks() {
        // Remove plugin change / inventory hooks that re-schedule crons
        $hooks_to_clear = array(
            'activated_plugin', 'deactivated_plugin', 'deleted_plugin',
            'upgrader_process_complete', 'switch_theme', 'deleted_theme',
            '_core_updated_successfully', 'wp_login_failed', 'wp_login',
            'user_register', 'delete_user', 'set_user_role',
            'updated_option', 'added_option',
            'add_attachment', 'init', 'template_redirect', 'admin_init',
            'rest_api_init', 'rest_authentication_errors', 'rest_pre_dispatch',
            'authenticate', 'login_errors', 'login_url', 'login_init',
            'the_generator', 'xmlrpc_enabled', 'parse_request',
            'siemwp_alert_created', 'siemwp_alert_sent',
            'siemwp_inventory_sync_needed', 'siemwp_critical_event_detected',
        );

        global $wp_filter;
        $siemwp_classes = array(
            'SIEMWP_Core', 'SIEMWP_Static_Security', 'SIEMWP_SIEM_Connector',
            'SIEMWP_Alert_Manager', 'SIEMWP_Inventory_Sync',
            'SIEMWP_Security_Monitor', 'SIEMWP_Firewall_Manager',
            'SIEMWP_Mitigation_Manager', 'SIEMWP_Anti_Collapse_System',
            'SIEMWP_Brute_Force_Alert', 'SIEMWP_Suspicious_Query_Alert',
            'SIEMWP_Scanner_Detection_Alert', 'SIEMWP_PHP_Upload_Alert',
            'SIEMWP_Admin_Created_Alert', 'SIEMWP_Permission_Change_Alert',
            'SIEMWP_File_Editor_Alert', 'SIEMWP_Plugin_Change_Alert',
            'SIEMWP_Theme_Change_Alert', 'SIEMWP_Core_Update_Alert',
            'SIEMWP_Auto_Update_Alert',
        );

        foreach ($hooks_to_clear as $hook) {
            if (!isset($wp_filter[$hook])) {
                continue;
            }
            foreach ($wp_filter[$hook]->callbacks as $priority => $callbacks) {
                foreach ($callbacks as $key => $cb) {
                    if (is_array($cb['function']) && is_object($cb['function'][0])) {
                        $class = get_class($cb['function'][0]);
                        if (in_array($class, $siemwp_classes, true)) {
                            unset($wp_filter[$hook]->callbacks[$priority][$key]);
                        }
                    }
                }
            }
        }
    }

    /**
     * Force-remove all SIEM WordPress marker blocks from .htaccess using native PHP.
     * Last resort when WP_Filesystem fails due to permissions.
     */
    private function force_clean_htaccess_markers() {
        if (!function_exists('get_home_path')) {
            $file_include = ABSPATH . 'wp-admin/includes/file.php';
            if (file_exists($file_include)) {
                require_once $file_include;
            }
        }

        $home_path = function_exists('get_home_path') ? get_home_path() : ABSPATH;
        $htaccess_path = trailingslashit($home_path) . '.htaccess';

        if (!file_exists($htaccess_path)) {
            return;
        }

        $contents = @file_get_contents($htaccess_path); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents
        if ($contents === false || strpos($contents, 'SIEM WordPress') === false) {
            return;
        }

        // Remove all three possible marker blocks
        $markers = array('SIEM WordPress Firewall', 'SIEM WordPress Login URL', 'SIEM WordPress Common Paths');
        $changed = false;
        foreach ($markers as $marker) {
            $pattern = '/# BEGIN ' . preg_quote($marker, '/') . '.*?# END ' . preg_quote($marker, '/') . '\s*/s';
            $updated = preg_replace($pattern, '', $contents);
            if ($updated !== null && $updated !== $contents) {
                $contents = $updated;
                $changed = true;
            }
        }

        if ($changed) {
            @file_put_contents($htaccess_path, $contents, LOCK_EX); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_file_put_contents,PluginCheck.CodeAnalysis.WriteFile.ABSPATHDetected -- Remove only plugin markers from the existing home .htaccess so disabling the firewall cannot leave auto_prepend_file pointing at deleted code.
        }
    }

    /**
     * Clear all SIEM WordPress cron hooks. Used by deactivate() and final_deactivation_cleanup().
     */
    private function clear_all_siemwp_crons() {
        // Direct cron array manipulation: wp_unschedule_hook() can fail in
        // web context when the in-memory cron cache is stale (PHP-FPM).
        // Reading and writing the cron array directly bypasses the cache.
        $crons = _get_cron_array();
        if (!is_array($crons)) {
            return;
        }

        $changed = false;
        foreach ($crons as $timestamp => $hooks) {
            foreach ($hooks as $hook => $events) {
                if (strpos($hook, 'siemwp_') === 0) {
                    unset($crons[$timestamp][$hook]);
                    $changed = true;
                }
            }
            if (empty($crons[$timestamp])) {
                unset($crons[$timestamp]);
            }
        }

        if ($changed) {
            _set_cron_array($crons);
        }
    }

    /**
     * Final sweep after all deactivation hooks have fired.
     * Removes any cron events re-scheduled by late-firing hooks (e.g.
     * plugin-change alerts that trigger inventory syncs) and ensures
     * .htaccess marker blocks are fully removed.
     * Runs on 'deactivated_plugin' at priority 9999 — only for this plugin.
     */
    public function final_deactivation_cleanup($plugin) {
        if ($plugin !== plugin_basename(__FILE__)) {
            return;
        }

        // Final sweep — catches anything re-scheduled by late-firing hooks.
        $this->clear_all_siemwp_crons();
        $this->remove_plugin_htaccess_markers();
        $this->force_clean_htaccess_markers();
    }

    /**
     * Add custom cron intervals
     */
    public function add_cron_intervals($schedules) {
        $schedules['siemwp_every_minute'] = array(
            'interval' => 60, // 1 minute
            'display'  => $this->translate_label('Every Minute (SIEM WordPress)')
        );

        $schedules['siemwp_5min'] = array(
            'interval' => 300, // 5 minutes
            'display'  => $this->translate_label('Every 5 Minutes (SIEM WordPress)')
        );

        $schedules['siemwp_1hour'] = array(
            'interval' => 3600, // 1 hour
            'display'  => $this->translate_label('Every Hour (SIEM WordPress)')
        );

        $schedules['siemwp_15min'] = array(
            'interval' => 900, // 15 minutes
            'display'  => $this->translate_label('Every 15 Minutes (SIEM WordPress)')
        );

        $schedules['siemwp_6hours'] = array(
            'interval' => 21600, // 6 hours
            'display'  => $this->translate_label('Every 6 Hours (SIEM WordPress)')
        );

        return $schedules;
    }

    /**
     * Avoid early translation loading notices before init.
     *
     * @param string $text Label text.
     *
     * @return string
     */
    private function translate_label($text) {
        if (!is_string($text) || $text === '') {
            return '';
        }

        if (did_action('init') > 0) {
            switch ($text) {
                case 'Every Minute (SIEM WordPress)':
                    return __('Every Minute (SIEM WordPress)', 'siem-wordpress');
                case 'Every 5 Minutes (SIEM WordPress)':
                    return __('Every 5 Minutes (SIEM WordPress)', 'siem-wordpress');
                case 'Every 15 Minutes (SIEM WordPress)':
                    return __('Every 15 Minutes (SIEM WordPress)', 'siem-wordpress');
                case 'Every 6 Hours (SIEM WordPress)':
                    return __('Every 6 Hours (SIEM WordPress)', 'siem-wordpress');
            }
        }

        return $text;
    }

    private function ensure_heartbeat_schedule() {
        $current_schedule = wp_get_schedule('siemwp_check_heartbeat');

        if ($current_schedule && $current_schedule !== 'siemwp_6hours') {
            wp_clear_scheduled_hook('siemwp_check_heartbeat');
        }

        if (!wp_next_scheduled('siemwp_check_heartbeat')) {
            // Jitter 0-30 min: spreads the heartbeats of the sites over a
            // window so they do not all call the same edge function in the same
            // second.
            // siemwp_safe_rand() instead of wp_rand() because this runs during
            // plugin load, before pluggable functions are available.
            $jitter = siemwp_safe_rand(0, 30 * MINUTE_IN_SECONDS);
            wp_schedule_event(time() + $jitter, 'siemwp_6hours', 'siemwp_check_heartbeat');
        }

        // Safety-net cron: daily check that fires a heartbeat if no successful one
        // has happened in the last 12h. Independent schedule from the main heartbeat
        // so a stuck/lost siemwp_check_heartbeat schedule cannot block recovery.
        if (!wp_next_scheduled('siemwp_heartbeat_safety_net')) {
            $safety_jitter = siemwp_safe_rand(0, 60 * MINUTE_IN_SECONDS);
            wp_schedule_event(time() + $safety_jitter, 'daily', 'siemwp_heartbeat_safety_net');
        }

        // Daily storage recovery: only meaningful in disk_required mode but
        // scheduling unconditionally is fine — the handler bails out otherwise.
        if (!wp_next_scheduled('siemwp_storage_recovery')) {
            $storage_jitter = siemwp_safe_rand(0, 60 * MINUTE_IN_SECONDS);
            wp_schedule_event(time() + $storage_jitter, 'daily', 'siemwp_storage_recovery');
        }
    }

    /**
     * Daily safety-net: force a heartbeat if the last success was more than 12h ago.
     * Mitigates wp-cron drift on low-traffic WordPress installs, which would
     * otherwise show up as false "disconnected" sites in the SIEM dashboard.
     */
    public function heartbeat_safety_net() {
        $config = get_option('siemwp_config');
        if (empty($config) || empty($config['site_id']) || empty($config['token'])) {
            return;
        }
        if (isset($config['status']) && $config['status'] !== 'active') {
            return;
        }
        $state = get_option('siemwp_heartbeat_status', array());
        if (!is_array($state)) {
            $state = array();
        }
        $last_success_raw = isset($state['last_success']) ? $state['last_success'] : '';
        $last_success_ts  = $last_success_raw ? strtotime($last_success_raw) : false;
        $threshold        = 12 * HOUR_IN_SECONDS;

        if ($last_success_ts && (time() - $last_success_ts) < $threshold) {
            return;
        }

        siemwp_log('[SIEM WordPress] Heartbeat safety-net firing — last_success=' . ($last_success_raw ?: 'never'));
        $this->check_heartbeat();
    }

    /**
     * Accessor for views/admin-dashboard.php: the runtime fallback and the
     * cron-health state machine live in SIEMWP_Heartbeat_Monitor.
     */
    public function get_heartbeat_cron_health() {
        if (class_exists('SIEMWP_Heartbeat_Monitor')) {
            return SIEMWP_Heartbeat_Monitor::get_instance()->get_heartbeat_cron_health();
        }

        return array(
            'status' => 'ok',
            'severity' => 'ok',
            'label' => '',
            'message' => '',
            'show_notice' => false,
            'doc_url' => SIEMWP_WP_CRON_DOC_URL,
            'wp_cron_disabled' => false,
            'next_heartbeat' => false,
            'last_success' => '',
            'last_checked' => '',
            'last_runtime_fallback_dispatch' => '',
        );
    }

    /**
     * Daily storage recovery cron handler.
     */
    public function storage_recovery() {
        if ( ! class_exists( 'SIEMWP_Storage' ) ) {
            return;
        }
        $result = SIEMWP_Storage::attempt_recovery();
        if ( ! empty( $result['migrated'] ) ) {
            siemwp_log( '[SIEM WordPress] Storage recovery migrated ' . (int) $result['migrated'] . ' key(s) back to disk' );
        }
    }

    /**
     * Admin notice for two distinct fallback states:
     *  - mode=disk_required + disk currently unwritable: warn that we are in
     *    DB fallback temporarily and ask the operator to fix the perms.
     *  - mode=auto (legacy install upgraded without going through the wizard):
     *    nudge the operator to pick a mode in the Storage page.
     * Hidden in db_forced mode (operator's deliberate choice).
     */
    public function storage_fallback_admin_notice() {
        if ( ! class_exists( 'SIEMWP_Storage' ) ) {
            return;
        }
        if ( ! function_exists( 'current_user_can' ) || ! current_user_can( 'manage_options' ) ) {
            return;
        }
        $status = SIEMWP_Storage::get_status();
        $mode   = $status['mode'];

        if ( $mode === SIEMWP_Storage::MODE_DB ) {
            return; // operator picked DB on purpose
        }

        $show_disk_required_warning = (
            $mode === SIEMWP_Storage::MODE_DISK
            && ! $status['disk_writable']
            && ! empty( $status['fallback_keys'] )
        );
        $show_auto_choice_nudge = ( $mode === SIEMWP_Storage::MODE_AUTO );

        if ( ! $show_disk_required_warning && ! $show_auto_choice_nudge ) {
            return;
        }

        $settings_url = admin_url( 'admin.php?page=siem-wordpress-storage' );
        ?>
        <div class="notice notice-warning is-dismissible siem-wordpress-visual-text" data-siem-wordpress-notice="storage-fallback">
            <p>
                <strong>SIEM WordPress:</strong>
                <?php if ( $show_disk_required_warning ) : ?>
                    <?php echo esc_html__( 'Right now we cannot write to /wp-content/uploads/siem-wordpress-data, so the firewall is using the WordPress database as a fallback. Protection is active. For best performance, restore write permissions on that folder.', 'siem-wordpress' ); ?>
                <?php else : ?>
                    <?php echo esc_html__( 'Choose how SIEM WordPress should store firewall data on this site (disk or database fallback) in the Storage page.', 'siem-wordpress' ); ?>
                <?php endif; ?>
                <a href="<?php echo esc_url( $settings_url ); ?>"><?php echo esc_html__( 'Open Storage status', 'siem-wordpress' ); ?></a>
                <?php if ( $show_disk_required_warning && class_exists( 'SIEMWP_Health_Warnings' ) ) : ?>
                    | <a href="<?php echo esc_url( SIEMWP_Health_Warnings::get_doc_url( 'storage_db_fallback' ) ); ?>" target="_blank" rel="noopener noreferrer"><?php echo esc_html__( 'View the fix guide', 'siem-wordpress' ); ?></a>
                <?php endif; ?>
            </p>
        </div>
        <?php
    }

    private function auto_updates_managed_by_siemwp_are_enabled() {
        return get_option('siemwp_auto_update_plugins', '0') === '1'
            || get_option('siemwp_auto_update_themes', '0') === '1';
    }

    public function handle_auto_update_option_change($old_value, $value, $option) {
        $this->ensure_native_auto_update_schedule();
    }

    private function ensure_native_auto_update_schedule() {
        $hook = 'siemwp_run_native_auto_updates';
        $current_schedule = wp_get_schedule($hook);

        if (!$this->auto_updates_managed_by_siemwp_are_enabled()) {
            if ($current_schedule) {
                wp_clear_scheduled_hook($hook);
            }
            return;
        }

        if ($current_schedule && $current_schedule !== 'siemwp_1hour') {
            wp_clear_scheduled_hook($hook);
        }

        if (!wp_next_scheduled($hook)) {
            wp_schedule_event(time() + MINUTE_IN_SECONDS, 'siemwp_1hour', $hook);
        }
    }

    public function run_native_auto_updates() {
        if (!$this->auto_updates_managed_by_siemwp_are_enabled()) {
            return;
        }

        require_once ABSPATH . 'wp-admin/includes/update.php';
        require_once ABSPATH . 'wp-admin/includes/plugin.php';
        require_once ABSPATH . 'wp-admin/includes/theme.php';

        $outdated = array();

        // Check plugins
        if (get_option('siemwp_auto_update_plugins', '0') === '1') {
            wp_update_plugins();
            $own_slug = dirname(plugin_basename(__FILE__));
            foreach (get_plugin_updates() as $plugin_file => $data) {
                $slug = dirname($plugin_file);
                if ($slug === '.') {
                    $slug = basename($plugin_file, '.php');
                }
                // Never report this plugin as outdated to the SIEM: doing so would
                // cause the SIEM to push back a push_trigger_update that includes SIEM WordPress,
                // which would attempt to replace its own files during an active request.
                if ($slug === $own_slug) {
                    continue;
                }
                $plugin_data = get_plugin_data(WP_PLUGIN_DIR . '/' . $plugin_file, false, false);
                $outdated[] = array(
                    'type'        => 'plugin',
                    'slug'        => $slug,
                    'file'        => $plugin_file,
                    'name'        => isset($plugin_data['Name']) ? $plugin_data['Name'] : $slug,
                    'version_old' => isset($plugin_data['Version']) ? $plugin_data['Version'] : 'unknown',
                    'version_new' => $data->new_version,
                );
            }
        }

        // Check themes
        if (get_option('siemwp_auto_update_themes', '0') === '1') {
            wp_update_themes();
            foreach (get_theme_updates() as $theme_slug => $data) {
                $theme    = wp_get_theme($theme_slug);
                $outdated[] = array(
                    'type'        => 'theme',
                    'slug'        => $theme_slug,
                    'name'        => $theme->exists() ? $theme->get('Name') : $theme_slug,
                    'version_old' => $theme->exists() ? $theme->get('Version') : 'unknown',
                    'version_new' => $data['new_version'],
                );
            }
        }

        if (empty($outdated)) {
            siemwp_log('[SIEM WordPress] Auto-update check: all components are up to date.');
            return;
        }

        // Report outdated components to SIEM — the SIEM will push back
        // a push_trigger_update command via /receive-mitigation to execute updates.
        $siem   = SIEMWP_SIEM_Connector::get_instance();
        $config = get_option('siemwp_config', array());
        $domain = (string) wp_parse_url(home_url(), PHP_URL_HOST);

        $payload = array(
            'type'           => 'outdated_components',
            'schema_version' => '1.0',
            'event_uuid'     => wp_generate_uuid4(),
            'site_id'        => isset($config['site_id']) ? $config['site_id'] : '',
            'domain'         => $domain,
            'event_type'     => 'outdated_components',
            'severity'       => 'info',
            'occurred_at'    => gmdate('c'),
            'detected_at'    => gmdate('c'),
            'summary'        => sprintf('%d component(s) with updates available on %s', count($outdated), $domain),
            'details'        => array(
                'components'          => $outdated,
                'auto_update_enabled' => true,
            ),
            'ui'    => array('group' => 'System', 'icon' => 'refresh-cw', 'color' => 'blue'),
            'trace' => array(
                'plugin_version'    => defined('SIEMWP_VERSION') ? SIEMWP_VERSION : 'unknown',
                'wordpress_version' => get_bloginfo('version'),
            ),
        );

        $result = $siem->send_alert($payload);
        siemwp_log(
            '[SIEM WordPress] Outdated components report sent to SIEM: '
            . (empty($result['success']) ? 'FAILED — ' . (isset($result['error']) ? $result['error'] : 'unknown') : 'OK')
            . ' (' . count($outdated) . ' component(s))'
        );
    }

    private function remove_plugin_htaccess_markers() {
        $markers = array(
            'SIEM WordPress Login URL',
            'SIEM WordPress Common Paths',
            'SIEM WordPress Firewall',
        );

        foreach ($markers as $marker) {
            $this->remove_htaccess_marker($marker);
        }
    }

    private function remove_htaccess_marker($marker) {
        if (!is_string($marker) || $marker === '') {
            return;
        }

        if (!function_exists('get_home_path')) {
            $file_include = ABSPATH . 'wp-admin/includes/file.php';
            if (file_exists($file_include)) {
                require_once $file_include;
            }
        }

        $home_path = function_exists('get_home_path') ? get_home_path() : ABSPATH;
        $htaccess_path = trailingslashit($home_path) . '.htaccess';

        if (!file_exists($htaccess_path)) {
            return;
        }

        if (!is_readable($htaccess_path)) {
            siemwp_log('[SIEM WordPress] .htaccess not readable, cannot remove marker: ' . $marker);
            return;
        }

        // Try WP Filesystem first, fall back to native PHP functions.
        $contents = false;
        $use_native = false;

        $filesystem = siemwp_get_wp_filesystem();
        if ($filesystem && method_exists($filesystem, 'get_contents') && method_exists($filesystem, 'put_contents')) {
            $contents = $filesystem->get_contents($htaccess_path);
        }

        if ($contents === false) {
            // Fallback: read with native PHP if WP Filesystem is unavailable.
            $contents = @file_get_contents($htaccess_path);
            $use_native = true;
        }

        if ($contents === false) {
            siemwp_log('[SIEM WordPress] Could not read .htaccess to remove marker: ' . $marker);
            return;
        }

        list($updated, $changed) = $this->strip_marker_blocks_from_contents($contents, $marker);
        if (!$changed) {
            return;
        }

        $written = false;

        if (!$use_native && $filesystem) {
            $chmod = defined('FS_CHMOD_FILE') ? FS_CHMOD_FILE : 0644;
            $written = $filesystem->put_contents($htaccess_path, $updated, $chmod);
        }

        if (!$written && siemwp_path_is_writable($htaccess_path)) {
            // Fallback: write with native PHP when WP_Filesystem is unavailable.
            $fallback_fs = new WP_Filesystem_Direct(false);
            $chmod = defined('FS_CHMOD_FILE') ? FS_CHMOD_FILE : 0644;
            $written = $fallback_fs->put_contents($htaccess_path, $updated, $chmod);
        }

        if ($written) {
            siemwp_log('[SIEM WordPress] Removed .htaccess marker: ' . $marker);
        } else {
            siemwp_log('[SIEM WordPress] Failed to write .htaccess after removing marker: ' . $marker);
        }
    }

    private function strip_marker_blocks_from_contents($contents, $marker) {
        if (!is_string($contents) || !is_string($marker) || $marker === '') {
            return array($contents, false);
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
     * Handle triggered inventory sync
     */
    public function handle_triggered_inventory_sync($trigger_type) {
        siemwp_log('[SIEM WordPress] Handling triggered inventory sync from: ' . $trigger_type);
        
        if (class_exists('SIEMWP_Inventory_Sync')) {
            $inventory_sync = SIEMWP_Inventory_Sync::get_instance();
            $scan_type = 'alert_triggered_' . $trigger_type;
            
            $result = $inventory_sync->perform_sync($scan_type);
            
            if ($result['success']) {
                siemwp_log('[SIEM WordPress] Scheduled inventory sync completed successfully');
            } else {
                siemwp_log('[SIEM WordPress] Scheduled inventory sync failed: ' . $result['error']);
            }
        }
    }
    
    /**
     * Process retry queue via cron
     */
    public function process_retry_queue() {
        delete_transient('siemwp_retry_queue_async_dispatch_scheduled');

        // Load the alert base class if needed
        if (!class_exists('SIEMWP_Alert_Base')) {
            $alerts_dir = siemwp_plugin_path('includes/alerts/');
            if (file_exists($alerts_dir . 'class-alert-base.php')) {
                require_once $alerts_dir . 'class-alert-base.php';
            }
        }
        
        // Process the queue
        if (class_exists('SIEMWP_Alert_Base')) {
            SIEMWP_Alert_Base::process_retry_queue();
        }

        // Also process any unsent alerts
        $this->process_unsent_alerts();

        // Audit callbacks of the delegated login that Core did not confirm
        // (2xx).
        if (!class_exists('SIEMWP_Delegated_Login')) {
            $delegated_file = siemwp_plugin_path('includes/class-delegated-login.php');
            if (file_exists($delegated_file)) {
                require_once $delegated_file;
            }
        }
        if (class_exists('SIEMWP_Delegated_Login')) {
            $delegated = SIEMWP_Delegated_Login::get_instance();
            $delegated->process_callback_retry_queue();
            // Sweep of rate limit buckets and tombstones: it cannot depend only
            // on Core registering a new token (/sso is public and a sustained
            // probe would create rows without any push to clean them).
            $delegated->process_scheduled_maintenance();
        }
    }
    
    /**
     * Process unsent alerts
     */
    private function process_unsent_alerts() {
        if (!siemwp_remote_allowed()) {
            return;
        }
        if (!class_exists('SIEMWP_Alert_Base')) {
            $alerts_dir = siemwp_plugin_path('includes/alerts/');
            if (file_exists($alerts_dir . 'class-alert-base.php')) {
                require_once $alerts_dir . 'class-alert-base.php';
            }
        }

        $alerts = get_option('siemwp_alerts', array());
        $siem = SIEMWP_SIEM_Connector::get_instance();
        $processed_count = 0;
        $max_to_process = 10; // Process max 10 alerts at a time to avoid timeout
        $sent_alerts = array();
        
        foreach ($alerts as &$alert) {
            if ($processed_count >= $max_to_process) {
                break;
            }
            
            if (siemwp_circuit_is_open()) {
                break;
            }

            if (!$alert['sent_to_siem'] && (!isset($alert['retry_count']) || $alert['retry_count'] < min(3, (int) SIEMWP_RETRY_MAX_ATTEMPTS))) {
                $result = $siem->send_alert($alert);
                
                if ($result['success']) {
                    $alert['sent_to_siem'] = true;
                    $alert['siem_response'] = isset($result['data']) && is_array($result['data']) ? $result['data'] : array();
                    $alert['sent_at'] = current_time('mysql');
                    unset($alert['last_error']);
                    $sent_alerts[] = array(
                        'id' => $alert['id'],
                        'alert' => $alert,
                    );
                    siemwp_log('[SIEM WordPress] Unsent alert processed successfully: ' . $alert['id']);
                } else {
                    $alert['retry_count'] = isset($alert['retry_count']) ? $alert['retry_count'] + 1 : 1;
                    $alert['last_retry'] = current_time('mysql');
                    $alert['last_error'] = $result['error'];
                }
                
                $processed_count++;
            }
        }
        
        if ($processed_count > 0) {
            update_option('siemwp_alerts', $alerts);
            siemwp_log('[SIEM WordPress] Processed ' . $processed_count . ' unsent alerts');
        }

        if (class_exists('SIEMWP_Alert_Base')) {
            foreach ($sent_alerts as $sent_entry) {
                SIEMWP_Alert_Base::dispatch_alert_sent_static($sent_entry['id'], $sent_entry['alert']);
            }
        } else {
            foreach ($sent_alerts as $sent_entry) {
                do_action('siemwp_alert_sent', $sent_entry['id'], $sent_entry['alert']);
            }
        }
    }
    
    /**
     * Send all pending alerts before deactivation
     */
    private function send_all_pending_alerts() {
        $alerts = get_option('siemwp_alerts', array());
        $siem = SIEMWP_SIEM_Connector::get_instance();
        $sent_count = 0;

        foreach ($alerts as &$alert) {
            if (!$alert['sent_to_siem']) {
                $result = $siem->send_alert($alert);

                if ($result['success']) {
                    $alert['sent_to_siem'] = true;
                    $alert['sent_at'] = current_time('mysql');
                    $sent_count++;
                }
            }
        }

        if ($sent_count > 0) {
            update_option('siemwp_alerts', $alerts);
            siemwp_log('[SIEM WordPress] Sent ' . $sent_count . ' pending alerts before deactivation');
        }
    }

    /**
     * Self-healing of the IP trust setting from the heartbeat response.
     *
     * Core may return config.ip_trust (same object as in push_rules). Missing =
     * keep what is stored. siemwp_apply_ip_trust() validates site_id and
     * revision, so an old value never overwrites a newer push. Best-effort: it
     * never affects the heartbeat result.
     *
     * @param mixed $decoded Decoded JSON body of /heartbeat.
     */
    private function apply_heartbeat_ip_trust($decoded) {
        if (!is_array($decoded) || !isset($decoded['config']) || !is_array($decoded['config'])
            || !isset($decoded['config']['ip_trust'])) {
            return;
        }
        if (!function_exists('siemwp_apply_ip_trust')) {
            return;
        }

        $ip_trust = $decoded['config']['ip_trust'];
        // Accept the raw site_configurations row ({config_value: {...}}) as
        // well as the object itself.
        if (is_array($ip_trust) && !isset($ip_trust['version'])
            && isset($ip_trust['config_value']) && is_array($ip_trust['config_value'])) {
            $ip_trust = $ip_trust['config_value'];
        }
        if (!is_array($ip_trust)) {
            return;
        }

        try {
            $ack = siemwp_apply_ip_trust($ip_trust, 'heartbeat');
            if (is_array($ack) && isset($ack['status']) && $ack['status'] !== 'unchanged') {
                siemwp_log('[SIEM WordPress] Heartbeat ip_trust: ' . sanitize_key((string) $ack['status']));
            }
        } catch (\Throwable $e) {
            siemwp_log('[SIEM WordPress] Heartbeat ip_trust failed: ' . $e->getMessage());
        }
    }

    public function check_heartbeat() {
        $config = get_option('siemwp_config');

        if (empty($config) || empty($config['site_id']) || empty($config['token']) || (isset($config['status']) && $config['status'] !== 'active')) {
            return false;
        }

        $heartbeat_state = get_option('siemwp_heartbeat_status', array('failures' => 0));
        $heartbeat_state['last_checked'] = current_time('mysql');

        $endpoint = siemwp_base_url() . '/heartbeat';

        $theme = function_exists('wp_get_theme') ? wp_get_theme() : null;
        $timezone_string = function_exists('wp_timezone_string') ? wp_timezone_string() : get_option('timezone_string');
        $latency_recorded_at = isset($heartbeat_state['last_latency_recorded_at']) ? $heartbeat_state['last_latency_recorded_at'] : null;

        $system_info = array(
            'site_id'          => $config['site_id'],
            'site_url'         => get_site_url(),
            'home_url'         => home_url(),
            'site_name'        => get_bloginfo('name'),
            'language'         => get_locale(),
            'timezone'         => $timezone_string ?: date_default_timezone_get(),
            'multisite'        => is_multisite(),
            'theme'            => $theme ? $theme->get('Name') : null,
            'theme_version'    => $theme ? $theme->get('Version') : null,
            'php_memory_limit' => ini_get('memory_limit'),
            'server'           => php_sapi_name(),
            'timestamp'        => current_time('c'),
            'latency_recorded_at' => $latency_recorded_at,
        );

        $body_latency = isset($heartbeat_state['last_latency']) ? (int) $heartbeat_state['last_latency'] : null;
        $body = array(
            'status'            => 'online',
            'plugin_version'    => SIEMWP_VERSION,
            'wordpress_version' => get_bloginfo('version'),
            'php_version'       => PHP_VERSION,
            'latency_ms'        => $body_latency,
            'system_info'       => $system_info,
            'health_warnings'   => class_exists('SIEMWP_Health_Warnings') ? SIEMWP_Health_Warnings::get_active_warnings() : array(),
        );

        // How the plugin resolves the visitor IP (mode, Cloudflare latch,
        // sampled proportion). Optional key: a Core that does not know it
        // ignores it. A failure building it must never prevent the heartbeat.
        if (function_exists('siemwp_get_ip_resolution_report')) {
            try {
                $body['ip_resolution'] = siemwp_get_ip_resolution_report();
            } catch (\Throwable $e) {
                siemwp_log('[SIEM WordPress] Heartbeat ip_resolution failed: ' . $e->getMessage());
            }
        }

        $headers = array(
            'Content-Type' => 'application/json',
            'x-siemwp-token' => $config['token'],
            'x-site-id' => $config['site_id']
        );

        $args = array(
            'method' => 'POST',
            'headers' => $headers,
            'timeout' => 15,
            'sslverify' => true
        );

        $start_time = microtime(true);
        $args['body'] = wp_json_encode($body);
        $response = wp_remote_post($endpoint, $args);

        // Retry once on transient failures (network error, code 0, 5xx) before
        // counting the heartbeat as failed. Mitigates flaky outbound TLS / brief
        // edge-function blips: the next scheduled attempt is hours away.
        $is_transient_failure = false;
        if (is_wp_error($response)) {
            $is_transient_failure = true;
        } else {
            $tentative_status = wp_remote_retrieve_response_code($response);
            if (!$tentative_status || $tentative_status >= 500) {
                $is_transient_failure = true;
            }
        }
        if ($is_transient_failure) {
            siemwp_log('[SIEM WordPress] Heartbeat transient failure — retrying once after 2s');
            sleep(2);
            $response = wp_remote_post($endpoint, $args);
        }

        $latency_ms = round((microtime(true) - $start_time) * 1000);
        $status_code = null;
        $error_message = '';

        if (is_wp_error($response)) {
            $error_message = $response->get_error_message();
        } else {
            $status_code = wp_remote_retrieve_response_code($response);

            if ($status_code >= 200 && $status_code < 300) {
                $decoded = json_decode(wp_remote_retrieve_body($response), true);
                if (isset($decoded['organization_whitelist']) && function_exists('siemwp_apply_organization_whitelist')) {
                    siemwp_apply_organization_whitelist($decoded['organization_whitelist']);
                }
                $this->apply_heartbeat_ip_trust($decoded);
                $heartbeat_state['failures'] = 0;
                $heartbeat_state['auth_failures'] = 0;
                $heartbeat_state['last_success'] = current_time('mysql');
                $heartbeat_state['last_status'] = $status_code;
                $heartbeat_state['last_latency'] = $latency_ms;
                $heartbeat_state['last_latency_recorded_at'] = current_time('mysql');
                unset($heartbeat_state['last_error']);
                unset($heartbeat_state['runtime_fallback_reason']);
                update_option('siemwp_heartbeat_status', $heartbeat_state);
                return true;
            }

            // 401 = possibly the SIEM invalidated the token. A single 401 can be a
            // transient blip (edge function restart, deploy), so up to
            // AUTH_FAILURE_THRESHOLD-1 consecutive 401s are tolerated and only
            // then a soft-disconnect runs. Soft-disconnect keeps credentials so
            // the SIEM panel can reconnect remotely.
            if ($status_code === 401) {
                $response_body = wp_remote_retrieve_body($response);
                $decoded       = json_decode($response_body, true);
                $server_reason = (is_array($decoded) && isset($decoded['error'])) ? $decoded['error'] : 'token_invalidated';

                $auth_failures = isset($heartbeat_state['auth_failures'])
                    ? (int) $heartbeat_state['auth_failures'] + 1
                    : 1;
                $heartbeat_state['auth_failures'] = $auth_failures;
                $heartbeat_state['last_status']   = 401;
                $heartbeat_state['last_error']    = $server_reason;
                $heartbeat_state['last_latency']  = $latency_ms;
                $heartbeat_state['last_latency_recorded_at'] = current_time('mysql');
                update_option('siemwp_heartbeat_status', $heartbeat_state);

                // 'site_deleted' is an AUTHORITATIVE response of Core: the
                // domain no longer exists in the panel. The 3 attempts exist to
                // tolerate transient blips, and this is not one.
                //
                // Soft, not hard: it keeps the credentials in case the operator
                // adds the domain again and wants to reconnect from the panel
                // without entering wp-admin.
                if ($server_reason === 'site_deleted') {
                    siemwp_log('[SIEM WordPress] Core reports the domain no longer exists — disconnecting now');
                    if (class_exists('SIEMWP_Core')) {
                        SIEMWP_Core::get_instance()->perform_remote_disconnect(array(
                            'reason'  => 'site_deleted_from_siem',
                            'message' => $server_reason,
                            'soft'    => true,
                        ));
                    }
                    return false;
                }

                $threshold = 3;
                if ($auth_failures < $threshold) {
                    siemwp_log(sprintf(
                        '[SIEM WordPress] Heartbeat 401 (%d/%d) — keeping pairing, will retry next cycle. Reason: %s',
                        $auth_failures, $threshold, $server_reason
                    ));
                    return false;
                }

                siemwp_log(sprintf(
                    '[SIEM WordPress] Heartbeat 401 reached %d consecutive failures — soft-disconnect (credentials preserved). Reason: %s',
                    $auth_failures, $server_reason
                ));

                if (class_exists('SIEMWP_Core')) {
                    SIEMWP_Core::get_instance()->perform_remote_disconnect(array(
                        'reason'  => 'token_invalidated',
                        'message' => $server_reason,
                        'soft'    => true,
                    ));
                }

                return false;
            }

            $response_body = wp_remote_retrieve_body($response);
            $decoded = json_decode($response_body, true);
            if (is_array($decoded) && isset($decoded['error'])) {
                $error_message = $decoded['error'];
            } else {
                $error_message = sprintf('HTTP %d: %s', $status_code, wp_trim_words($response_body, 40));
            }
        }

        if (!empty($error_message)) {
            $heartbeat_state['last_error'] = $error_message;
        }

        $heartbeat_state['failures']     = isset($heartbeat_state['failures']) ? (int) $heartbeat_state['failures'] + 1 : 1;
        $heartbeat_state['last_status']  = $status_code ?? 'error';
        $heartbeat_state['last_latency'] = $latency_ms;
        $heartbeat_state['last_latency_recorded_at'] = current_time('mysql');
        update_option('siemwp_heartbeat_status', $heartbeat_state);

        siemwp_log('[SIEM WordPress] Heartbeat request failed: ' . ($error_message ?: 'Unknown error'));
        return false;
    }
    
    /**
     * Show admin notices for critical alert failures
     */
    public function show_critical_alert_failures() {
        // These notices expose server paths and alert internals: admins only.
        if (!function_exists('current_user_can') || !current_user_can('manage_options')) {
            return;
        }

        $failed_critical = get_transient('siemwp_critical_alert_failed');
        
        if ($failed_critical) {
            ?>
            <div class="notice notice-error is-dismissible">
                <p><strong>SIEM WordPress Alert:</strong> <?php echo esc_html($failed_critical['message']); ?></p>
                <p>Alert ID: <?php echo esc_html($failed_critical['alert_id']); ?></p>
                <p><a href="<?php echo esc_url( admin_url( 'admin.php?page=siem-wordpress&tab=alerts' ) ); ?>">View Alerts</a></p>
            </div>
            <?php
            
            // Delete transient after showing
            delete_transient('siemwp_critical_alert_failed');
        }
        
        // Also check for failed queue
        $failed_alerts = get_option('siemwp_failed_alerts', array());
        $critical_failed = array_filter($failed_alerts, function($item) {
            return $item['alert']['severity'] === 'critical';
        });
        
        // Show anti-collapse panic mode notification if active
        if (class_exists('SIEMWP_Anti_Collapse_System')) {
            $anti_collapse = SIEMWP_Anti_Collapse_System::get_instance();
            $stats = $anti_collapse->get_stats();
            
            if ($stats['panic_mode']) {
                ?>
                <div class="notice notice-warning is-dismissible">
                    <p><strong>SIEM WordPress Anti-Collapse:</strong> System is in PANIC MODE due to high alert volume (<?php echo esc_html( $stats['current_rate'] ); ?> alerts/min). Alerts are being aggregated to prevent SIEM overload.</p>
                </div>
                <?php
            }
        }

        $firewall_notice = get_transient('siemwp_firewall_storage_unwritable');
        // Firewall state persisted through the fallback (uploads or database):
        // blocking works, so no warning on every screen. The Storage page and the
        // SIEM health warnings still report the unwritable secure directory.
        $firewall_fallback_ok = is_array($firewall_notice) && !empty($firewall_notice['fallback_active']);
        if (is_array($firewall_notice) && !empty($firewall_notice['message']) && !$firewall_fallback_ok) {
            $paths = '';
            $doc_url = siemwp_get_secure_storage_notice_doc_url(isset($firewall_notice['status']) ? $firewall_notice['status'] : '');
            if (!empty($firewall_notice['paths']) && is_array($firewall_notice['paths'])) {
                $paths = implode(', ', array_map('esc_html', $firewall_notice['paths']));
            }
            ?>
            <div class="notice notice-warning is-dismissible">
                <p><strong>SIEM WordPress Firewall:</strong> <?php echo esc_html($firewall_notice['message']); ?></p>
                <?php if ($paths !== '') : ?>
                    <p><?php echo esc_html('Checked paths: ' . $paths); ?></p>
                <?php endif; ?>
                <?php if ($doc_url !== '') : ?>
                    <p><a href="<?php echo esc_url($doc_url); ?>" target="_blank" rel="noopener noreferrer"><?php echo esc_html__('View the fix guide', 'siem-wordpress'); ?></a></p>
                <?php endif; ?>
            </div>
            <?php
        }

        $log_notice = get_transient('siemwp_log_access_notice');
        if (is_array($log_notice) && !empty($log_notice['message'])) {
            $doc_url = siemwp_get_secure_storage_notice_doc_url(isset($log_notice['status']) ? $log_notice['status'] : '');
            ?>
            <div class="notice notice-warning is-dismissible">
                <p><strong>SIEM WordPress Logs:</strong> <?php echo esc_html($log_notice['message']); ?></p>
                <?php if (!empty($log_notice['paths']) && is_array($log_notice['paths'])) : ?>
                    <?php foreach ($log_notice['paths'] as $path) : ?>
                        <p><?php echo esc_html('Path: ' . $path); ?></p>
                    <?php endforeach; ?>
                <?php endif; ?>
                <p><?php echo esc_html('Allow the web server or PHP process to write to the listed path to restore local logging.'); ?></p>
                <?php if ($doc_url !== '') : ?>
                    <p><a href="<?php echo esc_url($doc_url); ?>" target="_blank" rel="noopener noreferrer"><?php echo esc_html__('View the fix guide', 'siem-wordpress'); ?></a></p>
                <?php endif; ?>
            </div>
            <?php
            // Intentionally NOT deleted after showing: the notice persists
            // until the directory is writable again — the refresh probe
            // (siemwp_refresh_log_storage_notice) clears it on recovery, and
            // the health-warnings telemetry reads this same transient.
        }
    }
}

// Initialize the plugin
SIEMWP::get_instance();

// Global function to manually trigger retry queue processing (for debugging)
if (!function_exists('siemwp_process_retry_queue_manual')) {
    function siemwp_process_retry_queue_manual() {
        $siemwp = SIEMWP::get_instance();
        $siemwp->process_retry_queue();
        return 'Retry queue processed';
    }
}

// Global function to check anti-collapse status (for debugging)
if (!function_exists('siemwp_check_anti_collapse_status')) {
    function siemwp_check_anti_collapse_status() {
        if (class_exists('SIEMWP_Anti_Collapse_System')) {
            $anti_collapse = SIEMWP_Anti_Collapse_System::get_instance();
            return $anti_collapse->get_stats();
        }
        return 'Anti-collapse system not loaded';
    }
}
