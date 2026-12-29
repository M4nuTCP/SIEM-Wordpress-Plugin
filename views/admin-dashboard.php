<?php
if ( ! defined( 'ABSPATH' ) ) {
    exit;
}

(function ($active_tab) {
    $alert_manager = SIEMWP_Alert_Manager::get_instance();
    $inventory_sync = SIEMWP_Inventory_Sync::get_instance();
    $static_security = SIEMWP_Static_Security::get_instance();
    $stats = $alert_manager->get_statistics();
    $alerts = $alert_manager->get_alerts(50);
    $config = get_option('siemwp_config');
    if (!is_array($config)) {
        $config = array();
    }
    $config = wp_parse_args($config, array(
        'site_id' => '',
        'paired_at' => '—',
    ));
    $sync_info = $inventory_sync->get_last_sync_info();
    $inventory_summary = $inventory_sync->get_inventory_summary();
    $heartbeat_cron_health = SIEMWP::get_instance()->get_heartbeat_cron_health();
    $heartbeat_status_ok = isset($heartbeat_cron_health['severity'])
        ? $heartbeat_cron_health['severity'] === 'ok'
        : (!empty($heartbeat_cron_health['status']) && $heartbeat_cron_health['status'] === 'ok');

    $allowed_tabs = array('dashboard', 'alerts', 'mitigation', 'hardening', 'sync', 'settings');
    $active_tab = in_array($active_tab, $allowed_tabs, true) ? $active_tab : 'dashboard';

    $tab_classes = array();
    $tab_visibility = array();

    foreach ($allowed_tabs as $tab_slug) {
        $tab_classes[$tab_slug] = $active_tab === $tab_slug ? ' active' : '';
        $tab_visibility[$tab_slug] = $active_tab === $tab_slug ? '' : ' hidden';
    }

    $unread_alerts = isset($stats['unread_alerts']) ? absint($stats['unread_alerts']) : 0;
    $total_alerts = isset($stats['total_alerts']) ? absint($stats['total_alerts']) : 0;
    $alerts_24h = isset($stats['alerts_24h']) ? absint($stats['alerts_24h']) : 0;
    $severity_counts = isset($stats['severity_counts']) && is_array($stats['severity_counts']) ? array_map('absint', $stats['severity_counts']) : [];
    $inventory_plugins_total = isset($inventory_summary['plugins_total']) ? absint($inventory_summary['plugins_total']) : 0;
    $inventory_plugins_active = isset($inventory_summary['plugins_active']) ? absint($inventory_summary['plugins_active']) : 0;
    $inventory_themes_total = isset($inventory_summary['themes_total']) ? absint($inventory_summary['themes_total']) : 0;
    $inventory_users_total = isset($inventory_summary['users_total']) ? absint($inventory_summary['users_total']) : 0;
    $inventory_plugins_updates = isset($inventory_summary['plugins_updates']) ? absint($inventory_summary['plugins_updates']) : 0;
    $inventory_themes_updates = isset($inventory_summary['themes_updates']) ? absint($inventory_summary['themes_updates']) : 0;
    $inventory_administrators = isset($inventory_summary['administrators']) ? absint($inventory_summary['administrators']) : 0;
    $hardening_settings = $static_security->get_settings();
    $hardening_login_slug = isset($hardening_settings['rename_login_slug']) ? $hardening_settings['rename_login_slug'] : SIEMWP_Static_Security::DEFAULT_LOGIN_SLUG;
    // Same URL the login filters hand out: the slug with pretty permalinks,
    // the tokenized compatibility URL without them.
    $hardening_login_url = method_exists($static_security, 'get_public_login_url')
        ? $static_security->get_public_login_url()
        : home_url('/' . $hardening_login_slug . '/');
    $login_attempt_limit = isset($hardening_settings['login_attempt_limit']) ? absint($hardening_settings['login_attempt_limit']) : 5;
    $login_lockout_minutes = isset($hardening_settings['login_lockout_minutes']) ? absint($hardening_settings['login_lockout_minutes']) : 5;
    $settings_sync_status = isset($sync_info['status']) ? strtolower((string) $sync_info['status']) : 'never';
    $settings_last_sync_text = 'Never';
    if (!empty($sync_info['timestamp'])) {
        $settings_last_sync_ts = strtotime((string) $sync_info['timestamp']);
        if (false !== $settings_last_sync_ts && $settings_last_sync_ts > 0) {
            $settings_last_sync_text = wp_date('M j, Y H:i', $settings_last_sync_ts) . ' (' . human_time_diff($settings_last_sync_ts, time()) . ' ago)';
        }
    }
    $settings_next_sync_text = 'Not scheduled';
    $settings_next_sync_ts = wp_next_scheduled('siemwp_sync_inventory');
    if ($settings_next_sync_ts) {
        $settings_next_sync_text = wp_date('M j, Y H:i', $settings_next_sync_ts) . ' (in ' . human_time_diff(time(), $settings_next_sync_ts) . ')';
    }
    $sync_status_label_map = array(
        'never' => 'Never synchronized',
        'success' => 'Synchronized',
        'pending' => 'Synchronizing',
        'failed' => 'Failed',
        'error' => 'Failed',
    );
    $sync_status_css_map = array(
        'never' => 'is-warning',
        'success' => 'is-success',
        'pending' => 'is-info',
        'failed' => 'is-danger',
        'error' => 'is-danger',
    );
    $sync_status_label = isset($sync_status_label_map[$settings_sync_status]) ? $sync_status_label_map[$settings_sync_status] : 'Unknown';
    $sync_status_css = isset($sync_status_css_map[$settings_sync_status]) ? $sync_status_css_map[$settings_sync_status] : 'is-neutral';
    $sync_tracked_assets_total = $inventory_plugins_total + $inventory_themes_total + $inventory_users_total;
    $sync_pending_updates_total = $inventory_plugins_updates + $inventory_themes_updates + (!empty($inventory_summary['wordpress_update']) ? 1 : 0);

    $severity_catalog = array(
        'critical' => array(
            'privilege_escalation',
            'roles.privilege_escalation',
            'plugin_cve',
            'plugin.vuln_match',
            'config.exposed_backup_files',
            'core_integrity_breach',
            'file_security_alert',
            'php_upload',
        ),
        'high' => array(
            'auth.bruteforce',
            'bruteforce_ip',
            'brute_force_alert',
            'users.new_admin_created',
            'new_admin_created',
            'plugin.deactivated_security',
            'security_plugin_disabled',
            'core.update_available_critical',
            'core_security_update',
            'option.siteurl_or_home_changed',
            'siteurl_changed',
            'theme_cve',
            'suspicious_upload',
            'elevated_default_role',
            'user_management_alert',
            'file_editor_alert',
            'core_update_alert',
            'suspicious_query_alert',
            'plugin_deleted',
            'theme_installed',
        ),
        'medium' => array(
            'auth.success_from_new_ip',
            'login_new_ip',
            'bruteforce_user',
            'password_reset_spike',
            'plugin.installed_or_activated',
            'plugin_activated',
            'theme_activated',
            'file.editor_usage',
            'file_editor_used',
            'file.editor_enabled',
            'restapi.sensitive_route_access',
            'rest_access_no_auth',
            'theme_changed',
            'theme_deleted',
            'user_registration_enabled',
            'email_spike',
            'directory_listing',
            'app_password_created',
            'plugin_outdated',
            'theme_outdated',
            'plugin_change_alert',
            'theme_change_alert',
            'scanner_detected_alert',
        ),
        'low' => array(
            'admin_user_exists',
            'plugin_deactivated',
            'theme_deactivated',
        ),
        'info' => array(
            'user_created',
            'user_deleted',
            'system_notification',
            'heartbeat',
            'site_paired',
            'site_unpaired',
            'plugin_installed',
            'plugin_update',
            'theme_update',
        ),
    );

    $normalize_alert_key = static function ($value) {
        if (!is_scalar($value)) {
            return '';
        }

        $normalized = strtolower(trim((string) $value));

        if ($normalized === '') {
            return '';
        }

        $normalized = preg_replace('/[^a-z0-9]+/', '_', $normalized);

        return trim((string) $normalized, '_');
    };

    $severity_by_type = array();

    foreach ($severity_catalog as $severity => $types) {
        foreach ($types as $type_key) {
            $normalized_type_key = $normalize_alert_key($type_key);
            if ($normalized_type_key !== '') {
                $severity_by_type[$normalized_type_key] = $severity;
            }
        }
    }

    $resolve_alert_severity = static function ($alert) use ($normalize_alert_key, $severity_by_type) {
        $default_severity = isset($alert['severity']) ? strtolower((string) $alert['severity']) : '';

        // The alert already says how serious it is; the catalog is only for old
        // alerts stored without a severity.
        if (in_array($default_severity, array('critical', 'high', 'medium', 'low', 'info'), true)) {
            return $default_severity;
        }

        $default_severity = 'info';

        $candidate_types = array();

        if (isset($alert['type'])) {
            $candidate_types[] = $alert['type'];
        }

        if (isset($alert['details']) && is_array($alert['details'])) {
            if (!empty($alert['details']['alert_type'])) {
                $candidate_types[] = $alert['details']['alert_type'];
            }

            if (!empty($alert['details']['action'])) {
                $candidate_types[] = $alert['details']['action'];
            }
        }

        foreach ($candidate_types as $candidate_type) {
            $normalized_candidate = $normalize_alert_key($candidate_type);

            if ($normalized_candidate !== '' && isset($severity_by_type[$normalized_candidate])) {
                return $severity_by_type[$normalized_candidate];
            }
        }

        return $default_severity;
    };
?>

<div class="wrap">
    <?php // WordPress moves the admin notices here; without it they end up inside the first (maybe hidden) tab. ?>
    <hr class="wp-header-end">
    <div class="siem-wordpress-tabs">
        <div class="siem-wordpress-tabs-brand"><?php echo esc_html__('SIEM WordPress', 'siem-wordpress'); ?></div>
        <div class="siem-wordpress-tabs-nav">
            <button type="button" class="siem-wordpress-tab<?php echo esc_attr($tab_classes['dashboard']); ?>" data-tab="dashboard"><?php echo esc_html__('Dashboard', 'siem-wordpress'); ?></button>
            <button type="button" class="siem-wordpress-tab<?php echo esc_attr($tab_classes['alerts']); ?>" data-tab="alerts"><?php echo esc_html__('Alerts', 'siem-wordpress'); ?></button>
            <button type="button" class="siem-wordpress-tab<?php echo esc_attr($tab_classes['mitigation']); ?>" data-tab="mitigation"><?php echo esc_html__('Mitigation', 'siem-wordpress'); ?></button>
            <button type="button" class="siem-wordpress-tab<?php echo esc_attr($tab_classes['hardening']); ?>" data-tab="hardening"><?php echo esc_html__('Hardening', 'siem-wordpress'); ?></button>
            <button type="button" class="siem-wordpress-tab<?php echo esc_attr($tab_classes['sync']); ?>" data-tab="sync"><?php echo esc_html__('Synchronization', 'siem-wordpress'); ?></button>
            <button type="button" class="siem-wordpress-tab<?php echo esc_attr($tab_classes['settings']); ?>" data-tab="settings"><?php echo esc_html__('Settings', 'siem-wordpress'); ?></button>
        </div>
        <div class="siem-wordpress-tabs-logo"><img src="<?php echo esc_url(plugin_dir_url(siemwp_plugin_path('siem-wordpress.php')) . 'assets/logo.svg'); ?>" alt="SIEM WordPress" /></div>
    </div>

    <div class="siem-wordpress-tab-content<?php echo esc_attr($tab_classes['dashboard']); ?> siem-wordpress-tab-grid siem-wordpress-dashboard-grid" id="tab-dashboard"<?php echo esc_attr($tab_visibility['dashboard']); ?>>
        <div class="siem-wordpress-content-wide siem-wordpress-span-full">
            <div class="card siem-wordpress-security-overview-card">
                <div class="siem-wordpress-card-header">
                    <h2><?php echo esc_html__('Security overview', 'siem-wordpress'); ?></h2>
                    <p><?php echo esc_html__('Alert volume and severity distribution across your SIEM WordPress site.', 'siem-wordpress'); ?></p>
                </div>
                <div class="siem-wordpress-stats-grid">
                    <div class="siem-wordpress-stat-card">
                        <div class="siem-wordpress-stat-label"><?php echo esc_html__('Total Alerts', 'siem-wordpress'); ?></div>
                        <div class="siem-wordpress-stat-value"><?php echo esc_html(number_format_i18n($total_alerts)); ?></div>
                        <span class="siem-wordpress-chip"><?php echo esc_html__('Historical trend', 'siem-wordpress'); ?></span>
                    </div>
                    <div class="siem-wordpress-stat-card">
                        <div class="siem-wordpress-stat-label"><?php echo esc_html__('Last 24 Hours', 'siem-wordpress'); ?></div>
                        <div class="siem-wordpress-stat-value"><?php echo esc_html(number_format_i18n($alerts_24h)); ?></div>
                        <span class="siem-wordpress-chip siem-wordpress-chip-info"><?php echo esc_html__('Recent activity', 'siem-wordpress'); ?></span>
                    </div>
                    <div class="siem-wordpress-stat-card">
                        <div class="siem-wordpress-stat-label"><?php echo esc_html__('Critical', 'siem-wordpress'); ?></div>
                        <div class="siem-wordpress-stat-value"><?php echo esc_html(number_format_i18n($severity_counts['critical'] ?? 0)); ?></div>
                        <span class="siem-wordpress-chip siem-wordpress-chip-danger"><?php echo esc_html__('Immediate attention', 'siem-wordpress'); ?></span>
                    </div>
                    <div class="siem-wordpress-stat-card">
                        <div class="siem-wordpress-stat-label"><?php echo esc_html__('High', 'siem-wordpress'); ?></div>
                        <div class="siem-wordpress-stat-value"><?php echo esc_html(number_format_i18n($severity_counts['high'] ?? 0)); ?></div>
                        <span class="siem-wordpress-chip siem-wordpress-chip-warning"><?php echo esc_html__('Priority review', 'siem-wordpress'); ?></span>
                    </div>
                    <div class="siem-wordpress-stat-card">
                        <div class="siem-wordpress-stat-label"><?php echo esc_html__('Medium', 'siem-wordpress'); ?></div>
                        <div class="siem-wordpress-stat-value"><?php echo esc_html(number_format_i18n($severity_counts['medium'] ?? 0)); ?></div>
                        <span class="siem-wordpress-chip siem-wordpress-chip-info"><?php echo esc_html__('Monitoring', 'siem-wordpress'); ?></span>
                    </div>
                    <div class="siem-wordpress-stat-card">
                        <div class="siem-wordpress-stat-label">Low</div>
                        <div class="siem-wordpress-stat-value"><?php echo esc_html(number_format_i18n($severity_counts['low'] ?? 0)); ?></div>
                        <span class="siem-wordpress-chip">Basic watch</span>
                    </div>
                    <div class="siem-wordpress-stat-card">
                        <div class="siem-wordpress-stat-label">Info</div>
                        <div class="siem-wordpress-stat-value"><?php echo esc_html(number_format_i18n($severity_counts['info'] ?? 0)); ?></div>
                        <span class="siem-wordpress-chip">Informational</span>
                    </div>
                </div>
            </div>
        </div>

        <?php
        // Calculate delivery stats
        $total_alert_count = count($alerts);
        $sent_count = count(array_filter($alerts, function($a) { return !empty($a['sent_to_siem']); }));
        $failed_count = $total_alert_count - $sent_count;
        $sent_percentage = $total_alert_count > 0 ? round(($sent_count / $total_alert_count) * 100, 1) : 0;
        $failed_percentage = $total_alert_count > 0 ? round(($failed_count / $total_alert_count) * 100, 1) : 0;
        ?>

        <div class="siem-wordpress-section-grid">
        <div class="card siem-wordpress-card-gradient siem-wordpress-delivery-card">
            <div class="siem-wordpress-card-header">
                <div>
                    <h2>Alert Delivery Status</h2>
                    <p>Monitor SIEM event delivery and act quickly on failures.</p>
                </div>
                <span class="siem-wordpress-delivery-pill <?php echo $failed_count > 0 ? 'is-issue' : 'is-healthy'; ?>">
                    <?php echo esc_html(number_format_i18n($sent_percentage, 1)); ?>% delivered
                </span>
            </div>
            <div class="siem-wordpress-delivery-grid">
                <article class="siem-wordpress-delivery-item is-sent">
                    <span class="siem-wordpress-delivery-label">Sent to SIEM</span>
                    <div class="siem-wordpress-delivery-value"><?php echo esc_html(number_format_i18n($sent_count)); ?></div>
                    <span class="siem-wordpress-delivery-percent"><?php echo esc_html(number_format_i18n($sent_percentage, 1)); ?>%</span>
                    <div class="siem-wordpress-delivery-meter" aria-hidden="true">
                        <span style="width: <?php echo esc_attr((string) $sent_percentage); ?>%;"></span>
                    </div>
                </article>

                <article class="siem-wordpress-delivery-item is-failed">
                    <span class="siem-wordpress-delivery-label">Failed / Pending</span>
                    <div class="siem-wordpress-delivery-value"><?php echo esc_html(number_format_i18n($failed_count)); ?></div>
                    <span class="siem-wordpress-delivery-percent"><?php echo esc_html(number_format_i18n($failed_percentage, 1)); ?>%</span>
                    <div class="siem-wordpress-delivery-meter" aria-hidden="true">
                        <span style="width: <?php echo esc_attr((string) $failed_percentage); ?>%;"></span>
                    </div>
                </article>
            </div>

            <?php if ($failed_count > 0): ?>
            <div class="siem-wordpress-inline-callout siem-wordpress-delivery-note">
                <strong>Note:</strong> <?php echo esc_html(number_format_i18n($failed_count)); ?> alerts failed to send.
                <a href="#tab-alerts" onclick="jQuery('.siem-wordpress-tab[data-tab=alerts]').click();">View Alerts Tab</a> to retry.
                Background retry attempts occur every hour.
            </div>
            <?php endif; ?>
        </div>

        <div class="card siem-wordpress-distribution-card">
            <div class="siem-wordpress-card-header">
                <div>
                    <h2>Alert Distribution (24h)</h2>
                    <p>Understand how recent alerts are distributed by severity.</p>
                </div>
                <span class="siem-wordpress-chip siem-wordpress-chip-info"><?php echo esc_html(number_format_i18n($alerts_24h)); ?> alerts</span>
            </div>
            <div class="siem-wordpress-distribution-list">
                <?php
                $severity_order = array('critical', 'high', 'medium', 'low');
                foreach ($severity_order as $severity):
                    $count = isset($severity_counts[$severity]) ? absint($severity_counts[$severity]) : 0;
                    $percentage = $alerts_24h > 0 ? round(($count / $alerts_24h) * 100, 1) : 0;
                    $severity_class = sanitize_html_class($severity);
                ?>
                    <article class="siem-wordpress-distribution-item">
                        <div class="siem-wordpress-distribution-head">
                            <span class="siem-wordpress-severity-badge siem-wordpress-<?php echo esc_attr($severity_class); ?>">
                                <?php echo esc_html(ucfirst($severity)); ?>
                            </span>
                            <span class="siem-wordpress-distribution-count"><?php echo esc_html(number_format_i18n($count)); ?></span>
                        </div>
                        <div class="siem-wordpress-distribution-meter" aria-hidden="true">
                            <span class="siem-wordpress-<?php echo esc_attr($severity_class); ?>" style="width: <?php echo esc_attr((string) $percentage); ?>%;"></span>
                        </div>
                        <div class="siem-wordpress-distribution-percent"><?php echo esc_html(number_format_i18n($percentage, 1)); ?>%</div>
                    </article>
                <?php endforeach; ?>
            </div>
        </div>

        <div class="card siem-wordpress-card-columns siem-wordpress-system-card">
            <div class="siem-wordpress-card-header">
                <div>
                    <h2>System Status</h2>
                    <p>Review connectivity, synchronization, and active modules.</p>
                </div>
                <span class="siem-wordpress-chip <?php echo ($sync_info['status'] === 'success') ? 'siem-wordpress-chip-info' : 'siem-wordpress-chip-warning'; ?>">
                    <?php echo ($sync_info['status'] === 'success') ? 'Operational' : 'Needs review'; ?>
                </span>
            </div>
            <div class="siem-wordpress-system-grid">
                <div class="siem-wordpress-system-row">
                    <span class="siem-wordpress-system-label">SIEM Connection</span>
                    <span class="siem-wordpress-system-value">
                        <span class="siem-wordpress-status-indicator siem-wordpress-status-connected"></span>
                        Connected
                    </span>
                </div>
                <div class="siem-wordpress-system-row">
                    <span class="siem-wordpress-system-label">Site ID</span>
                    <code class="siem-wordpress-system-code"><?php echo esc_html($config['site_id']); ?></code>
                </div>
                <div class="siem-wordpress-system-row">
                    <span class="siem-wordpress-system-label">Connected Since</span>
                    <span class="siem-wordpress-system-value"><?php echo esc_html($config['paired_at']); ?></span>
                </div>
                <div class="siem-wordpress-system-row">
                    <span class="siem-wordpress-system-label">Last Sync</span>
                    <span class="siem-wordpress-system-value">
                        <?php if ($sync_info['status'] === 'never'): ?>
                            Never synchronized
                        <?php else: ?>
                            <?php
                            $sync_ts = strtotime($sync_info['timestamp']);
                            echo esc_html($sync_ts ? human_time_diff($sync_ts, time()) . ' ago' : 'Unknown');
                            ?>
                            <span class="siem-wordpress-system-sync <?php echo ($sync_info['status'] === 'success') ? 'is-ok' : 'is-error'; ?>">
                                <?php echo ($sync_info['status'] === 'success') ? 'OK' : 'Error'; ?>
                            </span>
                        <?php endif; ?>
                    </span>
                </div>
                <div class="siem-wordpress-system-row">
                    <span class="siem-wordpress-system-label">Heartbeat / WP-Cron</span>
                    <span class="siem-wordpress-system-value">
                        <span class="siem-wordpress-system-sync <?php echo $heartbeat_status_ok ? 'is-ok' : 'is-error'; ?>">
                            <?php echo esc_html($heartbeat_cron_health['label']); ?>
                        </span>
                        <?php if (!$heartbeat_status_ok && !empty($heartbeat_cron_health['doc_url'])): ?>
                            <a href="<?php echo esc_url($heartbeat_cron_health['doc_url']); ?>" target="_blank" rel="noopener noreferrer">
                                Setup guide
                            </a>
                        <?php endif; ?>
                    </span>
                </div>
                <div class="siem-wordpress-system-row">
                    <span class="siem-wordpress-system-label">Detection Modules</span>
                    <span class="siem-wordpress-system-value">10 Active</span>
                </div>
            </div>
        </div>
        </div>
    </div>

    <div class="siem-wordpress-tab-content<?php echo esc_attr($tab_classes['alerts']); ?>" id="tab-alerts"<?php echo esc_attr($tab_visibility['alerts']); ?>>
        <div class="siem-wordpress-alert-controls">
            <button type="button" class="button" onclick="siemwpMarkAllViewed()">Mark All as Viewed</button>
            <button type="button" class="button" onclick="siemwpClearAlerts()">Clear All</button>
            <?php 
            $failed_alerts = array_filter($alerts, function($a) { return !$a['sent_to_siem']; });
            if (count($failed_alerts) > 0): 
            ?>
            <button type="button" class="button button-primary" id="retry-all-failed-btn" onclick="siemwpRetryAllFailedAlerts()">
                Retry All Failed (<?php echo esc_html(number_format_i18n(count($failed_alerts))); ?>)
            </button>
            <?php endif; ?>
        </div>
        
        <?php if (empty($alerts)): ?>
            <div class="siem-wordpress-no-alerts">
                <p>No security alerts detected yet.</p>
            </div>
        <?php else: ?>
            <div class="siem-wordpress-alerts-container">
                <?php foreach ($alerts as $alert): ?>
                    <?php
                    $alert_id = isset($alert['id']) ? $alert['id'] : '';
                    $alert_severity = sanitize_html_class($resolve_alert_severity($alert));
                    $alert_status = isset($alert['status']) ? sanitize_html_class($alert['status']) : '';
                    ?>
                    <div class="siem-wordpress-alert siem-wordpress-alert-<?php echo esc_attr($alert_severity); ?> <?php echo esc_attr($alert_status); ?>" data-alert-id="<?php echo esc_attr($alert_id); ?>">
                        <div class="siem-wordpress-alert-header">
                            <span class="siem-wordpress-alert-title"><?php echo esc_html($alert['title']); ?></span>
                            <span class="siem-wordpress-alert-time"><?php
                                $alert_ts = strtotime($alert['timestamp']);
                                echo esc_html($alert_ts ? human_time_diff($alert_ts, time()) . ' ago' : '');
                            ?></span>
                        </div>
                        <div class="siem-wordpress-alert-message">
                            <?php echo esc_html($alert['message']); ?>
                        </div>
                        <div class="siem-wordpress-alert-details">
                            <details>
                                <summary>View Details</summary>
                                <pre><?php echo esc_html(json_encode($alert['details'], JSON_PRETTY_PRINT)); ?></pre>
                            </details>
                        </div>
                        <div class="siem-wordpress-alert-actions">
                            <?php if ($alert['status'] === 'new'): ?>
                                <button type="button" class="button button-small" onclick="siemwpMarkViewed('<?php echo esc_js($alert_id); ?>')">Mark as Viewed</button>
                            <?php endif; ?>
                            
                            <?php if ($alert['sent_to_siem']): ?>
                                <span class="siem-wordpress-siem-status" title="Sent at: <?php echo esc_attr(isset($alert['sent_at']) ? $alert['sent_at'] : 'Unknown'); ?>">
                                    Sent to SIEM
                                </span>
                            <?php else: ?>
                                <span class="siem-wordpress-siem-status" style="background: #DC2626; color: #FFFFFF;">
                                    Not Sent
                                </span>
                                <button type="button" class="button button-small button-primary" id="retry-<?php echo esc_attr($alert_id); ?>" onclick="siemwpRetryAlert('<?php echo esc_js($alert_id); ?>')">
                                    Retry Send
                                </button>
                                <?php if (isset($alert['retry_count']) && $alert['retry_count'] > 0): ?>
                                    <small style="color: #94A3B8;">Retries: <?php echo esc_html(number_format_i18n(absint($alert['retry_count']))); ?></small>
                                <?php endif; ?>
                                <?php if (isset($alert['last_error'])): ?>
                                    <small style="color: #DC2626;" title="<?php echo esc_attr($alert['last_error']); ?>">
                                        Error: <?php echo esc_html(substr($alert['last_error'], 0, 50)); ?>...
                                    </small>
                                <?php endif; ?>
                            <?php endif; ?>
                        </div>
                    </div>
                <?php endforeach; ?>
            </div>
        <?php endif; ?>
    </div>
    
    <div class="siem-wordpress-tab-content<?php echo esc_attr($tab_classes['mitigation']); ?>" id="tab-mitigation"<?php echo esc_attr($tab_visibility['mitigation']); ?>>
        <?php include siemwp_plugin_path('views/admin-mitigation.php'); ?>
    </div>

    <div class="siem-wordpress-tab-content<?php echo esc_attr($tab_classes['hardening']); ?> siem-wordpress-tab-grid" id="tab-hardening"<?php echo esc_attr($tab_visibility['hardening']); ?>>
        <div class="siem-wordpress-content-wide siem-wordpress-span-full">
            <?php
            $hardening_toggles = array(
                'disable_xmlrpc' => __('XML-RPC', 'siem-wordpress'),
                'restrict_rest_api' => __('REST API', 'siem-wordpress'),
                'rename_login_enabled' => __('Login URL', 'siem-wordpress'),
                'block_user_enumeration' => __('User enumeration', 'siem-wordpress'),
                'protect_common_paths' => __('Common paths', 'siem-wordpress'),
                'limit_login_attempts' => __('Login attempts', 'siem-wordpress'),
                'hide_wp_version' => __('Hide WP Version', 'siem-wordpress'),
                'hide_login_errors' => __('Login enumeration', 'siem-wordpress'),
            );
            $hardening_enabled = array_filter($hardening_toggles, function ($key) use ($hardening_settings) {
                return !empty($hardening_settings[$key]);
            }, ARRAY_FILTER_USE_KEY);
            $hardening_enabled_count = count($hardening_enabled);
            ?>

            <div class="siem-wordpress-hardening-shell siem-wordpress-span-full">
                <div class="siem-wordpress-section-head siem-wordpress-hardening-config-head">
                    <div>
                        <h2>Hardening</h2>
                        <p class="siem-wordpress-muted">Enable the protections you need. Changes apply immediately.</p>
                    </div>
                    <div class="siem-wordpress-hardening-config-meta">
                        <span class="siem-wordpress-hardening-pill siem-wordpress-hardening-pill--soft">
                            <?php echo esc_html($hardening_enabled_count); ?>/<?php echo esc_html(count($hardening_toggles)); ?> enabled
                        </span>
                        <span class="siem-wordpress-hardening-pill">
                            <span>Login path</span>
                            <code><?php echo esc_html($hardening_login_slug); ?></code>
                        </span>
                    </div>
                </div>
                <?php settings_errors('siemwp_hardening_messages'); ?>
                <div class="siem-wordpress-hardening-config-form">
                    <form method="post" action="<?php echo esc_url(admin_url('admin.php?page=siem-wordpress&tab=hardening')); ?>">
                        <?php wp_nonce_field('siemwp_hardening_save', 'siemwp_hardening_nonce'); ?>
                        <?php $static_security->render_settings_fields($hardening_settings, $hardening_login_slug, $hardening_login_url); ?>
                        <?php submit_button(__('Save Changes', 'siem-wordpress')); ?>
                    </form>
                </div>
            </div>

        </div>
    </div>
        <div class="siem-wordpress-tab-content<?php echo esc_attr($tab_classes['sync']); ?> siem-wordpress-tab-grid" id="tab-sync"<?php echo esc_attr($tab_visibility['sync']); ?>>
        <div class="siem-wordpress-sync-shell">
            <section class="card siem-wordpress-sync-panel">
                <header class="siem-wordpress-sync-header">
                    <div>
                        <h2>Inventory Synchronization</h2>
                        <p>Inventory is synchronized automatically after plugin, theme, or core changes and reconciled daily with the SIEM.</p>
                    </div>
                    <span class="siem-wordpress-sync-pill <?php echo esc_attr($sync_status_css); ?>"><?php echo esc_html($sync_status_label); ?></span>
                </header>

                <div class="siem-wordpress-sync-rows">
                    <div class="siem-wordpress-sync-row">
                        <span class="sync-label">Status</span>
                        <span class="sync-value"><?php echo esc_html($sync_status_label); ?></span>
                    </div>
                    <div class="siem-wordpress-sync-row">
                        <span class="sync-label">Last sync</span>
                        <span class="sync-value"><?php echo esc_html($settings_last_sync_text); ?></span>
                    </div>
                    <div class="siem-wordpress-sync-row">
                        <span class="sync-label">Next scheduled sync</span>
                        <span class="sync-value"><?php echo esc_html($settings_next_sync_text); ?></span>
                    </div>
                    <div class="siem-wordpress-sync-row">
                        <span class="sync-label">Automatic frequency</span>
                        <span class="sync-value">Daily reconciliation plus event-driven syncs</span>
                    </div>
                </div>



                <div class="siem-wordpress-sync-subpanel">
                    <h3>Coverage Snapshot</h3>
                    <div class="siem-wordpress-sync-mini-grid is-compact">
                        <div class="siem-wordpress-sync-mini-item">
                            <span class="mini-label">Tracked assets</span>
                            <span class="mini-value"><?php echo esc_html(number_format_i18n($sync_tracked_assets_total)); ?></span>
                        </div>
                        <div class="siem-wordpress-sync-mini-item">
                            <span class="mini-label">Pending updates</span>
                            <span class="mini-value"><?php echo esc_html(number_format_i18n($sync_pending_updates_total)); ?></span>
                        </div>
                        <div class="siem-wordpress-sync-mini-item">
                            <span class="mini-label">Admins tracked</span>
                            <span class="mini-value"><?php echo esc_html(number_format_i18n($inventory_administrators)); ?></span>
                        </div>
                        <div class="siem-wordpress-sync-mini-item">
                            <span class="mini-label">Transport</span>
                            <span class="mini-value">Secure SIEM API</span>
                        </div>
                    </div>
                </div>
            </section>


            <?php
                $au_plugins_on = get_option( 'siemwp_auto_update_plugins', '0' ) === '1';
                $au_themes_on  = get_option( 'siemwp_auto_update_themes',  '0' ) === '1';
                $au_any_on     = $au_plugins_on || $au_themes_on;
            ?>
            <style>
            .siem-wordpress-autoupdate-status{display:flex;align-items:center;gap:10px;padding:12px 16px;border-radius:8px;margin-bottom:16px;font-size:14px;font-weight:500;flex-wrap:wrap;}
            .siem-wordpress-autoupdate-status.is-active{background:rgba(22,163,74,.10);color:#16A34A;border:1px solid rgba(22,163,74,.20);}
            .siem-wordpress-autoupdate-status.is-inactive{background:#F1F5F9;color:#475569;border:1px solid #E2E8F0;}
            .siem-wordpress-autoupdate-dot{width:10px;height:10px;border-radius:50%;flex-shrink:0;}
            .siem-wordpress-autoupdate-status strong{flex:1;min-width:0;}
            .is-active .siem-wordpress-autoupdate-dot{background:#16A34A;}
            .is-inactive .siem-wordpress-autoupdate-dot{background:#94A3B8;}
            .siem-wordpress-autoupdate-badge{background:rgba(0,0,0,.1);padding:2px 8px;border-radius:99px;font-size:12px;font-weight:600;}
            </style>
            <section class="card siem-wordpress-sync-panel">
                <header class="siem-wordpress-sync-header">
                    <div>
                        <h2><?php esc_html_e( 'Automatic updates managed from the panel', 'siem-wordpress' ); ?></h2>
                        <p><?php esc_html_e( 'Updates of the other plugins and themes of this site that your SIEM WordPress panel applies. The WordPress preferences are independent.', 'siem-wordpress' ); ?></p>
                    </div>
                    <span id="siem-wordpress-au-pill" class="siem-wordpress-sync-pill <?php echo $au_any_on ? 'is-success' : 'is-neutral'; ?>">
                        <?php echo $au_any_on ? esc_html__( 'Active', 'siem-wordpress' ) : esc_html__( 'Inactive', 'siem-wordpress' ); ?>
                    </span>
                </header>

                <div id="siem-wordpress-autoupdate-status-banner" class="siem-wordpress-autoupdate-status <?php echo $au_any_on ? 'is-active' : 'is-inactive'; ?>">
                    <span class="siem-wordpress-autoupdate-dot" aria-hidden="true"></span>
                    <strong id="siem-wordpress-autoupdate-status-text">
                        <?php echo $au_any_on ? esc_html__( 'Panel-managed updates are ON', 'siem-wordpress' ) : esc_html__( 'Panel-managed updates are OFF', 'siem-wordpress' ); ?>
                    </strong>
                    <span id="siem-wordpress-autoupdate-badge-plugins" class="siem-wordpress-autoupdate-badge" style="<?php echo $au_plugins_on ? '' : 'display:none;'; ?>"><?php esc_html_e( 'Plugins', 'siem-wordpress' ); ?></span>
                    <span id="siem-wordpress-autoupdate-badge-themes"  class="siem-wordpress-autoupdate-badge" style="<?php echo $au_themes_on  ? '' : 'display:none;'; ?>"><?php esc_html_e( 'Themes', 'siem-wordpress' ); ?></span>
                </div>

                <div class="siem-wordpress-sync-rows">
                    <div class="siem-wordpress-sync-row" style="align-items:center;">
                        <span class="sync-label"><?php esc_html_e( 'Plugins', 'siem-wordpress' ); ?></span>
                        <label class="siem-wordpress-switch siem-wordpress-switch-readonly" style="margin:0;pointer-events:none;opacity:0.6;">
                            <input type="checkbox" id="siem-wordpress-auto-update-plugins" aria-label="<?php esc_attr_e( 'Panel-managed plugin updates', 'siem-wordpress' ); ?>" <?php checked( $au_plugins_on ); ?> disabled />
                            <span class="siem-wordpress-slider"></span>
                        </label>
                    </div>
                    <div class="siem-wordpress-sync-row" style="align-items:center;">
                        <span class="sync-label"><?php esc_html_e( 'Themes', 'siem-wordpress' ); ?></span>
                        <label class="siem-wordpress-switch siem-wordpress-switch-readonly" style="margin:0;pointer-events:none;opacity:0.6;">
                            <input type="checkbox" id="siem-wordpress-auto-update-themes" aria-label="<?php esc_attr_e( 'Panel-managed theme updates', 'siem-wordpress' ); ?>" <?php checked( $au_themes_on ); ?> disabled />
                            <span class="siem-wordpress-slider"></span>
                        </label>
                    </div>
                </div>

                <div style="margin:14px 0 0;padding:10px 12px;background:rgba(2,132,199,.08);border:1px solid rgba(2,132,199,.18);border-radius:6px;display:flex;align-items:center;gap:8px;">
                    <span style="font-size:12px;color:#075985;line-height:1.5;">
                        <?php esc_html_e( 'Manage these updates in the System tab of this site in your SIEM WordPress panel. Turning them off or excluding a component there does not turn off the updates you have enabled in WordPress.', 'siem-wordpress' ); ?>
                    </span>
                </div>

                <p style="margin:12px 0 0;">
                    <?php esc_html_e( 'The SIEM WordPress plugin itself never updates automatically: install each new version by hand.', 'siem-wordpress' ); ?>
                    <a href="https://github.com/M4nuTCP/SIEM-Wordpress-Plugin/releases/latest" target="_blank" rel="noopener noreferrer"><?php esc_html_e( 'Download the latest release', 'siem-wordpress' ); ?></a>
                </p>
            </section>

            <?php if (!empty($inventory_summary)): ?>
            <section class="card siem-wordpress-sync-panel siem-wordpress-sync-panel-wide siem-wordpress-inventory-summary-card">
                <header class="siem-wordpress-sync-header">
                    <div>
                        <h2>Current Inventory Snapshot</h2>
                        <p>Latest synchronized components and update posture.</p>
                    </div>
                    <span class="siem-wordpress-sync-pill is-info">Live data</span>
                </header>

                <div class="siem-wordpress-sync-mini-grid is-compact">
                    <div class="siem-wordpress-sync-mini-item">
                        <span class="mini-label">Total plugins</span>
                        <span class="mini-value"><?php echo esc_html(number_format_i18n($inventory_plugins_total)); ?></span>
                    </div>
                    <div class="siem-wordpress-sync-mini-item">
                        <span class="mini-label">Active plugins</span>
                        <span class="mini-value"><?php echo esc_html(number_format_i18n($inventory_plugins_active)); ?></span>
                    </div>
                    <div class="siem-wordpress-sync-mini-item">
                        <span class="mini-label">Themes</span>
                        <span class="mini-value"><?php echo esc_html(number_format_i18n($inventory_themes_total)); ?></span>
                    </div>
                    <div class="siem-wordpress-sync-mini-item">
                        <span class="mini-label">Users</span>
                        <span class="mini-value"><?php echo esc_html(number_format_i18n($inventory_users_total)); ?></span>
                    </div>
                </div>

                <table class="wp-list-table widefat siem-wordpress-sync-table">
                    <thead>
                        <tr>
                            <th>Component</th>
                            <th>Version</th>
                            <th>Update Status</th>
                        </tr>
                    </thead>
                    <tbody>
                        <tr>
                            <td><strong>WordPress Core</strong></td>
                            <td><?php echo esc_html($inventory_summary['wordpress_version'] ?? 'Unknown'); ?></td>
                            <td>
                                <?php $core_update_available = !empty($inventory_summary['wordpress_update']); ?>
                                <span class="siem-wordpress-sync-badge <?php echo esc_attr($core_update_available ? 'is-warning' : 'is-success'); ?>">
                                    <?php echo esc_html($core_update_available ? 'Update available' : 'Up to date'); ?>
                                </span>
                            </td>
                        </tr>
                        <tr>
                            <td><strong>PHP</strong></td>
                            <td><?php echo esc_html($inventory_summary['php_version'] ?? 'Unknown'); ?></td>
                            <td><span class="siem-wordpress-sync-badge is-neutral">Informational</span></td>
                        </tr>
                        <tr>
                            <td><strong>Plugins</strong></td>
                            <td><?php echo esc_html(number_format_i18n($inventory_plugins_active)); ?> / <?php echo esc_html(number_format_i18n($inventory_plugins_total)); ?> active</td>
                            <td>
                                <?php $plugins_have_updates = !empty($inventory_summary['plugins_updates']); ?>
                                <span class="siem-wordpress-sync-badge <?php echo esc_attr($plugins_have_updates ? 'is-warning' : 'is-success'); ?>">
                                    <?php
                                    echo esc_html(
                                        $plugins_have_updates
                                            ? number_format_i18n($inventory_plugins_updates) . ' updates available'
                                            : 'All up to date'
                                    );
                                    ?>
                                </span>
                            </td>
                        </tr>
                        <tr>
                            <td><strong>Themes</strong></td>
                            <td><?php echo esc_html(number_format_i18n($inventory_themes_total)); ?> installed</td>
                            <td>
                                <?php $themes_have_updates = !empty($inventory_summary['themes_updates']); ?>
                                <span class="siem-wordpress-sync-badge <?php echo esc_attr($themes_have_updates ? 'is-warning' : 'is-success'); ?>">
                                    <?php
                                    echo esc_html(
                                        $themes_have_updates
                                            ? number_format_i18n($inventory_themes_updates) . ' updates available'
                                            : 'All up to date'
                                    );
                                    ?>
                                </span>
                            </td>
                        </tr>
                        <tr>
                            <td><strong>Administrators</strong></td>
                            <td><?php echo esc_html(number_format_i18n($inventory_administrators)); ?> users</td>
                            <td><span class="siem-wordpress-sync-badge is-neutral">Inventory only</span></td>
                        </tr>
                    </tbody>
                </table>
            </section>
            <?php endif; ?>
        </div>
    </div>

    <div class="siem-wordpress-tab-content<?php echo esc_attr($tab_classes['settings']); ?> siem-wordpress-tab-grid" id="tab-settings"<?php echo esc_attr($tab_visibility['settings']); ?>>
        <div class="siem-wordpress-settings-shell">
            <?php include siemwp_plugin_path('views/admin-backend-settings.php'); ?>
            <section class="card siem-wordpress-settings-panel siem-wordpress-settings-panel-main">
                <header class="siem-wordpress-settings-header">
                    <div>
                        <h2 data-siem-wordpress-i18n="settings.connection_title">Connection</h2>
                        <p data-siem-wordpress-i18n="settings.connection_subtitle">SIEM connection details and quick actions.</p>
                    </div>
                    <span class="siem-wordpress-settings-pill siem-wordpress-settings-pill-online" data-siem-wordpress-i18n="settings.connected_pill">Connected</span>
                </header>

                <div class="siem-wordpress-settings-details">
                    <div class="siem-wordpress-settings-row">
                        <span class="siem-wordpress-settings-label" data-siem-wordpress-i18n="settings.status_label">Status</span>
                        <span class="siem-wordpress-settings-value">
                            <span class="siem-wordpress-status-indicator siem-wordpress-status-connected"></span>
                            <strong data-siem-wordpress-i18n="settings.connected_to_siem">Connected to SIEM</strong>
                        </span>
                    </div>
                    <div class="siem-wordpress-settings-row">
                        <span class="siem-wordpress-settings-label" data-siem-wordpress-i18n="settings.site_id_label">Site ID</span>
                        <code class="siem-wordpress-settings-code"><?php echo esc_html($config['site_id']); ?></code>
                    </div>
                    <div class="siem-wordpress-settings-row">
                        <span class="siem-wordpress-settings-label" data-siem-wordpress-i18n="settings.paired_since_label">Paired since</span>
                        <span class="siem-wordpress-settings-value"><?php echo esc_html($config['paired_at']); ?></span>
                    </div>
                    <div class="siem-wordpress-settings-row">
                        <span class="siem-wordpress-settings-label" data-siem-wordpress-i18n="settings.plugin_version_label">Plugin version</span>
                        <span class="siem-wordpress-settings-value">v<?php echo esc_html(SIEMWP_VERSION); ?></span>
                    </div>
                    <div class="siem-wordpress-settings-row">
                        <span class="siem-wordpress-settings-label" data-siem-wordpress-i18n="settings.snapshot_last_sync">Last sync</span>
                        <span class="siem-wordpress-settings-value"><?php echo esc_html($settings_last_sync_text); ?></span>
                    </div>
                    <div class="siem-wordpress-settings-row">
                        <span class="siem-wordpress-settings-label" data-siem-wordpress-i18n="settings.snapshot_next_sync">Next sync</span>
                        <span class="siem-wordpress-settings-value"><?php echo esc_html($settings_next_sync_text); ?></span>
                    </div>
                </div>

                <div class="siem-wordpress-settings-actions">
                    <div class="siem-wordpress-settings-action-card">
                        <h3 data-siem-wordpress-i18n="settings.connection_test_title">Connection test</h3>
                        <p data-siem-wordpress-i18n="settings.connection_test_desc">Verify SIEM connectivity.</p>
                        <div class="siem-wordpress-settings-action-row">
                            <button type="button" class="button button-primary" onclick="siemwpTestConnection()" data-siem-wordpress-i18n="settings.connection_test_button">Test Connection</button>
                            <span id="connection-test-result"></span>
                        </div>
                    </div>

                    <div class="siem-wordpress-settings-action-card">
                        <h3 data-siem-wordpress-i18n="settings.language_title">Language</h3>
                        <p data-siem-wordpress-i18n="settings.language_desc">Choose the display language of the plugin admin pages.</p>
                        <div class="siem-wordpress-settings-action-row siem-wordpress-language-row">
                            <button type="button" class="button siem-wordpress-language-option" data-siem-wordpress-lang="es">Español</button>
                            <button type="button" class="button siem-wordpress-language-option" data-siem-wordpress-lang="en">English</button>
                        </div>
                    </div>

                    <div class="siem-wordpress-settings-action-card siem-wordpress-settings-action-danger">
                        <h3 data-siem-wordpress-i18n="settings.disconnect_title">Disconnect</h3>
                        <p data-siem-wordpress-i18n="settings.disconnect_desc">This removes the site from SIEM monitoring.</p>
                        <div class="siem-wordpress-settings-action-row">
                            <button type="button" class="button button-secondary" onclick="siemwpUnpair()" data-siem-wordpress-i18n="settings.disconnect_button">Disconnect</button>
                        </div>
                    </div>
                </div>
            </section>
        </div>
    </div>

</div>
<?php
})(isset($active_tab) ? $active_tab : 'dashboard');
