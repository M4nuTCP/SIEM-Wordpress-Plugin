<?php
if ( ! defined( 'ABSPATH' ) ) {
    exit;
}

call_user_func(
    static function () {
        $mitigation_manager = SIEMWP_Mitigation_Manager::get_instance();
        $stats = $mitigation_manager->get_statistics();
        $blocked_ips = $mitigation_manager->get_blocked_ips();
        $local_whitelist = $mitigation_manager->get_whitelist();
        $whitelist = siemwp_get_effective_whitelist();
        $rules = $mitigation_manager->get_mitigation_rules();
        $sync_info = $mitigation_manager->get_last_sync_info();

        // Read-only snapshot of how the plugin resolves client IPs
        // (Cloudflare detection, panel mode, own proxies). Missing helpers or
        // any failure simply hide the card.
        $ip_report = null;
        $ip_seen   = '';
        if ( function_exists( 'siemwp_get_ip_resolution_report' ) ) {
            try {
                $ip_report = siemwp_get_ip_resolution_report();
                if ( function_exists( 'siemwp_resolve_client_ip' ) ) {
                    $ip_seen = (string) siemwp_resolve_client_ip();
                }
            } catch ( \Throwable $e ) {
                $ip_report = null;
            }
        }
        if ( ! is_array( $ip_report ) ) {
            $ip_report = null;
        }
        ?>


<div class="siem-wordpress-mitigation-wrap">
    
    <div class="siem-wordpress-mitigation-tabs">
        <button type="button" class="siem-wordpress-mitigation-tab active" data-tab="mitigation-overview">Overview</button>
        <button type="button" class="siem-wordpress-mitigation-tab" data-tab="mitigation-blocked">Blocked IPs</button>
        <button type="button" class="siem-wordpress-mitigation-tab" data-tab="mitigation-whitelist">Whitelist</button>
        <button type="button" class="siem-wordpress-mitigation-tab" data-tab="mitigation-rules">Mitigation Rules</button>
    </div>
    
    <div class="siem-wordpress-mitigation-content active" id="mitigation-tab-mitigation-overview">
        <div class="siem-wordpress-stats-grid">
            <div class="siem-wordpress-stat-card">
                <div class="siem-wordpress-stat-value"><?php echo esc_html( $stats['total_blocked'] ); ?></div>
                <div class="siem-wordpress-stat-label">Blocked IPs</div>
            </div>
            <div class="siem-wordpress-stat-card">
                <div class="siem-wordpress-stat-value"><?php echo esc_html( $stats['blocks_by_source']['auto_block'] ?? 0 ); ?></div>
                <div class="siem-wordpress-stat-label">Auto-blocked</div>
            </div>
            <div class="siem-wordpress-stat-card">
                <div class="siem-wordpress-stat-value"><?php echo esc_html( $stats['whitelisted'] ); ?></div>
                <div class="siem-wordpress-stat-label">Whitelisted</div>
            </div>
            <div class="siem-wordpress-stat-card">
                <div class="siem-wordpress-stat-value"><?php echo esc_html( $stats['active_rules'] ); ?></div>
                <div class="siem-wordpress-stat-label">Active Rules</div>
            </div>
        </div>
        
        <div class="siem-wordpress-card">
            <h2>Mitigation Status</h2>
            <table class="siem-wordpress-table">
                <tbody>
                    <tr>
                        <td><strong>Blocking Status:</strong></td>
                        <td>
                            <?php if ($stats['php_blocking_active']): ?>
                                <span class="siem-wordpress-badge siem-wordpress-badge-success">Active and Operational</span>
                            <?php else: ?>
                                <span class="siem-wordpress-badge siem-wordpress-badge-danger">Inactive</span>
                            <?php endif; ?>
                        </td>
                    </tr>
                    <tr>
                        <td><strong>Last Synchronization:</strong></td>
                        <td>
                            <?php if ($sync_info['status'] === 'never'): ?>
                                <span style="color: #D97706;">Never synchronized</span>
                            <?php else: ?>
                                <?php
                                $mit_sync_ts = strtotime( $sync_info['timestamp'] );
                                echo esc_html( $mit_sync_ts ? human_time_diff( $mit_sync_ts, time() ) . ' ago' : 'Unknown' );
                                ?>
                            <?php endif; ?>
                        </td>
                    </tr>
                    <tr>
                        <td><strong>Automatic Sync:</strong></td>
                        <td>Every 24 hours (automatic)</td>
                    </tr>
                </tbody>
            </table>
        </div>

        <?php if ( null !== $ip_report ) : ?>
            <?php
            $ip_mode         = isset( $ip_report['mode'] ) ? (string) $ip_report['mode'] : 'auto';
            $ip_behind_cf    = ! empty( $ip_report['behind_cloudflare'] );
            $ip_cf_share     = ( isset( $ip_report['cf_share'] ) && is_numeric( $ip_report['cf_share'] ) ) ? (float) $ip_report['cf_share'] : null;
            $ip_sample       = isset( $ip_report['sample'] ) ? (int) $ip_report['sample'] : 0;
            $ip_proxies      = isset( $ip_report['proxies_count'] ) ? (int) $ip_report['proxies_count'] : 0;
            $ip_mode_labels  = array(
                'auto' => __( 'Automatic', 'siem-wordpress' ),
                'on'   => __( 'Always Cloudflare', 'siem-wordpress' ),
                'off'  => __( 'Off (Cloudflare headers ignored)', 'siem-wordpress' ),
            );
            $ip_mode_label   = isset( $ip_mode_labels[ $ip_mode ] ) ? $ip_mode_labels[ $ip_mode ] : $ip_mode;
            ?>
            <div class="siem-wordpress-card siem-wordpress-card-spaced">
                <h2><?php esc_html_e( 'IP detection', 'siem-wordpress' ); ?></h2>
                <p style="margin-bottom: 12px;"><?php esc_html_e( 'How this site identifies the real visitor IP. Managed from the SIEM WordPress panel; HTTPS detection is not affected.', 'siem-wordpress' ); ?></p>
                <table class="siem-wordpress-table">
                    <tbody>
                        <tr>
                            <td><strong><?php esc_html_e( 'Mode:', 'siem-wordpress' ); ?></strong></td>
                            <td><?php echo esc_html( $ip_mode_label ); ?></td>
                        </tr>
                        <tr>
                            <td><strong><?php esc_html_e( 'Cloudflare detected:', 'siem-wordpress' ); ?></strong></td>
                            <td>
                                <?php if ( $ip_behind_cf ) : ?>
                                    <span class="siem-wordpress-badge siem-wordpress-badge-success"><?php esc_html_e( 'Yes', 'siem-wordpress' ); ?></span>
                                <?php else : ?>
                                    <span class="siem-wordpress-badge"><?php esc_html_e( 'No', 'siem-wordpress' ); ?></span>
                                <?php endif; ?>
                                <?php if ( null !== $ip_cf_share && $ip_sample > 0 ) : ?>
                                    <?php
                                    printf(
                                        /* translators: 1: percentage of requests, 2: number of sampled requests. */
                                        esc_html__( '%1$s%% of %2$s sampled requests in the last 24 hours', 'siem-wordpress' ),
                                        esc_html( number_format_i18n( $ip_cf_share * 100, 0 ) ),
                                        esc_html( number_format_i18n( $ip_sample ) )
                                    );
                                    ?>
                                <?php endif; ?>
                            </td>
                        </tr>
                        <tr>
                            <td><strong><?php esc_html_e( 'Own proxies:', 'siem-wordpress' ); ?></strong></td>
                            <td><?php echo esc_html( number_format_i18n( $ip_proxies ) ); ?></td>
                        </tr>
                        <?php if ( '' !== $ip_seen ) : ?>
                            <tr>
                                <td><strong><?php esc_html_e( 'IP the plugin sees for you:', 'siem-wordpress' ); ?></strong></td>
                                <td><code><?php echo esc_html( $ip_seen ); ?></code></td>
                            </tr>
                        <?php endif; ?>
                    </tbody>
                </table>
            </div>
        <?php endif; ?>
    </div>

    <div class="siem-wordpress-mitigation-content" id="mitigation-tab-mitigation-blocked" style="display: none;">
        <div class="siem-wordpress-card">
            <h2>Manual IP Blocking</h2>
            <form id="manual-block-form" class="siem-wordpress-form-inline">
                <input type="hidden" name="nonce" value="<?php echo esc_attr( wp_create_nonce( 'siemwp_nonce' ) ); ?>" />
                <input type="text" id="block-ip" placeholder="IP or CIDR range (e.g., 192.0.2.0/24)" />
                <input type="text" id="block-reason" placeholder="Reason for blocking" />
                <select id="block-duration">
                    <option value="15min">15 Minutes</option>
                    <option value="30min">30 Minutes</option>
                    <option value="1h">1 Hour</option>
                    <option value="6h">6 Hours</option>
                    <option value="24h">24 Hours</option>
                    <option value="7d">7 Days</option>
                    <option value="30d">30 Days</option>
                    <option value="permanent">Permanent</option>
                </select>
                <button type="submit" class="button button-primary">Block IP</button>
            </form>
        </div>
        
        <div class="siem-wordpress-card siem-wordpress-card-spaced">
            <p class="siem-wordpress-visual-text">CIDR blocks the entire network. Unblocking removes only the selected entry; overlapping blocks still apply.</p>
            <h2><span class="siem-wordpress-visual-text">Currently Blocked IP Addresses</span> (<?php echo esc_html( number_format_i18n( count( $blocked_ips ) ) ); ?>)</h2>
            
            <?php if (empty($blocked_ips)): ?>
                <div class="siem-wordpress-empty-state">
                    
                    <div class="siem-wordpress-empty-state-title">No Blocked IPs</div>
                    <div class="siem-wordpress-empty-state-text">No IP addresses are currently blocked. IPs will appear here when they are blocked manually or by mitigation rules.</div>
                </div>
            <?php else: ?>
                <div class="siem-wordpress-blocked-bulk-toolbar">
                    <div class="siem-wordpress-bulk-actions">
                        <button type="button" id="bulk-unblock-btn" class="button button-secondary" disabled>Unblock Selected</button>
                        <span id="bulk-selection-count">0 IPs selected</span>
                    </div>
                    <div class="siem-wordpress-bulk-hint">Select multiple addresses to unblock them in a single action.</div>
                </div>
                <table class="siem-wordpress-table">
                    <thead>
                        <tr>
                            <th class="siem-wordpress-col-select"><input type="checkbox" id="blocked-select-all" /></th>
                            <th>IP Address</th>
                            <th>Reason</th>
                            <th>Blocked Since</th>
                            <th>Expires</th>
                            <th>Source</th>
                            <th>Actions</th>
                        </tr>
                    </thead>
                    <tbody>
                        <?php foreach ($blocked_ips as $ip => $data): ?>
                            <tr>
                                <td class="siem-wordpress-col-select">
                                    <input type="checkbox" class="blocked-select" value="<?php echo esc_attr($ip); ?>" />
                                </td>
                                <td>
                                    <strong style="font-size: 14px;"><?php echo esc_html($ip); ?></strong>
                                </td>
                                <td>
                                    <?php echo esc_html(ucwords(str_replace('_', ' ', $data['reason']))); ?>
                                </td>
                                <td>
                                    <?php
                                    $blocked_timestamp = strtotime( $data['blocked_at'] );
                                    if ( false === $blocked_timestamp ) {
                                        $blocked_timestamp = 0;
                                    }
                                    echo esc_html( wp_date( 'M j, Y g:i A', $blocked_timestamp ) );
                                    ?>
                                </td>
                                <td>
                                    <?php if (isset($data['permanent']) && $data['permanent']): ?>
                                        <span class="siem-wordpress-badge siem-wordpress-badge-permanent">Permanent</span>
                                    <?php elseif (isset($data['blocked_until'])): ?>
                                        <?php 
                                        $expires_timestamp = strtotime($data['blocked_until']);
                                        if ($expires_timestamp > time()): ?>
                                            <span title="<?php echo esc_attr( wp_date( 'M j, Y g:i A', $expires_timestamp ) ); ?>">
                                                In <?php echo esc_html( human_time_diff( time(), $expires_timestamp ) ); ?>
                                            </span>
                                        <?php else: ?>
                                            <span class="siem-wordpress-badge">Expired</span>
                                        <?php endif; ?>
                                    <?php elseif (isset($data['expires_at'])): ?>
                                        <?php
                                        $expires_at_timestamp = strtotime( $data['expires_at'] );
                                        if ( false === $expires_at_timestamp ) {
                                            $expires_at_timestamp = 0;
                                        }
                                        echo esc_html( wp_date( 'M j, Y g:i A', $expires_at_timestamp ) );
                                        ?>
                                    <?php else: ?>
                                        -
                                    <?php endif; ?>
                                </td>
                                <td>
                                    <?php 
                                    $source_badges = array(
                                        'auto_block' => array('label' => 'Auto', 'class' => 'info'),
                                        'manual_block' => array('label' => 'Manual', 'class' => 'warning'),
                                        'siem_blacklist' => array('label' => 'SIEM', 'class' => 'info'),
                                        'siemwp_blacklist' => array('label' => 'SIEM WordPress', 'class' => 'danger'),
                                        'siem_sync' => array('label' => 'Sync', 'class' => 'info')
                                    );
                                    $source = isset($data['source']) ? $data['source'] : 'unknown';
                                    $badge_info = isset($source_badges[$source]) ? $source_badges[$source] : array('label' => $source, 'class' => 'info');
                                    ?>
                                    <span class="siem-wordpress-badge siem-wordpress-badge-<?php echo esc_attr( $badge_info['class'] ); ?>">
                                        <?php echo esc_html( $badge_info['label'] ); ?>
                                    </span>
                                </td>
                                <td>
                                    <button type="button" 
                                            class="siem-wordpress-action-btn siem-wordpress-action-btn-danger"
                                            onclick="siemwpUnblockIP('<?php echo esc_js($ip); ?>')">
                                        Unblock
                                    </button>
                                </td>
                            </tr>
                        <?php endforeach; ?>
                    </tbody>
                </table>
            <?php endif; ?>
        </div>
    </div>
    
    <div class="siem-wordpress-mitigation-content" id="mitigation-tab-mitigation-rules" style="display: none;">
        <div class="siem-wordpress-card">
            <h2>Automated Mitigation Rules</h2>
            <p style="margin-bottom: 20px;">These rules automatically block IP addresses when specific thresholds are exceeded. Rules are managed from the SIEM dashboard and synced to your site.</p>
            
            <?php if (empty($rules)): ?>
                <div class="siem-wordpress-alert siem-wordpress-alert-warning">
                    <strong>No mitigation rules configured yet.</strong><br>
                    Rules are managed from the SIEM and appear here automatically. If this list stays empty, verify the SIEM connection and scheduled reconciliation.
                </div>
            <?php else: ?>
                <table class="siem-wordpress-table">
                    <thead>
                        <tr>
                            <th style="width: 20%;">Alert Type</th>
                            <th style="width: 12%;">Status</th>
                            <th style="width: 12%;">Threshold</th>
                            <th style="width: 12%;">Block duration</th>
                            <th style="width: 12%;">Min Severity</th>
                            <th style="width: 32%;">Rule Description</th>
                        </tr>
                    </thead>
                    <tbody>
                        <?php foreach ($rules as $rule): ?>
                            <?php 
                            $alert_type = isset($rule['alertType']) ? $rule['alertType'] : (isset($rule['alert_type']) ? $rule['alert_type'] : 'unknown');
                            $min_severity = isset($rule['minSeverity']) ? $rule['minSeverity'] : (isset($rule['min_severity']) ? $rule['min_severity'] : 'low');
                            
                            $display_type = ucwords(str_replace('_', ' ', $alert_type));
                            ?>
                            <tr>
                                <td>
                                    <strong><?php echo esc_html($display_type); ?></strong>
                                </td>
                                <td>
                                    <?php if ($rule['enabled']): ?>
                                        <span class="siem-wordpress-status siem-wordpress-status-active">
                                            <span class="siem-wordpress-status-dot"></span>
                                            Enabled
                                        </span>
                                    <?php else: ?>
                                        <span class="siem-wordpress-status siem-wordpress-status-inactive">
                                            <span class="siem-wordpress-status-dot"></span>
                                            Disabled
                                        </span>
                                    <?php endif; ?>
                                </td>
                                <td>
                                    <strong><?php echo esc_html($rule['threshold']); ?></strong> alerts
                                </td>
                                <td>
                                    <?php 
                                    $duration = isset($rule['duration']) ? $rule['duration'] : '24h';
                                    $minutes = SIEMWP_Block_Duration::minutes($duration, isset($rule['customMinutes']) ? $rule['customMinutes'] : null);
                                    $duration_display = $minutes === null ? 'Permanent' : ($minutes === false ? 'Invalid duration' : $minutes . ' minutes');
                                    echo esc_html($duration_display);
                                    ?>
                                </td>
                                <td>
                                    <span class="siem-wordpress-severity siem-wordpress-severity-<?php echo esc_attr( $min_severity ); ?>">
                                        <?php echo esc_html( ucfirst( $min_severity ) ); ?>
                                    </span>
                                </td>
                                <td>
                                    Automatically block IP after detecting 
                                    <strong><?php echo esc_html( $rule['threshold'] ); ?></strong>
                                    <?php echo esc_html( strtolower( $display_type ) ); ?> alerts
                                    of severity <strong><?php echo esc_html( $min_severity ); ?></strong> or higher
                                    within <strong><?php echo esc_html( SIEMWP_Block_Duration::count_window_minutes($rule) ); ?> minutes</strong>
                                </td>
                            </tr>
                        <?php endforeach; ?>
                    </tbody>
                </table>
                
                <div class="siem-wordpress-alert siem-wordpress-alert-info" style="margin-top: 25px;">
                    <strong>How it works:</strong> Mitigation rules are configured in your SIEM dashboard and automatically synced every 24 hours.
                    When an IP address triggers a rule threshold, it's automatically blocked for the specified duration.
                    Changes made in the SIEM are applied automatically, with daily reconciliation as a fallback.
                </div>
            <?php endif; ?>
        </div>
    </div>
    
        <div class="siem-wordpress-mitigation-content" id="mitigation-tab-mitigation-whitelist" style="display: none;">
        <div class="siem-wordpress-card">
            <h2>IP Address Whitelist</h2>
            <div class="siem-wordpress-whitelist-banner">
                <div>
                    <strong>Whitelist managed from SIEM</strong>
                    <p>For security reasons, allowed addresses are managed only from the SIEM. Add or remove trusted IPs there and changes will be applied here automatically.</p>
                </div>
            </div>
            <p style="margin-bottom: 20px;">Whitelisted IP addresses are protected from automatic blocking. These IPs are never blocked regardless of alert activity or mitigation rules.</p>

            <div style="display:flex; align-items:center; gap:12px; margin-bottom:20px;">
                <label class="siem-wordpress-switch" for="suppress_whitelist_alerts">
                    <input type="checkbox" id="suppress_whitelist_alerts" <?php checked(get_option('siemwp_suppress_blocked_alerts', true)); ?> />
                    <span class="siem-wordpress-slider"></span>
                </label>
                <div>
                    <label class="siem-wordpress-toggle-title" for="suppress_whitelist_alerts" style="cursor:pointer;"><b>Suppress alerts for whitelisted IPs</b></label>
                    <p style="margin:2px 0 0; color:#475569; font-size:13px;">When enabled, security events originating from whitelisted IPs do not create alerts.</p>
                </div>
            </div>
            <script>
            (function() {
                var toggle = document.getElementById('suppress_whitelist_alerts');
                if (!toggle) return;
                toggle.addEventListener('change', function() {
                    var fd = new FormData();
                    fd.append('action', 'siemwp_save_suppress_blocked_alerts');
                    fd.append('enabled', this.checked ? '1' : '0');
                    fd.append('nonce', '<?php echo esc_js(wp_create_nonce('siemwp_nonce')); ?>');
                    fetch(ajaxurl, { method: 'POST', body: fd });
                });
            })();
            </script>

            <?php if (empty($whitelist)): ?>
                <div class="siem-wordpress-empty-state">
                    <div class="siem-wordpress-empty-state-title">No Whitelisted IPs</div>
                    <div class="siem-wordpress-empty-state-text">
                        No IP addresses are currently whitelisted.<br>
                        Manage trusted IPs from the SIEM and they will appear here automatically.
                    </div>
                </div>
            <?php else: ?>
                <table class="siem-wordpress-table">
                    <thead>
                        <tr>
                            <th style="width: 30%;">IP Address</th>
                            <th style="width: 20%;">Status</th>
                            <th style="width: 50%;">Protection Level</th>
                        </tr>
                    </thead>
                    <tbody>
                        <?php foreach ($whitelist as $index => $ip): ?>
                            <tr>
                                <td>
                                    <strong style="font-size: 15px;"><?php echo esc_html($ip); ?></strong>
                                </td>
                                <td>
                                    <span class="siem-wordpress-badge siem-wordpress-badge-success"><?php echo in_array($ip, $local_whitelist, true) ? 'Site exception' : 'Inherited from organization'; ?></span>
                                </td>
                                <td>
                                    <div style="display: flex; gap: 10px; flex-wrap: wrap;">
                                        <span class="siem-wordpress-badge">Auto-block Immune</span>
                                        <span class="siem-wordpress-badge">Manual Block Protected</span>
                                        <span class="siem-wordpress-badge">Always Allowed</span>
                                    </div>
                                </td>
                            </tr>
                        <?php endforeach; ?>
                    </tbody>
                </table>

            <?php endif; ?>
        </div>
    </div>

</div>
<?php
    }
);
