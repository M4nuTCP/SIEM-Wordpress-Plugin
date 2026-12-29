<?php
if ( ! defined( 'ABSPATH' ) ) { exit; }
require_once dirname(__DIR__) . '/organization-whitelist.php';

abstract class SIEMWP_Alert_Base {
    
    protected $alert_type;
    protected $severity_levels = ['info', 'low', 'medium', 'high', 'critical'];
    protected $enabled = true;
    
    // Alert types that should trigger inventory scan
    protected $inventory_trigger_types = [
        'plugin_change',
        'theme_change', 
        'core_updated'
    ];
    
    // Retry configuration by severity
    protected $retry_config = array(
        'critical' => array('max_attempts' => 5, 'delay' => 5),
        'high' => array('max_attempts' => 3, 'delay' => 5),
        'medium' => array('max_attempts' => 2, 'delay' => 10),
        'low' => array('max_attempts' => 1, 'delay' => 15),
        'info' => array('max_attempts' => 1, 'delay' => 15)
    );
    
    public function __construct() {
        if ($this->enabled) {
            $this->register_hooks();
        }
    }
    
    abstract protected function register_hooks();
    abstract protected function evaluate($data);
    
    protected function create_alert($data) {
        // Suppress alerts from whitelisted IPs if the setting is enabled (default: on)
        if (get_option('siemwp_suppress_blocked_alerts', true)) {
            $alert_ip = isset($data['details']['user_ip']) ? $data['details']['user_ip'] : $this->get_client_ip();
            if ($alert_ip && $alert_ip !== 'unknown') {
                $whitelist = siemwp_get_effective_whitelist();
                $normalized_alert_ip = function_exists('siemwp_normalize_ip_value')
                    ? siemwp_normalize_ip_value($alert_ip)
                    : trim((string) $alert_ip);
                $whitelist = is_array($whitelist) ? array_map(function($entry) {
                    return function_exists('siemwp_normalize_ip_value')
                        ? siemwp_normalize_ip_value($entry)
                        : trim((string) $entry);
                }, $whitelist) : array();
                if (in_array($normalized_alert_ip, $whitelist, true)) {
                    return null;
                }
            }
        }

        // Generate unique alert ID with timestamp for better tracking
        $alert_id = 'alert_' . time() . '_' . wp_generate_password(8, false);
        
        $alert = array(
            'id' => $alert_id,
            'type' => $this->alert_type,
            'severity' => $data['severity'],
            'title' => $data['title'],
            'message' => $data['message'],
            'details' => $data['details'],
            'timestamp' => current_time('mysql'),
            'timestamp_utc' => current_time('c', true),
            'status' => 'new',
            'sent_to_siem' => false,
            'retry_count' => 0,
            'last_retry' => null,
            'wordpress_version' => get_bloginfo('version'),
            'plugin_version' => SIEMWP_VERSION,
            'site_url' => get_site_url(),
            'site_name' => get_bloginfo('name')
        );
        
        // Save locally first
        $this->save_local_alert($alert);

        // Trigger mitigation check for auto-blocking
        do_action('siemwp_alert_created', $alert['id'], $alert);
        
        // Try to send to SIEM with retry logic.
        // In user-request context, queue delivery to a real background cron worker
        // instead of running it during shutdown inside the same PHP request.
        if ($this->should_send_alert_immediately()) {
            $send_result = $this->send_to_siem_with_retry( $alert );
        } else {
            $this->queue_alert_for_async_delivery($alert);
            $send_result = true;
        }

        // If alert type triggers inventory scan, schedule it
        if ($send_result && in_array($this->alert_type, $this->inventory_trigger_types)) {
            $this->trigger_inventory_scan($alert);
        }
        
        siemwp_log('[SIEM WordPress] Alert created: ' . $this->alert_type . ' - ' . $alert['severity'] . ' - ID: ' . $alert_id);
        
        return $alert['id'];
    }
    
    /**
     * Trigger inventory scan after specific alert types
     */
    protected function trigger_inventory_scan($alert) {
        siemwp_log('[SIEM WordPress] Triggering inventory scan due to alert type: ' . $this->alert_type);
        
        // Check if we recently did a scan to avoid too many requests
        $last_trigger = get_transient('siemwp_inventory_trigger_cooldown');
        
        if ($last_trigger === false) {
            // Set cooldown to prevent multiple scans in quick succession
            set_transient('siemwp_inventory_trigger_cooldown', true, 30); // 30 seconds cooldown

            // Schedule deferred inventory sync via cron (5 s delay): the sync is a
            // blocking HTTP request and must not run inside the web request.
            wp_schedule_single_event(time() + 5, 'siemwp_triggered_inventory_sync', array($alert['type']));
        } else {
            siemwp_log('[SIEM WordPress] Inventory scan skipped - cooldown active');
        }
    }
    
    /**
     * Perform immediate inventory sync
     */
    protected function perform_immediate_inventory_sync($alert) {
        // Load inventory sync class if not loaded
        if (!class_exists('SIEMWP_Inventory_Sync')) {
            $inventory_file = siemwp_plugin_path('includes/class-inventory-sync.php');
            if (file_exists($inventory_file)) {
                require_once $inventory_file;
            }
        }
        
        if (class_exists('SIEMWP_Inventory_Sync')) {
            $inventory_sync = SIEMWP_Inventory_Sync::get_instance();
            
            // Perform sync with special scan type
            $scan_type = 'triggered_by_' . $alert['type'];
            $result = $inventory_sync->perform_sync($scan_type);
            
            if ($result['success']) {
                siemwp_log('[SIEM WordPress] Inventory sync triggered successfully by ' . $alert['type']);
                
                // Add note to alert details
                $alerts = get_option('siemwp_alerts', array());
                foreach ($alerts as &$stored_alert) {
                    if ($stored_alert['id'] === $alert['id']) {
                        $stored_alert['inventory_sync_triggered'] = true;
                        $stored_alert['inventory_sync_time'] = current_time('mysql');
                        break;
                    }
                }
                update_option('siemwp_alerts', $alerts);
            } else {
                siemwp_log('[SIEM WordPress] Inventory sync triggered but failed: ' . $result['error']);
            }
        }
    }
    
    protected function save_local_alert($alert) {
        $lock_key = 'siemwp_alerts_lock';
        // Single try-and-proceed: if the lock is held by a concurrent request, continue
        // without it rather than spinning for up to 10 s and blocking a PHP worker.
        // Occasional duplicate writes to the 100-entry audit log are acceptable.
        $lock_acquired = ( get_transient( $lock_key ) === false ) && set_transient( $lock_key, true, 30 );

        try {
            $alerts = get_option('siemwp_alerts', array());
            array_unshift($alerts, $alert);
            $alerts = array_slice($alerts, 0, 100);
            update_option('siemwp_alerts', $alerts);

            $unread = get_option('siemwp_alerts_unread', 0);
            update_option('siemwp_alerts_unread', $unread + 1);

            // Also add to retry queue if critical or high severity
            if (in_array($alert['severity'], array('critical', 'high'))) {
                $this->add_to_retry_queue($alert);
            }
        } finally {
            // Always release lock
            if ($lock_acquired) {
                delete_transient($lock_key);
            }
        }
    }

    protected function should_send_alert_immediately() {
        // Never send synchronously during REST requests — the 3-second timeout
        // would stall WooCommerce checkout, Elementor saves, and Gutenberg autosave.
        // Queue for async delivery instead; cron picks it up within 5 minutes.
        if (defined('REST_REQUEST') && REST_REQUEST) {
            return false;
        }
        return defined('DOING_CRON')
            || (defined('WP_CLI') && WP_CLI);
    }

    protected function queue_alert_for_async_delivery($alert) {
        if (!is_array($alert) || empty($alert['id'])) {
            return;
        }

        $this->add_to_retry_queue($alert);
        $this->schedule_async_retry_queue_processing();
    }

    protected function schedule_async_retry_queue_processing() {
        $schedule_lock = 'siemwp_retry_queue_async_dispatch_scheduled';

        if (get_transient($schedule_lock)) {
            return;
        }

        set_transient($schedule_lock, time(), 15);
        wp_schedule_single_event(time(), 'siemwp_process_retry_queue_async');
        $this->trigger_async_retry_queue_runner();
    }

    protected function trigger_async_retry_queue_runner() {
        if (function_exists('spawn_cron') && defined('WP_CRON_LOCK_TIMEOUT')) {
            try {
                spawn_cron(time());
                return;
            } catch (Throwable $e) {
                siemwp_log('[SIEM WordPress] Failed to spawn WP-Cron directly, falling back to async HTTP cron dispatch: ' . $e->getMessage());
            }
        }

        $cron_url = add_query_arg('doing_wp_cron', sprintf('%.22F', microtime(true)), site_url('wp-cron.php'));

        wp_remote_post($cron_url, array(
            'timeout'   => 0.01,
            'blocking'  => false,
            'sslverify' => apply_filters('https_local_ssl_verify', false), // phpcs:ignore WordPress.NamingConventions.PrefixAllGlobals.NonPrefixedHooknameFound -- WordPress core hook, not ours.
        ));
    }
    
    protected function send_to_siem_with_retry($alert, $attempt = 1) {
        $severity = isset($this->retry_config[$alert['severity']]) ? $alert['severity'] : 'low';
        $max_attempts = $this->retry_config[$severity]['max_attempts'];

        $siem = SIEMWP_SIEM_Connector::get_instance();
        $result = $siem->send_alert($alert);

        if ($result['success']) {
            $sent_alert = $this->mark_alert_sent($alert['id'], $result);
            $this->remove_from_retry_queue($alert['id']);
            $this->dispatch_alert_sent($alert['id'], $sent_alert ?: $alert);
            return true;
        } else {
            siemwp_log('[SIEM WordPress] Failed to send alert to SIEM (attempt ' . $attempt . '/' . $max_attempts . '): ' . $result['error']);

            // Update retry count
            $this->update_alert_retry_info($alert['id'], $attempt);

            // Queue for async retry instead of blocking with sleep()
            // This prevents request timeouts and stack overflow
            if ($attempt < $max_attempts) {
                $this->add_to_retry_queue($alert);
                siemwp_log('[SIEM WordPress] Alert ' . $alert['id'] . ' queued for async retry via cron');
                return false;
            } else {
                // Exceeded max attempts, add to failed queue
                $this->add_to_failed_queue($alert);
                siemwp_log('[SIEM WordPress] Alert ' . $alert['id'] . ' added to failed queue after ' . $max_attempts . ' attempts');
                return false;
            }
        }
    }
    
    protected function mark_alert_sent($alert_id, $result) {
        $alerts = get_option('siemwp_alerts', array());
        $sent_alert = self::apply_sent_result_to_alerts($alerts, $alert_id, $result);
        update_option('siemwp_alerts', $alerts);
        return $sent_alert;
    }
    
    protected function update_alert_retry_info($alert_id, $retry_count) {
        $alerts = get_option('siemwp_alerts', array());
        foreach ($alerts as &$stored_alert) {
            if ($stored_alert['id'] === $alert_id) {
                $stored_alert['retry_count'] = $retry_count;
                $stored_alert['last_retry'] = current_time('mysql');
                break;
            }
        }
        update_option('siemwp_alerts', $alerts);
    }
    
    protected function add_to_retry_queue($alert) {
        $queue = get_option('siemwp_retry_queue', array());
        
        // Only add if not already in queue
        $exists = false;
        foreach ($queue as $queued_alert) {
            if ($queued_alert['id'] === $alert['id']) {
                $exists = true;
                break;
            }
        }
        
        if (!$exists) {
            $queue[] = array(
                'id' => $alert['id'],
                'added_at' => current_time('mysql'),
                'priority' => $this->get_severity_priority($alert['severity'])
            );
            
            // Sort by priority (higher priority first)
            usort($queue, function($a, $b) {
                return $a['priority'] - $b['priority'];
            });
            
            // Cap the queue (SIEMWP_RETRY_QUEUE_MAX); the overflow is dropped and logged.
            $queue_max = (int) SIEMWP_RETRY_QUEUE_MAX;
            if (count($queue) > $queue_max) {
                siemwp_log('[SIEM WordPress] Retry queue full (' . $queue_max . '): dropping ' . (count($queue) - $queue_max) . ' entries');
            }
            $queue = array_slice($queue, 0, $queue_max);
            
            update_option('siemwp_retry_queue', $queue);
        }
    }
    
    protected function remove_from_retry_queue($alert_id) {
        self::remove_from_retry_queue_static($alert_id);
    }

    protected static function remove_from_retry_queue_static($alert_id) {
        $queue = get_option('siemwp_retry_queue', array());
        $queue = array_filter($queue, function($item) use ($alert_id) {
            return $item['id'] !== $alert_id;
        });
        update_option('siemwp_retry_queue', array_values($queue));
    }
    
    protected function add_to_failed_queue($alert) {
        $failed = get_option('siemwp_failed_alerts', array());
        
        $failed[] = array(
            'alert' => $alert,
            'failed_at' => current_time('mysql'),
            'reason' => 'Max retry attempts exceeded'
        );
        
        // Keep only last 100 failed alerts
        $failed = array_slice($failed, -100);
        
        update_option('siemwp_failed_alerts', $failed);
        
        // Trigger admin notification for critical alerts
        if ($alert['severity'] === 'critical') {
            $this->notify_admin_of_critical_failure($alert);
        }
    }
    
    protected function notify_admin_of_critical_failure($alert) {
        // Add admin notice
        set_transient('siemwp_critical_alert_failed', array(
            'message' => 'Critical security alert failed to send to SIEM: ' . $alert['title'],
            'alert_id' => $alert['id']
        ), HOUR_IN_SECONDS);
    }

    protected function dispatch_alert_sent($alert_id, $alert) {
        self::dispatch_alert_sent_static($alert_id, $alert);
    }

    public static function dispatch_alert_sent_static($alert_id, $alert) {
        if (empty($alert_id) || !is_array($alert)) {
            return;
        }

        do_action('siemwp_alert_sent', $alert_id, $alert);
    }

    public static function apply_sent_result_to_alerts(&$alerts, $alert_id, $result) {
        if (!is_array($alerts) || empty($alert_id)) {
            return null;
        }

        foreach ($alerts as &$stored_alert) {
            if (!isset($stored_alert['id']) || $stored_alert['id'] !== $alert_id) {
                continue;
            }

            $stored_alert['sent_to_siem'] = true;
            $stored_alert['siem_response'] = isset($result['data']) && is_array($result['data'])
                ? $result['data']
                : array();
            $stored_alert['sent_at'] = current_time('mysql');
            unset($stored_alert['last_error']);

            return $stored_alert;
        }

        return null;
    }
    
    protected function get_severity_priority($severity) {
        $priorities = array(
            'critical' => 1,
            'high' => 2,
            'medium' => 3,
            'low' => 4,
            'info' => 5
        );
        return isset($priorities[$severity]) ? $priorities[$severity] : 5;
    }
    
    protected function get_client_ip() {
        return function_exists('siemwp_resolve_client_ip')
            ? siemwp_resolve_client_ip()
            : 'unknown';
    }

    protected function get_current_user_info() {
        $current_user = wp_get_current_user();

        $user_agent = siemwp_get_server_var('HTTP_USER_AGENT');
        $request_uri = siemwp_get_server_var('REQUEST_URI');
        $referer = siemwp_get_server_var('HTTP_REFERER');

        return array(
            'user_id' => $current_user->ID,
            'user_login' => $current_user->user_login ?: 'anonymous',
            'user_email' => $current_user->user_email ?: '',
            'user_roles' => $current_user->roles ?: array(),
            'user_ip' => $this->get_client_ip(),
            'user_agent' => $user_agent !== '' ? $user_agent : 'Unknown',
            'request_uri' => $request_uri !== '' ? esc_url_raw($request_uri) : '',
            'referer' => $referer !== '' ? esc_url_raw($referer) : 'Direct'
        );
    }
    
    /**
     * Process retry queue - called by cron.
     * Handles: success removal, failure counting, max-attempts exhaustion → failed_alerts,
     * orphan cleanup (alert scrolled out of the 100-cap), and stale already-sent entries.
     */
    public static function process_retry_queue() {
        $queue = get_option('siemwp_retry_queue', array());

        if (empty($queue)) {
            return;
        }

        // Backend not configured or circuit breaker open: do not attempt anything
        // (and do not burn retry attempts); the queue is processed again later.
        if (!siemwp_remote_allowed()) {
            return;
        }

        $alerts = get_option('siemwp_alerts', array());
        $siem   = SIEMWP_SIEM_Connector::get_instance();
        $now    = time();
        $backoff_until = array(); // alert id => next allowed attempt (exponential backoff)

        // Max attempts per severity (mirrors $retry_config on instances)
        $retry_max = array(
            'critical' => 5,
            'high'     => 3,
            'medium'   => 2,
            'low'      => 1,
            'info'     => 1,
        );

        $processed   = array(); // IDs to remove from queue (success / exhausted / orphan)
        $sent_alerts = array(); // For dispatching after DB writes

        foreach ($queue as $queue_item) {
            $alert_id    = $queue_item['id'];
            $alert       = null;
            $alert_index = null;

            // Exponential backoff: skip entries whose next attempt is not due yet.
            if (isset($queue_item['next_attempt']) && (int) $queue_item['next_attempt'] > $now) {
                continue;
            }
            // The circuit breaker may have opened during this very pass.
            if (siemwp_circuit_is_open()) {
                break;
            }

            foreach ($alerts as $idx => $stored_alert) {
                if (isset($stored_alert['id']) && $stored_alert['id'] === $alert_id) {
                    $alert       = $stored_alert;
                    $alert_index = $idx;
                    break;
                }
            }

            // Orphan: scrolled out of the 100-entry cap or manually cleared.
            if ($alert === null) {
                $processed[] = $alert_id;
                siemwp_log('[SIEM WordPress] Retry queue: removing orphan entry ' . $alert_id);
                continue;
            }

            // Stale: already successfully sent (race condition guard).
            if (!empty($alert['sent_to_siem'])) {
                $processed[] = $alert_id;
                continue;
            }

            $severity     = isset($retry_max[$alert['severity']]) ? $alert['severity'] : 'low';
            $max_attempts = min($retry_max[$severity], (int) SIEMWP_RETRY_MAX_ATTEMPTS);
            $retry_count  = isset($alert['retry_count']) ? (int) $alert['retry_count'] : 0;

            $result = $siem->send_alert($alert);

            if ($result['success']) {
                $sent_alert = self::apply_sent_result_to_alerts($alerts, $alert_id, $result);
                if ($sent_alert !== null) {
                    $sent_alerts[] = array('id' => $alert_id, 'alert' => $sent_alert);
                }
                $processed[] = $alert_id;
                siemwp_log('[SIEM WordPress] Alert ' . $alert_id . ' sent successfully from retry queue');
            } else {
                // Increment retry count in the local alerts array.
                $retry_count++;
                if ($alert_index !== null) {
                    $alerts[$alert_index]['retry_count'] = $retry_count;
                    $alerts[$alert_index]['last_retry']  = current_time('mysql');
                    $alerts[$alert_index]['last_error']  = isset($result['error']) ? $result['error'] : 'unknown';
                }

                siemwp_log('[SIEM WordPress] Retry queue attempt ' . $retry_count . '/' . $max_attempts . ' failed for ' . $alert_id . ': ' . (isset($result['error']) ? $result['error'] : 'unknown'));

                if ($retry_count >= $max_attempts) {
                    // Move to failed_alerts and remove from queue.
                    $failed   = get_option('siemwp_failed_alerts', array());
                    $failed[] = array(
                        'alert'     => $alert,
                        'failed_at' => current_time('mysql'),
                        'reason'    => 'Max retry attempts exceeded via cron (' . $retry_count . '/' . $max_attempts . ')',
                    );
                    $failed = array_slice($failed, -100);
                    update_option('siemwp_failed_alerts', $failed);
                    $processed[] = $alert_id;
                    siemwp_log('[SIEM WordPress] Alert ' . $alert_id . ' moved to failed_alerts after ' . $retry_count . ' attempts');
                } else {
                    // Under max_attempts: stay queued, but not before the backoff elapses.
                    $backoff_until[$alert_id] = $now + siemwp_retry_backoff($retry_count);
                }
            }
        }

        // Persist updated retry metadata (counts, last_retry, last_error).
        update_option('siemwp_alerts', $alerts);

        // Remove processed entries (success + exhausted + orphans + stale) and
        // persist the backoff schedule of the entries that remain. Re-read the
        // stored queue so entries added during this pass are not lost.
        if (!empty($processed) || !empty($backoff_until)) {
            $current = get_option('siemwp_retry_queue', array());
            $queue   = array();
            foreach ((array) $current as $item) {
                if (!isset($item['id']) || in_array($item['id'], $processed, true)) {
                    continue;
                }
                if (isset($backoff_until[$item['id']])) {
                    $item['next_attempt'] = $backoff_until[$item['id']];
                }
                $queue[] = $item;
            }
            update_option('siemwp_retry_queue', array_values($queue));
        }

        foreach ($sent_alerts as $sent_entry) {
            self::dispatch_alert_sent_static($sent_entry['id'], $sent_entry['alert']);
        }
    }
    
    /**
     * Manually retry sending a specific alert
     */
    public static function retry_single_alert($alert_id) {
        $alerts = get_option('siemwp_alerts', array());
        $alert = null;
        
        foreach ($alerts as &$stored_alert) {
            if ($stored_alert['id'] === $alert_id) {
                $alert = &$stored_alert;
                break;
            }
        }
        
        if (!$alert) {
            return array('success' => false, 'error' => 'Alert not found');
        }
        
        if ($alert['sent_to_siem']) {
            return array('success' => false, 'error' => 'Alert already sent');
        }
        
        $siem = SIEMWP_SIEM_Connector::get_instance();
        $result = $siem->send_alert($alert);
        
        if ($result['success']) {
            $sent_alert = self::apply_sent_result_to_alerts($alerts, $alert_id, $result);
            update_option('siemwp_alerts', $alerts);
            
            // Remove from retry queue if present
            self::remove_from_retry_queue_static($alert_id);

            if ($sent_alert !== null) {
                self::dispatch_alert_sent_static($alert_id, $sent_alert);
            }
            
            return array('success' => true, 'message' => 'Alert sent successfully');
        } else {
            $alert['retry_count'] = isset($alert['retry_count']) ? $alert['retry_count'] + 1 : 1;
            $alert['last_retry'] = current_time('mysql');
            $alert['last_error'] = $result['error'];
            update_option('siemwp_alerts', $alerts);
            
            return array('success' => false, 'error' => $result['error']);
        }
    }
    
    /**
     * Retry all failed alerts (batched to avoid timeouts).
     *
     * Processes up to 10 alerts per call. Each retry involves an HTTP request
     * to the SIEM (10s timeout each), so unbounded retries can easily exceed
     * max_execution_time. The AJAX handler returns partial progress; the admin
     * JS can call again if needed.
     */
    public static function retry_all_failed_alerts() {
        $alerts = get_option('siemwp_alerts', array());
        $failed_count = 0;
        $success_count = 0;
        $batch_limit = 10;
        $processed = 0;

        foreach ($alerts as $alert) {
            if ($processed >= $batch_limit) {
                break;
            }

            if (!$alert['sent_to_siem']) {
                $processed++;
                $result = self::retry_single_alert($alert['id']);
                if ($result['success']) {
                    $success_count++;
                } else {
                    $failed_count++;
                    // Stop retrying if the SIEM appears unreachable to avoid
                    // burning through all remaining alerts with guaranteed failures.
                    if ($failed_count >= 3) {
                        break;
                    }
                }
            }
        }

        return array(
            'success' => true,
            'message' => sprintf('%d alerts sent successfully, %d failed', $success_count, $failed_count),
            'sent' => $success_count,
            'failed' => $failed_count
        );
    }
}
