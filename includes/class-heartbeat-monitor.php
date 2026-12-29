<?php
if ( ! defined( 'ABSPATH' ) ) { exit; }

/**
 * Heartbeat health + self-healing.
 *
 * Owns the traffic/admin fallback for hosts where WP-Cron is disabled or
 * unreliable, and the cron-health state machine behind the dashboard badge
 * and the sitewide admin notice.
 *
 * Self-healing flow: when the scheduled heartbeat goes stale, the dispatcher
 * (running inside a visitor/admin request, so it must never block) tries to
 * get a REAL confirming `SIEMWP::check_heartbeat()` executed in a separate
 * request — first by spawning WP-Cron with an immediate single event, then by
 * a non-blocking self-request authenticated with a single-use token. The
 * confirming check is the only path that records `last_success`, which is
 * what clears the `fallback_active` state without operator intervention.
 * The legacy fire-and-forget heartbeat to the SIEM is kept unconditionally so
 * Core keeps seeing the site online even if neither confirmation path runs.
 */
class SIEMWP_Heartbeat_Monitor {

    const LOCK_TRANSIENT  = 'siemwp_runtime_heartbeat_lock';
    const TOKEN_TRANSIENT = 'siemwp_hb_runner_token';
    const RUNNER_LOCK     = 'siemwp_hb_runner_lock';
    const QUERY_VAR       = 'siemwp_hb_runner'; // routing marker only — authorization is the single-use body token
    const CRON_HOOK       = 'siemwp_runtime_heartbeat_check';
    const STALE_AFTER     = 21600; // 6h: matches the siemwp_6hours heartbeat schedule
    const LOCK_TTL        = 900;   // 15 min between fallback dispatch attempts
    const TOKEN_TTL       = 600;   // 10 min for the runner token to be redeemed
    const RUNNER_LOCK_TTL = 120;   // keeps runner and single-event from overlapping
    const FRESH_WINDOW    = 43200; // 12h: success within this = monitoring confirmed (badge ok)
    const NOTICE_GRACE    = 86400; // 24h without success = sitewide notice (Core disconnects at 26h)

    private static $instance = null;

    /** @var callable|null Blocking heartbeat that records last_success (SIEMWP::check_heartbeat). */
    private $check_runner = null;

    public static function get_instance() {
        if (self::$instance === null) {
            self::$instance = new self();
        }
        return self::$instance;
    }

    public function set_check_runner($callable) {
        $this->check_runner = $callable;
    }

    public function register_hooks() {
        // Runner requests must resolve before template_redirect/admin_init so
        // they can never re-enter the dispatcher below.
        add_action('init', array($this, 'handle_runner_request'), 1);

        add_action(self::CRON_HOOK, array($this, 'run_scheduled_check'));

        add_action('admin_init', array($this, 'maybe_dispatch_runtime_heartbeat'));
        add_action('template_redirect', array($this, 'maybe_dispatch_runtime_heartbeat'));

        add_action('admin_notices', array($this, 'heartbeat_cron_admin_notice'));
    }

    /**
     * Traffic/admin fallback for hosts where WP-Cron is disabled or unreliable.
     *
     * This is intentionally throttled and non-blocking. It improves resilience on
     * sites with traffic, but it cannot replace a real external cron on idle sites.
     */
    public function maybe_dispatch_runtime_heartbeat() {
        if (!$this->is_paired_and_active() || $this->is_background_request()) {
            return;
        }

        if (get_transient(self::LOCK_TRANSIENT)) {
            return;
        }

        $state = $this->get_heartbeat_state();
        $reference_ts = $this->heartbeat_reference_timestamp($state);

        if ($reference_ts && (time() - $reference_ts) < self::STALE_AFTER) {
            return;
        }

        set_transient(self::LOCK_TRANSIENT, 1, self::LOCK_TTL);
        $this->update_heartbeat_state(array(
            'last_runtime_fallback_dispatch' => current_time('mysql'),
            'runtime_fallback_reason' => $reference_ts ? 'heartbeat_stale' : 'heartbeat_never_confirmed',
        ));

        siemwp_log('[SIEM WordPress] Runtime heartbeat fallback dispatching after stale/missing WP-Cron heartbeat.');

        if (!$this->schedule_and_spawn_cron()) {
            $this->dispatch_self_runner();
        }

        // Kept unconditionally: the confirmation paths above are best-effort,
        // and this non-blocking send is what guarantees Core sees the site
        // online even when neither of them gets to execute.
        if (class_exists('SIEMWP_SIEM_Connector')) {
            SIEMWP_SIEM_Connector::get_instance()->send_heartbeat('online');
        }
    }

    /**
     * Preferred confirmation path: an immediate single event + spawn_cron(),
     * so the check runs inside wp-cron.php. spawn_cron() does not honor
     * DISABLE_WP_CRON (only the automatic wp_cron() bootstrap does), so this
     * also works on sites that disabled the visit-triggered cron.
     */
    private function schedule_and_spawn_cron() {
        if (defined('ALTERNATE_WP_CRON') && ALTERNATE_WP_CRON) {
            // spawn_cron() would run its redirect trick on the visitor's
            // request; the self runner covers this case without side effects.
            return false;
        }

        if (!function_exists('spawn_cron') || !function_exists('wp_schedule_single_event') || !defined('WP_CRON_LOCK_TIMEOUT')) {
            return false;
        }

        if (!wp_next_scheduled(self::CRON_HOOK)) {
            wp_schedule_single_event(time() - 1, self::CRON_HOOK);
        }

        try {
            return (bool) spawn_cron();
        } catch (Throwable $e) {
            siemwp_log('[SIEM WordPress] spawn_cron failed during heartbeat fallback, falling back to self runner: ' . $e->getMessage());
            return false;
        }
    }

    /**
     * Last-resort confirmation path: non-blocking POST to our own front page
     * with a single-use token, redeemed by handle_runner_request() in its own
     * request. Covers hosts where wp-cron.php itself is blocked or the cron
     * queue is jammed by another plugin's fatal.
     */
    private function dispatch_self_runner() {
        if (function_exists('wp_generate_password')) {
            $token = wp_generate_password(32, false, false);
        } else {
            $token = bin2hex(random_bytes(16));
        }

        set_transient(self::TOKEN_TRANSIENT, $token, self::TOKEN_TTL);

        // Token travels in the body, never in the query string (it would end
        // up in access logs); POST also keeps full-page caches from serving
        // the request without executing PHP.
        wp_remote_post(add_query_arg(self::QUERY_VAR, '1', home_url('/')), array(
            'timeout'     => 0.01,
            'blocking'    => false,
            'redirection' => 0,
            'sslverify'   => apply_filters('https_local_ssl_verify', false), // phpcs:ignore WordPress.NamingConventions.PrefixAllGlobals.NonPrefixedHooknameFound -- WordPress core hook, not ours.
            'body'        => array('token' => $token),
        ));
    }

    /**
     * init (priority 1) — terminates runner requests before anything heavy
     * runs. Cost on every other request: one isset() on $_GET.
     */
    public function handle_runner_request() {
        if (!isset($_GET[self::QUERY_VAR])) { // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- routing marker only; authorization is the single-use body token.
            return;
        }

        $result = $this->process_runner_request();

        if (function_exists('nocache_headers')) {
            nocache_headers();
        }
        status_header($result === 'invalid_token' ? 400 : 204);
        exit;
    }

    /**
     * Token validation + confirming check, separated from the exit so tests
     * can exercise it in-process.
     *
     * @return string 'invalid_token'|'skipped'|'ran_ok'
     */
    public function process_runner_request() {
        $provided = isset($_POST['token']) && is_string($_POST['token']) ? wp_unslash($_POST['token']) : ''; // phpcs:ignore WordPress.Security.NonceVerification.Missing, WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- Exact opaque credential compared with hash_equals against a single-use transient; sanitizing would change the credential.
        $expected = get_transient(self::TOKEN_TRANSIENT);

        if (!is_string($expected) || $expected === '' || $provided === '' || !hash_equals($expected, $provided)) {
            return 'invalid_token';
        }

        // Single-use: consume before doing any work (anti-replay).
        delete_transient(self::TOKEN_TRANSIENT);

        return $this->run_confirming_check('self_runner') ? 'ran_ok' : 'skipped';
    }

    public function run_scheduled_check() {
        $this->run_confirming_check('cron_single_event');
    }

    private function run_confirming_check($source) {
        if (!$this->is_paired_and_active() || !is_callable($this->check_runner)) {
            return false;
        }

        // Staleness is re-checked against last_success ONLY: the dispatcher
        // just wrote last_runtime_fallback_dispatch and its 15-min lock, so
        // reusing heartbeat_reference_timestamp()/LOCK_TRANSIENT here would
        // always veto the very confirmation this exists to perform.
        $state = $this->get_heartbeat_state();
        $last_success_ts = isset($state['last_success']) ? $this->parse_local_time($state['last_success']) : false;
        if ($last_success_ts && (time() - $last_success_ts) < self::STALE_AFTER) {
            return false;
        }

        if (get_transient(self::RUNNER_LOCK)) {
            return false;
        }
        set_transient(self::RUNNER_LOCK, 1, self::RUNNER_LOCK_TTL);

        if (function_exists('ignore_user_abort')) {
            ignore_user_abort(true);
        }

        siemwp_log('[SIEM WordPress] Confirming heartbeat check via ' . $source);

        try {
            return (bool) call_user_func($this->check_runner);
        } finally {
            delete_transient(self::RUNNER_LOCK);
        }
    }

    public function get_heartbeat_cron_health() {
        $state = $this->get_heartbeat_state();
        $last_success_ts = isset($state['last_success']) ? $this->parse_local_time($state['last_success']) : false;
        $last_runtime_fallback_ts = isset($state['last_runtime_fallback_dispatch']) ? $this->parse_local_time($state['last_runtime_fallback_dispatch']) : false;
        $last_checked_ts = isset($state['last_checked']) ? $this->parse_local_time($state['last_checked']) : false;
        $next_heartbeat_ts = wp_next_scheduled('siemwp_check_heartbeat');
        $wp_cron_disabled = defined('DISABLE_WP_CRON') && DISABLE_WP_CRON;
        $doc_url = SIEMWP_WP_CRON_DOC_URL;

        // A success within FRESH_WINDOW means monitoring is confirmed even if
        // the mechanism is not the ideal one (traffic fallback/external cron);
        // within NOTICE_GRACE the operator is not nagged sitewide yet.
        $success_fresh  = $last_success_ts && (time() - $last_success_ts) <= self::FRESH_WINDOW;
        $success_recent = $last_success_ts && (time() - $last_success_ts) <= self::NOTICE_GRACE;

        $status = 'ok';
        $severity = 'ok';
        $label = __('WP-Cron healthy', 'siem-wordpress');
        $message = __('Scheduled heartbeats are configured.', 'siem-wordpress');
        $show_notice = false;

        if ($wp_cron_disabled) {
            $status = 'external_cron_required';
            if ($success_fresh) {
                $label = __('External cron confirmed', 'siem-wordpress');
                $message = __('WP-Cron is disabled in wp-config.php, but heartbeats are being confirmed on schedule.', 'siem-wordpress');
            } else {
                $severity = 'warning';
                $label = __('External cron required', 'siem-wordpress');
                $message = __('WP-Cron is disabled in wp-config.php. SIEM WordPress can use a throttled traffic fallback, but stable monitoring needs a server cron calling wp-cron.php.', 'siem-wordpress');
                $show_notice = !$success_recent;
            }
        } elseif (!$next_heartbeat_ts) {
            $status = 'missing_schedule';
            $severity = 'warning';
            $label = __('Heartbeat schedule missing', 'siem-wordpress');
            $message = __('The SIEM WordPress heartbeat event is not currently scheduled. The plugin will try to recreate it, but WP-Cron should be checked.', 'siem-wordpress');
            $show_notice = true;
        } elseif ($last_runtime_fallback_ts && (!$last_success_ts || $last_runtime_fallback_ts > $last_success_ts)) {
            $status = 'fallback_active';
            if ($success_fresh) {
                $label = __('Traffic fallback covering monitoring', 'siem-wordpress');
                $message = __('Heartbeats are currently confirmed via the site-traffic fallback. WP-Cron does not seem to run on its own; an external cron is still recommended.', 'siem-wordpress');
            } else {
                $severity = 'warning';
                $label = __('Traffic fallback active', 'siem-wordpress');
                $message = __('A fallback heartbeat was dispatched from site traffic/admin activity. Configure WP-Cron or an external cron for stable monitoring.', 'siem-wordpress');
                $show_notice = !$success_recent;
            }
        } elseif (!$last_success_ts && $last_checked_ts && (time() - $last_checked_ts) > self::FRESH_WINDOW) {
            $status = 'no_recent_success';
            $severity = 'warning';
            $label = __('No recent heartbeat success', 'siem-wordpress');
            $message = __('SIEM WordPress has not confirmed a successful heartbeat recently. Check WP-Cron, outbound HTTPS, and hosting firewall rules.', 'siem-wordpress');
            $show_notice = true;
        } elseif ($last_success_ts && (time() - $last_success_ts) > self::FRESH_WINDOW) {
            $status = 'stale_success';
            $severity = 'warning';
            $label = __('Heartbeat delayed', 'siem-wordpress');
            $message = __('The last confirmed heartbeat is older than expected. This often means WP-Cron is not running regularly.', 'siem-wordpress');
            $show_notice = !$success_recent;
        }

        return array(
            'status' => $status,
            'severity' => $severity,
            'label' => $label,
            'message' => $message,
            'show_notice' => $show_notice,
            'doc_url' => $doc_url,
            'wp_cron_disabled' => $wp_cron_disabled,
            'next_heartbeat' => $next_heartbeat_ts,
            'last_success' => isset($state['last_success']) ? $state['last_success'] : '',
            'last_checked' => isset($state['last_checked']) ? $state['last_checked'] : '',
            'last_runtime_fallback_dispatch' => isset($state['last_runtime_fallback_dispatch']) ? $state['last_runtime_fallback_dispatch'] : '',
        );
    }

    public function heartbeat_cron_admin_notice() {
        if (!function_exists('current_user_can') || !current_user_can('manage_options')) {
            return;
        }

        if (!$this->is_paired_and_active()) {
            return;
        }

        $health = $this->get_heartbeat_cron_health();
        if (empty($health['show_notice'])) {
            return;
        }
        ?>
        <div class="notice notice-warning siem-wordpress-visual-text">
            <p><strong>SIEM WordPress:</strong> <?php echo esc_html($health['message']); ?></p>
            <?php if (!empty($health['doc_url'])) : ?>
            <p>
                <a href="<?php echo esc_url($health['doc_url']); ?>" target="_blank" rel="noopener noreferrer">
                    <?php echo esc_html__('View WP-Cron setup guide', 'siem-wordpress'); ?>
                </a>
            </p>
            <?php endif; ?>
        </div>
        <?php
    }

    private function get_heartbeat_state() {
        $state = get_option('siemwp_heartbeat_status', array());
        return is_array($state) ? $state : array();
    }

    private function update_heartbeat_state($updates) {
        if (!is_array($updates) || empty($updates)) {
            return;
        }

        $state = $this->get_heartbeat_state();
        update_option('siemwp_heartbeat_status', array_merge($state, $updates));
    }

    private function parse_local_time($value) {
        if (!is_string($value) || trim($value) === '') {
            return false;
        }

        // The stored strings come from current_time('mysql') — site-local
        // time — while PHP's default timezone under WordPress is always UTC.
        // A raw strtotime() would shift every timestamp by the site's UTC
        // offset (e.g. UTC-7 sites would see a fresh heartbeat as 7h stale
        // and re-dispatch the fallback every LOCK_TTL). Convert via the site
        // timezone before comparing against time().
        if (function_exists('get_gmt_from_date')) {
            $timestamp = get_gmt_from_date($value, 'U');
            if (is_numeric($timestamp)) {
                return (int) $timestamp;
            }
        }

        return strtotime($value);
    }

    private function heartbeat_reference_timestamp($state = null) {
        $state = is_array($state) ? $state : $this->get_heartbeat_state();
        $candidates = array(
            isset($state['last_success']) ? $state['last_success'] : '',
            isset($state['last_runtime_fallback_dispatch']) ? $state['last_runtime_fallback_dispatch'] : '',
            isset($state['last_checked']) ? $state['last_checked'] : '',
        );

        $latest_timestamp = false;
        foreach ($candidates as $candidate) {
            $timestamp = $this->parse_local_time($candidate);
            if ($timestamp) {
                $latest_timestamp = $latest_timestamp ? max($latest_timestamp, $timestamp) : $timestamp;
            }
        }

        return $latest_timestamp;
    }

    private function is_paired_and_active() {
        $config = get_option('siemwp_config');
        if (empty($config) || empty($config['site_id']) || empty($config['token'])) {
            return false;
        }

        return !isset($config['status']) || $config['status'] === 'active';
    }

    private function is_background_request() {
        if ((defined('DOING_CRON') && DOING_CRON) || (defined('WP_CLI') && WP_CLI)) {
            return true;
        }

        if ((function_exists('wp_doing_ajax') && wp_doing_ajax()) || (function_exists('wp_is_json_request') && wp_is_json_request())) {
            return true;
        }

        if ((defined('REST_REQUEST') && REST_REQUEST) || (defined('XMLRPC_REQUEST') && XMLRPC_REQUEST)) {
            return true;
        }

        return false;
    }
}
