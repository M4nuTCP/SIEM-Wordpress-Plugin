<?php
/**
 * SIEM WordPress delegated login (panel → wp-admin SSO).
 *
 * "Push the hash" model: Core generates an opaque one-time token, pushes only
 * its SHA-256 to this plugin (route /delegated-login, auth v2), and the
 * exchange (/sso) is validated and consumed 100% locally with an atomic DELETE
 * on wp_options. After creating the session, Core is told for auditing only: a
 * failed notice never prevents the login.
 *
 * The secret that protects the channel (signing_secret = sites.api_key) NEVER
 * travels in the URL: the browser only sees a disposable opaque token.
 */
if ( ! defined( 'ABSPATH' ) ) { exit; }

class SIEMWP_Delegated_Login {

    private static $instance = null;

    /** Option prefix of one-time delegated tokens (autoload = no). */
    const TOKEN_OPTION_PREFIX = 'siemwp_dlt_';
    /** Option prefix of v2 nonces already seen (push anti-replay). */
    const NONCE_OPTION_PREFIX = 'siemwp_dlnonce_';
    /**
     * Prefix of the tombstone option of consumed tokens. The atomic consumption
     * deletes the token row, so without a tombstone a second exchange would
     * look like a token that never existed (404). The tombstone allows
     * answering 409 (used) or 410 (expired) and raising the replay alert
     * outside the concurrent race window too.
     */
    const USED_OPTION_PREFIX = 'siemwp_dlused_';
    /** Retention of the tombstone of a consumed token (seconds). */
    const USED_TOMBSTONE_TTL = 86400;
    /** Site-side kill switch option. */
    const ENABLED_OPTION = 'siemwp_delegated_login_enabled';

    /** Maximum TTL accepted for an exchange token (seconds). */
    const MAX_TOKEN_TTL = 120;
    /** Validity window of the v2 timestamp (seconds), for hosting clock skew. */
    const V2_WINDOW = 300;
    /**
     * Exchange rate limit: maximum attempts ADMITTED per real network identity
     * and window. Each exchange RESERVES its slot with an atomic increment on
     * entry, and an exchange that ends in 302 refunds it: only FAILURES use up
     * budget, and no concurrent burst can exceed the admission limit (hard
     * bound).
     */
    const SSO_RATE_LIMIT = 10;
    const SSO_RATE_WINDOW = 300;
    /**
     * Prefix of the rate limit buckets (autoload=no). The name encodes the
     * fixed window (floor(time/window)) and the md5 of the resolved IP, so the
     * counter is incremented with a single atomic INSERT…ON DUPLICATE KEY
     * UPDATE and old buckets are swept by window.
     */
    const RL_OPTION_PREFIX = 'siemwp_dl_rl_';
    /**
     * Cap of LIVE rate limit bucket rows in wp_options, over all windows. The
     * per-window sweep does not bound the active window; this cap does. ~500
     * autoload=no rows ≈ tens of KB, hard bound.
     */
    const RL_MAX_ACTIVE_BUCKETS = 500;
    /**
     * Prefix of the retry queue rows of the audit callback to Core
     * (autoload=no). One row per pending callback (key =
     * md5(correlation_id|outcome)): the atomic add_option/delete_option pattern
     * avoids the lost update of a queue serialized in one option, where an
     * exchange concurrent with the cron pass would lose its event.
     */
    const CALLBACK_ROW_PREFIX = 'siemwp_dl_cbq_';
    /** Maximum retries per callback before dropping it. */
    const CALLBACK_MAX_ATTEMPTS = 5;
    /** Maximum number of pending callbacks in the queue. */
    const CALLBACK_QUEUE_MAX = 20;
    /**
     * Maximum batches (of 200 rows) per pass of the opportunistic sweeps.
     * Bounds the work per request; the rest is collected in the next pass.
     */
    const SWEEP_MAX_BATCHES = 5;
    /**
     * Maximum batches (of 200 rows) of a revocation. 50×200 = 10k tokens, far
     * above what is expected (tokens live ≤120 s). It is a hard bound against
     * an infinite loop, not an operating limit: a token left beyond it expires
     * on its own and its exchange answers 410.
     */
    const REVOKE_MAX_BATCHES = 50;

    public static function get_instance() {
        if ( self::$instance === null ) {
            self::$instance = new self();
        }
        return self::$instance;
    }

    private function __construct() {}

    /* ------------------------------------------------------------------ */
    /* Route registration                                                 */
    /* ------------------------------------------------------------------ */

    public function register_routes() {
        // List of administrators so the operator can choose the target (auth
        // v2).
        register_rest_route( 'siem-wordpress/v1', '/delegated-admins', array(
            'methods'             => 'GET',
            'callback'            => array( $this, 'handle_list_admins' ),
            'permission_callback' => array( $this, 'verify_v2_request' ),
        ) );

        // Core pushes the hash of the one-time token (auth v2).
        register_rest_route( 'siem-wordpress/v1', '/delegated-login', array(
            'methods'             => 'POST',
            'callback'            => array( $this, 'handle_register_token' ),
            'permission_callback' => array( $this, 'verify_v2_request' ),
        ) );

        // Exchange: top-level navigation of the operator. Public; all
        // validation is inside the callback (the opaque token is the
        // credential).
        register_rest_route( 'siem-wordpress/v1', '/sso', array(
            'methods'             => 'GET',
            'callback'            => array( $this, 'handle_sso' ),
            'permission_callback' => '__return_true',
        ) );
    }

    /* ------------------------------------------------------------------ */
    /* Auth v2 (only for the new routes)                                  */
    /* ------------------------------------------------------------------ */

    /**
     * Verify the stronger v2 scheme: HMAC over method+route+timestamp+nonce+
     * SHA256(body), timestamp window, one-time nonce (anti-replay) and, as a
     * second factor, the bearer token of the channel. verify_siem_request (the
     * scheme of the 3 legacy routes) is NOT enough here: it covers neither
     * replay nor method/route.
     */
    public function verify_v2_request( WP_REST_Request $request ) {
        if ( class_exists( 'SIEMWP_Storage' ) && method_exists( 'SIEMWP_Storage', 'has_unsecured_pairing_files' )
            && SIEMWP_Storage::has_unsecured_pairing_files() ) {
            return new WP_Error( 'siemwp_pairing_cleanup_required', 'Remote access is temporarily unavailable.', array( 'status' => 403 ) );
        }
        $config = get_option( 'siemwp_config' );
        if ( empty( $config['site_id'] ) || empty( $config['token'] ) || empty( $config['signing_secret'] ) ) {
            return false;
        }

        $incoming_site_id = (string) $request->get_header( 'x-site-id' );
        $incoming_token   = (string) $request->get_header( 'x-siemwp-token' );
        $timestamp        = (string) $request->get_header( 'x-siemwp-timestamp' );
        $nonce            = (string) $request->get_header( 'x-siemwp-nonce' );
        $signature        = (string) $request->get_header( 'x-signature-v2' );

        if ( $incoming_site_id === '' || $incoming_token === '' || $timestamp === '' || $nonce === '' || $signature === '' ) {
            return false;
        }

        // site_id + second factor (bearer) in constant time.
        if ( ! hash_equals( (string) $config['site_id'], $incoming_site_id ) ) {
            return false;
        }
        if ( ! hash_equals( (string) $config['token'], $incoming_token ) ) {
            return false;
        }

        // Timestamp window.
        if ( ! ctype_digit( $timestamp ) ) {
            return false;
        }
        if ( abs( time() - (int) $timestamp ) > self::V2_WINDOW ) {
            siemwp_log( '[SIEM WordPress] delegated-login v2: timestamp outside the accepted window' );
            return false;
        }

        // One-time nonce: add_option fails if it already exists (anti-replay
        // barrier).
        if ( ! $this->consume_nonce( $nonce ) ) {
            siemwp_log( '[SIEM WordPress] delegated-login v2: nonce already used (possible replay)' );
            return false;
        }

        // Signature over method + route + timestamp + nonce + hash(body).
        $expected = $this->compute_v2_signature(
            $request->get_method(),
            $request->get_route(),
            $timestamp,
            $nonce,
            $request->get_body(),
            (string) $config['signing_secret']
        );

        if ( ! hash_equals( $expected, $signature ) ) {
            siemwp_log( '[SIEM WordPress] delegated-login v2: invalid signature' );
            return false;
        }

        return true;
    }

    /**
     * Canonical v2 signature, identical on both sides of the channel. route is
     * the REST route without the /wp-json prefix (e.g.
     * /siem-wordpress/v1/delegated-login).
     */
    private function compute_v2_signature( $method, $route, $timestamp, $nonce, $body, $secret ) {
        $body_hash = hash( 'sha256', (string) $body ); // hex
        $signing   = strtoupper( $method ) . "\n" . $route . "\n" . $timestamp . "\n" . $nonce . "\n" . $body_hash;
        return base64_encode( hash_hmac( 'sha256', $signing, $secret, true ) );
    }

    /** Mark a nonce as used. Returns false if it already existed. */
    private function consume_nonce( $nonce ) {
        $nonce = preg_replace( '/[^a-zA-Z0-9\-]/', '', (string) $nonce );
        if ( $nonce === '' || strlen( $nonce ) > 128 ) {
            return false;
        }
        $this->sweep_expired_nonces();
        // add_option returns false if the option already exists (INSERT with
        // UNIQUE).
        return add_option( self::NONCE_OPTION_PREFIX . $nonce, (string) time(), '', 'no' );
    }

    /* ------------------------------------------------------------------ */
    /* Handlers                                                           */
    /* ------------------------------------------------------------------ */

    /** GET /delegated-admins → site administrators for the panel selector. */
    public function handle_list_admins( WP_REST_Request $request ) {
        // Never cache: it exposes admin logins/emails. Defence against "REST
        // API cache" plugins (e.g. LiteSpeed) that could serve the list to a
        // third party.
        nocache_headers();

        $users = get_users( array(
            'role'   => 'administrator',
            'fields' => array( 'ID', 'user_login', 'display_name', 'user_email' ),
            'number' => 200,
        ) );

        $admins = array();
        foreach ( $users as $u ) {
            $admins[] = array(
                'id'           => (int) $u->ID,
                'login'        => $u->user_login,
                'display_name' => $u->display_name,
                'email_masked' => $this->mask_email( $u->user_email ),
            );
        }

        $response = new WP_REST_Response( array( 'success' => true, 'admins' => $admins ), 200 );
        $response->header( 'Cache-Control', 'no-store, no-cache, must-revalidate, max-age=0' );
        return $response;
    }

    /**
     * POST /delegated-login → Core registers the hash of a one-time token.
     * Stored as an option (autoload=no) that expires by the site's local clock,
     * immune to clock skew (Core sends a relative TTL, not an absolute
     * timestamp).
     */
    public function handle_register_token( WP_REST_Request $request ) {
        $body = $request->get_json_params();
        if ( ! is_array( $body ) ) {
            return new WP_REST_Response( array( 'success' => false, 'error' => 'Invalid body' ), 400 );
        }

        $token_hash     = isset( $body['token_hash'] ) ? preg_replace( '/[^a-f0-9]/', '', (string) $body['token_hash'] ) : '';
        $ttl            = isset( $body['ttl'] ) ? (int) $body['ttl'] : 0;
        $target_user_id = isset( $body['target_wp_user_id'] ) ? (int) $body['target_wp_user_id'] : 0;
        $correlation_id = isset( $body['correlation_id'] ) ? sanitize_text_field( (string) $body['correlation_id'] ) : '';
        $panel_email    = isset( $body['panel_user_email'] ) ? sanitize_email( (string) $body['panel_user_email'] ) : '';

        // token_hash must be a 64-char hex SHA-256.
        if ( strlen( $token_hash ) !== 64 || $ttl <= 0 || $target_user_id <= 0 ) {
            return new WP_REST_Response( array( 'success' => false, 'error' => 'Invalid parameters' ), 400 );
        }

        // The target must be a real administrator at registration time.
        $target = get_user_by( 'id', $target_user_id );
        if ( ! $target || ! user_can( $target, 'manage_options' ) ) {
            return new WP_REST_Response( array( 'success' => false, 'error' => 'Target user is not an administrator' ), 400 );
        }

        $ttl = min( $ttl, self::MAX_TOKEN_TTL );

        $this->sweep_expired_tokens();

        $payload = wp_json_encode( array(
            'expires_at'     => time() + $ttl, // LOCAL clock of the hosting
            'target_user_id' => $target_user_id,
            'panel_email'    => $panel_email,
            'correlation_id' => $correlation_id,
            'created_at'     => time(),
        ) );

        // add_option fails if the hash already exists → second anti-replay
        // barrier of the push.
        $stored = add_option( self::TOKEN_OPTION_PREFIX . $token_hash, $payload, '', 'no' );
        if ( ! $stored ) {
            return new WP_REST_Response( array( 'success' => false, 'error' => 'Duplicate token' ), 409 );
        }

        return new WP_REST_Response( array( 'success' => true ), 201 );
    }

    /**
     * GET /sso?token=<token> → exchange. Checks the guards, consumes the token
     * atomically, creates the session of the target administrator and redirects
     * to wp-admin.
     */
    public function handle_sso( WP_REST_Request $request ) {
        if ( class_exists( 'SIEMWP_Storage' ) && method_exists( 'SIEMWP_Storage', 'has_unsecured_pairing_files' )
            && SIEMWP_Storage::has_unsecured_pairing_files() ) {
            return $this->sso_error( 403, 'Delegated login is blocked until the stored credentials are protected.' );
        }
        // Site-side kill switch. The option controls it, and the filter allows
        // disabling it from code (mu-plugin/theme) even if the panel is
        // compromised: last-resort guarantee for the site owner.
        $enabled = get_option( self::ENABLED_OPTION, '1' ) === '1';
        $enabled = (bool) apply_filters( 'siemwp_delegated_login_enabled', $enabled );
        if ( ! $enabled ) {
            return $this->sso_error( 403, 'Delegated login is disabled on this site.' );
        }
        // Hard requirements: HTTPS, no multisite, active pairing. is_ssl()
        // alone fails on sites with TLS terminated at a proxy (Cloudflare, load
        // balancers), where the browser DOES use HTTPS but the origin sees
        // HTTP.
        $is_https = $this->is_https_request();
        if ( ! $is_https ) {
            siemwp_log( '[SIEM WordPress] delegated-login: redemption rejected, HTTPS could not be verified (direct connection without TLS, or forwarded headers from an untrusted hop; configure siemwp_trusted_proxies or the HTTPS shim in wp-config)' );
            return $this->sso_error( 400, 'HTTPS is required.' );
        }
        // The gate above validates the OUTER HTTPS (browser→proxy); this one
        // requires WordPress to see it too: wp_set_auth_cookie and the later
        // READ of the cookie take the scheme from is_ssl(), so without it we
        // could only emit a cookie without Secure (unacceptable) or an
        // unreadable Secure one (login loop). Deliberate fail closed: with the
        // bootstrap shim active (default) this path never happens behind a
        // trusted proxy.
        if ( ! is_ssl() ) {
            siemwp_log( '[SIEM WordPress] delegated-login: redemption rejected, HTTPS verified at the proxy but is_ssl() is false (siemwp_https_proxy_shim disabled and no shim in wp-config); a readable Secure cookie cannot be issued' );
            return $this->sso_error( 400, 'HTTPS is required.' );
        }
        if ( is_multisite() ) {
            return $this->sso_error( 400, 'Not supported on multisite.' );
        }
        $config = get_option( 'siemwp_config' );
        if ( empty( $config['site_id'] ) || empty( $config['token'] ) ) {
            // 403 and not 409: 409 is reserved for "link already used".
            return $this->sso_error( 403, 'The plugin is not paired.' );
        }

        // Real visitor IP through the trusted proxy chain: behind a reverse
        // proxy, REMOTE_ADDR is the proxy IP, and a bucket based on it would
        // group ALL visitors (an attacker would block SSO for the whole site
        // with 10 junk requests).
        //
        // Admission RESERVE: increment-and-read instead of read-and-decide, so
        // that a concurrent burst cannot exceed the limit. The key is captured
        // ONCE and the 302 refunds it at the end; failure paths keep their
        // reservation (already counted).
        $ip     = $this->resolve_client_ip();
        $rl_key = $this->rate_limit_bucket_key( $ip );
        if ( ! $this->reserve_rate_limit_slot( $rl_key ) ) {
            return $this->sso_error( 429, 'Too many attempts. Wait a moment.' );
        }

        $token = (string) $request->get_param( 'token' );
        // base64url, reasonable length for 32 bytes (~43), with a margin.
        if ( $token === '' || ! preg_match( '/^[A-Za-z0-9_\-]{20,120}$/', $token ) ) {
            return $this->sso_error( 404, 'Invalid link.' );
        }

        global $wpdb;
        $hash        = hash( 'sha256', $token );
        $option_name = self::TOKEN_OPTION_PREFIX . $hash;

        // Direct database read (never get_option): bypasses the object cache.
        $raw = $wpdb->get_var( $wpdb->prepare( // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching -- Security token/nonce/rate-limit state must bypass object cache for atomic consumption and concurrency.
            "SELECT option_value FROM {$wpdb->options} WHERE option_name = %s",
            $option_name
        ) );

        if ( $raw === null ) {
            // The row is gone: either the token never existed (404) or it was
            // consumed earlier and left a tombstone (409/410 by its outcome).
            $tomb = $this->read_tombstone( $hash );
            if ( $tomb !== null ) {
                $tomb_outcome = isset( $tomb['outcome'] ) ? (string) $tomb['outcome'] : 'redeemed';
                $tomb_corr    = isset( $tomb['correlation_id'] ) ? (string) $tomb['correlation_id'] : '';
                // 'revoked' (plugin deactivation) shares the 410 of expired:
                // the link is useless, but it is not a sign of replay.
                if ( $tomb_outcome === 'expired' || $tomb_outcome === 'revoked' ) {
                    return $this->sso_error( 410, 'The link has expired. Generate it again from the panel.' );
                }
                // Reuse of an already exchanged link: sign of URL theft.
                $this->send_callback( $config, 'replay_detected', 0, '', $ip, $tomb_corr );
                return $this->sso_error( 409, 'This link has already been used.' );
            }
            return $this->sso_error( 404, 'Invalid link.' );
        }

        // Atomic consumption: only one process can delete the row (InnoDB row
        // lock).
        $deleted = $wpdb->query( $wpdb->prepare( // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching -- Security token/nonce/rate-limit state must bypass object cache for atomic consumption and concurrency.
            "DELETE FROM {$wpdb->options} WHERE option_name = %s",
            $option_name
        ) );
        wp_cache_delete( $option_name, 'options' );

        $payload = json_decode( (string) $raw, true );
        $correlation_id = is_array( $payload ) && isset( $payload['correlation_id'] ) ? (string) $payload['correlation_id'] : '';

        if ( intval( $deleted ) !== 1 ) {
            // The race can be with revoke_pending_tokens()/sweep, not only with
            // another exchange: both write the tombstone BEFORE deleting the
            // row. If the new tombstone says expired/revoked, the link is
            // useless (410), not a replay: this avoids a false HIGH alert.
            $tomb = $this->read_tombstone( $hash );
            if ( $tomb !== null ) {
                $tomb_outcome = isset( $tomb['outcome'] ) ? (string) $tomb['outcome'] : 'redeemed';
                if ( $tomb_outcome === 'expired' || $tomb_outcome === 'revoked' ) {
                    return $this->sso_error( 410, 'The link has expired. Generate it again from the panel.' );
                }
            }
            // Another process won the race: second exchange of the same token =
            // replay.
            $this->send_callback( $config, 'replay_detected', 0, '', $ip, $correlation_id );
            return $this->sso_error( 409, 'This link has already been used.' );
        }

        // Winning the DELETE is not enough: revoke/sweep write the tombstone
        // BEFORE deleting, so a token can be tombstoned but still alive
        // (revocation interrupted or in progress). This re-check guarantees
        // that a revoked token never opens a session. With a previous tombstone
        // the row was dead: revoked/expired => 410; a previous 'redeemed'
        // (exchange interrupted after the tombstone) => replay 409.
        $tomb = $this->read_tombstone( $hash );
        if ( $tomb !== null ) {
            $tomb_outcome = isset( $tomb['outcome'] ) ? (string) $tomb['outcome'] : 'redeemed';
            if ( $tomb_outcome === 'expired' || $tomb_outcome === 'revoked' ) {
                return $this->sso_error( 410, 'The link has expired. Generate it again from the panel.' );
            }
            $this->send_callback( $config, 'replay_detected', 0, '', $ip, $correlation_id );
            return $this->sso_error( 409, 'This link has already been used.' );
        }

        if ( ! is_array( $payload ) || empty( $payload['expires_at'] ) || (int) $payload['expires_at'] < time() ) {
            $this->mark_token_used( $hash, 'expired', $correlation_id );
            $this->send_callback( $config, 'expired', 0, '', $ip, $correlation_id );
            return $this->sso_error( 410, 'The link has expired. Generate it again from the panel.' );
        }

        $target_user_id = (int) $payload['target_user_id'];
        $user = get_user_by( 'id', $target_user_id );
        if ( ! $user || ! user_can( $user, 'manage_options' ) ) {
            $this->mark_token_used( $hash, 'denied', $correlation_id );
            $this->send_callback( $config, 'delegated_login_denied', $target_user_id, '', $ip, $correlation_id );
            return $this->sso_error( 403, 'The target user is no longer an administrator.' );
        }

        // Tombstone BEFORE opening the session: if the process dies after this
        // point, a second exchange must still be seen as "used", never as 404.
        //
        // The return value matters: mark_token_used uses add_option (INSERT
        // with UNIQUE). If it returns false, a revoke/sweep wrote its tombstone
        // between the post-DELETE re-check above and this point. Abort and
        // answer by the winning tombstone (read again); never open a session.
        if ( ! $this->mark_token_used( $hash, 'redeemed', $correlation_id ) ) {
            $tomb         = $this->read_tombstone( $hash );
            $tomb_outcome = is_array( $tomb ) && isset( $tomb['outcome'] ) ? (string) $tomb['outcome'] : 'redeemed';
            if ( $tomb_outcome === 'expired' || $tomb_outcome === 'revoked' ) {
                return $this->sso_error( 410, 'The link has expired. Generate it again from the panel.' );
            }
            $this->send_callback( $config, 'replay_detected', 0, '', $ip, $correlation_id );
            return $this->sso_error( 409, 'This link has already been used.' );
        }

        // Open the session. New cookie (no pre-existing session is accepted).
        // The gate above guarantees is_ssl() (native TLS or shim behind a
        // trusted proxy), so the secure_auth cookie is written and READ with
        // the same scheme in later wp-admin requests, without a login loop. The
        // explicit `true` fixes the contract (admin cookie always Secure)
        // whether or not the shim ran in this request; the filter also forces
        // Secure on the logged_in cookie, whose WordPress default also requires
        // `home` to be https, which is false on sites behind a proxy where TLS
        // does not reach the origin.
        wp_set_current_user( $user->ID );
        add_filter( 'secure_logged_in_cookie', '__return_true', 99 );
        wp_set_auth_cookie( $user->ID, false, true );
        remove_filter( 'secure_logged_in_cookie', '__return_true', 99 );

        // Confirmation to Core (audit) before the redirect: the access is
        // recorded in the SIEM even without a reconciliation cron.
        $this->send_callback( $config, 'delegated_login_redeem', $user->ID, $user->user_login, $ip, $correlation_id );

        // A VALID exchange returns its admission slot: only failures use up the
        // rate limit budget.
        $this->refund_rate_limit_slot( $rl_key );

        // Clean redirect to wp-admin: fixed destination, never derived from the
        // request. https scheme forced: the browser arrived over verified
        // HTTPS, and with an http siteurl (proxy without shim) plain
        // admin_url() would downgrade the navigation after the cookie is set to
        // http.
        nocache_headers();
        header( 'Referrer-Policy: no-referrer' );
        header( 'Cache-Control: no-store' );
        wp_safe_redirect( set_url_scheme( admin_url(), 'https' ), 302 );
        exit;
    }

    /* ------------------------------------------------------------------ */
    /* Callback a Core                                                    */
    /* ------------------------------------------------------------------ */

    private function send_callback( $config, $outcome, $wp_user_id, $wp_user_login, $ip, $correlation_id ) {
        if ( empty( $config['signing_secret'] ) || empty( $config['token'] ) || empty( $config['site_id'] ) ) {
            return;
        }

        // STABLE identity of the event: if there is no correlation_id (e.g.
        // replay against a tombstone without it), it is created here, before
        // the first attempt, and travels both in the immediate delivery and in
        // the queued row, so retries reuse the SAME one and Core can
        // deduplicate. An audit callback is never dropped for lack of identity.
        // Core accepts any string: without a token row it still stores
        // security_audit_log + SIEM event with this value.
        if ( (string) $correlation_id === '' ) {
            $correlation_id = 'wp-' . wp_generate_uuid4();
        }

        $entry = array(
            'outcome'        => (string) $outcome,
            'wp_user_id'     => (int) $wp_user_id,
            'wp_user_login'  => (string) $wp_user_login,
            'redeem_ip'      => (string) $ip,
            'user_agent'     => isset( $_SERVER['HTTP_USER_AGENT'] ) ? sanitize_text_field( wp_unslash( $_SERVER['HTTP_USER_AGENT'] ) ) : '',
            'correlation_id' => (string) $correlation_id,
            'redeemed_at'    => gmdate( 'c' ),
        );

        if ( ! $this->deliver_callback( $config, $entry ) ) {
            $this->queue_callback_retry( $entry );
        }
    }

    /**
     * Deliver the signed callback to Core. Returns true only with a 2xx
     * response: a 401/403/429/500 of Core is an unaudited login, same as a
     * WP_Error. The v2 signature is computed at send time (fresh
     * timestamp/nonce), so the same entry can be resent later without expiring.
     */
    private function deliver_callback( $config, $entry ) {
        $body = wp_json_encode( array(
            'site_id'        => $config['site_id'],
            'outcome'        => isset( $entry['outcome'] ) ? (string) $entry['outcome'] : '',
            'wp_user_id'     => isset( $entry['wp_user_id'] ) ? (int) $entry['wp_user_id'] : 0,
            'wp_user_login'  => isset( $entry['wp_user_login'] ) ? (string) $entry['wp_user_login'] : '',
            'redeem_ip'      => isset( $entry['redeem_ip'] ) ? (string) $entry['redeem_ip'] : '',
            'user_agent'     => isset( $entry['user_agent'] ) ? (string) $entry['user_agent'] : '',
            'correlation_id' => isset( $entry['correlation_id'] ) ? (string) $entry['correlation_id'] : '',
            'redeemed_at'    => isset( $entry['redeemed_at'] ) ? (string) $entry['redeemed_at'] : gmdate( 'c' ),
        ) );

        $timestamp = (string) time();
        $nonce     = wp_generate_uuid4();
        $route     = '/delegated-login-callback';
        $signature = $this->compute_v2_signature( 'POST', $route, $timestamp, $nonce, $body, (string) $config['signing_secret'] );

        // Blocking on purpose: auditing the access is the reason for the SIEM.
        // Without a reconciliation cron in Core, a lost callback would leave a
        // login unrecorded. The cost is ~1-2s before the redirect to wp-admin.
        $response = wp_remote_post( siemwp_base_url() . $route, array(
            'method'      => 'POST',
            'headers'     => array(
                'Content-Type'        => 'application/json',
                'x-site-id'           => $config['site_id'],
                'x-siemwp-token'     => $config['token'],
                'x-siemwp-timestamp' => $timestamp,
                'x-siemwp-nonce'     => $nonce,
                'x-signature-v2'      => $signature,
            ),
            'body'        => $body,
            'timeout'     => 3,
            // Do not follow redirects: a 3xx of Core is NOT a delivery (the
            // final destination could answer 200 to something else). It must
            // count as a failure and stay pending of retry, same as 4xx/5xx.
            'redirection' => 0,
            'blocking'    => true,
            'sslverify'   => true,
        ) );

        if ( is_wp_error( $response ) ) {
            siemwp_log( '[SIEM WordPress] delegated-login callback failed: ' . $response->get_error_message() );
            return false;
        }

        $code = (int) wp_remote_retrieve_response_code( $response );
        if ( $code < 200 || $code > 299 ) {
            siemwp_log( '[SIEM WordPress] delegated-login callback rejected by Core (HTTP ' . $code . ')' );
            return false;
        }

        return true;
    }

    /**
     * Queue a failed callback to retry it in the existing hourly cron
     * (siemwp_process_retry_queue). Core deduplicates by
     * correlation_id+outcome, so resending one that did arrive (e.g. timeout
     * after processing) is harmless.
     *
     * Each entry is its OWN option row (atomic add_option): an exchange
     * concurrent with the cron pass never overwrites another process.
     */
    private function queue_callback_retry( $entry ) {
        if ( empty( $entry['correlation_id'] ) ) {
            // Defensive: send_callback already creates the identity before this
            // point. If a new caller arrived without it, it is generated
            // anyway: an audit callback is never dropped silently.
            $entry['correlation_id'] = 'wp-' . wp_generate_uuid4();
        }

        $entry['attempts']  = 0;
        $entry['queued_at'] = time();

        // DEDUP FIRST: add_option (INSERT with UNIQUE) decides BEFORE touching
        // the queue. If that (correlation_id, outcome) is already queued, it is
        // not duplicated, its attempts are not reset and the queue stays
        // INTACT: a duplicate with a full queue cannot cost another event. The
        // cap applies only if the insertion added a row.
        $key = self::CALLBACK_ROW_PREFIX . md5( (string) $entry['correlation_id'] . '|' . (string) $entry['outcome'] );
        if ( ! add_option( $key, wp_json_encode( $entry ), '', 'no' ) ) {
            return;
        }

        $this->trim_callback_queue();
    }

    /**
     * Apply the queue cap AFTER a real insertion: evict the oldest rows (lowest
     * option_id = creation order) beyond CALLBACK_QUEUE_MAX, keeping the most
     * recent exchanges, the admin sessions of greatest forensic interest.
     * Deterministic drop-oldest policy.
     *
     * The DELETE targets SPECIFIC option_ids: two processes trimming at the
     * same time delete the same ids (idempotent) and the size converges to ≤
     * cap even if two simultaneous insertions exceed it for a moment; the row
     * just inserted has the highest id and never evicts itself. Every eviction
     * is logged (never silent).
     */
    private function trim_callback_queue() {
        global $wpdb;
        $like = $wpdb->esc_like( self::CALLBACK_ROW_PREFIX ) . '%';
        $rows = $wpdb->get_results( $wpdb->prepare( // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching -- Security token/nonce/rate-limit state must bypass object cache for atomic consumption and concurrency.
            "SELECT option_id, option_name FROM {$wpdb->options} WHERE option_name LIKE %s ORDER BY option_id ASC",
            $like
        ) );
        if ( ! is_array( $rows ) || count( $rows ) <= self::CALLBACK_QUEUE_MAX ) {
            return;
        }
        $excess = array_slice( $rows, 0, count( $rows ) - self::CALLBACK_QUEUE_MAX );
        $ids    = $this->collect_option_ids( $excess );
        if ( ! $ids ) {
            return;
        }
        // collect_option_ids() accepts decimal digits only; keep BIGINT IDs as strings on 32-bit PHP.
        $wpdb->query( "DELETE FROM {$wpdb->options} WHERE option_id IN (" . implode( ', ', $ids ) . ')' ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching,PluginCheck.Security.DirectDB.UnescapedDBParameter,WordPress.DB.PreparedSQL.NotPrepared -- IDs are strictly ctype_digit-validated by collect_option_ids(); integer casts would truncate BIGINT on 32-bit PHP.
        foreach ( $excess as $row ) {
            siemwp_log( '[SIEM WordPress] delegated-login callback queue full: oldest pending retry dropped (' . $row->option_name . ')' );
            wp_cache_delete( $row->option_name, 'options' );
        }
    }

    /**
     * option_ids of a set of rows as VALIDATED digit strings, for a safe IN
     * list. Not cast to (int): mysqli returns option_id as a string and on
     * 32-bit PHP a BIGINT > 2^31 would saturate to PHP_INT_MAX, pointing the
     * DELETE at ids that do not exist and turning the cap into a silent no-op.
     * The original string is kept and any non-numeric value is discarded.
     *
     * @return string[]
     */
    private function collect_option_ids( $rows ) {
        $ids = array();
        foreach ( $rows as $row ) {
            $id = (string) $row->option_id;
            if ( $id !== '' && ctype_digit( $id ) ) {
                $ids[] = $id;
            }
        }
        return $ids;
    }

    /** Resend pending callbacks. Called from the retry cron. */
    public function process_callback_retry_queue() {
        if ( ! siemwp_remote_allowed() ) {
            return;
        }
        $config = get_option( 'siemwp_config' );
        if ( empty( $config['signing_secret'] ) || empty( $config['token'] ) || empty( $config['site_id'] ) ) {
            return;
        }

        global $wpdb;
        $like = $wpdb->esc_like( self::CALLBACK_ROW_PREFIX ) . '%';
        $rows = $wpdb->get_results( $wpdb->prepare( // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching -- Security token/nonce/rate-limit state must bypass object cache for atomic consumption and concurrency.
            "SELECT option_name, option_value FROM {$wpdb->options} WHERE option_name LIKE %s LIMIT %d",
            $like,
            self::CALLBACK_QUEUE_MAX
        ) );
        if ( ! $rows ) {
            return;
        }

        // Each row is delivered and deleted INDIVIDUALLY: the list is not
        // rewritten, so a callback queued by an exchange during this pass
        // survives in its own row.
        //
        // CLAIM by compare-and-swap BEFORE delivering: attempts+1 is stored
        // only by the worker whose UPDATE, conditioned on the value it read,
        // affects 1 row; a second simultaneous cron loses the CAS on the same
        // row and skips it, without a lost update of attempts or a double
        // delivery in the same pass. A theoretical window remains (a reader
        // that reads again AFTER another claim wins the CAS on the incremented
        // value): that double delivery is harmless because Core deduplicates by
        // correlation_id+outcome.
        foreach ( $rows as $row ) {
            $entry = json_decode( (string) $row->option_value, true );
            if ( ! is_array( $entry ) ) {
                delete_option( $row->option_name );
                continue;
            }
            $entry['attempts'] = isset( $entry['attempts'] ) ? (int) $entry['attempts'] + 1 : 1;
            $claimed = $wpdb->query( $wpdb->prepare( // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching -- Security token/nonce/rate-limit state must bypass object cache for atomic consumption and concurrency.
                "UPDATE {$wpdb->options} SET option_value = %s WHERE option_name = %s AND option_value = %s",
                wp_json_encode( $entry ),
                $row->option_name,
                (string) $row->option_value
            ) );
            if ( (int) $claimed !== 1 ) {
                continue; // another worker claimed this row: attempts already advanced once
            }
            wp_cache_delete( $row->option_name, 'options' );
            if ( $this->deliver_callback( $config, $entry ) ) {
                delete_option( $row->option_name );
                continue;
            }
            if ( (int) $entry['attempts'] >= self::CALLBACK_MAX_ATTEMPTS ) {
                $corr = isset( $entry['correlation_id'] ) ? (string) $entry['correlation_id'] : '';
                siemwp_log( '[SIEM WordPress] delegated-login callback dropped after ' . $entry['attempts'] . ' retries (correlation_id ' . $corr . ')' );
                delete_option( $row->option_name );
            }
            // Failure below the maximum: the row keeps the attempts stored by
            // the claim.
        }
    }

    /* ------------------------------------------------------------------ */
    /* Utilidades                                                         */
    /* ------------------------------------------------------------------ */

    /**
     * Real HTTPS from the browser's point of view. is_ssl() is not enough when
     * TLS ends at a proxy (Cloudflare, ALB/ELB, nginx) and WordPress has no
     * X-Forwarded-Proto shim in wp-config.
     *
     * Any client can write the forwarded headers, so they only prove HTTPS when
     * the immediate hop (REMOTE_ADDR) is a trusted proxy: entries of
     * siemwp_trusted_proxies or a private/reserved range, the same criterion as
     * siemwp_resolve_client_ip(). On a direct connection from the Internet the
     * only valid proof is is_ssl().
     */
    private function is_https_request() {
        if ( is_ssl() ) {
            return true;
        }
        // The truth table (XFP authoritative and fail closed, XFSSL only
        // without XFP, never headers of a direct client) lives in ip-utils.php:
        // the HTTPS shim of the bootstrap uses EXACTLY the same one. Without
        // the helpers, closed by default.
        if ( ! function_exists( 'siemwp_immediate_hop_is_trusted_proxy' )
            || ! function_exists( 'siemwp_forwarded_request_declares_https' ) ) {
            return false;
        }
        return siemwp_immediate_hop_is_trusted_proxy() && siemwp_forwarded_request_declares_https();
    }

    /** Real visitor IP through the trusted proxy chain, with a fallback. */
    private function resolve_client_ip() {
        if ( function_exists( 'siemwp_resolve_client_ip' ) ) {
            return (string) siemwp_resolve_client_ip();
        }
        return isset( $_SERVER['REMOTE_ADDR'] ) ? sanitize_text_field( wp_unslash( $_SERVER['REMOTE_ADDR'] ) ) : '';
    }

    /**
     * Network identity of the client for the rate limit. A single IPv4 address
     * is a host, but an IPv6 client gets a whole /64 (2^64 addresses): without
     * collapsing that block, an attacker rotates the IP on every request and
     * never accumulates in the same bucket. IPv6 is grouped by /64; IPv4 stays
     * per host.
     */
    private function rate_limit_ip_bucket( $ip ) {
        $ip = (string) $ip;
        if ( $ip === '' || $ip === 'unknown' ) {
            return 'unknown';
        }
        if ( strpos( $ip, ':' ) !== false ) {
            $bin = @inet_pton( $ip );
            if ( $bin !== false && strlen( $bin ) === 16 ) {
                // IPv4-mapped (::ffff:a.b.c.d): on dual-stack hosts PHP can see
                // IPv4 clients in this form. They all share the first 8 zero
                // bytes, so a /64 would collapse them into ONE global bucket
                // and a single IP would block every IPv4 client. It is
                // unwrapped and grouped by IPv4 host, like native IPv4.
                if ( substr( $bin, 0, 12 ) === str_repeat( "\0", 10 ) . "\xff\xff" ) {
                    $v4 = @inet_ntop( substr( $bin, 12, 4 ) );
                    if ( $v4 !== false ) {
                        return 'v4/' . $v4;
                    }
                }
                return 'v6/' . bin2hex( substr( $bin, 0, 8 ) ); // prefijo /64
            }
        }
        return 'v4/' . $ip;
    }

    /** Name of the rate limit bucket for the IP in the current fixed window. */
    private function rate_limit_bucket_key( $ip ) {
        $window = (int) floor( time() / self::SSO_RATE_WINDOW );
        return self::RL_OPTION_PREFIX . $window . '_' . md5( $this->rate_limit_ip_bucket( $ip ) );
    }

    /**
     * Has the IP exceeded the limit of failed attempts in the current window?
     * Direct database read (like the token consumption): bypasses the object
     * cache. Valid exchanges use no budget, only failures count, so a burst of
     * junk tokens does not block a legitimate link unless it shares the
     * attacker's resolved real IP.
     */
    private function is_rate_limited( $ip ) {
        global $wpdb;
        $count = (int) $wpdb->get_var( $wpdb->prepare( // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching -- Security token/nonce/rate-limit state must bypass object cache for atomic consumption and concurrency.
            "SELECT option_value FROM {$wpdb->options} WHERE option_name = %s",
            $this->rate_limit_bucket_key( $ip )
        ) );
        return $count >= self::SSO_RATE_LIMIT;
    }

    /**
     * Record a failed attempt. The UNIQUE of option_name turns the INSERT…ON
     * DUPLICATE KEY UPDATE into an atomic row-level increment: without the
     * read-increment-write race of transients and without the object cache.
     * (The exchange does not use it: it reserves on entry. It is the counting
     * primitive and the contract tests use it.)
     */
    private function record_failed_attempt( $ip ) {
        return $this->increment_rate_limit_bucket( $this->rate_limit_bucket_key( $ip ) );
    }

    /**
     * Atomic admission RESERVE. Each exchange increments FIRST (atomic upsert)
     * and reads the counter AFTERWARDS: the later read can only overestimate
     * (seeing slots of other bursts), so it can over-reject but NEVER
     * over-admit: admitted ≤ SSO_RATE_LIMIT per bucket and window. An attempt
     * rejected with 429 leaves its reservation (one more failure); an
     * interruption between reserve and refund costs 1 slot and heals when the
     * window rotates.
     */
    private function reserve_rate_limit_slot( $rl_key ) {
        global $wpdb;
        $this->increment_rate_limit_bucket( $rl_key );
        $count = (int) $wpdb->get_var( $wpdb->prepare( // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching -- Security token/nonce/rate-limit state must bypass object cache for atomic consumption and concurrency.
            "SELECT option_value FROM {$wpdb->options} WHERE option_name = %s",
            $rl_key
        ) );
        if ( $count === 0 ) {
            // The bucket cap evicted the row between the upsert and the read:
            // without a counter there is no evidence of abuse, so admit.
            return true;
        }
        return $count <= self::SSO_RATE_LIMIT;
    }

    /**
     * Return the slot reserved by an exchange that ended in 302 (only failures
     * use up budget). Two atomic steps: if ours was the only mark of the bucket
     * (value '1'), the conditional DELETE removes the whole row and a valid
     * exchange leaves no trace; if it shared it with other failures, the
     * floored decrement avoids negatives. If another failure slips in between
     * (1→2), the DELETE does not match and the UPDATE leaves exactly that
     * failure. Always on the key captured when RESERVING: if the window rotated
     * during the exchange (blocking callback of up to 3 s), the bucket of the
     * new window is not touched.
     */
    private function refund_rate_limit_slot( $rl_key ) {
        global $wpdb;
        $deleted = (int) $wpdb->query( $wpdb->prepare( // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching -- Security token/nonce/rate-limit state must bypass object cache for atomic consumption and concurrency.
            "DELETE FROM {$wpdb->options} WHERE option_name = %s AND option_value = '1'",
            $rl_key
        ) );
        if ( $deleted !== 1 ) {
            $wpdb->query( $wpdb->prepare( // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching -- Security token/nonce/rate-limit state must bypass object cache for atomic consumption and concurrency.
                "UPDATE {$wpdb->options} SET option_value = GREATEST(CAST(option_value AS UNSIGNED), 1) - 1 WHERE option_name = %s",
                $rl_key
            ) );
        }
        wp_cache_delete( $rl_key, 'options' );
    }

    /**
     * Atomic bucket increment. Returns the affected rows of the upsert: 1 =
     * INSERT branch (the bucket was just CREATED), 2 = UPDATE branch (MySQL).
     * The cap of active buckets only needs checking when one is created.
     */
    private function increment_rate_limit_bucket( $key ) {
        global $wpdb;
        $affected = (int) $wpdb->query( $wpdb->prepare( // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching -- Security token/nonce/rate-limit state must bypass object cache for atomic consumption and concurrency.
            "INSERT INTO {$wpdb->options} (option_name, option_value, autoload) VALUES (%s, '1', 'no') ON DUPLICATE KEY UPDATE option_value = CAST(option_value AS UNSIGNED) + 1",
            $key
        ) );
        if ( $affected === 1 ) {
            $this->enforce_rate_limit_bucket_cap();
        }
        return $affected;
    }

    /**
     * Cap of live buckets. Above RL_MAX_ACTIVE_BUCKETS the OLDEST are evicted
     * (lowest option_id = creation order): deterministic drop-oldest policy,
     * never a shared global bucket, so each visitor keeps its own row. The
     * DELETE targets specific ids: idempotent under concurrency, the total
     * converges to ≤ cap and the row just created (highest id) never evicts
     * itself. Accepted trade-off: evicting an old bucket resets the counter of
     * THAT identity (slight advantage for a persistent attacker) in exchange
     * for a hard storage bound; the limit per bucket stays intact.
     */
    private function enforce_rate_limit_bucket_cap() {
        global $wpdb;
        $like  = $wpdb->esc_like( self::RL_OPTION_PREFIX ) . '%';
        $count = (int) $wpdb->get_var( $wpdb->prepare( // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching -- Security token/nonce/rate-limit state must bypass object cache for atomic consumption and concurrency.
            "SELECT COUNT(*) FROM {$wpdb->options} WHERE option_name LIKE %s",
            $like
        ) );
        if ( $count <= self::RL_MAX_ACTIVE_BUCKETS ) {
            return;
        }
        $rows = $wpdb->get_results( $wpdb->prepare( // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching -- Security token/nonce/rate-limit state must bypass object cache for atomic consumption and concurrency.
            "SELECT option_id, option_name FROM {$wpdb->options} WHERE option_name LIKE %s ORDER BY option_id ASC LIMIT %d",
            $like,
            $count - self::RL_MAX_ACTIVE_BUCKETS
        ) );
        if ( ! is_array( $rows ) || ! $rows ) {
            return;
        }
        $ids = $this->collect_option_ids( $rows );
        if ( ! $ids ) {
            return;
        }
        // collect_option_ids() accepts decimal digits only; keep BIGINT IDs as strings on 32-bit PHP.
        $wpdb->query( "DELETE FROM {$wpdb->options} WHERE option_id IN (" . implode( ', ', $ids ) . ')' ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching,PluginCheck.Security.DirectDB.UnescapedDBParameter,WordPress.DB.PreparedSQL.NotPrepared -- IDs are strictly ctype_digit-validated by collect_option_ids(); integer casts would truncate BIGINT on 32-bit PHP.
        foreach ( $rows as $row ) {
            wp_cache_delete( $row->option_name, 'options' );
        }
        siemwp_log( '[SIEM WordPress] delegated-login rate limit: active bucket cap exceeded (' . $count . '); ' . count( $ids ) . ' oldest evicted (drop-oldest)' );
    }

    /**
     * Sweep of rate limit buckets of closed windows. A single bulk DELETE (not
     * a LIMIT loop) removes EVERY row whose window prefix is not the current
     * one: the window only moves forward, so "not the current one" means
     * "closed". This bounds the growth of wp_options even if a flood created
     * many buckets since the last sweep.
     */
    private function sweep_stale_rate_limit_buckets() {
        global $wpdb;
        $current_window = (int) floor( time() / self::SSO_RATE_WINDOW );
        $all_like     = $wpdb->esc_like( self::RL_OPTION_PREFIX ) . '%';
        $current_like = $wpdb->esc_like( self::RL_OPTION_PREFIX . $current_window . '_' ) . '%';
        $wpdb->query( $wpdb->prepare( // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching -- Security token/nonce/rate-limit state must bypass object cache for atomic consumption and concurrency.
            "DELETE FROM {$wpdb->options} WHERE option_name LIKE %s AND option_name NOT LIKE %s",
            $all_like,
            $current_like
        ) );
        // Apply the cap during maintenance too: the ACTIVE window can hold
        // buckets above the cap without a new one being created right now.
        $this->enforce_rate_limit_bucket_cap();
    }

    /**
     * Periodic maintenance called from the existing hourly cron
     * (siemwp_process_retry_queue). The sweep of buckets and tombstones CANNOT
     * depend only on Core registering a new token: /sso is public and a flood
     * of probes creates buckets without any push. This method guarantees
     * cleanup even if the operator never uses the delegated login.
     */
    public function process_scheduled_maintenance() {
        $this->sweep_stale_rate_limit_buckets();
        $this->sweep_old_tombstones();
    }

    private function mask_email( $email ) {
        $email = (string) $email;
        $at    = strpos( $email, '@' );
        if ( $at === false || $at < 1 ) {
            return '';
        }
        return substr( $email, 0, 1 ) . '***' . substr( $email, $at );
    }

    /**
     * Read the tombstone of a token (direct database read, bypasses the object
     * cache, like the consumption). Null if it does not exist; array (maybe
     * empty if the JSON were invalid) if it does.
     */
    private function read_tombstone( $hash ) {
        global $wpdb;
        $raw = $wpdb->get_var( $wpdb->prepare( // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching -- Security token/nonce/rate-limit state must bypass object cache for atomic consumption and concurrency.
            "SELECT option_value FROM {$wpdb->options} WHERE option_name = %s",
            self::USED_OPTION_PREFIX . $hash
        ) );
        if ( $raw === null ) {
            return null;
        }
        $tomb = json_decode( (string) $raw, true );
        return is_array( $tomb ) ? $tomb : array();
    }

    /**
     * Leave a tombstone of the consumed token. add_option (INSERT with UNIQUE)
     * lets only the first process write it. Returns the result of add_option:
     * false means a tombstone ALREADY existed (another process won the race),
     * and the 'redeemed' caller uses it to abort the login instead of opening a
     * session on a token that a revoke/sweep has just tombstoned.
     *
     * @return bool
     */
    private function mark_token_used( $hash, $outcome, $correlation_id ) {
        return (bool) add_option( self::USED_OPTION_PREFIX . $hash, wp_json_encode( array(
            'outcome'        => (string) $outcome,
            'correlation_id' => (string) $correlation_id,
            'used_at'        => time(),
        ) ), '', 'no' );
    }

    /** Opportunistic sweep of expired tokens (without a new cron). */
    private function sweep_expired_tokens() {
        global $wpdb;
        // Before the early return: normally there are NO pending tokens (they
        // live seconds), and tombstones and buckets must be cleaned anyway.
        $this->sweep_old_tombstones();
        $this->sweep_stale_rate_limit_buckets();
        $like = $wpdb->esc_like( self::TOKEN_OPTION_PREFIX ) . '%';
        $now  = time();
        // In bounded batches. If a whole batch holds tokens still valid there
        // is no progress and it stops: expired ones left after the LIMIT of
        // this pass are collected in the next one (the maximum TTL is 120 s).
        for ( $batch = 0; $batch < self::SWEEP_MAX_BATCHES; $batch++ ) {
            $rows = $wpdb->get_results( $wpdb->prepare( // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching -- Security token/nonce/rate-limit state must bypass object cache for atomic consumption and concurrency.
                "SELECT option_name, option_value FROM {$wpdb->options} WHERE option_name LIKE %s LIMIT 200",
                $like
            ) );
            if ( ! $rows ) {
                break;
            }
            $deleted = 0;
            foreach ( $rows as $row ) {
                $data = json_decode( (string) $row->option_value, true );
                if ( ! is_array( $data ) || empty( $data['expires_at'] ) || (int) $data['expires_at'] < $now ) {
                    // 'expired' tombstone BEFORE deleting: without it the sweep
                    // would turn the expected 410 of an expired link into a 404
                    // that looks like a token that never existed.
                    $this->tombstone_swept_token( (string) $row->option_name, $data, 'expired' );
                    if ( delete_option( $row->option_name ) ) {
                        $deleted++;
                    }
                }
            }
            if ( $deleted === 0 || count( $rows ) < 200 ) {
                break;
            }
        }
    }

    /** Tombstone for a token removed by a sweep or a revocation (not by an exchange). */
    private function tombstone_swept_token( $option_name, $data, $outcome ) {
        $hash = substr( $option_name, strlen( self::TOKEN_OPTION_PREFIX ) );
        if ( strlen( $hash ) !== 64 ) {
            return;
        }
        $correlation_id = is_array( $data ) && isset( $data['correlation_id'] ) ? (string) $data['correlation_id'] : '';
        $this->mark_token_used( $hash, $outcome, $correlation_id );
    }

    /**
     * Revoke the pending SSO tokens. Called on plugin deactivation: a link
     * issued before it must not stay exchangeable after a reactivation. The
     * 'revoked' tombstone makes a second exchange answer 410 (useless link)
     * instead of 404 or a false replay alert.
     */
    public function revoke_pending_tokens() {
        global $wpdb;
        $like = $wpdb->esc_like( self::TOKEN_OPTION_PREFIX ) . '%';
        // In BATCHES until empty: after a revocation no token can be exchanged.
        // The REVOKE_MAX_BATCHES bound and the stop without progress avoid an
        // infinite loop (e.g. a read-only database where delete_option never
        // deletes); any token left beyond it expires on its own in ≤
        // MAX_TOKEN_TTL and its exchange answers 410, never a login.
        for ( $batch = 0; $batch < self::REVOKE_MAX_BATCHES; $batch++ ) {
            $rows = $wpdb->get_results( $wpdb->prepare( // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching -- Security token/nonce/rate-limit state must bypass object cache for atomic consumption and concurrency.
                "SELECT option_name, option_value FROM {$wpdb->options} WHERE option_name LIKE %s LIMIT 200",
                $like
            ) );
            if ( ! $rows ) {
                break;
            }
            $progress = 0;
            foreach ( $rows as $row ) {
                $data = json_decode( (string) $row->option_value, true );
                // Tombstone ALWAYS before the deletion: if this is interrupted,
                // the post-DELETE re-check of the exchange sees the tombstone
                // and answers 410.
                $this->tombstone_swept_token( (string) $row->option_name, $data, 'revoked' );
                if ( delete_option( $row->option_name ) ) {
                    $progress++;
                }
            }
            if ( $progress === 0 || count( $rows ) < 200 ) {
                break;
            }
        }
    }

    /** Sweep of tombstones of consumed tokens older than their retention. */
    private function sweep_old_tombstones() {
        global $wpdb;
        $like   = $wpdb->esc_like( self::USED_OPTION_PREFIX ) . '%';
        $cutoff = time() - self::USED_TOMBSTONE_TTL;
        for ( $batch = 0; $batch < self::SWEEP_MAX_BATCHES; $batch++ ) {
            $rows = $wpdb->get_results( $wpdb->prepare( // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching -- Security token/nonce/rate-limit state must bypass object cache for atomic consumption and concurrency.
                "SELECT option_name, option_value FROM {$wpdb->options} WHERE option_name LIKE %s LIMIT 200",
                $like
            ) );
            if ( ! $rows ) {
                break;
            }
            $deleted = 0;
            foreach ( $rows as $row ) {
                $data = json_decode( (string) $row->option_value, true );
                if ( ! is_array( $data ) || empty( $data['used_at'] ) || (int) $data['used_at'] < $cutoff ) {
                    if ( delete_option( $row->option_name ) ) {
                        $deleted++;
                    }
                }
            }
            if ( $deleted === 0 || count( $rows ) < 200 ) {
                break;
            }
        }
    }

    /** Sweep of v2 nonces older than twice the window. */
    private function sweep_expired_nonces() {
        global $wpdb;
        $like   = $wpdb->esc_like( self::NONCE_OPTION_PREFIX ) . '%';
        $cutoff = time() - ( self::V2_WINDOW * 2 );
        for ( $batch = 0; $batch < self::SWEEP_MAX_BATCHES; $batch++ ) {
            $rows = $wpdb->get_results( $wpdb->prepare( // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching -- Security token/nonce/rate-limit state must bypass object cache for atomic consumption and concurrency.
                "SELECT option_name, option_value FROM {$wpdb->options} WHERE option_name LIKE %s LIMIT 200",
                $like
            ) );
            if ( ! $rows ) {
                break;
            }
            $deleted = 0;
            foreach ( $rows as $row ) {
                if ( (int) $row->option_value < $cutoff ) {
                    if ( delete_option( $row->option_name ) ) {
                        $deleted++;
                    }
                }
            }
            if ( $deleted === 0 || count( $rows ) < 200 ) {
                break;
            }
        }
    }

    private function sso_error( $status, $message ) {
        status_header( (int) $status );
        nocache_headers();
        // nocache_headers() does not include no-store in every WP version; no
        // intermediary (LiteSpeed, WP Rocket, CDN) may store this.
        header( 'Cache-Control: no-store, no-cache, must-revalidate, max-age=0' );
        header( 'Content-Type: text/html; charset=utf-8' );
        header( 'Referrer-Policy: no-referrer' );
        echo '<!doctype html><html lang="en"><head><meta charset="utf-8"><title>SIEM WordPress</title></head>'
            . '<body style="font-family:sans-serif;max-width:480px;margin:80px auto;text-align:center;color:#111">'
            . '<h1 style="font-size:18px">Delegated login</h1>'
            . '<p style="color:#555">' . esc_html( $message ) . '</p>'
            . '</body></html>';
        exit;
    }
}
