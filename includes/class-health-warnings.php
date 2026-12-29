<?php
if ( ! defined( 'ABSPATH' ) ) { exit; }

/**
 * Central registry of site health warnings.
 *
 * Derives the list of currently-active health warnings (stable codes) from
 * the subsystems that already own each check: the WP-Cron health machine,
 * the disk/DB storage layer, and the firewall/log secure directories. The
 * list travels top-level in the heartbeat body as `health_warnings` so the
 * SIEM can show a per-site warning badge in domain management.
 *
 * The firewall/log sources are re-derived here (bounded disk probes, once
 * per heartbeat) instead of trusting their notice transients: those are only
 * refreshed on admin_init, so on sites without admin visits they expire and
 * would produce systematic false negatives. Re-probing also retries the
 * mkdir/chmod auto-repair every heartbeat on unattended sites.
 */
class SIEMWP_Health_Warnings {

    const ALLOWED_CODES = array(
        'wp_cron_external_cron_required',
        'wp_cron_missing_schedule',
        'wp_cron_fallback_active',
        'wp_cron_no_recent_success',
        'wp_cron_stale_success',
        'storage_db_fallback',
        'firewall_storage_cannot_create',
        'firewall_storage_not_writable',
        'log_storage_not_writable',
    );

    const DOC_BASE_URL = 'https://m4nutcp.github.io/SIEM-Wordpress-DOCS/troubleshooting/';

    /**
     * Active warning codes, sorted and deduplicated. Cheap enough for the
     * heartbeat path: option/transient reads plus bounded disk probes.
     *
     * @return string[]
     */
    public static function get_active_warnings() {
        $codes = array_merge(
            self::wp_cron_warnings(),
            self::storage_warnings(),
            self::firewall_storage_warnings(),
            self::log_storage_warnings()
        );

        $codes = array_values( array_unique( array_intersect( $codes, self::ALLOWED_CODES ) ) );
        sort( $codes );

        return $codes;
    }

    /**
     * External guide for a warning code.
     *
     * @param string $code Warning code.
     *
     * @return string Empty string for unknown codes.
     */
    public static function get_doc_url( $code ) {
        if ( ! in_array( $code, self::ALLOWED_CODES, true ) ) {
            return '';
        }

        if ( strpos( $code, 'wp_cron_' ) === 0 ) {
            $page = 'wp-cron/';
        } elseif ( $code === 'storage_db_fallback' ) {
            $page = 'database-fallback/';
        } elseif ( $code === 'firewall_storage_cannot_create' ) {
            $page = 'cannot-create-folder/';
        } else {
            $page = 'folder-not-writable/';
        }

        return self::DOC_BASE_URL . $page;
    }

    private static function wp_cron_warnings() {
        if ( ! class_exists( 'SIEMWP_Heartbeat_Monitor' ) ) {
            return array();
        }

        $health = SIEMWP_Heartbeat_Monitor::get_instance()->get_heartbeat_cron_health();
        if ( ! is_array( $health ) || empty( $health['status'] ) || $health['status'] === 'ok' ) {
            return array();
        }

        // Soft states (fallback covering monitoring, external cron confirmed)
        // carry severity 'ok' and are not reported: only real risk travels.
        if ( ! isset( $health['severity'] ) || $health['severity'] !== 'warning' ) {
            return array();
        }

        return array( 'wp_cron_' . $health['status'] );
    }

    private static function storage_warnings() {
        if ( ! class_exists( 'SIEMWP_Storage' ) ) {
            return array();
        }

        $status = SIEMWP_Storage::get_status();
        if ( ! is_array( $status ) ) {
            return array();
        }

        $mode          = isset( $status['mode'] ) ? $status['mode'] : '';
        $fallback_keys = ( isset( $status['fallback_keys'] ) && is_array( $status['fallback_keys'] ) ) ? $status['fallback_keys'] : array();

        if ( $mode !== SIEMWP_Storage::MODE_DISK || empty( $fallback_keys ) ) {
            return array();
        }

        // Opportunistic recovery: if the disk is writable again while data is
        // still parked in the DB, migrate now instead of waiting for the daily
        // recovery cron. Only report the warning if data remains in the DB.
        if ( ! empty( $status['disk_writable'] ) && method_exists( 'SIEMWP_Storage', 'attempt_recovery' ) ) {
            SIEMWP_Storage::attempt_recovery();
            $status        = SIEMWP_Storage::get_status();
            $fallback_keys = ( is_array( $status ) && isset( $status['fallback_keys'] ) && is_array( $status['fallback_keys'] ) ) ? $status['fallback_keys'] : array();
        }

        return empty( $fallback_keys ) ? array() : array( 'storage_db_fallback' );
    }

    private static function firewall_storage_warnings() {
        // Re-probe (idempotent mkdir/chmod/guard) so unattended sites keep the
        // transient fresh and retry the auto-repair each heartbeat.
        if ( class_exists( 'SIEMWP_Firewall_Manager' ) ) {
            $manager = SIEMWP_Firewall_Manager::get_instance();
            if ( method_exists( $manager, 'refresh_storage_notice' ) ) {
                $manager->refresh_storage_notice();
            }
        }

        $notice = get_transient( 'siemwp_firewall_storage_unwritable' );
        if ( ! is_array( $notice ) || empty( $notice['status'] ) ) {
            return array();
        }

        if ( $notice['status'] === 'cannot_create_directory' ) {
            return array( 'firewall_storage_cannot_create' );
        }

        return array( 'firewall_storage_not_writable' );
    }

    private static function log_storage_warnings() {
        // Re-probe; clears the transient itself when the directory recovers.
        if ( function_exists( 'siemwp_refresh_log_storage_notice' ) ) {
            siemwp_refresh_log_storage_notice();
        }

        $notice = get_transient( 'siemwp_log_access_notice' );
        if ( ! is_array( $notice ) || empty( $notice['message'] ) ) {
            return array();
        }

        return array( 'log_storage_not_writable' );
    }
}
