<?php

if (!defined('ABSPATH')) exit;

class SIEMWP_CLI_Command {
    /**
     * Connect this WordPress site to SIEM WordPress using a bulk pairing key.
     *
     * ## OPTIONS
     *
     * --pairing-key=<key>
     * : Temporary bulk pairing key generated from SIEM WordPress.
     *
     * [--dry-run]
     * : Run local prechecks without changing configuration or contacting SIEM WordPress.
     *
     * [--allow-db-fallback]
     * : Allow database fallback when disk storage is not writable.
     *
     * [--force]
     * : Re-pair even if this plugin already has an active SIEM WordPress connection.
     *
     * [--public-ip-whitelist=<ip>]
     * : Optional public IP to add to the local whitelist during pairing.
     */
    public function connect($args, $assoc_args) {
        $pairing_key = isset($assoc_args['pairing-key']) ? (string) $assoc_args['pairing-key'] : '';
        $dry_run = isset($assoc_args['dry-run']);
        $allow_db_fallback = isset($assoc_args['allow-db-fallback']);
        $public_ip_whitelist = isset($assoc_args['public-ip-whitelist']) ? (string) $assoc_args['public-ip-whitelist'] : '';

        if (isset($assoc_args['force'])) {
            $GLOBALS['siemwp_bulk_force_pairing'] = true;
        }

        if (!class_exists('SIEMWP_Core')) {
            WP_CLI::error('SIEM WordPress core is not loaded.');
        }

        $result = SIEMWP_Core::get_instance()->pair_plugin_bulk(
            $pairing_key,
            $public_ip_whitelist,
            $allow_db_fallback,
            $dry_run
        );

        unset($GLOBALS['siemwp_bulk_force_pairing']);

        if (!is_array($result) || empty($result['success'])) {
            WP_CLI::error(isset($result['message']) ? $result['message'] : 'Bulk pairing failed.');
        }

        if (!empty($result['skipped'])) {
            WP_CLI::warning($result['message']);
            return;
        }

        WP_CLI::success(isset($result['message']) ? $result['message'] : 'SIEM WordPress pairing completed.');
    }
}

