<?php
if ( ! defined( 'ABSPATH' ) ) { exit; }

class SIEMWP_Auto_Update_Alert {

    /** Versions captured just before WP replaces plugin/theme files. */
    private static $pre_update_versions = array();

    /** Auto-updates in flight, keyed by component identifier. */
    private static $pending_auto_updates = array(
        'plugin' => array(),
        'theme'  => array(),
    );

    public function __construct() {
        // Observe native updates without overriding the site's update preferences.
        // SIEM commands use the core upgraders independently of native scheduling.
        add_filter( 'upgrader_pre_install', array( $this, 'capture_pre_update_version' ),  10, 2 );
        add_action( 'pre_auto_update', array( $this, 'capture_pending_auto_update' ), 10, 3 );
        add_action( 'upgrader_process_complete', array( $this, 'on_manual_update_complete' ), 20, 2 );
        add_action( 'automatic_updates_complete', array( $this, 'on_automatic_updates_complete' ), 10, 1 );
    }

    /**
     * Capture the current (old) version just before WP replaces the files.
     * Called for every upgrade, but we only need values for auto-updates.
     */
    public function capture_pre_update_version( $response, $hook_extra ) {
        if ( ! empty( $hook_extra['plugin'] ) ) {
            $full_path = WP_PLUGIN_DIR . '/' . $hook_extra['plugin'];
            if ( file_exists( $full_path ) ) {
                $data = get_plugin_data( $full_path, false, false );
                self::$pre_update_versions[ $hook_extra['plugin'] ] = isset( $data['Version'] ) ? $data['Version'] : 'unknown';
            }
        }
        if ( ! empty( $hook_extra['theme'] ) ) {
            $theme = wp_get_theme( $hook_extra['theme'] );
            if ( $theme->exists() ) {
                self::$pre_update_versions[ 'theme:' . $hook_extra['theme'] ] = $theme->get( 'Version' );
            }
        }
        return $response;
    }

    /**
     * Track which components are being updated by WP_Automatic_Updater so we
     * can keep manual and automatic update events on separate paths.
     */
    public function capture_pending_auto_update( $type, $item, $context ) {
        unset( $context );

        if ( $type === 'plugin' && ! empty( $item->plugin ) ) {
            self::$pending_auto_updates['plugin'][ $item->plugin ] = true;
        }

        if ( $type === 'theme' && ! empty( $item->theme ) ) {
            self::$pending_auto_updates['theme'][ $item->theme ] = true;
        }
    }

    /**
     * Check whether a component is in the exclusions list saved by push_trigger_update.
     *
     * @param string $slug Component slug
     * @param string $type 'plugin' or 'theme'
     * @return bool
     */
    private function is_excluded( $slug, $type ) {
        $exclusions = get_option( 'siemwp_update_exclusions', array() );
        if ( ! is_array( $exclusions ) ) {
            return false;
        }
        foreach ( $exclusions as $ex ) {
            if (
                isset( $ex['component_slug'], $ex['component_type'] ) &&
                $ex['component_slug'] === $slug &&
                $ex['component_type'] === $type
            ) {
                return true;
            }
        }
        return false;
    }

    /**
     * Detect completed manual updates and send canonical events to the SIEM.
     * SIEM-triggered and automatic updates are handled elsewhere.
     */
    public function on_manual_update_complete( $upgrader, $hook_extra ) {
        unset( $upgrader );

        if ( empty( $hook_extra['action'] ) || $hook_extra['action'] !== 'update' ) {
            return;
        }

        $type = isset( $hook_extra['type'] ) ? $hook_extra['type'] : '';

        // A single update sends 'plugin' or 'theme'; a bulk one, the plural list.
        foreach ( array( 'plugin', 'theme' ) as $component ) {
            if ( empty( $hook_extra[ $component . 's' ] ) && ! empty( $hook_extra[ $component ] ) ) {
                $hook_extra[ $component . 's' ] = array( $hook_extra[ $component ] );
            }
        }

        if ( $type === 'plugin' && ! empty( $hook_extra['plugins'] ) ) {
            if ( $this->is_siem_update_active( 'plugin' ) || $this->contains_pending_auto_updates( 'plugin', $hook_extra['plugins'] ) ) {
                return;
            }

            foreach ( $hook_extra['plugins'] as $plugin_file ) {
                // SIEM WordPress does not report itself. Updating the agent is
                // not a security event of the site, its version already travels
                // in every heartbeat, and this send BLOCKS inside the updater
                // request, running old code over files that are already new.
                if ( defined( 'SIEMWP_PLUGIN_BASENAME' ) && $plugin_file === SIEMWP_PLUGIN_BASENAME ) {
                    continue;
                }

                $full_path   = WP_PLUGIN_DIR . '/' . $plugin_file;
                $plugin_data = file_exists( $full_path ) ? get_plugin_data( $full_path, false, false ) : array();
                $slug        = dirname( $plugin_file );
                if ( $slug === '.' ) {
                    $slug = basename( $plugin_file, '.php' );
                }

                $version_old = isset( self::$pre_update_versions[ $plugin_file ] ) ? self::$pre_update_versions[ $plugin_file ] : 'unknown';
                $version_new = ! empty( $plugin_data['Version'] ) ? $plugin_data['Version'] : 'unknown';

                // Only fire for real upgrades, not downgrades or reinstalls
                if ( $version_old !== 'unknown' && $version_new !== 'unknown' && version_compare( $version_new, $version_old, '<=' ) ) {
                    continue;
                }

                $this->send_manual_update_event( 'plugin', $plugin_file, array(
                    'name'        => ! empty( $plugin_data['Name'] ) ? $plugin_data['Name'] : $plugin_file,
                    'version_old' => $version_old,
                    'version_new' => $version_new,
                    'slug'        => $slug,
                ) );
            }
        }

        if ( $type === 'theme' && ! empty( $hook_extra['themes'] ) ) {
            if ( $this->is_siem_update_active( 'theme' ) || $this->contains_pending_auto_updates( 'theme', $hook_extra['themes'] ) ) {
                return;
            }

            foreach ( $hook_extra['themes'] as $theme_slug ) {
                $theme = wp_get_theme( $theme_slug );

                $version_old = isset( self::$pre_update_versions[ 'theme:' . $theme_slug ] ) ? self::$pre_update_versions[ 'theme:' . $theme_slug ] : 'unknown';
                $version_new = $theme->exists() ? $theme->get( 'Version' ) : 'unknown';

                // Only fire for real upgrades, not downgrades or reinstalls
                if ( $version_old !== 'unknown' && $version_new !== 'unknown' && version_compare( $version_new, $version_old, '<=' ) ) {
                    continue;
                }

                $this->send_manual_update_event( 'theme', $theme_slug, array(
                    'name'        => $theme->exists() ? $theme->get( 'Name' ) : $theme_slug,
                    'version_old' => $version_old,
                    'version_new' => $version_new,
                    'slug'        => $theme_slug,
                ) );
            }
        }
    }

    /**
     * Detect completed native WordPress auto-updates and send canonical
     * plugin_update/theme_update events to the SIEM.
     */
    public function on_automatic_updates_complete( $update_results ) {
        if ( ! is_array( $update_results ) ) {
            return;
        }

        if ( ! empty( $update_results['plugin'] ) && is_array( $update_results['plugin'] ) ) {
            foreach ( $update_results['plugin'] as $result ) {
                $plugin_file = isset( $result->item->plugin ) ? $result->item->plugin : '';
                if ( ! $plugin_file ) {
                    continue;
                }

                unset( self::$pending_auto_updates['plugin'][ $plugin_file ] );

                // See on_manual_update_complete(): the agent does not report
                // itself.
                if ( defined( 'SIEMWP_PLUGIN_BASENAME' ) && $plugin_file === SIEMWP_PLUGIN_BASENAME ) {
                    continue;
                }

                if ( ! isset( $result->result ) || $result->result !== true ) {
                    continue;
                }

                $full_path   = WP_PLUGIN_DIR . '/' . $plugin_file;
                $plugin_data = file_exists( $full_path ) ? get_plugin_data( $full_path, false, false ) : array();
                $slug        = dirname( $plugin_file );
                if ( $slug === '.' ) {
                    $slug = basename( $plugin_file, '.php' );
                }

                $this->send_auto_update_event( 'plugin', $plugin_file, array(
                    'name'        => ! empty( $plugin_data['Name'] )    ? $plugin_data['Name']    : $plugin_file,
                    'version_old' => isset( self::$pre_update_versions[ $plugin_file ] ) ? self::$pre_update_versions[ $plugin_file ] : 'unknown',
                    'version_new' => ! empty( $plugin_data['Version'] ) ? $plugin_data['Version'] : 'unknown',
                    'slug'        => $slug,
                ) );
            }
        }

        if ( ! empty( $update_results['theme'] ) && is_array( $update_results['theme'] ) ) {
            foreach ( $update_results['theme'] as $result ) {
                $theme_slug = isset( $result->item->theme ) ? $result->item->theme : '';
                if ( ! $theme_slug ) {
                    continue;
                }

                unset( self::$pending_auto_updates['theme'][ $theme_slug ] );

                if ( ! isset( $result->result ) || $result->result !== true ) {
                    continue;
                }

                $theme = wp_get_theme( $theme_slug );

                $this->send_auto_update_event( 'theme', $theme_slug, array(
                    'name'        => $theme->exists() ? $theme->get( 'Name' )    : $theme_slug,
                    'version_old' => isset( self::$pre_update_versions[ 'theme:' . $theme_slug ] ) ? self::$pre_update_versions[ 'theme:' . $theme_slug ] : 'unknown',
                    'version_new' => $theme->exists() ? $theme->get( 'Version' ) : 'unknown',
                    'slug'        => $theme_slug,
                ) );
            }
        }
    }

    /**
     * Build canonical plugin_update/theme_update event for automatic updates
     * and send it to the SIEM via the existing connector.
     *
     * @param string $component_type 'plugin' or 'theme'
     * @param string $identifier     Plugin file path or theme slug
     * @param array  $details        name, version_new, slug
     */
    private function send_auto_update_event( $component_type, $identifier, $details ) {
        $event_type = $component_type === 'plugin'
            ? 'plugin_update'
            : 'theme_update';

        $config  = get_option( 'siemwp_config', array() );
        $site_id = isset( $config['site_id'] ) ? $config['site_id'] : '';
        $domain  = (string) wp_parse_url( home_url(), PHP_URL_HOST );

        $event = array(
            // Internal routing key (stripped before sending)
            'type'           => $event_type,

            // Canonical schema fields
            'schema_version' => '1.0',
            'event_version'  => '1.0',
            'event_uuid'     => wp_generate_uuid4(),
            'site_id'        => $site_id,
            'domain'         => $domain,
            'event_type'     => $event_type,
            'severity'       => 'info',
            'occurred_at'    => gmdate( 'c' ),
            'detected_at'    => gmdate( 'c' ),
            'dedup_key'      => $event_type . ':' . $site_id . ':' . $identifier . ':automatic:' . gmdate( 'Y-m-d' ),
            'summary'        => sprintf(
                '%s "%s" automatically updated %s→ v%s',
                ucfirst( $component_type ),
                $details['name'],
                ! empty( $details['version_old'] ) && $details['version_old'] !== 'unknown' ? 'v' . $details['version_old'] . ' ' : '',
                $details['version_new']
            ),
            'description'    => sprintf(
                'WordPress automatically updated the %s "%s" from version %s to version %s on %s.',
                $component_type,
                $details['name'],
                ! empty( $details['version_old'] ) ? $details['version_old'] : 'unknown',
                $details['version_new'],
                $domain
            ),
            'source'         => array(
                'path' => $identifier,
            ),
            'details'        => array(
                'component_type'  => $component_type,
                'component_name'  => $details['name'],
                'component_slug'  => $details['slug'],
                'version_old'     => isset( $details['version_old'] ) ? $details['version_old'] : 'unknown',
                'version_new'     => $details['version_new'],
                'auto_update'     => true,
                'update_mode'    => 'automatic',
                'triggered_by'    => 'wp_auto_updater',
            ),
            'remediation'    => array(
                'summary' => 'Check that the site works correctly after the update.',
                'steps'   => array(
                    'Review the website to confirm that it works normally',
                    'Read the changelog of the new version',
                    'If there are problems, restore the previous version from a backup',
                ),
            ),
            'ui'             => array(
                'group' => 'System',
                'icon'  => 'refresh-cw',
                'color' => 'slate',
            ),
            'trace'          => array(
                'plugin_version'    => defined( 'SIEMWP_VERSION' ) ? SIEMWP_VERSION : 'unknown',
                'wordpress_version' => get_bloginfo( 'version' ),
                'php_version'       => PHP_VERSION,
            ),
        );

        siemwp_log( '[SIEM WordPress] Sending update event: ' . $event_type . ' (automatic) for ' . $identifier );

        $connector = SIEMWP_SIEM_Connector::get_instance();
        $result    = $connector->send_alert( $event );

        if ( ! empty( $result['success'] ) ) {
            siemwp_log( '[SIEM WordPress] Auto-update event sent successfully: ' . $identifier );
            // Trigger inventory sync so SIEM reflects the new version
            do_action( 'siemwp_inventory_sync_needed' );
        } else {
            $error = isset( $result['error'] ) ? $result['error'] : 'unknown error';
            siemwp_log( '[SIEM WordPress] Auto-update event failed: ' . $error );
        }
    }

    /**
     * Build and send a canonical plugin_update/theme_update event for updates
     * initiated from WordPress itself (admin UI, WP-CLI or other local tooling).
     */
    private function send_manual_update_event( $component_type, $identifier, $details ) {
        $event_type = $component_type === 'plugin'
            ? 'plugin_update'
            : 'theme_update';

        $config       = get_option( 'siemwp_config', array() );
        $site_id      = isset( $config['site_id'] ) ? $config['site_id'] : '';
        $domain       = (string) wp_parse_url( home_url(), PHP_URL_HOST );
        $current_user = wp_get_current_user();
        $triggered_by = $this->get_manual_update_origin( $current_user );
        $actor_label  = $this->get_manual_update_actor_label( $triggered_by, $current_user );

        $event = array(
            'type'           => $event_type,
            'schema_version' => '1.0',
            'event_version'  => '1.0',
            'event_uuid'     => wp_generate_uuid4(),
            'site_id'        => $site_id,
            'domain'         => $domain,
            'event_type'     => $event_type,
            'severity'       => 'info',
            'occurred_at'    => gmdate( 'c' ),
            'detected_at'    => gmdate( 'c' ),
            'dedup_key'      => $event_type . ':' . $site_id . ':' . $details['slug'] . ':manual:' . gmdate( 'Y-m-d-H-i' ),
            'summary'        => sprintf(
                '%s "%s" updated from %s to %s',
                ucfirst( $component_type ),
                $details['name'],
                $details['version_old'],
                $details['version_new']
            ),
            'description'    => sprintf(
                '%s updated the %s "%s" from version %s to version %s on %s.',
                $actor_label,
                $component_type,
                $details['name'],
                $details['version_old'],
                $details['version_new'],
                $domain
            ),
            'source'         => array(
                'path' => $identifier,
            ),
            'details'        => array(
                'component_type' => $component_type,
                'component_name' => $details['name'],
                'component_slug' => $details['slug'],
                'version_old'    => $details['version_old'],
                'version_new'    => $details['version_new'],
                'auto_update'    => false,
                'update_mode'    => 'manual',
                'triggered_by'   => $triggered_by,
            ),
            'remediation'    => array(
                'summary' => 'Check that the site works correctly after the update.',
                'steps'   => array(
                    'Review the website to confirm that it works normally',
                    'Read the changelog of the new version',
                ),
            ),
            'ui'             => array(
                'group' => 'System',
                'icon'  => 'refresh-cw',
                'color' => 'blue',
            ),
            'trace'          => array(
                'plugin_version'    => defined( 'SIEMWP_VERSION' ) ? SIEMWP_VERSION : 'unknown',
                'wordpress_version' => get_bloginfo( 'version' ),
                'php_version'       => PHP_VERSION,
            ),
        );

        if ( $current_user instanceof WP_User && $current_user->exists() ) {
            $event['details']['user_id']    = $current_user->ID;
            $event['details']['user_login'] = $current_user->user_login;
        }

        siemwp_log( '[SIEM WordPress] Sending update event: ' . $event_type . ' (manual) for ' . $identifier );
        SIEMWP_SIEM_Connector::get_instance()->send_alert( $event );
    }

    private function contains_pending_auto_updates( $type, $identifiers ) {
        foreach ( (array) $identifiers as $identifier ) {
            if ( isset( self::$pending_auto_updates[ $type ][ $identifier ] ) ) {
                return true;
            }
        }

        return false;
    }

    private function is_siem_update_active( $type ) {
        if ( $type === 'plugin' && class_exists( 'SIEMWP_Plugin_Change_Alert' ) ) {
            return SIEMWP_Plugin_Change_Alert::is_siem_update_mode();
        }

        if ( $type === 'theme' && class_exists( 'SIEMWP_Theme_Change_Alert' ) ) {
            return SIEMWP_Theme_Change_Alert::is_siem_update_mode();
        }

        return false;
    }

    private function get_manual_update_origin( $current_user ) {
        if ( defined( 'WP_CLI' ) && WP_CLI ) {
            return 'wp_cli';
        }

        if ( $current_user instanceof WP_User && $current_user->exists() ) {
            return 'wordpress_admin';
        }

        return 'wordpress_manual';
    }

    private function get_manual_update_actor_label( $triggered_by, $current_user ) {
        if ( $triggered_by === 'wp_cli' ) {
            return 'WP-CLI';
        }

        if ( $current_user instanceof WP_User && $current_user->exists() ) {
            return 'User "' . $current_user->user_login . '"';
        }

        return 'WordPress';
    }
}
