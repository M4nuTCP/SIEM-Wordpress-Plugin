<?php
if ( ! defined( 'ABSPATH' ) ) { exit; }

class SIEMWP_Plugin_Change_Alert extends SIEMWP_Alert_Base {
    /** @var array Data of the plugins being deleted in this request, by file. */
    private $deleted_plugin_data = array();


    /** Set to true while push_trigger_update is running to suppress duplicate alerts. */
    private static $siem_update_active = false;

    /** Captures version before each upgrade so we can show old → new in the title. */
    private static $pre_update_versions = array();

    public static function set_siem_update_mode( $active ) {
        self::$siem_update_active = (bool) $active;
    }

    public static function is_siem_update_mode() {
        return self::$siem_update_active;
    }

    public function __construct() {
        $this->alert_type = 'plugin_change';
        parent::__construct();
    }

    protected function register_hooks() {
        add_action('activated_plugin',          array($this, 'on_plugin_activated'),         10, 2);
        add_action('deactivated_plugin',        array($this, 'on_plugin_deactivated'),       10, 2);
        add_filter('upgrader_pre_install',      array($this, 'capture_pre_install_version'), 10, 2);
        add_action('upgrader_process_complete', array($this, 'on_plugin_updated'),           10, 2);
        add_action('delete_plugin',             array($this, 'remember_plugin_data'),        10, 1);
        add_action('deleted_plugin',            array($this, 'on_plugin_deleted'),           10, 2);
    }

    /**
     * Capture the current (old) version just before WordPress replaces the plugin files.
     */
    public function capture_pre_install_version( $response, $hook_extra ) {
        if ( ! empty( $hook_extra['plugin'] ) ) {
            $full_path = WP_PLUGIN_DIR . '/' . $hook_extra['plugin'];
            if ( file_exists( $full_path ) ) {
                $data = get_plugin_data( $full_path, false, false );
                self::$pre_update_versions[ $hook_extra['plugin'] ] = isset( $data['Version'] ) ? $data['Version'] : 'unknown';
            }
        }
        return $response;
    }

    /**
     * Is this the SIEM WordPress plugin itself?
     *
     * The agent emits no change events about itself. Besides being noise, the
     * timeline would be asymmetric: remove_all_siemwp_hooks() unhooks the
     * alerts before WordPress fires 'deactivated_plugin'.
     *
     * @param string $plugin Plugin basename.
     *
     * @return bool
     */
    private function is_self( $plugin ) {
        return defined( 'SIEMWP_PLUGIN_BASENAME' ) && $plugin === SIEMWP_PLUGIN_BASENAME;
    }

    public function on_plugin_activated($plugin, $network_wide) {
        // Suppress during SIEM-triggered updates to avoid duplicate alerts
        if ( self::$siem_update_active || $this->is_self( $plugin ) ) {
            return;
        }
        $this->evaluate(array(
            'action'       => 'activated',
            'plugin'       => $plugin,
            'network_wide' => $network_wide,
        ));
    }

    public function on_plugin_deactivated($plugin, $network_wide) {
        // Suppress during SIEM-triggered updates to avoid duplicate alerts
        if ( self::$siem_update_active || $this->is_self( $plugin ) ) {
            return;
        }
        $this->evaluate(array(
            'action'       => 'deactivated',
            'plugin'       => $plugin,
            'network_wide' => $network_wide,
        ));
    }

    public function on_plugin_updated($upgrader, $hook_extra) {
        if ( empty( $hook_extra['type'] ) || $hook_extra['type'] !== 'plugin' ) {
            return;
        }

        // Update alerts are emitted exclusively through the canonical
        // plugin_update/theme_update event pipeline.
        if ( ! empty( $hook_extra['action'] ) && $hook_extra['action'] === 'update' ) {
            return;
        }

        if ( ! empty( $hook_extra['action'] ) && $hook_extra['action'] === 'install' ) {
            // Updating from a ZIP ("Replace current with uploaded") arrives
            // here with action='install' and WITHOUT 'plugins' in $hook_extra;
            // the name, if any, comes in 'plugin'.
            $plugins = isset( $hook_extra['plugins'] ) ? (array) $hook_extra['plugins'] : array();

            if ( ! empty( $hook_extra['plugin'] ) ) {
                $plugins[] = $hook_extra['plugin'];
            }

            $known = ! empty( $plugins );

            $plugins = array_values( array_filter( array_unique( $plugins ), function ( $plugin ) {
                return ! $this->is_self( $plugin );
            } ) );

            // Suppressed only when we KNOW what was installed and it is SIEM
            // WordPress.
            //
            // Plugin_Upgrader::install() (ZIP upload, and "Replace current with
            // uploaded") passes hook_extra with type and action only, without a
            // list of plugins. With an empty list the "Plugin Installed" alert
            // is still sent: that is the path of a backdoor plugin uploaded by
            // someone with admin credentials.
            if ( $known && empty( $plugins ) ) {
                return;
            }

            $this->evaluate(array(
                'action'  => 'installed',
                'plugins' => $plugins,
            ));
            return;
        }

    }

    /** Keeps the name and version before WordPress deletes the files. */
    public function remember_plugin_data($plugin_file) {
        $path = WP_PLUGIN_DIR . '/' . $plugin_file;
        if (file_exists($path)) {
            $this->deleted_plugin_data[$plugin_file] = get_plugin_data($path);
        }
    }

    public function on_plugin_deleted($plugin_file, $deleted) {
        if ($deleted) {
            $this->evaluate(array(
                'action' => 'deleted',
                'plugin' => $plugin_file,
            ));
        }
    }

    protected function evaluate($data) {
        $current_user_info = $this->get_current_user_info();

        $severity    = 'medium';
        $title       = '';
        $message     = '';
        $plugin_info = array();

        if ( isset( $data['plugin'] ) && ! is_array( $data['plugin'] ) && file_exists( WP_PLUGIN_DIR . '/' . $data['plugin'] ) ) {
            $plugin_data = get_plugin_data( WP_PLUGIN_DIR . '/' . $data['plugin'] );
        } elseif ( isset( $data['plugin'] ) && is_string( $data['plugin'] ) && isset( $this->deleted_plugin_data[ $data['plugin'] ] ) ) {
            $plugin_data = $this->deleted_plugin_data[ $data['plugin'] ];
        } else {
            $plugin_data = array();
        }

        if ( ! empty( $plugin_data ) ) {
            $plugin_info = array(
                'name'    => $plugin_data['Name'],
                'version' => $plugin_data['Version'],
                'author'  => $plugin_data['Author'],
                'file'    => isset( $data['plugin'] ) ? $data['plugin'] : '',
            );
        }

        switch ( $data['action'] ) {
            case 'activated':
                $severity = 'medium';
                $title    = 'Plugin Activated';
                $message  = sprintf(
                    'Plugin "%s" was activated by user "%s" from IP %s',
                    $plugin_info['name'],
                    $current_user_info['user_login'],
                    $current_user_info['user_ip']
                );
                break;

            case 'deactivated':
                $severity = 'low';
                $title    = 'Plugin Deactivated';
                $message  = sprintf(
                    'Plugin "%s" was deactivated by user "%s" from IP %s',
                    ! empty( $plugin_info['name'] ) ? $plugin_info['name'] : 'Unknown',
                    $current_user_info['user_login'],
                    $current_user_info['user_ip']
                );
                break;

            case 'installed':
                $severity = 'info';
                $title    = 'Plugin Installed';
                $message  = sprintf(
                    'New plugin was installed by user "%s" from IP %s',
                    $current_user_info['user_login'],
                    $current_user_info['user_ip']
                );
                break;

            case 'updated':
                $severity     = 'info';
                $version_info = isset( $data['version_info'] ) ? $data['version_info'] : array();
                $plugins      = isset( $data['plugins'] )      ? $data['plugins']      : array();

                if ( count( $plugins ) === 1 ) {
                    $plugin_file = reset( $plugins );
                    $info        = isset( $version_info[ $plugin_file ] ) ? $version_info[ $plugin_file ] : array();
                    $name        = ! empty( $info['name'] )        ? $info['name']        : $plugin_file;
                    $old_v       = ! empty( $info['old_version'] ) ? $info['old_version'] : 'unknown';
                    $new_v       = ! empty( $info['new_version'] ) ? $info['new_version'] : 'unknown';
                    $title       = sprintf( 'Plugin Update: %s %s → %s', $name, $old_v, $new_v );
                } else {
                    $names = array();
                    foreach ( $plugins as $pf ) {
                        $names[] = ! empty( $version_info[ $pf ]['name'] ) ? $version_info[ $pf ]['name'] : $pf;
                    }
                    $title = sprintf( 'Plugin Update: %s', implode( ', ', $names ) );
                }

                $message = sprintf(
                    'Plugin updated by user "%s" from IP %s',
                    $current_user_info['user_login'],
                    $current_user_info['user_ip']
                );
                break;

            case 'deleted':
                $severity = 'high';
                $title    = 'Plugin Deleted';
                $message  = sprintf(
                    'Plugin "%s" was deleted by user "%s" from IP %s',
                    ! empty( $plugin_info['name'] ) ? $plugin_info['name'] : 'Unknown',
                    $current_user_info['user_login'],
                    $current_user_info['user_ip']
                );
                break;
        }

        if ( empty( $title ) ) {
            return;
        }

        $this->create_alert(array(
            'severity' => $severity,
            'title'    => $title,
            'message'  => $message,
            'details'  => array(
                'action'       => $data['action'],
                'plugin_info'  => $plugin_info,
                'version_info' => isset( $data['version_info'] ) ? $data['version_info'] : array(),
                'network_wide' => isset( $data['network_wide'] ) ? $data['network_wide'] : false,
                'user_id'      => $current_user_info['user_id'],
                'user_login'   => $current_user_info['user_login'],
                'user_email'   => $current_user_info['user_email'],
                'user_ip'      => $current_user_info['user_ip'],
                'timestamp'    => current_time('mysql'),
            ),
        ));
    }
}
