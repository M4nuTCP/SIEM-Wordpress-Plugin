<?php
if ( ! defined( 'ABSPATH' ) ) { exit; }

class SIEMWP_Theme_Change_Alert extends SIEMWP_Alert_Base {

    /** Set to true while push_trigger_update is running to suppress duplicate alerts. */
    private static $siem_update_active = false;

    public static function set_siem_update_mode( $active ) {
        self::$siem_update_active = (bool) $active;
    }

    public static function is_siem_update_mode() {
        return self::$siem_update_active;
    }

    public function __construct() {
        $this->alert_type = 'theme_change';
        parent::__construct();
    }
    
    protected function register_hooks() {
        add_action('switch_theme', array($this, 'on_theme_switched'), 10, 3);
        add_action('upgrader_process_complete', array($this, 'on_theme_updated'), 10, 2);
        add_action('deleted_theme', array($this, 'on_theme_deleted'), 10, 2);
    }
    
    public function on_theme_switched($new_name, $new_theme, $old_theme) {
        $old_name = ($old_theme instanceof WP_Theme && $old_theme->exists())
            ? $old_theme->get('Name')
            : 'Unknown';
        $old_slug = ($old_theme instanceof WP_Theme && $old_theme->exists())
            ? $old_theme->get_stylesheet()
            : '';
        $new_slug = ($new_theme instanceof WP_Theme && $new_theme->exists())
            ? $new_theme->get_stylesheet()
            : '';

        if ($old_name !== 'Unknown' || $old_slug !== '') {
            $this->evaluate(array(
                'action' => 'deactivated',
                'theme' => $old_name,
                'theme_slug' => $old_slug,
                'related_theme' => $new_name,
            ));
        }

        $this->evaluate(array(
            'action' => 'activated',
            'theme' => $new_name,
            'theme_slug' => $new_slug,
            'related_theme' => $old_name,
        ));
    }
    
    public function on_theme_updated($upgrader, $hook_extra) {
        if ( empty( $hook_extra['type'] ) || $hook_extra['type'] !== 'theme' ) {
            return;
        }

        // Update alerts are emitted exclusively through the canonical
        // plugin_update/theme_update event pipeline.
        if ( ! empty( $hook_extra['action'] ) && $hook_extra['action'] === 'update' ) {
            return;
        }

        if ( ! empty( $hook_extra['action'] ) && $hook_extra['action'] === 'install' ) {
            $this->evaluate(array(
                'action' => 'installed',
                'themes' => isset($hook_extra['themes']) ? $hook_extra['themes'] : array()
            ));
        }
    }
    
    public function on_theme_deleted($stylesheet, $deleted) {
        if ($deleted) {
            $this->evaluate(array(
                'action' => 'deleted',
                'theme' => $stylesheet
            ));
        }
    }
    
    protected function evaluate($data) {
        $current_user_info = $this->get_current_user_info();
        
        $severity = 'medium';
        $title = '';
        $message = '';
        
        switch ($data['action']) {
            case 'activated':
                $severity = 'medium';
                $title = 'Theme Activated';
                $message = sprintf(
                    'Theme "%s" was activated by user "%s" from IP %s',
                    $data['theme'],
                    $current_user_info['user_login'],
                    $current_user_info['user_ip']
                );
                break;

            case 'deactivated':
                $severity = 'low';
                $title = 'Theme Deactivated';
                $message = sprintf(
                    'Theme "%s" was deactivated by user "%s" from IP %s',
                    $data['theme'],
                    $current_user_info['user_login'],
                    $current_user_info['user_ip']
                );
                break;

            case 'installed':
                $severity = 'high';
                $title = 'New Theme Installed';
                $message = sprintf(
                    'New theme was installed by user "%s" from IP %s',
                    $current_user_info['user_login'],
                    $current_user_info['user_ip']
                );
                break;
                
            case 'deleted':
                $severity = 'medium';
                $title = 'Theme Deleted';
                $message = sprintf(
                    'Theme "%s" was deleted by user "%s" from IP %s',
                    $data['theme'],
                    $current_user_info['user_login'],
                    $current_user_info['user_ip']
                );
                break;
        }
        
        if (empty($title)) {
            return;
        }
        
        $this->create_alert(array(
            'severity' => $severity,
            'title' => $title,
            'message' => $message,
            'details' => array(
                'action' => $data['action'],
                'theme_data' => $data,
                'user_id' => $current_user_info['user_id'],
                'user_login' => $current_user_info['user_login'],
                'user_email' => $current_user_info['user_email'],
                'user_ip' => $current_user_info['user_ip'],
                'timestamp' => current_time('mysql')
            )
        ));
    }
}
