<?php
if ( ! defined( 'ABSPATH' ) ) { exit; }

class SIEMWP_Security_Monitor {

    private static $instance = null;

    public static function get_instance() {
        if (self::$instance === null) {
            self::$instance = new self();
        }
        return self::$instance;
    }

    private function __construct() {
        add_filter('siemwp_unpair_reason', array($this, 'determine_unpair_reason'), 10, 2);
    }

    /**
     * Determine appropriate unpair reason based on context.
     * Used by SIEMWP_Core when disconnecting from the SIEM.
     */
    public function determine_unpair_reason($context, $data = array()) {
        $reason_map = array(
            'ransomware_detected' => 'ransomware',
            'cryptominer_detected' => 'cryptominer',
            'malware_detected' => 'malware',
            'backdoor_detected' => 'backdoor',
            'webshell_detected' => 'webshell',
            'command_execution' => 'remote_execution',
            'privilege_escalation' => 'privilege_escalation',
            'mass_data_exfiltration' => 'data_breach',
            'mass_admin_creation' => 'unauthorized_access',
            'core_files_modified' => 'integrity_breach',
            'excessive_critical_events' => 'compromised',
            'manual' => 'manual',
            'deactivation' => 'deactivation',
        );

        return isset($reason_map[$context]) ? $reason_map[$context] : 'security_breach';
    }
}
