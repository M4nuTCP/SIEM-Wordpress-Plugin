<?php
if (!defined('ABSPATH')) { exit; }

/** Report activation once through the ordinary alert queue, without a new UI. */
class SIEMWP_Automatic_Request_Alert extends SIEMWP_Alert_Base {
    protected $alert_type = 'scanner_detected';
    protected function register_hooks() {}
    protected function evaluate($data) {}

    public function record($signature, $ip, $ua, $method, $state) {
        return $this->create_alert(array(
            'severity' => 'high',
            'title' => 'Automatic scanner request protection activated',
            'message' => 'Repeated requests matched a known scanner pattern. Matching requests are blocked independently of the source IP; other requests are unaffected.',
            'details' => array(
                'ip_address' => $ip, 'user_agent' => substr($ua, 0, 500),
                'request_uri' => $signature['path']['value'], 'request_method' => $method,
                'mitigation_kind' => 'automatic_request_pattern', 'pattern_id' => $signature['id'],
                'blocked' => true, 'response_status' => 403,
                'scope' => 'matching_wordpress_requests', 'threshold_count' => $state['count'],
                'expires_at' => $state['expires'] === null ? null : gmdate('c', $state['expires']),
                'outcome' => 'request_blocked',
            ),
        ));
    }
}
