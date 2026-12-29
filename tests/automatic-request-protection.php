<?php
define('ABSPATH', '/synthetic-wordpress/');
require_once dirname(__DIR__) . '/includes/automatic-request-protection.php';
$checks = 0;
function verify_auto($ok, $name) { global $checks; $checks++; if (!$ok) { fwrite(STDERR, "FAIL $name\n"); exit(1); } }
$rule = array('alertType'=>'scanner_detected', 'enabled'=>true, 'threshold'=>3, 'minSeverity'=>'high', 'duration'=>'custom', 'customMinutes'=>1, 'countWindowMinutes'=>2);
$policy = siemwp_automatic_request_policy(array($rule));
verify_auto($policy === array('threshold'=>3,'window'=>120,'duration'=>60), 'existing scanner policy');
foreach (array('/.git/config','/%2egit/config','/a/../.git//config') as $path) {
    verify_auto(siemwp_automatic_request_signature($path,'GitFinder/1.0','GET') !== null,'known conjunction');
}
foreach (array(array('/.git/config','Mozilla/5.0','GET'), array('/normal','GitFinder/1.0','GET'), array('/.git/config','GitFinder/1.0','POST'), array('/.git/config.bak','GitFinder/1.0','GET'), array('/.git/config?rest_route=/siem-wordpress/v1/ping','GitFinder/1.0','GET'), array('/wp-content/plugins/elementor/assets/js/${n}lib/dialog/dialog${r}.js','jscrawler/0.1','GET')) as $args) {
    verify_auto(call_user_func_array('siemwp_automatic_request_signature',$args) === null,'normal/recovery/template traffic unaffected');
}
foreach (array(array('enabled'=>false),array('enabled'=>'false'),array('minSeverity'=>'critical'),array('threshold'=>0),array('threshold'=>2.5),array('duration'=>'invalid'),array('countWindowMinutes'=>0)) as $patch) {
    verify_auto(siemwp_automatic_request_policy(array(array_merge($rule,$patch))) === null,'disabled or invalid policy does not block');
}
$state = array();
foreach (array(100,101,102) as $index=>$now) {
    $result = siemwp_automatic_request_transition($state,$policy,$now); $state=$result['state'];
    verify_auto($result['block'] === ($index===2),'count by signature, not IP');
}
verify_auto($state['expires']===162,'absolute expiry');
$result=siemwp_automatic_request_transition($state,$policy,140);
verify_auto($result['block'] && !$result['started'] && $result['state']['expires']===162,'repeat does not extend expiry or duplicate activation');
$result=siemwp_automatic_request_transition($state,$policy,162);
verify_auto(!$result['block'] && $result['state']['count']===1,'expiry starts a fresh window');
$result=siemwp_automatic_request_transition(array(),$policy,100);
$result=siemwp_automatic_request_transition($result['state'],$policy,220);
verify_auto(!$result['block'] && $result['state']['count']===1,'counting window expiry');
$permanent=$policy; $permanent['duration']=null; $permanent['threshold']=1;
$result=siemwp_automatic_request_transition(array(),$permanent,100);
verify_auto($result['block'] && $result['state']['expires']===null,'permanent has no expiry');
verify_auto(siemwp_automatic_request_transition($result['state'],$permanent,999999999)['block'],'permanent remains active');
verify_auto(!siemwp_automatic_request_transition($state,array_merge($policy,array('threshold'=>5)),130)['block'],'policy change resets old decision');

function add_action() {}
function wp_cache_delete() {}
function get_option($key,$default=false) { return isset($GLOBALS['options'][$key]) ? $GLOBALS['options'][$key] : $default; }
function update_option($key,$value) { if (!empty($GLOBALS['fail_write'])) { return false; } $GLOBALS['options'][$key]=$value; return true; }
class AutoDatabase {
    public $prefix='wp_'; public $locked=true; public $released=0;
    function prepare($sql,$value) { return $sql; }
    function get_var($sql) { if (strpos($sql,'RELEASE_LOCK')!==false) { $this->released++; return '1'; } return $this->locked ? '1':'0'; }
}
require_once dirname(__DIR__) . '/includes/class-request-rules.php';
$wpdb=new AutoDatabase(); $GLOBALS['options']=array('siemwp_mitigation_rules'=>array($rule));
$object=new SIEMWP_Request_Rules(); $method=new ReflectionMethod($object,'automatic_decision'); if (PHP_VERSION_ID < 80100) { $method->setAccessible(true); }
for($i=0;$i<3;$i++) { $result=$method->invoke($object,'gitfinder-config-v1'); verify_auto($result['block']===($i===2),'persisted counter'); }
verify_auto($wpdb->released===3,'mutex released');
$wpdb->locked=false; verify_auto($method->invoke($object,'gitfinder-config-v1')===null,'lock failure does not invent a block');
$wpdb->locked=true; unset($GLOBALS['options']['siemwp_auto_request_gitfinder-config-v1']); $GLOBALS['fail_write']=true;
verify_auto($method->invoke($object,'gitfinder-config-v1')===null,'failed persistence does not claim activation');
verify_auto($wpdb->released===4,'mutex released after storage failure');
echo "PASS: $checks automatic request protection checks\n";
