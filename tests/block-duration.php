<?php
/** Real mitigation methods; in-memory WordPress, firewall and transport only. */
define('ABSPATH', dirname(__DIR__) . '/');
define('SIEMWP_BASE_URL', 'http://fixture.invalid');
date_default_timezone_set('UTC');
error_reporting(E_ALL);
set_error_handler(function($level,$message,$file,$line) { throw new ErrorException($message,0,$level,$file,$line); });
$options = array(); $transients = array(); $http = array(); $http_status = 200; $fail_option = false;
function get_option($key,$default=false) { global $options; return isset($options[$key]) ? $options[$key] : $default; }
function update_option($key,$value,$autoload=null) { global $options,$fail_option; if($fail_option) return false; $options[$key]=$value; return true; }
function delete_option($key) { global $options; unset($options[$key]); return true; }
function get_transient($key) { global $transients; return isset($transients[$key]) ? $transients[$key] : false; }
function set_transient($key,$value,$ttl) { global $transients; $transients[$key]=$value; return true; }
function delete_transient($key) { global $transients; unset($transients[$key]); return true; }
function wp_timezone() { return new DateTimeZone('Europe/Paris'); }
function wp_date($format,$time) { return (new DateTimeImmutable('@'.$time))->setTimezone(wp_timezone())->format($format); }
function current_time($format) { return wp_date($format==='mysql'?'Y-m-d H:i:s':$format,time()); }
function absint($v) { return abs((int)$v); }
function sanitize_text_field($v) { return trim(strip_tags($v)); }
function siemwp_log($v) {}
function wp_cache_delete($key,$group=null) {}
function wp_json_encode($v) { return json_encode($v); }
function wp_remote_post($url,$args) { global $http,$http_status; $http[]=array('url'=>$url,'args'=>$args); return array('status'=>$http_status,'body'=>'{"success":true}'); }
function is_wp_error($v) { return false; }
function wp_remote_retrieve_response_code($r) { return $r['status']; }
function wp_remote_retrieve_body($r) { return $r['body']; }
require dirname(__DIR__).'/includes/backend-config.php';
require dirname(__DIR__).'/includes/class-mitigation-manager.php';
class DurationFirewall { public $ok=true; public function sync_from_options(){return $this->ok;} }
$reflection=new ReflectionClass('SIEMWP_Mitigation_Manager');
$manager=$reflection->newInstanceWithoutConstructor();
$firewall=new DurationFirewall();$property=$reflection->getProperty('firewall_manager');if (PHP_VERSION_ID < 80100) { $property->setAccessible(true); }$property->setValue($manager,$firewall);
$assertions=0;
function check($condition,$label){global $assertions;$assertions++;if(!$condition)throw new RuntimeException($label);}
function call_private($name,...$args){global $manager;$method=new ReflectionMethod($manager,$name);if (PHP_VERSION_ID < 80100) { $method->setAccessible(true); }return $method->invokeArgs($method->isStatic() ? null : $manager,$args);}
foreach(array('15min'=>15,'30min'=>30,'1h'=>60,'6h'=>360,'24h'=>1440,'7days'=>10080,'30days'=>43200,'1week'=>10080,'1month'=>43200,'1year'=>525600,'custom:37'=>37) as $duration=>$minutes){
    check(SIEMWP_Block_Duration::minutes($duration)===$minutes,'Exact duration '.$duration);
}
foreach(array('custom:37junk','custom:0','custom:525601','garbage','1hzzz') as $duration){check(SIEMWP_Block_Duration::minutes($duration)===false,'Reject '.$duration);}
check(SIEMWP_Block_Duration::minutes('custom',37)===37,'Custom field');
check(SIEMWP_Block_Duration::minutes('permanent')===null,'Permanent has no expiry');
foreach(array('1h'=>60,'6h'=>360,'7days'=>10080,'1week'=>60,'1month'=>1,'permanent'=>60) as $duration=>$window){check(SIEMWP_Block_Duration::count_window_minutes(array('duration'=>$duration))===$window,'Legacy window '.$duration);}
check(SIEMWP_Block_Duration::count_window_minutes(array('duration'=>'permanent','countWindowMinutes'=>7))===7,'Independent window');
foreach(array(
    'brute_force'=>array('brute_force','brute_force_attack','brute_force_ip','auth.bruteforce','bruteforce_ip'),
    'brute_force_breach'=>array('brute_force_breach','successful_login_after_brute_force'),
    'suspicious_query'=>array('suspicious_query','suspicious_query_alert','suspicious_queries','suspicious_query_detected'),
    'scanner_detected'=>array('scanner_detected','scanner_detection','scanner_detected_alert'),
    'php_file_uploaded'=>array('php_file_uploaded','php_upload','file_upload'),
    'manage-user'=>array('manage-user','manage_user','user_management','new_admin_created','privilege_escalation'),
    'file_editor_used'=>array('file_editor_used','file_editor')
) as $type=>$aliases){
    foreach($aliases as $alias){
        $normalized=call_private('normalize_alert_type',$type);
        check(call_private('normalize_alert_type',$alias)===$normalized,'Matching alias '.$alias);
        $options['siemwp_alerts']=array(
            array('type'=>$alias,'timestamp'=>wp_date('Y-m-d H:i:s',time()-600),'severity'=>'critical','details'=>array('ip'=>'192.0.2.1')),
            array('type'=>$alias,'timestamp'=>wp_date('Y-m-d H:i:s',time()-2280),'severity'=>'critical','details'=>array('ip'=>'192.0.2.1')),
            array('type'=>$alias,'timestamp'=>wp_date('Y-m-d H:i:s',time()-600),'severity'=>'critical','details'=>array('ip'=>'192.0.2.2'))
        );
        check(count(call_private('get_recent_alerts_for_ip','192.0.2.1',$normalized,2220,'low'))===1,'Window/IP filtering '.$alias);
    }
}
foreach(array(array('duration'=>'permanent'),array('duration'=>'custom','customMinutes'=>37),array('duration'=>'6h')) as $rule){
    $options=array();$transients=array();$http=array();$rule+=array('alertType'=>'suspicious_query','threshold'=>2);
    $alert=array('id'=>'fixture','type'=>'manual_block','severity'=>'high');$before=time();
    call_private('block_ip_locally','192.0.2.10',$alert,$rule);
    $block=$options['siemwp_blocked_ips']['192.0.2.10'];$minutes=SIEMWP_Block_Duration::minutes($rule['duration'],isset($rule['customMinutes'])?$rule['customMinutes']:null);
    check($block['permanent']===($minutes===null),'Permanent persisted');
    check($minutes===null ? $block['blocked_until_ts']===null : abs($block['blocked_until_ts']-$before-$minutes*60)<=1,'Correct expiry');
    $options['siemwp_config']=array('site_id'=>'synthetic','token'=>'synthetic');
    $http_status=500;$manager->handle_alert_sent('fixture',array());
    check(isset($options['siemwp_pending_block_notices']['fixture']),'Failed delivery retained');
    $first=json_decode($http[0]['args']['body'],true);$http_status=200;$manager->retry_pending_block_notices();
    $second=json_decode($http[1]['args']['body'],true);
    check($first===$second,'Retry retains original timing');
    check(empty($options['siemwp_pending_block_notices']),'ACK removes notice');
    check($first['expires_at']===$block['expires_at'],'Callback uses applied UTC expiry');
    check($first['blocked_at']===$block['blocked_at_utc'],'Callback uses applied UTC start');
    check($http[0]['args']['redirection']===0,'No callback redirects');
}
$options=array();$transients=array();$fail_option=true;call_private('block_ip_locally','192.0.2.12',array('id'=>'fail','type'=>'manual_block','severity'=>'high'),array('duration'=>'permanent','alertType'=>'scanner_detected'));
check(empty($options),'No ACK or queue after option failure');$fail_option=false;
check($manager->apply_push_block('192.0.2.12','test','1h',null)===false,'Temporary push cannot become permanent');
check($manager->apply_push_block('192.0.2.12','test','permanent',gmdate('c',time()+60))===false,'Conflicting permanent expiry rejected');
check($manager->apply_push_block('192.0.2.12','test','custom:37',gmdate('c',time()+2220))===true,'Valid custom push persisted');
$firewall->ok=false;check($manager->apply_push_block('192.0.2.13','test','permanent',null)===false,'Firewall failure is not ACKed');
$firewall->ok=true;check($manager->apply_push_block('192.0.2.13','test','permanent',null)===true,'Same command retries persistence');
$options['siemwp_blocked_ips']['192.0.2.14']=array('permanent'=>true,'source'=>'manual_block','blocked_at'=>current_time('mysql'));
check($manager->apply_push_block('192.0.2.14','shorten','1h',gmdate('c',time()+3600))===false,'Preserved stronger local block is not ACKed as the requested expiry');
check(call_private('merge_blocked_ips',array(array('ip'=>'192.0.2.14','duration'=>'1h','expires_at'=>gmdate('c',time()+3600))))===false,'Full config cannot claim an unchanged local expiry matched');
check(call_private('block_expiry_utc',array('permanent'=>false,'blocked_until'=>'2026-09-25 14:00:00'))==='2026-09-25T12:00:00+00:00','Old local expiry converted once to UTC');

// Proxy-edge guard. Helpers ABSENT first (this harness loads no
// ip-utils/cloudflare-ranges): default behaviour, edges are blocked.
$cf_auto_alert=array('id'=>'cf-auto','type'=>'scanner_detected','severity'=>'high');
$cf_rule=array('duration'=>'1h','alertType'=>'scanner_detected','threshold'=>1);
check(!function_exists('siemwp_ip_is_proxy_edge'),'CF helpers absent in this harness');
$options=array();$transients=array();$http=array();
call_private('block_ip_locally','172.70.1.10',$cf_auto_alert,$cf_rule);
check(isset($options['siemwp_blocked_ips']['172.70.1.10']),'Helpers absent: a CF IP is blocked automatically');
$_SERVER['REMOTE_ADDR']='172.70.1.1';
check(call_private('cloudflare_edge_enforcement_exempt')===false,'Helpers absent: no enforcement exemption');
check(call_private('target_inside_cloudflare','172.70.1.1')===false,'Helpers absent: no CF containment');
$cf_active=array('permanent'=>true,'reason'=>'edge');$cf_other=array('permanent'=>true,'reason'=>'wide');
check(call_private('find_active_block',array('172.70.1.1'=>$cf_active),'172.70.1.1')===$cf_active,'No skip callback: plain matching');

// Helpers PRESENT (contract stubs, declared at runtime so they did not exist above).
$GLOBALS['cf_latched']=true;
if(!function_exists('siemwp_ip_is_proxy_edge')){
    function siemwp_cloudflare_ip_ranges(){return array('173.245.48.0/20','104.16.0.0/13','172.64.0.0/13','2606:4700::/32');}
    function siemwp_ip_is_cloudflare($ip){foreach(siemwp_cloudflare_ip_ranges() as $range){if(siemwp_ip_target_contains($range,(string)$ip))return true;}return false;}
    function siemwp_site_behind_cloudflare(){return $GLOBALS['cf_latched'];}
    function siemwp_ip_is_proxy_edge($ip){return siemwp_site_behind_cloudflare()&&siemwp_ip_is_cloudflare($ip);}
}
$options=array();$transients=array();$http=array();
call_private('block_ip_locally','172.70.1.11',$cf_auto_alert,$cf_rule);
check(!isset($options['siemwp_blocked_ips']['172.70.1.11']),'Latched: automatic block of a CF edge skipped');
check(empty($options['siemwp_pending_block_notices'])&&empty($http)&&empty($transients),'Latched: no notice to Core, no transient');
call_private('block_ip_locally','2606:4700::1',$cf_auto_alert,$cf_rule);
check(empty($options['siemwp_blocked_ips']),'Latched: IPv6 CF edge skipped too');
call_private('block_ip_locally','192.0.2.30',$cf_auto_alert,$cf_rule);
check(isset($options['siemwp_blocked_ips']['192.0.2.30']),'Latched: real client IP still auto-blocked');
call_private('block_ip_locally','172.70.1.12',array('id'=>'cf-manual','type'=>'manual_block','severity'=>'high'),$cf_rule);
check(isset($options['siemwp_blocked_ips']['172.70.1.12']),'Latched: manual_block origin unchanged');
$GLOBALS['cf_latched']=false;$options=array();$transients=array();
call_private('block_ip_locally','172.70.1.13',$cf_auto_alert,$cf_rule);
check(isset($options['siemwp_blocked_ips']['172.70.1.13']),'Not latched: Worker/WARP edge IPs keep being auto-blocked');
check($manager->apply_push_block('172.70.1.14','manual','1h',gmdate('c',time()+3600))===true,'Manual push_block of a CF IP unchanged');
foreach(array('172.70.1.1'=>true,'::ffff:172.70.1.1'=>true,'172.64.0.0/13'=>true,'172.70.0.0/16'=>true,'172.64.0.0/12'=>false,'192.0.2.0/24'=>false,'0.0.0.0/0'=>false,'2606:4700:10::/48'=>true,'2606::/16'=>false,'garbage'=>false) as $cf_target=>$cf_inside){
    check(call_private('target_inside_cloudflare',$cf_target)===$cf_inside,'CF containment '.$cf_target);
}
$GLOBALS['cf_latched']=true;$_SERVER['REMOTE_ADDR']='172.70.1.1';
check(call_private('cloudflare_edge_enforcement_exempt')===true,'Latched + REMOTE_ADDR in CF: enforcement exemption');
$_SERVER['REMOTE_ADDR']='192.0.2.1';
check(call_private('cloudflare_edge_enforcement_exempt')===false,'REMOTE_ADDR outside CF: no exemption');
$GLOBALS['cf_latched']=false;$_SERVER['REMOTE_ADDR']='172.70.1.1';
check(call_private('cloudflare_edge_enforcement_exempt')===false,'Not latched: no exemption');
$cf_skip=function($target){return call_private('target_inside_cloudflare',$target);};
check(call_private('find_active_block',array('172.70.1.1'=>$cf_active,'172.64.0.0/13'=>$cf_active),'172.70.1.1',$cf_skip)===null,'Matched CF targets are skipped');
check(call_private('find_active_block',array('172.70.1.1'=>$cf_active,'0.0.0.0/0'=>$cf_other),'172.70.1.1',$cf_skip)===$cf_other,'A wider non-CF target still applies');
check(call_private('find_active_block',array('172.70.1.1'=>$cf_active,'192.0.2.7'=>$cf_other),'192.0.2.7',$cf_skip)===$cf_other,'Real client block still applies');
// Leave a neutral state for harnesses that include this file (cidr-blocks.php).
$GLOBALS['cf_latched']=false;unset($_SERVER['REMOTE_ADDR']);$options=array();$transients=array();$http=array();
echo "PASS: $assertions duration/persistence/retry assertions; no network or filesystem writes.\n";
