<?php
define('ABSPATH','/isolated/wordpress/');
$options=array('siemwp_config'=>array('site_id'=>'00000000-0000-4000-8000-000000000001','status'=>'active'),'siemwp_ip_whitelist'=>array('192.0.2.1','2001:db8::1'));
$write=true; $locked=true; $firewall=true; $count=0;
function get_option($key,$default=false){global $options;return isset($options[$key])?$options[$key]:$default;}
function update_option($key,$value,$autoload=false){global $options,$write;if($write)$options[$key]=$value;return $write;}
function wp_cache_delete($key,$group){return true;}
class TestDB {public $prefix='wp_';public function prepare($sql,$key){return $sql;}public function get_var($sql){global $locked;return $locked?'1':'0';}}
$wpdb=new TestDB();
class SIEMWP_Firewall_Manager {public static function get_instance(){return new self();}public function sync_from_options(){global $firewall;return $firewall;}}
require dirname(__DIR__).'/includes/organization-whitelist.php';
function check($condition,$label){global $count;$count++;if(!$condition){fwrite(STDERR,"FAIL $label\n");exit(1);}}
$policy=array('version'=>1,'revision'=>1,'site_id'=>$options['siemwp_config']['site_id'],'organization_id'=>'00000000-0000-4000-8000-000000000002','ips'=>array('192.0.2.40','192.0.2.1','2001:0db8::40'));
check(siemwp_apply_organization_whitelist($policy),'apply organization policy');
check(in_array('192.0.2.40',siemwp_get_effective_whitelist(),true),'inherited effective');
check(in_array('2001:db8::40',siemwp_get_effective_whitelist(),true),'canonical IPv6');
check($options['siemwp_ip_whitelist']===array('192.0.2.1','2001:db8::1'),'local unchanged');
check(siemwp_apply_organization_whitelist($policy),'idempotent delivery');
$removed=$policy;$removed['revision']=2;$removed['ips']=array();
check(siemwp_apply_organization_whitelist($removed),'remove inherited only');
check(siemwp_get_effective_whitelist()===$options['siemwp_ip_whitelist'],'local overlap survives');
check(!siemwp_apply_organization_whitelist($policy),'delayed older push rejected');
$tampered=$removed;$tampered['ips']=array('192.0.2.99');check(!siemwp_apply_organization_whitelist($tampered),'same revision differing payload rejected');
$wrong=$policy;$wrong['site_id']='00000000-0000-4000-8000-000000000003';check(!siemwp_apply_organization_whitelist($wrong),'other site rejected');
foreach(array('not-ip','192.0.2.0/24',array(),true) as $bad){$next=$removed;$next['revision']=3;$next['ips']=array($bad);check(!siemwp_apply_organization_whitelist($next),'invalid address rejected');}
$next=$removed;$next['revision']=3;$next['ips']=array('192.0.2.40');
$write=false;check(!siemwp_apply_organization_whitelist($next),'failed persistence no acknowledgement');$write=true;
$locked=false;check(!siemwp_apply_organization_whitelist($next),'failed lock no acknowledgement');$locked=true;
$firewall=false;check(!siemwp_apply_organization_whitelist($next),'failed firewall no acknowledgement');$firewall=true;
check(siemwp_apply_organization_whitelist($next),'firewall retry same revision');
$options['siemwp_config']['site_id']='00000000-0000-4000-8000-000000000004';
check(!in_array('192.0.2.40',siemwp_get_effective_whitelist(),true),'re-pair to another site cannot inherit previous account');
echo "PASS $count organization whitelist checks\n";
