<?php
// Reuse block-duration.php's isolated WordPress/firewall/transport fixtures and real manager.
require __DIR__ . '/block-duration.php';
$vectors = array(
    '192.0.2.129/24'=>'192.0.2.0/24', '192.0.2.129/0'=>'0.0.0.0/0', '192.0.2.129/32'=>'192.0.2.129',
    '2001:DB8::ffff/64'=>'2001:db8::/64', '2001:db8::1/0'=>'::/0', '2001:db8::1/128'=>'2001:db8::1',
    '::ffff:192.0.2.129/120'=>'192.0.2.0/24', '::ffff:c000:0281/128'=>'192.0.2.129',
    '::ffff:192.0.2.129/96'=>'0.0.0.0/0', '::192.0.2.1/128'=>'::c000:201',
    ' 2001:db8:ABCD::1234/48 '=>'2001:db8:abcd::/48', '2001:db8::1/127'=>'2001:db8::/127'
);
foreach ($vectors as $input=>$want) { check(siemwp_normalize_ip_target($input)===$want,'Normalize '.$input); check(siemwp_normalize_ip_target($want)===$want,'Idempotent '.$input); }
foreach (array('192.0.2.4/33','::/129','192.0.2.4/-1','192.0.2.4/024','::/1e2','::/1.2','::/','::/64/64','::ffff:192.0.2.4/95','[::1]','192.0.2.1:80','fe80::1%eth0','192.0.02.4/24','192.0.2.4 /24',null,array(),1) as $bad) { check(siemwp_normalize_ip_target($bad)==='','Reject invalid target'); }
foreach (array(array('192.0.2.128/25','192.0.2.255',true),array('192.0.2.128/25','192.0.2.127',false),array('2001:db8::/32','2001:db8:ffff::1',true),array('::/0','192.0.2.1',false),array('0.0.0.0/0','2001:db8::1',false),array('192.0.2.0/24','::ffff:192.0.2.1',true)) as $row) { check(siemwp_ip_target_contains($row[0],$row[1])===$row[2],'Containment '.$row[0].' '.$row[1]); }
$options=array(); $transients=array();
check($manager->apply_push_block('192.0.2.129/24','range','permanent',null),'Push canonical range');
check(isset($options['siemwp_blocked_ips']['192.0.2.0/24']),'Store canonical range');
check($manager->apply_push_block('192.0.2.1','host','permanent',null),'Overlapping host');
check($manager->apply_push_block('192.0.2.1/25','subset','1h',gmdate('c',time()+3600)),'Overlapping subset');
check($manager->apply_push_unblock('::ffff:192.0.2.99/120'),'Unblock mapped alias of exact range');
check(!isset($options['siemwp_blocked_ips']['192.0.2.0/24']) && count($options['siemwp_blocked_ips'])===2,'Preserve overlapping host and subset');
$expiry=gmdate('c',time()+3600);
check(call_private('merge_blocked_ips',array(array('ip'=>'2001:db8::1234/64','duration'=>'1h','expires_at'=>$expiry))),'Full sync accepts IPv6 range');
check($options['siemwp_blocked_ips']['2001:db8::/64']['expires_at']===$expiry,'Full sync preserves absolute expiry');
check(call_private('reconcile_siem_blocked_ips',array()),'Remove missing SIEM networks');
check(empty($options['siemwp_blocked_ips']),'All removed by exact SIEM reconciliation');
$active=array('permanent'=>true,'reason'=>'covering'); $expired=array('expires_at'=>gmdate('c',time()-60));
check(call_private('find_active_block',array('192.0.2.1'=>$expired,'192.0.2.0/24'=>$active),'192.0.2.1')===$active,'Expired host does not mask covering network');
check(call_private('find_active_block',array('192.0.2.0/24'=>$expired,'192.0.2.1'=>$active),'192.0.2.1')===$active,'Expired network does not mask active host');
check(call_private('find_active_block',array('192.0.2.0/24'=>$expired),'192.0.2.1')===null,'Expired network is inactive');
check(call_private('find_active_block',array('0.0.0.0/0'=>$active),'::ffff:192.0.2.1')===$active,'Mapped client inside native IPv4 /0');
require dirname(__DIR__) . '/includes/class-firewall-manager.php';
$fw_reflection = new ReflectionClass('SIEMWP_Firewall_Manager');
$fw_state = $fw_reflection->getMethod('build_state'); if (PHP_VERSION_ID < 80100) { $fw_state->setAccessible(true); }
$state = $fw_state->invoke($fw_reflection->newInstanceWithoutConstructor(),array(
    '192.0.2.129/24'=>array('permanent'=>false,'expires_at'=>gmdate('c',time()+3600)),
    '::ffff:192.0.2.1/120'=>$active,
    '2001:db8::1234/64'=>array('permanent'=>false,'expires_at'=>$expiry),
    '198.51.100.0/24'=>$expired,
    'bad/24'=>$active
),array('192.0.2.1'));
check(count($state['blocked_ips'])===2,'Firewall state preserves valid active networks only');
check($state['blocked_ips']['192.0.2.0/24']['permanent']===true,'Firewall merges exact network aliases preserving permanence');
check($state['blocked_ips']['2001:db8::/64']['expires_at']===strtotime($expiry),'Firewall persists exact UTC expiry');
check($state['whitelist']===array('192.0.2.1'),'Host whitelist retained inside blocked network');
echo "PASS: $assertions duration and CIDR assertions; no network or filesystem writes.\n";
