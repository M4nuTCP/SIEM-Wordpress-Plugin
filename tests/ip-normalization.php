<?php
define('ABSPATH', dirname(__DIR__) . '/');
require dirname(__DIR__) . '/includes/ip-utils.php';

$cases = array(
    '2001:db8:1:2:0:3:4:5' => '2001:db8:1:2:0:3:4:5',
    '2001:DB8:1:2::3:4:5' => '2001:db8:1:2:0:3:4:5',
    '2001:0db8:0000:0000:0000:0000:0000:0001' => '2001:db8::1',
    '::1' => '::1',
    '::ffff:c000:280' => '192.0.2.128',
    '::FFFF:192.0.2.128' => '192.0.2.128',
    '192.168.1.1' => '192.168.1.1',
);

$failures = 0;
foreach ($cases as $input => $expected) {
    $actual = siemwp_normalize_ip_value($input);
    if ($actual !== $expected) {
        fwrite(STDERR, "FAIL {$input}: expected {$expected}, got {$actual}\n");
        $failures++;
    } else {
        echo "PASS {$input} => {$actual}\n";
    }
}

foreach (array('999.1.1.1', '2001:db8::1::2', '2001:db8::1/64', '[2001:db8::1]:443') as $invalid) {
    $actual = siemwp_normalize_ip_value($invalid);
    if ($actual !== '') {
        fwrite(STDERR, "FAIL invalid {$invalid}: got {$actual}\n");
        $failures++;
    } else {
        echo "PASS rejects {$invalid}\n";
    }
}

$mapped_cidr_cases = array(
    array('192.0.2.128', '::ffff:192.0.2.0/120', true),
    array('::ffff:c000:280', '::ffff:c000:200/120', true),
    array('192.0.3.1', '::ffff:192.0.2.0/120', false),
);
foreach ($mapped_cidr_cases as $case) {
    list($ip, $cidr, $expected) = $case;
    $actual = siemwp_ip_matches_cidr(siemwp_normalize_ip_value($ip), $cidr);
    if ($actual !== $expected) {
        fwrite(STDERR, "FAIL mapped CIDR {$ip} in {$cidr}\n");
        $failures++;
    } else {
        echo "PASS mapped CIDR {$ip} in {$cidr}\n";
    }
}

exit($failures === 0 ? 0 : 1);
