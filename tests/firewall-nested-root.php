<?php
/**
 * firewall/bootstrap.php must resolve the WordPress root from the executed
 * script, not from DOCUMENT_ROOT: with a second WordPress installed at the
 * docroot, a site in /blog/ must keep its /siem-wordpress/v1/ control channel
 * reachable even when Core's egress IP is in its blocklist.
 *
 * Runs the real bootstrap as auto_prepend_file under PHP's built-in server.
 *   php tests/firewall-nested-root.php
 */
$repo = dirname(__DIR__);
$www  = rtrim(sys_get_temp_dir(), '/\\') . '/siem-wordpress-nested-' . getmypid();
$port = 8000 + (getmypid() % 1000);
$failures = 0;

function nested_check($label, $ok) {
    global $failures;
    echo ($ok ? 'PASS' : 'FAIL') . '  ' . $label . "\n";
    if (!$ok) { $failures++; }
}

function nested_rmrf($dir) {
    if (!is_dir($dir)) { return; }
    foreach (new RecursiveIteratorIterator(new RecursiveDirectoryIterator($dir, FilesystemIterator::SKIP_DOTS), RecursiveIteratorIterator::CHILD_FIRST) as $item) {
        $item->isDir() ? rmdir($item->getPathname()) : unlink($item->getPathname());
    }
    rmdir($dir);
}

function nested_request($port, $uri) {
    $ctx = stream_context_create(array('http' => array('method' => 'POST', 'header' => "Content-Type: application/json\r\n", 'content' => '{}', 'ignore_errors' => true, 'timeout' => 5)));
    $body = @file_get_contents('http://127.0.0.1:' . $port . $uri, false, $ctx);
    $status = isset($http_response_header[0]) ? $http_response_header[0] : '';
    if (strpos((string) $body, 'ENTRY_REACHED') !== false) { return 'entry'; }
    if (strpos((string) $body, 'Access Denied') !== false) { return 'html403'; }
    if (strpos((string) $body, 'ip_blocked') !== false) { return 'json403'; }
    return 'other(' . $status . ')';
}

foreach (array('single', 'nested') as $mode) {
    nested_rmrf($www);
    $blog = $www . '/blog';
    foreach (array("$blog/wp-content/plugins/siem-wordpress/firewall", "$blog/wp-content/plugins/siem-wordpress/includes", "$blog/wp-content/uploads/siem-wordpress-data/firewall", "$blog/wp-includes") as $d) {
        mkdir($d, 0777, true);
    }
    copy($repo . '/firewall/bootstrap.php', "$blog/wp-content/plugins/siem-wordpress/firewall/bootstrap.php");
    copy($repo . '/includes/ip-target.php', "$blog/wp-content/plugins/siem-wordpress/includes/ip-target.php");
    file_put_contents("$blog/wp-load.php", "<?php\n");
    file_put_contents("$blog/index.php", "<?php echo 'ENTRY_REACHED';\n");
    if ($mode === 'nested') {
        file_put_contents("$www/wp-load.php", "<?php\n"); // another WordPress at the docroot
    }
    file_put_contents("$blog/wp-content/uploads/siem-wordpress-data/firewall/blocks.php",
        "<?php return array('whitelist' => array(), 'blocked_ips' => array('127.0.0.1' => array('expires_at' => 0)), 'trust_private_proxies' => false);\n");

    $cmd = sprintf('%s -S 127.0.0.1:%d -t %s -d auto_prepend_file=%s', escapeshellarg(PHP_BINARY), $port, escapeshellarg($www), escapeshellarg("$blog/wp-content/plugins/siem-wordpress/firewall/bootstrap.php"));
    $proc = proc_open($cmd, array(0 => array('pipe', 'r'), 1 => array('file', $www . '/server.log', 'a'), 2 => array('file', $www . '/server.log', 'a')), $pipes);
    if (!is_resource($proc)) { echo "FAIL  could not start php -S\n"; exit(2); }
    usleep(700000);

    nested_check("[$mode] /blog/ front-end from a blocked IP is blocked", nested_request($port, '/blog/') === 'html403');
    nested_check("[$mode] /blog/wp-json/siem-wordpress/v1/receive-mitigation reaches WordPress", nested_request($port, '/blog/wp-json/siem-wordpress/v1/receive-mitigation') === 'entry');
    nested_check("[$mode] /blog/?rest_route=/siem-wordpress/v1/receive-mitigation reaches WordPress", nested_request($port, '/blog/?rest_route=%2Fsiem-wordpress%2Fv1%2Freceive-mitigation') === 'entry');
    nested_check("[$mode] /blog/index.php?rest_route=/siem-wordpress/v1/... reaches WordPress", nested_request($port, '/blog/index.php?rest_route=%2Fsiem-wordpress%2Fv1%2Freceive-mitigation') === 'entry');
    nested_check("[$mode] /blog/wp-json/wp/v2/users gets the JSON 403", nested_request($port, '/blog/wp-json/wp/v2/users') === 'json403');

    proc_terminate($proc);
    proc_close($proc);
    $port++;
}
nested_rmrf($www);

echo $failures === 0 ? "NESTED ROOT: PASS (10 checks)\n" : "NESTED ROOT: FAIL ($failures)\n";
exit($failures === 0 ? 0 : 1);
