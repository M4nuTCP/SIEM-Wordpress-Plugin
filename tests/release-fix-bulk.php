<?php
/** Uses real HTTP input to exercise filter_input in the unchanged public bulk handler. */
if (PHP_SAPI === 'cli-server') {
    define('RELEASE_FIX_FIXTURE_ONLY', true);
    require __DIR__ . '/release-fix-unblock.php';
    $other = array('2001:db8::5' => array('permanent' => true));
    $GLOBALS['options']['siemwp_blocked_ips'] = array('192.0.2.128' => array('permanent' => true), '::ffff:c000:280' => array('permanent' => true)) + $other;
    $mode = isset($_GET['mode']) ? $_GET['mode'] : 'ok';
    if (in_array($mode, array('fail', 'lie', 'corrupt'), true)) { $GLOBALS['write_mode'] = $mode; }
    if ($mode === 'retry') { $firewall->ok = false; }
    $responses = array();
    for ($i = 0; $i < ($mode === 'retry' ? 2 : 1); $i++) {
        try { $manager->ajax_bulk_unblock_ips(); } catch (ReleaseFixResponse $r) { $responses[] = array('success' => $r->success, 'data' => $r->data); }
        $firewall->ok = true;
    }
    header('Content-Type: application/json');
    echo json_encode(array('responses' => $responses, 'stored' => get_option('siemwp_blocked_ips'), 'firewall' => $firewall->state, 'calls' => $firewall->calls));
    return;
}
$server = proc_open(array(PHP_BINARY, '-S', '127.0.0.1:18947', __FILE__), array(0 => array('pipe', 'r'), 1 => array('file', '/tmp/release-fix-bulk-server.log', 'a'), 2 => array('file', '/tmp/release-fix-bulk-server.log', 'a')), $pipes);
if (!is_resource($server)) { throw new Exception('Cannot start HTTP fixture'); }
try {
    $ready = false;
    for ($i = 0; $i < 100; $i++) { $sock = @fsockopen('127.0.0.1', 18947); if ($sock) { fclose($sock); $ready = true; break; } usleep(20000); }
    if (!$ready) { throw new Exception('HTTP fixture not ready'); }
    foreach (array('ok', 'fail', 'lie', 'corrupt', 'retry') as $mode) {
        $ctx = stream_context_create(array('http' => array('method' => 'POST', 'header' => 'Content-Type: application/x-www-form-urlencoded', 'content' => http_build_query(array('ips' => array('192.0.2.128', '::ffff:c000:280'))))));
        $raw = file_get_contents('http://127.0.0.1:18947/?mode=' . $mode, false, $ctx);
        $r = json_decode($raw, true);
        $other = array('2001:db8::5' => array('permanent' => true));
        if ($mode === 'ok') { $ok = $r && $r['responses'][0]['success'] && $r['stored'] === $other && $r['firewall'] === $other && $r['responses'][0]['data']['unblocked'] === array('192.0.2.128'); }
        elseif ($mode === 'retry') { $ok = $r && !$r['responses'][0]['success'] && $r['responses'][1]['success'] && $r['calls'] === 2 && $r['firewall'] === $other; }
        else { $ok = $r && !$r['responses'][0]['success'] && $r['calls'] === 0; }
        if (!$ok) { throw new Exception('FAIL bulk ' . $mode . ': ' . $raw); }
        echo 'PASS bulk ' . $mode . "\n";
    }
} finally { proc_terminate($server); proc_close($server); }
