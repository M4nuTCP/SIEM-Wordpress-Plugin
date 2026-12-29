<?php
/**
 * Regresión del firewall bootstrap ejecutado como auto_prepend_file.
 *
 * WordPress entrypoints such as wp-cron.php use ABSPATH as the signal that
 * wp-load.php has already run. The early firewall must therefore resolve its
 * paths without defining WordPress' ABSPATH constant itself.
 */

echo "\n== Firewall bootstrap: auto_prepend no suplanta ABSPATH ==\n";

$fb_root = rtrim(sys_get_temp_dir(), '/\\') . '/siem-wordpress-firewall-bootstrap-' . bin2hex(random_bytes(8));
$fb_firewall_dir = $fb_root . '/wp-content/plugins/siem-wordpress/firewall';
$fb_includes_dir = $fb_root . '/wp-includes';

function siemwp_test_remove_tree($path) {
    if (!file_exists($path) && !is_link($path)) {
        return;
    }
    if (is_file($path) || is_link($path)) {
        @unlink($path);
        return;
    }
    $entries = @scandir($path);
    if (is_array($entries)) {
        foreach ($entries as $entry) {
            if ($entry === '.' || $entry === '..') {
                continue;
            }
            siemwp_test_remove_tree($path . DIRECTORY_SEPARATOR . $entry);
        }
    }
    @rmdir($path);
}

$fb_setup_ok = @mkdir($fb_firewall_dir, 0700, true)
    && @mkdir($fb_includes_dir, 0700, true)
    && @mkdir(dirname($fb_firewall_dir) . '/includes', 0700, true)
    && copy(dirname(__DIR__) . '/includes/ip-target.php', dirname($fb_firewall_dir) . '/includes/ip-target.php')
    && copy(dirname(__DIR__) . '/firewall/bootstrap.php', $fb_firewall_dir . '/bootstrap.php')
    && file_put_contents(
        $fb_root . '/wp-load.php',
        "<?php\nif (!defined('ABSPATH')) { define('ABSPATH', __DIR__ . '/'); }\nrequire __DIR__ . '/wp-includes/load.php';\n"
    ) !== false
    && file_put_contents(
        $fb_includes_dir . '/load.php',
        "<?php\nfunction wp_raise_memory_limit(\$context) { return \$context === 'cron'; }\n"
    ) !== false
    && file_put_contents(
        $fb_root . '/wp-cron.php',
        "<?php\nif (!defined('ABSPATH')) { require_once __DIR__ . '/wp-load.php'; }\n"
        . "if (!function_exists('wp_raise_memory_limit')) { fwrite(STDERR, 'WP_NOT_LOADED'); exit(42); }\n"
        . "echo wp_raise_memory_limit('cron') ? 'CRON_OK' : 'CRON_BAD';\n"
    ) !== false;

check('FB1 fixture de wp-cron mínimo creada', $fb_setup_ok);

$fb_stdout = '';
$fb_stderr = '';
$fb_rc = 127;
if ($fb_setup_ok && function_exists('proc_open')) {
    $fb_command = escapeshellarg(PHP_BINARY)
        . ' -d auto_prepend_file=' . escapeshellarg($fb_firewall_dir . '/bootstrap.php')
        . ' ' . escapeshellarg($fb_root . '/wp-cron.php');
    $fb_pipes = array();
    $fb_process = proc_open(
        $fb_command,
        array(
            0 => array('pipe', 'r'),
            1 => array('pipe', 'w'),
            2 => array('pipe', 'w'),
        ),
        $fb_pipes
    );
    if (is_resource($fb_process)) {
        fclose($fb_pipes[0]);
        $fb_stdout = stream_get_contents($fb_pipes[1]);
        $fb_stderr = stream_get_contents($fb_pipes[2]);
        fclose($fb_pipes[1]);
        fclose($fb_pipes[2]);
        $fb_rc = proc_close($fb_process);
    }
}

check(
    'FB2 auto_prepend deja que wp-cron cargue wp-load.php',
    $fb_rc === 0 && trim($fb_stdout) === 'CRON_OK',
    'rc=' . $fb_rc . ' stdout=' . trim($fb_stdout) . ' stderr=' . trim($fb_stderr)
);

$fb_orphan_root = rtrim(sys_get_temp_dir(), '/\\') . '/siem-wordpress-firewall-orphan-' . bin2hex(random_bytes(8));
@mkdir($fb_orphan_root, 0700, true);
$fb_orphan_prepend = $fb_orphan_root . '/orphan-bootstrap.php';
$fb_orphan_entry = $fb_orphan_root . '/orphan-entry.php';
$fb_orphan_stdout = '';
$fb_orphan_stderr = '';
$fb_orphan_rc = 127;
if (
    copy(dirname(__DIR__) . '/firewall/bootstrap.php', $fb_orphan_prepend)
    && file_put_contents($fb_orphan_entry, "<?php echo 'ENTRY_OK';\n") !== false
    && function_exists('proc_open')
) {
    $fb_orphan_command = escapeshellarg(PHP_BINARY)
        . ' -d auto_prepend_file=' . escapeshellarg($fb_orphan_prepend)
        . ' ' . escapeshellarg($fb_orphan_entry);
    $fb_orphan_pipes = array();
    $fb_orphan_process = proc_open(
        $fb_orphan_command,
        array(
            0 => array('pipe', 'r'),
            1 => array('pipe', 'w'),
            2 => array('pipe', 'w'),
        ),
        $fb_orphan_pipes
    );
    if (is_resource($fb_orphan_process)) {
        fclose($fb_orphan_pipes[0]);
        $fb_orphan_stdout = stream_get_contents($fb_orphan_pipes[1]);
        $fb_orphan_stderr = stream_get_contents($fb_orphan_pipes[2]);
        fclose($fb_orphan_pipes[1]);
        fclose($fb_orphan_pipes[2]);
        $fb_orphan_rc = proc_close($fb_orphan_process);
    }
}
check(
    'FB3 root no resoluble hace fail-open sin abortar el entrypoint',
    $fb_orphan_rc === 0 && trim($fb_orphan_stdout) === 'ENTRY_OK',
    'rc=' . $fb_orphan_rc . ' stdout=' . trim($fb_orphan_stdout) . ' stderr=' . trim($fb_orphan_stderr)
);

$fb_normalize_stdout = '';
$fb_normalize_rc = 127;
if (function_exists('proc_open')) {
    $fb_normalize_code = "define('ABSPATH', sys_get_temp_dir() . '/'); "
        . "define('SIEMWP_FIREWALL_BYPASS', true); "
        . 'require ' . var_export(dirname(__DIR__) . '/firewall/bootstrap.php', true) . '; '
        . "echo siemwp_firewall_normalize_ip('::ffff:c000:280');";
    $fb_normalize_command = escapeshellarg(PHP_BINARY) . ' -r ' . escapeshellarg($fb_normalize_code);
    $fb_normalize_pipes = array();
    $fb_normalize_process = proc_open(
        $fb_normalize_command,
        array(
            0 => array('pipe', 'r'),
            1 => array('pipe', 'w'),
            2 => array('pipe', 'w'),
        ),
        $fb_normalize_pipes
    );
    if (is_resource($fb_normalize_process)) {
        fclose($fb_normalize_pipes[0]);
        $fb_normalize_stdout = stream_get_contents($fb_normalize_pipes[1]);
        fclose($fb_normalize_pipes[1]);
        fclose($fb_normalize_pipes[2]);
        $fb_normalize_rc = proc_close($fb_normalize_process);
    }
}
check(
    'FB4 bootstrap unifica IPv4-mapped con IPv4 nativa',
    $fb_normalize_rc === 0 && trim($fb_normalize_stdout) === '192.0.2.128',
    'rc=' . $fb_normalize_rc . ' stdout=' . trim($fb_normalize_stdout)
);

$fb_cidr_stdout = '';
$fb_cidr_rc = 127;
if (function_exists('proc_open')) {
    $fb_cidr_code = "define('ABSPATH', sys_get_temp_dir() . '/'); define('SIEMWP_FIREWALL_BYPASS', true); "
        . 'require ' . var_export(dirname(__DIR__) . '/firewall/bootstrap.php', true) . '; '
        . "echo siemwp_firewall_ip_matches_cidr('192.0.2.128', '::ffff:192.0.2.0/120') ? 'MATCH' : 'MISS';";
    $fb_cidr_command = escapeshellarg(PHP_BINARY) . ' -r ' . escapeshellarg($fb_cidr_code);
    exec($fb_cidr_command, $fb_cidr_output, $fb_cidr_rc);
    $fb_cidr_stdout = implode("\n", $fb_cidr_output);
}
check('FB4b bootstrap convierte CIDR mapped /120 a IPv4 /24', $fb_cidr_rc === 0 && trim($fb_cidr_stdout) === 'MATCH');

$fb_source_for_priority = file_get_contents(dirname(__DIR__) . '/firewall/bootstrap.php');
check(
    'FB4c CF/X-Real sólo son fallback si XFF no resolvió cliente',
    is_string($fb_source_for_priority) && strpos($fb_source_for_priority, '$client_ip === $remote_addr') !== false
);
check(
    'FB4d bootstrap consume trust_private_proxies persistido en vez de confiar privados siempre',
    is_string($fb_source_for_priority)
    && strpos($fb_source_for_priority, '$firewall_data[\'trust_private_proxies\']') !== false
    && strpos($fb_source_for_priority, '$remote_is_private_proxy && $trust_private_proxies') !== false
);

// La rama Cloudflare estricta se evalúa ANTES del recorrido genérico
// de cabeceras/cadena, tanto en la principal como en las candidatas.
function fb_function_body($source, $signature) {
    if (!is_string($source)) {
        return '';
    }
    $start = strpos($source, $signature);
    if ($start === false) {
        return '';
    }
    $end = strpos($source, "\nif (!function_exists(", $start);
    return $end === false ? substr($source, $start) : substr($source, $start, $end - $start);
}
$fb_principal_body = fb_function_body($fb_source_for_priority, 'function siemwp_firewall_resolve_client_ip(array $firewall_data)');
$fb_candidates_body = fb_function_body($fb_source_for_priority, 'function siemwp_firewall_resolve_client_ip_candidates(array $firewall_data)');
$fb_cf_call = 'siemwp_firewall_resolve_cloudflare_client_ip(';
$fb_walk_call = 'siemwp_firewall_resolve_forwarded_chain_ip(';
$fb_principal_cf = strpos($fb_principal_body, $fb_cf_call);
$fb_principal_walk = strpos($fb_principal_body, $fb_walk_call);
$fb_principal_return = strpos($fb_principal_body, 'return $cloudflare_ip;');
$fb_principal_headers = strpos($fb_principal_body, "'HTTP_X_FORWARDED_FOR'");
$fb_candidates_cf = strpos($fb_candidates_body, $fb_cf_call);
$fb_candidates_walk = strpos($fb_candidates_body, $fb_walk_call);
$fb_candidates_return = strpos($fb_candidates_body, 'return array($cloudflare_ip);');
$fb_candidates_untrusted = strpos($fb_candidates_body, 'if (!$remote_is_trusted_proxy)');
check(
    'FB4e rama Cloudflare antes del recorrido genérico en siemwp_firewall_resolve_client_ip',
    $fb_principal_cf !== false && $fb_principal_walk !== false && $fb_principal_return !== false && $fb_principal_headers !== false
    && $fb_principal_cf < $fb_principal_return && $fb_principal_return < $fb_principal_headers
    && $fb_principal_headers < $fb_principal_walk,
    json_encode(array($fb_principal_cf, $fb_principal_return, $fb_principal_headers, $fb_principal_walk))
);
check(
    'FB4e rama Cloudflare antes del recorrido genérico en siemwp_firewall_resolve_client_ip_candidates',
    $fb_candidates_cf !== false && $fb_candidates_walk !== false && $fb_candidates_return !== false && $fb_candidates_untrusted !== false
    && $fb_candidates_cf < $fb_candidates_return && $fb_candidates_return < $fb_candidates_untrusted
    && $fb_candidates_untrusted < $fb_candidates_walk,
    json_encode(array($fb_candidates_cf, $fb_candidates_return, $fb_candidates_untrusted, $fb_candidates_walk))
);

$fb_blocks_dir = $fb_root . '/wp-content/siem-wordpress-data/firewall';
$fb_mapped_bootstrap = $fb_firewall_dir . '/bootstrap-mapped-test.php';
$fb_mapped_entry = $fb_root . '/mapped-entry.php';
$fb_mapped_stdout = '';
$fb_mapped_rc = 127;
$fb_mapped_source = file_get_contents(dirname(__DIR__) . '/firewall/bootstrap.php');
if (is_string($fb_mapped_source)) {
    $fb_mapped_source = str_replace("\r\n", "\n", $fb_mapped_source);
    $fb_mapped_source = str_replace(
        "if (PHP_SAPI === 'cli') {\n            return;\n        }",
        "if (false) {\n            return;\n        }",
        $fb_mapped_source, $fb_replacements
    );
    check('FB5 fixture replacement exactly once', $fb_replacements === 1);
    $fb_mapped_source = str_replace(
        '$remote_addr_raw = siemwp_firewall_server_input( \'REMOTE_ADDR\', FILTER_SANITIZE_FULL_SPECIAL_CHARS );',
        '$remote_addr_raw = \'::ffff:192.0.2.128\';',
        $fb_mapped_source,
        $fb_addr_replacements
    );
    check('FB5 REMOTE_ADDR fixture replacement exactly once', $fb_addr_replacements === 1);
}
$fb_mapped_setup_ok = @mkdir($fb_blocks_dir, 0700, true)
    && is_string($fb_mapped_source)
    && file_put_contents($fb_mapped_bootstrap, $fb_mapped_source) !== false
    && file_put_contents(
        $fb_blocks_dir . '/blocks.php',
        "<?php return array('whitelist' => array(), 'blocked_ips' => array('192.0.2.128' => array('expires_at' => 0)));\n"
    ) !== false
    && file_put_contents($fb_mapped_entry, "<?php echo 'ENTRY_REACHED';\n") !== false;
if ($fb_mapped_setup_ok && function_exists('proc_open')) {
    $fb_mapped_command = escapeshellarg(PHP_BINARY)
        . ' -d auto_prepend_file=' . escapeshellarg($fb_mapped_bootstrap)
        . ' ' . escapeshellarg($fb_mapped_entry);
    $fb_mapped_pipes = array();
    $fb_mapped_process = proc_open(
        $fb_mapped_command,
        array(
            0 => array('pipe', 'r'),
            1 => array('pipe', 'w'),
            2 => array('pipe', 'w'),
        ),
        $fb_mapped_pipes
    );
    if (is_resource($fb_mapped_process)) {
        fclose($fb_mapped_pipes[0]);
        $fb_mapped_stdout = stream_get_contents($fb_mapped_pipes[1]);
        fclose($fb_mapped_pipes[1]);
        fclose($fb_mapped_pipes[2]);
        $fb_mapped_rc = proc_close($fb_mapped_process);
    }
}
check(
    'FB5 REMOTE_ADDR mapped respeta bloqueo almacenado como IPv4 nativa',
    $fb_mapped_rc === 0 && strpos($fb_mapped_stdout, 'ENTRY_REACHED') === false,
    'rc=' . $fb_mapped_rc . ' stdout=' . trim($fb_mapped_stdout)
);

// Exercise the real prepend verdict with an injected transport address only.
foreach (array(
    array('::ffff:192.0.2.128', array('192.0.2.0/24'=>array('expires_at'=>0)), array(), true),
    array('192.0.2.128', array('192.0.2.128'=>array('expires_at'=>1),'192.0.2.0/24'=>array('expires_at'=>0)), array(), true),
    array('192.0.2.128', array('192.0.2.0/24'=>array('expires_at'=>1)), array(), false),
    array('192.0.3.128', array('192.0.2.0/24'=>array('expires_at'=>0)), array(), false),
    array('2001:db8::1', array('2001:db8::/32'=>array('expires_at'=>0)), array(), true),
    array('2001:db9::1', array('2001:db8::/32'=>array('expires_at'=>0)), array(), false),
    array('192.0.2.128', array('0.0.0.0/0'=>array('expires_at'=>0)), array('192.0.2.128'), false),
    array('2001:db8::1', array('::/0'=>array('expires_at'=>0)), array('2001:db8::1'), false)
) as $case) {
    $source = str_replace('$remote_addr_raw = \'::ffff:192.0.2.128\';', '$remote_addr_raw = ' . var_export($case[0],true) . ';', $fb_mapped_source);
    file_put_contents($fb_mapped_bootstrap, $source);
    file_put_contents($fb_blocks_dir . '/blocks.php', '<?php return ' . var_export(array('whitelist'=>$case[2],'blocked_ips'=>$case[1]),true) . ';');
    $pipes = array();
    $process = proc_open($fb_mapped_command, array(0=>array('pipe','r'),1=>array('pipe','w'),2=>array('pipe','w')), $pipes);
    fclose($pipes[0]); $output=stream_get_contents($pipes[1]); fclose($pipes[1]); $errors=stream_get_contents($pipes[2]); fclose($pipes[2]); $code=proc_close($process);
    check('FB6 CIDR prepend ' . $case[0] . ' ' . ($case[3]?'blocked':'allowed'), $code===0 && ($case[3] ? strpos($output,'Access Denied')!==false && strpos($output,'ENTRY_REACHED')===false : strpos($output,'ENTRY_REACHED')!==false), $errors);
}
siemwp_test_remove_tree($fb_root);
siemwp_test_remove_tree($fb_orphan_root);
