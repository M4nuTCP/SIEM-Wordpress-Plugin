<?php
/**
 * Stubs mínimos de WordPress para los tests de seguridad del login delegado.
 *
 * NO es un entorno WordPress: define justo lo que necesitan includes/ip-utils.php
 * e includes/class-delegated-login.php para ejecutarse en php-cli. El estado
 * (opciones/wp_options) vive en SIEMWP_Fake_WPDB y puede persistirse en un
 * fichero JSON (env SIEMWP_TEST_STATE_FILE) para simular varias requests
 * consecutivas: PHP no permite interceptar `exit`, así que cada request de un
 * escenario handle_sso() se ejecuta en un subproceso y comparte estado por ese
 * fichero.
 *
 * Este directorio es solo de desarrollo: no debe incluirse en el ZIP del plugin.
 */

if (!defined('ABSPATH')) {
    define('ABSPATH', __DIR__ . '/');
}

error_reporting(E_ALL);

/* ------------------------------------------------------------------ */
/* Estado de test                                                      */
/* ------------------------------------------------------------------ */

$GLOBALS['siemwp_test_is_ssl']    = false;
$GLOBALS['siemwp_test_users']     = array();
$GLOBALS['siemwp_test_admins']    = array();
$GLOBALS['siemwp_test_http']      = array('mode' => 'code', 'code' => 200, 'body' => '');
$GLOBALS['siemwp_test_http_log']  = array();
$GLOBALS['siemwp_test_log']       = array();
$GLOBALS['siemwp_test_headers']   = array();
$GLOBALS['siemwp_test_cookies']   = array();
$GLOBALS['siemwp_test_redirects'] = array();
$GLOBALS['siemwp_test_statuses']  = array();
$GLOBALS['siemwp_test_markers']   = false; // true en escenarios subproceso
// Estado de la suite de conexión asistida (linking token):
$GLOBALS['siemwp_test_json']       = array(); // respuestas wp_send_json_*
$GLOBALS['siemwp_test_nonce_ok']   = true;    // check_ajax_referer
$GLOBALS['siemwp_test_can_manage'] = true;    // current_user_can

function siemwp_test_marker($line) {
    if (!empty($GLOBALS['siemwp_test_markers'])) {
        echo $line . "\n";
    }
}

/* ------------------------------------------------------------------ */
/* Fake wpdb con semántica de wp_options (UNIQUE option_name)          */
/* ------------------------------------------------------------------ */

class SIEMWP_Fake_WPDB {
    public $options = 'wp_options';
    /** @var array<string,string> option_name => option_value */
    public $store = array();
    /** @var array<string,int> option_name => option_id sintético (orden de creación). */
    public $ids = array();
    /** @var int */
    public $next_id = 1;
    /** @var string[] SQL ya interpolado, para aserciones sobre la forma. */
    public $queries = array();
    /** @var string */
    public $state_file = '';
    /**
     * Simula que revoke_pending_tokens()/sweep gana la carrera entre el SELECT y
     * el DELETE de un canje: el siguiente DELETE de una fila de token borra la
     * fila, escribe la lápida 'revoked' y devuelve 0 filas afectadas.
     * @var bool
     */
    public $race_revoke_next = false;
    /**
     * Simula la ventana lápida-escrita-pero-fila-viva: el siguiente DELETE de
     * una fila de token escribe primero la lápida 'revoked' (como haría un
     * revoke a medias) y deja que el DELETE del canjeador SÍ borre la fila y
     * devuelva 1 — el canjeador gana la carrera a un revoke que ya lapidó.
     * @var bool
     */
    public $race_revoke_tombstone_only = false;
    /**
     * Modela la ventana lápida-tras-recheck: la PRÓXIMA lectura de una lápida
     * de token devuelve null aunque exista en el store (el recheck del canje
     * ocurrió antes de que el revoke concurrente la hiciera visible a esta
     * transacción). La lápida sí está, así que el add_option de mark_token_used
     * fallará y el guard debe abortar el login.
     * @var bool
     */
    public $hide_tombstone_once = false;
    /**
     * Ganchos de carrera one-shot: punto => callable(wpdb). Se des-registran
     * ANTES de invocarse, para inyectar UNA interferencia concurrente
     * determinista (p.ej. otra inserción entre el add_option y el trim).
     * Puntos: after_rl_upsert, before_cbq_trim_select, before_cas_update.
     * @var array<string,callable>
     */
    public $race_hooks = array();

    public function __construct() {
        $file = getenv('SIEMWP_TEST_STATE_FILE');
        if (is_string($file) && $file !== '') {
            $this->state_file = $file;
            if (file_exists($file)) {
                $decoded = json_decode((string) file_get_contents($file), true);
                if (is_array($decoded) && isset($decoded['options']) && is_array($decoded['options'])) {
                    $this->store   = $decoded['options'];
                    $this->ids     = isset($decoded['ids']) && is_array($decoded['ids']) ? array_map('intval', $decoded['ids']) : array();
                    $this->next_id = isset($decoded['next_id']) ? (int) $decoded['next_id'] : 1;
                } elseif (is_array($decoded)) {
                    $this->store = $decoded; // formato legacy: solo el mapa de options
                }
            }
            register_shutdown_function(array($this, 'persist'));
        }
    }

    public function persist() {
        if ($this->state_file !== '') {
            file_put_contents($this->state_file, json_encode(array(
                'options' => $this->store,
                'ids'     => $this->ids,
                'next_id' => $this->next_id,
            )));
        }
    }

    /**
     * option_id sintético por orden de creación. Los tests siembran filas
     * escribiendo directamente en $store, así que a las filas sin id se les
     * asigna uno de forma perezosa en el orden de inserción del array (que en
     * PHP coincide con el orden de creación, igual que un AUTO_INCREMENT).
     */
    public function ensure_ids() {
        foreach ($this->store as $name => $value) {
            if (!isset($this->ids[$name])) {
                $this->ids[$name] = $this->next_id++;
            }
        }
    }

    private function drop_row($name) {
        unset($this->store[$name], $this->ids[$name]);
    }

    private function fire_race_hook($point) {
        if (isset($this->race_hooks[$point])) {
            $hook = $this->race_hooks[$point];
            unset($this->race_hooks[$point]);
            call_user_func($hook, $this);
        }
    }

    public function esc_like($text) {
        return addcslashes((string) $text, '_%\\');
    }

    /** Interpola %s/%d en orden, con comillas para %s (suficiente para estos tests). */
    public function prepare($query, ...$args) {
        $parts  = preg_split('/(%[sd])/', (string) $query, -1, PREG_SPLIT_DELIM_CAPTURE);
        $result = '';
        $i      = 0;
        foreach ($parts as $part) {
            if ($part === '%s') {
                $result .= "'" . addslashes((string) $args[$i++]) . "'";
            } elseif ($part === '%d') {
                $result .= (int) $args[$i++];
            } else {
                $result .= $part;
            }
        }
        return $result;
    }

    public function get_var($sql) {
        $this->queries[] = $sql;
        // COUNT(*) ... WHERE option_name LIKE 'prefix%'
        if (stripos($sql, 'COUNT(*)') !== false && preg_match("/WHERE option_name LIKE '([^']*)'/", $sql, $m)) {
            return (string) count($this->like_matches($sql));
        }
        if (preg_match("/WHERE option_name = '([^']*)'/", $sql, $m)) {
            $name = stripslashes($m[1]);
            // Oculta una vez la lápida al recheck del canje (carrera lápida/DELETE).
            if ($this->hide_tombstone_once && strpos($name, 'siemwp_dlused_') === 0) {
                $this->hide_tombstone_once = false;
                return null;
            }
            return array_key_exists($name, $this->store) ? (string) $this->store[$name] : null;
        }
        return null;
    }

    public function get_results($sql) {
        $this->queries[] = $sql;
        // Ojo: el LIKE llega con los guiones bajos escapados por esc_like
        // ('siem-wordpress\_dl\_cbq\_%'), así que se busca el fragmento sin ellos.
        if (strpos($sql, 'cbq') !== false && stripos($sql, 'option_id') !== false) {
            $this->fire_race_hook('before_cbq_trim_select');
        }
        $rows = array();
        foreach ($this->like_matches($sql) as $name) {
            $row = new stdClass();
            $row->option_id    = isset($this->ids[$name]) ? $this->ids[$name] : 0;
            $row->option_name  = $name;
            $row->option_value = (string) $this->store[$name];
            $rows[] = $row;
        }
        return $rows;
    }

    public function get_col($sql) {
        $this->queries[] = $sql;
        $names = $this->like_matches($sql);
        // SELECT option_id FROM … => devuelve los ids, no los nombres.
        if (preg_match('/^\s*SELECT\s+option_id\s+FROM/i', $sql)) {
            $ids = array();
            foreach ($names as $name) {
                $ids[] = (string) (isset($this->ids[$name]) ? $this->ids[$name] : 0);
            }
            return $ids;
        }
        return $names;
    }

    public function query($sql) {
        $this->queries[] = $sql;
        $this->ensure_ids();

        // Incremento atómico del rate limit (INSERT … ON DUPLICATE KEY UPDATE).
        if (preg_match("/INSERT INTO wp_options \(option_name, option_value, autoload\) VALUES \('([^']*)', '1', 'no'\) ON DUPLICATE KEY UPDATE/", $sql, $m)) {
            $name = stripslashes($m[1]);
            if (array_key_exists($name, $this->store)) {
                $this->store[$name] = (string) ((int) $this->store[$name] + 1);
                $this->fire_race_hook('after_rl_upsert');
                return 2; // MySQL devuelve 2 filas afectadas en la rama UPDATE
            }
            $this->store[$name] = '1';
            $this->ids[$name]   = $this->next_id++;
            $this->fire_race_hook('after_rl_upsert');
            return 1;
        }

        // Claim CAS de la cola de callbacks: UPDATE … WHERE name = X AND value = <valor leído>.
        if (preg_match("/^UPDATE wp_options SET option_value = '(.*?)' WHERE option_name = '([^']*)' AND option_value = '(.*)'$/s", $sql, $m)) {
            $this->fire_race_hook('before_cas_update');
            $new  = stripslashes($m[1]);
            $name = stripslashes($m[2]);
            $old  = stripslashes($m[3]);
            if (array_key_exists($name, $this->store) && (string) $this->store[$name] === $old) {
                $this->store[$name] = $new; // conserva option_id, como MySQL
                return 1;
            }
            return 0;
        }

        // Reembolso del rate limit (rama decremento con suelo en 0).
        if (preg_match("/^UPDATE wp_options SET option_value = GREATEST\(CAST\(option_value AS UNSIGNED\), 1\) - 1 WHERE option_name = '([^']*)'$/", $sql, $m)) {
            $name = stripslashes($m[1]);
            if (array_key_exists($name, $this->store)) {
                $this->store[$name] = (string) (max((int) $this->store[$name], 1) - 1);
                return 1;
            }
            return 0;
        }

        // Reembolso del rate limit (rama común: la única marca era la nuestra).
        if (preg_match("/^DELETE FROM wp_options WHERE option_name = '([^']*)' AND option_value = '1'$/", $sql, $m)) {
            $name = stripslashes($m[1]);
            if (array_key_exists($name, $this->store) && (string) $this->store[$name] === '1') {
                $this->drop_row($name);
                return 1;
            }
            return 0;
        }

        // Expulsión determinista por ids concretos (trim de cola / cap de buckets).
        if (preg_match('/^DELETE FROM wp_options WHERE option_id IN \(([0-9, ]+)\)$/', $sql, $m)) {
            $targets = array_map('intval', explode(',', $m[1]));
            $deleted = 0;
            foreach (array_keys($this->store) as $name) {
                if (isset($this->ids[$name]) && in_array($this->ids[$name], $targets, true)) {
                    $this->drop_row($name);
                    $deleted++;
                }
            }
            return $deleted;
        }

        // Consumo atómico del token (DELETE por nombre exacto).
        if (preg_match("/^DELETE FROM wp_options WHERE option_name = '([^']*)'$/", $sql, $m)) {
            $name = stripslashes($m[1]);
            // Carrera simulada: revoke/sweep se coló entre el SELECT y este DELETE.
            if ($this->race_revoke_next && strpos($name, 'siemwp_dlt_') === 0) {
                $this->race_revoke_next = false;
                $hash = substr($name, strlen('siemwp_dlt_'));
                $this->store['siemwp_dlused_' . $hash] = json_encode(array(
                    'outcome' => 'revoked', 'correlation_id' => 'corr-race', 'used_at' => time(),
                ));
                $this->drop_row($name);     // la revocación ya había borrado la fila
                return 0;                    // nuestro DELETE no afecta ninguna fila
            }
            // Carrera simulada: revoke lapidó pero AÚN no borró; el canje gana el DELETE.
            if ($this->race_revoke_tombstone_only && strpos($name, 'siemwp_dlt_') === 0) {
                $this->race_revoke_tombstone_only = false;
                $hash = substr($name, strlen('siemwp_dlt_'));
                $this->store['siemwp_dlused_' . $hash] = json_encode(array(
                    'outcome' => 'revoked', 'correlation_id' => 'corr-race', 'used_at' => time(),
                ));
                // Sin return: el DELETE de abajo borra la fila y devuelve 1.
            }
            if (array_key_exists($name, $this->store)) {
                $this->drop_row($name);
                return 1;
            }
            return 0;
        }

        // Barrido masivo: DELETE ... WHERE option_name LIKE 'a%' AND option_name NOT LIKE 'b%'
        if (preg_match("/DELETE FROM wp_options WHERE option_name LIKE '([^']*)' AND option_name NOT LIKE '([^']*)'/", $sql, $m)) {
            $include = str_replace('\\', '', rtrim($m[1], '%'));
            $exclude = str_replace('\\', '', rtrim($m[2], '%'));
            $deleted = 0;
            foreach (array_keys($this->store) as $name) {
                if (strpos($name, $include) === 0 && strpos($name, $exclude) !== 0) {
                    $this->drop_row($name);
                    $deleted++;
                }
            }
            return $deleted;
        }

        return 0;
    }

    private function like_matches($sql) {
        $this->ensure_ids();
        $names = array();
        if (preg_match("/WHERE option_name LIKE '([^']*)'/", $sql, $m)) {
            // El patrón llega con doble escapado (esc_like + addslashes de
            // prepare); los nombres de opción reales no llevan backslashes.
            $prefix = str_replace('\\', '', rtrim($m[1], '%'));
            foreach ($this->store as $name => $value) {
                if (strpos($name, $prefix) === 0) {
                    $names[] = $name;
                }
            }
        }
        // ORDER BY option_id ASC|DESC (el orden por defecto ya es el de creación).
        if (preg_match('/ORDER BY option_id (ASC|DESC)/i', $sql, $m)) {
            $ids = $this->ids;
            usort($names, function ($a, $b) use ($ids) {
                return (isset($ids[$a]) ? $ids[$a] : 0) - (isset($ids[$b]) ? $ids[$b] : 0);
            });
            if (strtoupper($m[1]) === 'DESC') {
                $names = array_reverse($names);
            }
        }
        // LIMIT n honrado de verdad: sin esto, un test de lotes >200 (p.ej.
        // revocación masiva) vería todas las filas y pasaría EN FALSO.
        if (preg_match('/LIMIT (\d+)/i', $sql, $m)) {
            $names = array_slice($names, 0, (int) $m[1]);
        }
        return $names;
    }
}

global $wpdb;
$wpdb = new SIEMWP_Fake_WPDB();

/* ------------------------------------------------------------------ */
/* Stubs de funciones WordPress                                        */
/* ------------------------------------------------------------------ */

function get_option($name, $default = false) {
    global $wpdb;
    if (!array_key_exists($name, $wpdb->store)) {
        return $default;
    }
    $value   = $wpdb->store[$name];
    $decoded = json_decode((string) $value, true);
    // Las opciones compuestas se guardan serializadas como JSON en este fake.
    return is_array($decoded) ? $decoded : $value;
}

function add_option($name, $value = '', $deprecated = '', $autoload = 'yes') {
    global $wpdb;
    if (array_key_exists($name, $wpdb->store)) {
        return false;
    }
    $wpdb->store[$name] = is_array($value) ? json_encode($value) : (string) $value;
    $wpdb->ids[$name]   = $wpdb->next_id++;
    return true;
}

function update_option($name, $value, $autoload = null) {
    global $wpdb;
    // Simula almacenamiento de solo lectura (disco lleno / BD read-only): la
    // opción NO se persiste, para probar la verificación de persistencia del
    // pairing (que debe NO declarar éxito si el config no llegó a la BD).
    if (!empty($GLOBALS['siemwp_test_readonly_options']) && in_array($name, $GLOBALS['siemwp_test_readonly_options'], true)) {
        return false;
    }
    if (!array_key_exists($name, $wpdb->store)) {
        $wpdb->ids[$name] = $wpdb->next_id++;
    }
    $wpdb->store[$name] = is_array($value) ? json_encode($value) : (string) $value;
    return true;
}

function delete_option($name) {
    global $wpdb;
    if (array_key_exists($name, $wpdb->store)) {
        unset($wpdb->store[$name], $wpdb->ids[$name]);
        return true;
    }
    return false;
}

/* Filtros: registro real mínimo (add/remove/apply) para poder testear los
   filtros del plugin (secure_logged_in_cookie, siemwp_https_proxy_shim, …). */
$GLOBALS['siemwp_test_filters'] = array();

function add_filter($tag, $callback, $priority = 10, $accepted_args = 1) {
    $GLOBALS['siemwp_test_filters'][$tag][] = $callback;
    return true;
}

function remove_filter($tag, $callback, $priority = 10) {
    if (!empty($GLOBALS['siemwp_test_filters'][$tag])) {
        foreach ($GLOBALS['siemwp_test_filters'][$tag] as $i => $registered) {
            if ($registered === $callback) {
                unset($GLOBALS['siemwp_test_filters'][$tag][$i]);
            }
        }
    }
    return true;
}

function apply_filters($tag, $value, ...$args) {
    if (!empty($GLOBALS['siemwp_test_filters'][$tag])) {
        foreach ($GLOBALS['siemwp_test_filters'][$tag] as $callback) {
            $value = call_user_func($callback, $value, ...$args);
        }
    }
    return $value;
}

function __return_true() { return true; }

function is_ssl() {
    // Como WordPress: $_SERVER['HTTPS'] manda (es lo que fija el shim del
    // plugin); el flag global cubre el caso "TLS nativo" de los tests.
    return !empty($GLOBALS['siemwp_test_is_ssl'])
        || (isset($_SERVER['HTTPS']) && $_SERVER['HTTPS'] === 'on');
}
function is_multisite() { return false; }
function wp_unslash($value) { return $value; }
function sanitize_text_field($value) { return trim(strip_tags((string) $value)); }
function sanitize_email($value) { $v = filter_var((string) $value, FILTER_VALIDATE_EMAIL); return $v === false ? '' : $v; }
function esc_html($value) { return htmlspecialchars((string) $value, ENT_QUOTES); }
function wp_json_encode($value) { return json_encode($value); }
function wp_generate_uuid4() { return sprintf('%08x-%04x-%04x-%04x-%012x', mt_rand(0, 0xffffffff), mt_rand(0, 0xffff), mt_rand(0, 0xffff), mt_rand(0, 0xffff), mt_rand(0, 0xffffffffffff)); }
function wp_cache_delete($key, $group = '') { return true; }
function nocache_headers() {}
function status_header($code) {
    $GLOBALS['siemwp_test_statuses'][] = (int) $code;
    siemwp_test_marker('STATUS:' . (int) $code);
}
function siemwp_log($message, $prefix = '') { $GLOBALS['siemwp_test_log'][] = (string) $message; }

function get_user_by($field, $id) {
    $users = $GLOBALS['siemwp_test_users'];
    return isset($users[(int) $id]) ? $users[(int) $id] : false;
}

function user_can($user, $cap) {
    return $user && in_array((int) $user->ID, $GLOBALS['siemwp_test_admins'], true);
}

function wp_set_current_user($id) { $GLOBALS['siemwp_test_current_user'] = (int) $id; }

function wp_set_auth_cookie($user_id, $remember = false, $secure = '') {
    // Réplica del contrato real de wp_set_auth_cookie(): secure vacío se deriva
    // de is_ssl(); la cookie logged_in solo es Secure si la auth lo es Y home
    // usa https, y ese default pasa por el filtro 'secure_logged_in_cookie'.
    $resolved_secure  = ($secure === '') ? is_ssl() : (bool) $secure;
    $home             = get_option('home');
    $logged_in_secure = $resolved_secure && is_string($home) && parse_url($home, PHP_URL_SCHEME) === 'https';
    $logged_in_secure = (bool) apply_filters('secure_logged_in_cookie', $logged_in_secure, (int) $user_id, $resolved_secure);
    $GLOBALS['siemwp_test_cookies'][] = array(
        'user_id'          => (int) $user_id,
        'remember'         => (bool) $remember,
        'secure'           => $resolved_secure,
        'logged_in_secure' => $logged_in_secure,
    );
    siemwp_test_marker('COOKIE:' . (int) $user_id
        . ':secure=' . ($resolved_secure ? '1' : '0')
        . ':logged_in_secure=' . ($logged_in_secure ? '1' : '0'));
}

function admin_url($path = '') {
    $base = isset($GLOBALS['siemwp_test_admin_url']) ? $GLOBALS['siemwp_test_admin_url'] : 'http://blog.example/wp-admin/';
    return $base . ltrim((string) $path, '/');
}

function set_url_scheme($url, $scheme = null) {
    if ($scheme === null) {
        return $url;
    }
    return preg_replace('#^\w+://#', $scheme . '://', (string) $url);
}

/* Redirección seguida de exit en el código real. Los escenarios que corren en
   subproceso (SSO, heartbeat) sólo miran los marcadores, así que por defecto se
   comporta como antes; los que corren EN PROCESO (conexión asistida) activan
   siemwp_test_redirect_throws para modelar ese exit sin matar el runner. */
class SIEMWP_Test_Redirected extends Exception {}

function wp_safe_redirect($location, $status = 302) {
    $GLOBALS['siemwp_test_redirects'][] = array('location' => (string) $location, 'status' => (int) $status);
    siemwp_test_marker('STATUS:' . (int) $status);
    siemwp_test_marker('REDIRECT:' . (string) $location);
    if (!empty($GLOBALS['siemwp_test_redirect_throws'])) {
        throw new SIEMWP_Test_Redirected((string) $location);
    }
    return true;
}

class WP_Error {
    private $code;
    private $message;
    public function __construct($code = '', $message = '') { $this->code = (string) $code; $this->message = (string) $message; }
    public function get_error_message() { return $this->message; }
    public function get_error_code() { return $this->code; }
}

function is_wp_error($thing) { return $thing instanceof WP_Error; }

function wp_remote_post($url, $args = array()) {
    $GLOBALS['siemwp_test_http_log'][] = array('url' => (string) $url, 'args' => $args);
    // El body puede llegar como JSON string (SSO/linking) o como array
    // form-encoded (runner del monitor de heartbeat).
    $body = null;
    if (isset($args['body'])) {
        $body = is_array($args['body']) ? $args['body'] : json_decode((string) $args['body'], true);
    }
    if (is_array($body) && isset($body['outcome'])) {
        siemwp_test_marker('CALLBACK:' . $body['outcome']);
    }
    $http = $GLOBALS['siemwp_test_http'];
    // Modo 'sequence': una cola de respuestas que se consume una por llamada
    // (permite simular "1ª llamada falla por red, 2ª llamada OK" del retry
    // idempotente del canje asistido). La última respuesta se repite si se
    // agota la cola.
    if (isset($http['mode']) && $http['mode'] === 'sequence') {
        $queue =& $GLOBALS['siemwp_test_http']['responses'];
        $http = count($queue) > 1 ? array_shift($queue) : (count($queue) === 1 ? $queue[0] : array('mode' => 'code', 'code' => 200, 'body' => ''));
    }
    if (isset($http['mode']) && $http['mode'] === 'wp_error') {
        return new WP_Error('http_request_failed', 'simulated network failure');
    }
    // `body` lo lee la suite de conexión asistida (pair_plugin_linking);
    // la suite SSO no lo consume, así que añadirlo es inocuo para ella.
    return array(
        'response' => array('code' => isset($http['code']) ? (int) $http['code'] : 200),
        'body'     => isset($http['body']) ? (string) $http['body'] : '',
    );
}

function wp_remote_retrieve_response_code($response) {
    return is_array($response) && isset($response['response']['code']) ? (int) $response['response']['code'] : 0;
}

function wp_remote_retrieve_body($response) {
    return is_array($response) && isset($response['body']) ? (string) $response['body'] : '';
}

/* REST: solo lo que consume la clase. */
class WP_REST_Request {
    private $params;
    public function __construct($params = array()) { $this->params = $params; }
    public function get_param($key) { return isset($this->params[$key]) ? $this->params[$key] : null; }
    public function get_header($key) { return ''; }
    public function get_method() { return 'GET'; }
    public function get_route() { return '/siem-wordpress/v1/sso'; }
    public function get_body() { return ''; }
    public function get_json_params() { return $this->params; }
}

class WP_REST_Response {
    public $data;
    public $status;
    public function __construct($data = null, $status = 200) { $this->data = $data; $this->status = (int) $status; }
    public function header($key, $value = '') {}
}

if (!defined('SIEMWP_BASE_URL')) {
    define('SIEMWP_BASE_URL', 'https://siem.test/functions/v1');
}
if (!defined('SIEMWP_VERSION')) {
    define('SIEMWP_VERSION', '1.4.7');
}

/* ================================================================== */
/* Stubs adicionales para la suite de conexión asistida (linking      */
/* token). No colisionan con los de arriba (funciones distintas).     */
/* ================================================================== */

function __($text, $domain = 'default') { return $text; }
function sanitize_key($value) { return preg_replace('/[^a-z0-9_\-]/', '', strtolower((string) $value)); }
function get_bloginfo($show = '') { return $show === 'version' ? '6.5-test' : ''; }
function get_site_url($blog_id = null, $path = '', $scheme = null) { return 'https://shop.example'; }

/* Offset horario simulado del sitio (horas respecto a UTC). Por defecto 0,
   idéntico al comportamiento previo del stub; la suite del monitor de
   heartbeat lo usa para cubrir el skew local-vs-UTC de current_time('mysql'). */
$GLOBALS['siemwp_test_gmt_offset'] = 0;

function current_time($type, $gmt = 0) {
    $offset = (!$gmt && isset($GLOBALS['siemwp_test_gmt_offset'])) ? (float) $GLOBALS['siemwp_test_gmt_offset'] : 0;
    return gmdate('Y-m-d H:i:s', time() + (int) round($offset * 3600));
}

function get_gmt_from_date($string, $format = 'Y-m-d H:i:s') {
    $offset    = isset($GLOBALS['siemwp_test_gmt_offset']) ? (float) $GLOBALS['siemwp_test_gmt_offset'] : 0;
    $timestamp = strtotime($string) - (int) round($offset * 3600);
    return $format === 'U' ? (string) $timestamp : gmdate($format, $timestamp);
}

function check_ajax_referer($action = -1, $query_arg = false, $die = true) {
    return !empty($GLOBALS['siemwp_test_nonce_ok']) ? 1 : false;
}

function current_user_can($capability) {
    return !empty($GLOBALS['siemwp_test_can_manage']);
}

function wp_send_json_success($data = null) {
    $GLOBALS['siemwp_test_json'][] = array('success' => true, 'data' => $data);
}

function wp_send_json_error($data = null) {
    $GLOBALS['siemwp_test_json'][] = array('success' => false, 'data' => $data);
}

/* Storage fake: misma superficie pública que SIEMWP_Storage (el bootstrap
   real la carga; class-core.php solo la referencia, no la incluye). */
class SIEMWP_Storage {
    const MODE_DISK = 'disk_required';
    const MODE_DB   = 'db_forced';

    public static $disk_writable = true;
    public static $mode = null;
    /** @var array<string,mixed> clave => payload persistido (pairing_lock, …) */
    public static $persistent = array();
    /** Suite health-warnings: get_status() controlable + contador de recovery. */
    public static $status_override = null;
    public static $recovery_calls = 0;
    public static $recovery_clears_fallback = true;

    public static function is_disk_writable($skip_cache = false) { return (bool) self::$disk_writable; }
    public static function set_mode($mode) { self::$mode = $mode; }
    public static function invalidate_disk_probe_cache() {}
    public static function migrate_legacy_pairing_lock() { return true; }
    public static function has_unsecured_pairing_files() { return false; }
    public static function pairing_security_notice() {}

    public static function get_status() {
        if (is_array(self::$status_override)) {
            return self::$status_override;
        }
        return array(
            'mode'          => self::$mode !== null ? self::$mode : 'auto',
            'disk_writable' => (bool) self::$disk_writable,
            'keys'          => array(),
            'fallback_keys' => array(),
            'last_recovery' => '',
            'probe_at'      => '',
        );
    }

    public static function attempt_recovery() {
        self::$recovery_calls++;
        if (self::$recovery_clears_fallback && is_array(self::$status_override) && isset(self::$status_override['fallback_keys'])) {
            self::$status_override['fallback_keys'] = array();
        }
        return array('migrated' => self::$recovery_clears_fallback ? 1 : 0);
    }

    public static function write_persistent($key, $data) {
        self::$persistent[$key] = $data;
        return 'disk';
    }

    public static function read_persistent($key) {
        return isset(self::$persistent[$key]) ? self::$persistent[$key] : null;
    }

    public static function delete_persistent($key) {
        unset(self::$persistent[$key]);
    }
}

/* Fakes de colaboradores post-pairing (inyectados por reflexión). */
class SIEMWP_Fake_Inventory_Sync {
    public $calls = array();
    public function perform_sync($mode) { $this->calls[] = (string) $mode; return true; }
}

class SIEMWP_Fake_SIEM_Connector {
    public $heartbeats = array();
    public function send_heartbeat($status) { $this->heartbeats[] = (string) $status; return true; }
}

/* ================================================================== */
/* Stubs adicionales para la suite del monitor de heartbeat            */
/* (class-heartbeat-monitor.php). Transients con expiración real y     */
/* cron fake mínimo: lo justo para el dispatcher/runner/health.        */
/* ================================================================== */

$GLOBALS['siemwp_test_transients']   = array(); // nombre => array(value, expires)
$GLOBALS['siemwp_test_cron_events']  = array(); // hook => timestamp
$GLOBALS['siemwp_test_spawn_calls']  = 0;
$GLOBALS['siemwp_test_spawn_result'] = false;   // qué devuelve spawn_cron()

function set_transient($name, $value, $expiration = 0) {
    $GLOBALS['siemwp_test_transients'][$name] = array(
        'value'   => $value,
        'expires' => $expiration > 0 ? time() + (int) $expiration : 0,
    );
    return true;
}

function get_transient($name) {
    if (!isset($GLOBALS['siemwp_test_transients'][$name])) {
        return false;
    }
    $row = $GLOBALS['siemwp_test_transients'][$name];
    if ($row['expires'] > 0 && $row['expires'] <= time()) {
        unset($GLOBALS['siemwp_test_transients'][$name]);
        return false;
    }
    return $row['value'];
}

function delete_transient($name) {
    if (isset($GLOBALS['siemwp_test_transients'][$name])) {
        unset($GLOBALS['siemwp_test_transients'][$name]);
        return true;
    }
    return false;
}

function wp_schedule_single_event($timestamp, $hook, $args = array()) {
    $GLOBALS['siemwp_test_cron_events'][$hook] = (int) $timestamp;
    return true;
}

function wp_next_scheduled($hook, $args = array()) {
    return isset($GLOBALS['siemwp_test_cron_events'][$hook]) ? $GLOBALS['siemwp_test_cron_events'][$hook] : false;
}

function spawn_cron($gmt_time = 0) {
    $GLOBALS['siemwp_test_spawn_calls']++;
    return !empty($GLOBALS['siemwp_test_spawn_result']);
}

function add_action($tag, $callback, $priority = 10, $accepted_args = 1) {
    return add_filter($tag, $callback, $priority, $accepted_args);
}

function home_url($path = '', $scheme = null) {
    $base = isset($GLOBALS['siemwp_test_home_base']) ? (string) $GLOBALS['siemwp_test_home_base'] : 'https://shop.example';
    return $base . ('' !== (string) $path ? '/' . ltrim((string) $path, '/') : '');
}

function add_query_arg($key, $value = null, $url = null) {
    if (is_array($key)) { // add_query_arg(array $args, string $url)
        $url = (string) $value;
        foreach ($key as $arg_key => $arg_value) {
            $url = add_query_arg($arg_key, $arg_value, $url);
        }
        return $url;
    }
    return $url . (strpos((string) $url, '?') === false ? '?' : '&') . $key . '=' . urlencode((string) $value);
}

function esc_url($url) { return (string) $url; }
function esc_html__($text, $domain = 'default') { return esc_html($text); }
function determine_locale() {
    return isset($GLOBALS['siemwp_test_locale']) ? $GLOBALS['siemwp_test_locale'] : 'en_US';
}

function wp_generate_password($length = 12, $special_chars = true, $extra_special_chars = false) {
    $chars    = 'abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789';
    $password = '';
    for ($i = 0; $i < (int) $length; $i++) {
        $password .= $chars[random_int(0, strlen($chars) - 1)];
    }
    return $password;
}

/* ================================================================== */
/* Conexión asistida server-side: nonces, sesión y la                  */
/* superficie mínima para renderizar views/admin-setup.php de verdad.  */
/* ================================================================== */

$GLOBALS['siemwp_test_logged_in']    = true;
$GLOBALS['siemwp_test_user_id']      = 7;
$GLOBALS['siemwp_test_admin_referer'] = array();   // acciones verificadas
$GLOBALS['siemwp_test_referer_ok']   = true;
$GLOBALS['siemwp_test_died']         = array();

function is_user_logged_in() { return !empty($GLOBALS['siemwp_test_logged_in']); }
function get_current_user_id() { return (int) $GLOBALS['siemwp_test_user_id']; }
function wp_doing_ajax() { return !empty($GLOBALS['siemwp_test_doing_ajax']); }

/* Reautenticación explícita: el usuario actual y su contraseña.
   La contraseña "correcta" del operador vive en siemwp_test_valid_password;
   wp_check_password sólo acepta exactamente esa, como el hash real. */
class WP_User {
    public $ID = 0;
    public $user_pass = '';
    public function __construct($id = 0, $pass_hash = '') { $this->ID = (int) $id; $this->user_pass = (string) $pass_hash; }
    public function exists() { return $this->ID > 0; }
}

function wp_get_current_user() {
    $id = is_user_logged_in() ? (int) $GLOBALS['siemwp_test_user_id'] : 0;
    return new WP_User($id, 'stub-phpass-hash');
}

function wp_check_password($password, $hash, $user_id = '') {
    $valid = isset($GLOBALS['siemwp_test_valid_password']) ? (string) $GLOBALS['siemwp_test_valid_password'] : 'correcta-123';
    return is_string($password) && $password !== '' && hash_equals($valid, $password);
}

function wp_create_nonce($action = -1) { return 'nonce-' . md5((string) $action); }

function wp_verify_nonce($nonce, $action = -1) {
    return (!empty($GLOBALS['siemwp_test_referer_ok']) && $nonce === wp_create_nonce($action)) ? 1 : false;
}

function wp_nonce_field($action = -1, $name = '_wpnonce', $referer = true, $echo = true) {
    $html = '<input type="hidden" name="' . esc_attr($name) . '" value="' . esc_attr(wp_create_nonce($action)) . '" />';
    if ($echo) { echo $html; }
    return $html;
}

function wp_nonce_url($actionurl, $action = -1, $name = '_wpnonce') {
    return add_query_arg($name, wp_create_nonce($action), (string) $actionurl);
}

/* Igual que el real: si el nonce no cuadra, MUERE (no devuelve). Se modela con
   una excepción para que el test pueda comprobar que el flujo se corta. */
class SIEMWP_Test_Died extends Exception {}

function wp_die($message = '', $title = '', $args = array()) {
    $GLOBALS['siemwp_test_died'][] = (string) $message;
    throw new SIEMWP_Test_Died((string) $message);
}

function check_admin_referer($action = -1, $query_arg = '_wpnonce') {
    $sent = isset($_POST[$query_arg]) ? $_POST[$query_arg] : (isset($_GET[$query_arg]) ? $_GET[$query_arg] : '');
    if (!wp_verify_nonce($sent, $action)) {
        wp_die('nonce check failed');
    }
    $GLOBALS['siemwp_test_admin_referer'][] = (string) $action;
    return 1;
}

function esc_attr($value) { return htmlspecialchars((string) $value, ENT_QUOTES); }
function esc_attr__($text, $domain = 'default') { return esc_attr($text); }
function esc_html_e($text, $domain = 'default') { echo esc_html($text); }
function esc_attr_e($text, $domain = 'default') { echo esc_attr($text); }
function _e($text, $domain = 'default') { echo $text; }

function wp_upload_dir($time = null, $create_dir = true) {
    return array('basedir' => '/var/www/wp-content/uploads', 'baseurl' => 'https://shop.example/wp-content/uploads');
}
function trailingslashit($string) { return rtrim((string) $string, '/\\') . '/'; }
function plugin_dir_url($file) { return 'https://shop.example/wp-content/plugins/siem-wordpress/'; }
function plugin_dir_path($file) { return dirname(__DIR__) . '/'; }
function siemwp_plugin_path($relative = '') { return dirname(__DIR__) . '/' . ltrim((string) $relative, '/'); }

if (!defined('MINUTE_IN_SECONDS')) {
    define('MINUTE_IN_SECONDS', 60);
}
if (!defined('ABSPATH')) {
    define('ABSPATH', dirname(__DIR__) . '/');
}
if (!defined('WP_CRON_LOCK_TIMEOUT')) {
    define('WP_CRON_LOCK_TIMEOUT', 60);
}
if (!defined('SIEMWP_WP_CRON_DOC_URL')) {
    define('SIEMWP_WP_CRON_DOC_URL', 'https://m4nutcp.github.io/SIEM-Wordpress-DOCS/troubleshooting/wp-cron/');
}

/* Handoff de la conexión asistida: comprobación de origen (Origin/Referer). */
if (!function_exists('wp_parse_url')) {
    function wp_parse_url($url, $component = -1) { return parse_url((string) $url, $component); }
}

/* ------------------------------------------------------------------ */
/* Código real bajo test                                               */
/* ------------------------------------------------------------------ */

require_once dirname(__DIR__) . '/includes/ip-utils.php';
require_once dirname(__DIR__) . '/includes/backend-config.php';
require_once dirname(__DIR__) . '/includes/class-delegated-login.php';
require_once dirname(__DIR__) . '/includes/class-core.php';
require_once dirname(__DIR__) . '/includes/class-heartbeat-monitor.php';
require_once dirname(__DIR__) . '/includes/class-health-warnings.php';
