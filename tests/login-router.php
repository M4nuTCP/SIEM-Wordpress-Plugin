<?php
/**
 * Router de `php -S` para tests/login-hidden-access.php.
 *
 * Hace de servidor web: ejecuta el fichero del docroot que el propio php -S
 * resolvió en SCRIPT_NAME (wp-login.php, <slug>/index.php del entrypoint
 * físico real generado por el plugin, o index.php como front controller de
 * WordPress cuando la ruta no existe en disco).
 */
$docroot = rtrim((string) $_SERVER['DOCUMENT_ROOT'], '/');
$script = isset($_SERVER['SCRIPT_NAME']) ? (string) $_SERVER['SCRIPT_NAME'] : '/index.php';
$file = $docroot . $script;

if ($script === '' || substr($script, -4) !== '.php' || !is_file($file)) {
    $file = $docroot . '/index.php';
}

require $file;
