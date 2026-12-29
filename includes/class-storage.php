<?php
/**
 * Centralised persistent storage helper for SIEM WordPress plugin data that lives
 * outside wp_options by default (firewall blocks). Pairing credentials are
 * always stored in wp_options, regardless of the selected firewall mode.
 *
 * Three operating modes for hosts where /wp-content/uploads/siem-wordpress-data/ is
 * not writable by PHP (suPHP, restrictive PHP-FPM, manual chmod):
 *
 *   - auto           : pre-setup or legacy. Try disk; on failure, write to DB.
 *   - disk_required  : operator chose disk during pairing. Try disk; on real
 *                      failure (perms regressed), still fall back to DB and
 *                      raise an admin notice — we never let the firewall lose
 *                      blocking state.
 *   - db_forced      : operator explicitly chose DB during pairing. Do not
 *                      touch disk for whitelisted keys. No "fallback" notice.
 *
 * @package SIEM WordPress
 */

if ( ! defined( 'ABSPATH' ) ) { exit; }

class SIEMWP_Storage {

    const MODE_AUTO = 'auto';
    const MODE_DISK = 'disk_required';
    const MODE_DB   = 'db_forced';

    const OPTION_MODE          = 'siemwp_storage_mode';
    const OPTION_DB_PREFIX     = 'siemwp_storage_';
    const OPTION_LAST_RECOVERY = 'siemwp_storage_last_recovery';
    const PROBE_TRANSIENT      = 'siemwp_storage_disk_probe';
    const PROBE_TTL            = 300; // 5 minutes
    const OPTION_PAIRING_CLEANUP = 'siemwp_pairing_cleanup_required';

    private static $pairing_migration_attempted = false;
    private static $pairing_migration_paths = null;
    private static $pairing_observed_paths = array();
    private static $pairing_backup_deleted = false;
    private static $pairing_imported_path = null;
    private static $pairing_imported_backup = null;
    private static $unsecured_pairing_files = false;

    /**
     * Whitelisted keys with their relative disk path (under uploads/) and
     * on-disk serialization format. Anything else passed to write/read is
     * rejected — keeps the surface area predictable.
     */
    private static function key_map() {
        return array(
            'firewall_blocks' => array(
                'path'   => 'siem-wordpress-data/firewall/blocks.php',
                'format' => 'php',  // <?php return [...];   fast @include
            ),
            'pairing_lock' => array(
                // Legacy path is retained ONLY for migration/deletion. Never write it.
                'path'   => 'siem-wordpress-data/.siem-wordpress-pairing.lock',
                'format' => 'json',
                'db_only' => true,
            ),
        );
    }

    // -----------------------------------------------------------------------
    // Mode (set during pairing setup)
    // -----------------------------------------------------------------------

    public static function get_mode() {
        $mode = get_option( self::OPTION_MODE, self::MODE_AUTO );
        if ( ! in_array( $mode, array( self::MODE_AUTO, self::MODE_DISK, self::MODE_DB ), true ) ) {
            return self::MODE_AUTO;
        }
        return $mode;
    }

    public static function set_mode( $mode ) {
        if ( ! in_array( $mode, array( self::MODE_AUTO, self::MODE_DISK, self::MODE_DB ), true ) ) {
            return false;
        }
        $previous = self::get_mode();
        self::migrate_legacy_pairing_lock();
        update_option( self::OPTION_MODE, $mode, false );

        // When the operator switches modes, migrate stored data so the new
        // backend is the single source of truth. Without this, residual files
        // on disk would shadow fresher DB rows in MODE_DB, and vice versa.
        if ( $previous !== $mode ) {
            self::migrate_after_mode_change( $previous, $mode );
        }
        return true;
    }

    /**
     * Sync data between disk and DB after a mode change so reads always hit
     * the right backend. Best-effort: failures are logged via siemwp_log
     * but never block the mode change itself.
     */
    private static function migrate_after_mode_change( $previous, $new_mode ) {
        if ( $new_mode === self::MODE_DB ) {
            // Going to db_forced: any data on disk shadows the DB. For each
            // whitelisted key, copy disk → DB (if needed) and remove the file.
            foreach ( array_keys( self::key_map() ) as $key ) {
                if ( $key === 'pairing_lock' ) {
                    continue;
                }
                $disk_value = self::read_disk( $key );
                if ( $disk_value !== null ) {
                    $db_value = self::read_db( $key );
                    if ( $db_value === null ) {
                        self::write_db( $key, $disk_value );
                    }
                    $disk_path = self::disk_path_for( $key );
                    if ( $disk_path && file_exists( $disk_path ) ) {
                        @unlink( $disk_path ); // phpcs:ignore WordPress.WP.AlternativeFunctions.unlink_unlink -- Internal state path; cleanup must not be redirected by wp_delete_file filters.
                    }
                }
            }
        } elseif ( $new_mode === self::MODE_DISK ) {
            // Going to disk_required: try to migrate any DB-only data back to
            // disk now (skip writing if disk is currently unwritable — the
            // daily recovery cron will retry).
            if ( self::is_disk_writable( true ) ) {
                foreach ( array_keys( self::key_map() ) as $key ) {
                    if ( $key === 'pairing_lock' ) {
                        continue;
                    }
                    $disk_path = self::disk_path_for( $key );
                    if ( $disk_path && file_exists( $disk_path ) ) {
                        continue;
                    }
                    $db_value = self::read_db( $key );
                    if ( $db_value !== null && self::write_disk( $key, $db_value ) ) {
                        self::delete_db( $key );
                    }
                }
            }
        }
    }

    // -----------------------------------------------------------------------
    // Disk writability probe (touch + write + rm). Cached for 5 minutes so
    // the firewall hot path doesn't hit the filesystem on every request.
    // -----------------------------------------------------------------------

    public static function is_disk_writable( $skip_cache = false ) {
        if ( ! $skip_cache ) {
            $cached = get_transient( self::PROBE_TRANSIENT );
            if ( $cached === 'yes' ) {
                return true;
            }
            if ( $cached === 'no' ) {
                return false;
            }
        }
        $writable = self::probe_disk();
        set_transient( self::PROBE_TRANSIENT, $writable ? 'yes' : 'no', self::PROBE_TTL );
        return $writable;
    }

    public static function invalidate_disk_probe_cache() {
        delete_transient( self::PROBE_TRANSIENT );
    }

    /**
     * Random hex suffix for tmp file names. wp_generate_password() is pluggable
     * (loaded after plugins) and the firewall manager calls write_persistent
     * during plugin load, so we cannot rely on it being available yet.
     */
    private static function random_suffix( $length = 8 ) {
        if ( function_exists( 'wp_generate_password' ) ) {
            return wp_generate_password( $length, false );
        }
        $bytes = (int) ceil( $length / 2 );
        if ( function_exists( 'random_bytes' ) ) {
            try {
                return substr( bin2hex( random_bytes( $bytes ) ), 0, $length );
            } catch ( Exception $e ) {
                // fall through to mt_rand
            }
        }
        $out = '';
        for ( $i = 0; $i < $length; $i++ ) {
            $out .= dechex( mt_rand( 0, 15 ) ); // phpcs:ignore WordPress.WP.AlternativeFunctions.rand_mt_rand -- Last-resort suffix for non-secret firewall temporary files before WP pluggables load; never generates credentials.
        }
        return $out;
    }

    private static function probe_disk() {
        $upload_dir = wp_upload_dir( null, false );
        if ( empty( $upload_dir['basedir'] ) || ! empty( $upload_dir['error'] ) ) {
            return false;
        }
        $base = trailingslashit( $upload_dir['basedir'] ) . 'siem-wordpress-data';
        if ( ! file_exists( $base ) ) {
            if ( ! wp_mkdir_p( $base ) ) {
                return false;
            }
        }
        if ( ! is_dir( $base ) ) {
            return false;
        }
        if ( ! wp_is_writable( $base ) ) {
            // Same self-repair the firewall manager applies to its own dir:
            // try to lift the permissions once before giving up.
            @chmod( $base, 0755 ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_chmod -- Local firewall persistence runs before admin filesystem initialization and must not prompt for FTP credentials.
            if ( ! wp_is_writable( $base ) ) {
                return false;
            }
        }
        $probe = $base . '/.siem-wordpress-probe-' . self::random_suffix( 8 );
        $bytes = @file_put_contents( $probe, '1', LOCK_EX );
        if ( $bytes === false ) {
            return false;
        }
        @unlink( $probe ); // phpcs:ignore WordPress.WP.AlternativeFunctions.unlink_unlink -- Delete the exact local probe without path-changing filters.
        return true;
    }

    // -----------------------------------------------------------------------
    // Path helpers (whitelisted keys only)
    // -----------------------------------------------------------------------

    public static function disk_path_for( $key ) {
        $map = self::key_map();
        if ( ! isset( $map[ $key ] ) ) {
            return null;
        }
        $upload_dir = wp_upload_dir( null, false );
        if ( empty( $upload_dir['basedir'] ) ) {
            return null;
        }
        return trailingslashit( $upload_dir['basedir'] ) . $map[ $key ]['path'];
    }

    private static function db_option_for( $key ) {
        $map = self::key_map();
        if ( ! isset( $map[ $key ] ) ) {
            return null;
        }
        return self::OPTION_DB_PREFIX . $key;
    }

    private static function format_for( $key ) {
        $map = self::key_map();
        return isset( $map[ $key ] ) ? $map[ $key ]['format'] : 'json';
    }

    /** Resolve again at each entry point: plugins/themes may filter uploads late. */
    private static function legacy_pairing_paths() {
        $paths = array();
        $primary = self::disk_path_for( 'pairing_lock' );
        if ( $primary ) {
            $paths[] = $primary;
        }
        if ( defined( 'WP_CONTENT_DIR' ) ) {
            $paths[] = trailingslashit( WP_CONTENT_DIR ) . 'uploads/siem-wordpress-data/.siem-wordpress-pairing.lock';
            $paths[] = trailingslashit( WP_CONTENT_DIR ) . 'siem-wordpress-data/.siem-wordpress-pairing.lock';
        }
        // A context-dependent filter must not hide an earlier cleanup failure
        // when it switches directories later in this same request.
        // Keep the effective path first, including when context switches back
        // to a previously observed directory: that change needs a fresh check.
        self::$pairing_observed_paths = array_values( array_unique( array_merge( $paths, self::$pairing_observed_paths ) ) );
        return self::$pairing_observed_paths;
    }

    /** All known legacy credential files, including abandoned atomic writes. */
    private static function legacy_pairing_files( $paths = null ) {
        if ( $paths === null ) {
            $paths = self::legacy_pairing_paths();
        }
        $files = array();
        foreach ( $paths as $path ) {
            if ( file_exists( $path ) || is_link( $path ) ) {
                $files[] = $path;
            }
            $entries = is_dir( dirname( $path ) ) ? @scandir( dirname( $path ) ) : false;
            if ( ! is_array( $entries ) ) {
                continue;
            }
            foreach ( $entries as $entry ) {
                if ( preg_match( '/^\.siem-wordpress-pairing\.lock\.tmp\.[A-Za-z0-9]+$/D', $entry ) ) {
                    $files[] = dirname( $path ) . '/' . $entry;
                }
            }
        }
        return array_values( array_unique( $files ) );
    }

    private static function valid_pairing_backup( $value ) {
        return is_array( $value )
            && isset( $value['site_id'], $value['token'] )
            && is_string( $value['site_id'] ) && $value['site_id'] !== ''
            && is_string( $value['token'] ) && $value['token'] !== ''
            && ( ! isset( $value['signing_secret'] ) || is_string( $value['signing_secret'] ) );
    }

    private static function read_legacy_pairing_backup( $path ) {
        if ( ! is_string( $path ) || basename( $path ) !== '.siem-wordpress-pairing.lock' || is_link( $path ) || ! is_file( $path ) ) {
            return null;
        }
        $raw = @file_get_contents( $path );
        $value = is_string( $raw ) ? json_decode( $raw, true ) : null;
        return self::valid_pairing_backup( $value ) ? $value : null;
    }

    private static function set_pairing_cleanup_required( $required ) {
        self::$unsecured_pairing_files = (bool) $required;
        if ( $required ) {
            update_option( self::OPTION_PAIRING_CLEANUP, '1', false );
        } else {
            delete_option( self::OPTION_PAIRING_CLEANUP );
        }
    }

    /**
     * Migrate before authenticated endpoints are registered, independently of
     * the version upgrade hook. A failed migration is retried on every request.
     * Active credentials win over old backups; only verified DB persistence
     * allows the old authoritative file to be removed.
     */
    public static function migrate_legacy_pairing_lock() {
        $paths = self::legacy_pairing_paths();
        if ( self::$pairing_migration_attempted && self::$pairing_migration_paths === $paths ) {
            return ! self::$unsecured_pairing_files;
        }
        self::$pairing_migration_attempted = true;
        self::$pairing_migration_paths = $paths;
        $files = self::legacy_pairing_files( $paths );
        if ( empty( $files ) ) {
            self::set_pairing_cleanup_required( false );
            return true;
        }

        $backup = self::read_db( 'pairing_lock' );
        // A failed filesystem cleanup after an explicit disconnect must never
        // let a later request recover credentials from the revoked file.
        if ( ! self::$pairing_backup_deleted && ( ! is_array( $backup ) || empty( $backup['revoked'] ) ) ) {
            $imported_path = null;
            $config = get_option( 'siemwp_config', null );
            if ( self::valid_pairing_backup( $config ) ) {
                self::$pairing_imported_path = null;
                self::$pairing_imported_backup = null;
                $backup = array(
                    'site_id'        => $config['site_id'],
                    'token'          => $config['token'],
                    'signing_secret' => isset( $config['signing_secret'] ) ? $config['signing_secret'] : '',
                    'paired_at'      => isset( $config['paired_at'] ) ? $config['paired_at'] : '',
                    'site_url'       => get_site_url(),
                );
            } else {
                // An early import is provisional until upload_dir settles. A
                // late effective path can replace ONLY that exact import from
                // this request, never a pre-existing DB backup or fresh pairing.
                if ( self::$pairing_imported_path !== null && $backup === self::$pairing_imported_backup
                    && isset( $paths[0] ) && $paths[0] !== self::$pairing_imported_path ) {
                    $value = self::read_legacy_pairing_backup( $paths[0] );
                    if ( $value !== null ) {
                        $backup = $value;
                        $imported_path = $paths[0];
                    }
                }
                if ( ! self::valid_pairing_backup( $backup ) ) {
                    foreach ( $files as $path ) {
                        // Temporary writes were never committed: do not restore them.
                        $value = self::read_legacy_pairing_backup( $path );
                        if ( $value !== null ) {
                            $backup = $value;
                            $imported_path = $path;
                            break;
                        }
                    }
                }
            }
            if ( self::valid_pairing_backup( $backup ) && ! self::write_db( 'pairing_lock', $backup ) ) {
                self::set_pairing_cleanup_required( true );
                return false;
            }
            if ( $imported_path !== null ) {
                self::$pairing_imported_path = $imported_path;
                self::$pairing_imported_backup = $backup;
            }
        }
        return self::remove_legacy_pairing_files();
    }

    private static function remove_legacy_pairing_files() {
        $failed = false;
        foreach ( self::legacy_pairing_files() as $path ) {
            if ( @unlink( $path ) ) { // phpcs:ignore WordPress.WP.AlternativeFunctions.unlink_unlink -- Credential cleanup must remove this exact legacy path and verify the result, without deletion filters.
                continue;
            }
            clearstatcache( true, $path );
            if ( ! file_exists( $path ) && ! is_link( $path ) ) {
                continue;
            }
            // Some hosts permit file writes but not directory unlink. Remove
            // the secret contents in place; never follow a symlink for writes.
            if ( ! is_link( $path ) && is_file( $path ) && @file_put_contents( $path, '', LOCK_EX ) !== false ) {
                clearstatcache( true, $path );
                if ( @filesize( $path ) === 0 ) {
                    continue;
                }
            }
            $failed = true;
        }
        self::set_pairing_cleanup_required( $failed );
        return ! $failed;
    }

    public static function has_unsecured_pairing_files() {
        self::migrate_legacy_pairing_lock();
        return self::$unsecured_pairing_files;
    }

    public static function pairing_security_notice() {
        if ( ! current_user_can( 'manage_options' ) || ! self::has_unsecured_pairing_files() ) {
            return;
        }
        echo '<div class="notice notice-error"><p>' . esc_html__( 'SIEM WordPress could not secure an old pairing credentials file. Remote commands and delegated login are temporarily blocked. Ask your hosting provider to check database access and file permissions, then reload this page so SIEM WordPress can preserve the connection and remove the old file. Do not share its contents.', 'siem-wordpress' ) . '</p></div>';
    }

    // -----------------------------------------------------------------------
    // Public read/write API
    // -----------------------------------------------------------------------

    /**
     * @param string $key  whitelisted key
     * @param mixed  $data PHP-native value (array/scalar). Helper handles encoding.
     * @return string|false 'disk' | 'db' on success; false on total failure.
     */
    public static function write_persistent( $key, $data ) {
        $map = self::key_map();
        if ( ! isset( $map[ $key ] ) ) {
            return false;
        }
        if ( ! empty( $map[ $key ]['db_only'] ) ) {
            if ( ! self::write_db( $key, $data ) ) {
                return false;
            }
            // A fresh pairing must not be replaced by an older disk backup.
            self::$pairing_backup_deleted = false;
            self::$pairing_imported_path = null;
            self::$pairing_imported_backup = null;
            self::$pairing_migration_attempted = true;
            self::$pairing_migration_paths = self::legacy_pairing_paths();
            self::remove_legacy_pairing_files();
            return 'db';
        }
        $mode = self::get_mode();

        if ( $mode === self::MODE_DB ) {
            return self::write_db( $key, $data ) ? 'db' : false;
        }

        // disk_required and auto both prefer disk
        if ( self::is_disk_writable() ) {
            if ( self::write_disk( $key, $data ) ) {
                // success → wipe stale fallback copy
                self::delete_db( $key );
                return 'disk';
            }
            // probe was wrong (perms changed mid-flight): invalidate cache
            self::invalidate_disk_probe_cache();
        }

        // graceful fallback to DB (even when mode is disk_required — better
        // than losing firewall state; the admin notice will warn the operator)
        if ( self::write_db( $key, $data ) ) {
            return 'db';
        }
        return false;
    }

    /**
     * @param string $key   whitelisted key
     * @param bool   $fresh true to bypass OPcache for the PHP state file
     *                      (verification reads right after a write).
     * @return mixed|null PHP-native value, null if not stored anywhere.
     */
    public static function read_persistent( $key, $fresh = false ) {
        $map = self::key_map();
        if ( ! isset( $map[ $key ] ) ) {
            return null;
        }
        if ( ! empty( $map[ $key ]['db_only'] ) ) {
            self::migrate_legacy_pairing_lock();
            return self::read_db( $key );
        }

        // In db_forced mode, skip disk entirely. set_mode() should have
        // migrated any residual files to DB and removed them, but if a leftover
        // remains we don't want it to shadow the authoritative DB value.
        if ( self::get_mode() === self::MODE_DB ) {
            return self::read_db( $key );
        }

        $disk = self::read_disk( $key, $fresh );
        if ( $disk !== null ) {
            return $disk;
        }
        return self::read_db( $key );
    }

    public static function delete_persistent( $key ) {
        if ( $key === 'pairing_lock' ) {
            // Prevent this request from importing the backup again after an
            // explicit disconnect/full purge, even when cleanup needs repair.
            self::$pairing_migration_attempted = true;
            self::$pairing_migration_paths = self::legacy_pairing_paths();
            self::$pairing_backup_deleted = true;
            self::$pairing_imported_path = null;
            self::$pairing_imported_backup = null;
            if ( self::remove_legacy_pairing_files() ) {
                self::delete_db( $key );
            } else {
                self::write_db( $key, array( 'revoked' => true ) );
            }
            return;
        }
        $disk = self::disk_path_for( $key );
        if ( $disk && file_exists( $disk ) ) {
            @unlink( $disk ); // phpcs:ignore WordPress.WP.AlternativeFunctions.unlink_unlink -- Internal whitelisted persistence path; deletion must not be redirected by filters.
        }
        self::delete_db( $key );
    }

    // -----------------------------------------------------------------------
    // Disk implementation
    // -----------------------------------------------------------------------

    private static function write_disk( $key, $data ) {
        if ( $key === 'pairing_lock' ) {
            return false;
        }
        $path = self::disk_path_for( $key );
        if ( ! $path ) {
            return false;
        }
        $dir = dirname( $path );
        if ( ! file_exists( $dir ) ) {
            if ( ! wp_mkdir_p( $dir ) ) {
                return false;
            }
        }
        // Idempotent web-deny rule for any future contents in the dir
        $htaccess = $dir . '/.htaccess';
        if ( ! file_exists( $htaccess ) ) {
            @file_put_contents( $htaccess, "Require all denied\n<IfModule !mod_authz_core.c>\nDeny from all\n</IfModule>\n" );
        }

        $format = self::format_for( $key );
        if ( $format === 'php' ) {
            $payload = "<?php\n// SIEM WordPress persistent state — auto-generated, do not edit.\nreturn " . var_export( $data, true ) . ";\n"; // phpcs:ignore WordPress.PHP.DevelopmentFunctions.error_log_var_export -- Serializes the firewall data file consumed before WordPress loads; not debug output.
        } else {
            $encoded = wp_json_encode( $data );
            if ( $encoded === false ) {
                return false;
            }
            $payload = $encoded;
        }

        // atomic write via tmp+rename
        $tmp = $path . '.tmp.' . self::random_suffix( 6 );
        $bytes = @file_put_contents( $tmp, $payload, LOCK_EX );
        if ( $bytes === false ) {
            return false;
        }
        @chmod( $tmp, 0600 ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_chmod -- Local firewall state needs permissions applied before atomic publication; no admin filesystem session is available.
        if ( ! @rename( $tmp, $path ) ) { // phpcs:ignore WordPress.WP.AlternativeFunctions.rename_rename -- Same-directory atomic rename prevents concurrent firewall readers from seeing partial state.
            @unlink( $tmp ); // phpcs:ignore WordPress.WP.AlternativeFunctions.unlink_unlink -- Remove only the failed atomic-write temporary file.
            return false;
        }
        self::forget_compiled_file( $path );
        return true;
    }

    /**
     * The PHP state file is include()d by the firewall bootstrap on EVERY
     * request, so OPcache keeps it compiled and "recently validated": a
     * read-back right after a write (same request, or within
     * opcache.revalidate_freq) would otherwise return the previous version
     * and the sync would be reported as failed. Invalidate after writing and
     * before any verification read. Never fatal when the API is unavailable.
     */
    private static function forget_compiled_file( $path ) {
        clearstatcache( true, $path );
        if ( function_exists( 'opcache_invalidate' ) ) {
            @opcache_invalidate( $path, true ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged -- opcache.restrict_api may deny the call; the raw-content check below still verifies persistence.
        }
    }

    /**
     * Does the on-disk file hold exactly the serialization of $data? Compares
     * raw bytes, so it is immune to OPcache staleness: the authoritative
     * persistence check for a write that just happened.
     */
    public static function disk_matches( $key, $data ) {
        $path = self::disk_path_for( $key );
        if ( ! $path || ! is_file( $path ) ) {
            return false;
        }
        if ( self::format_for( $key ) === 'php' ) {
            $expected = "<?php\n// SIEM WordPress persistent state — auto-generated, do not edit.\nreturn " . var_export( $data, true ) . ";\n"; // phpcs:ignore WordPress.PHP.DevelopmentFunctions.error_log_var_export -- Same serialization as write_disk().
        } else {
            $expected = wp_json_encode( $data );
        }
        $actual = @file_get_contents( $path );
        return is_string( $actual ) && is_string( $expected ) && hash_equals( $expected, $actual );
    }

    private static function read_disk( $key, $fresh = false ) {
        $path = self::disk_path_for( $key );
        if ( ! $path || ! file_exists( $path ) || ! is_readable( $path ) ) {
            return null;
        }
        $format = self::format_for( $key );
        if ( $format === 'php' ) {
            if ( $fresh ) {
                self::forget_compiled_file( $path );
            }
            $value = @include $path; // phpcs:ignore -- internal plugin data file
            if ( is_array( $value ) || is_scalar( $value ) ) {
                return $value;
            }
            return null;
        }
        $contents = @file_get_contents( $path );
        if ( $contents === false ) {
            return null;
        }
        $decoded = json_decode( $contents, true );
        if ( $decoded === null && json_last_error() !== JSON_ERROR_NONE ) {
            return null;
        }
        return $decoded;
    }

    // -----------------------------------------------------------------------
    // DB (wp_options, autoload=no) implementation
    // -----------------------------------------------------------------------

    private static function write_db( $key, $data ) {
        $opt = self::db_option_for( $key );
        if ( ! $opt ) {
            return false;
        }
        $existing = get_option( $opt, null );
        if ( $existing === null || $existing === false ) {
            add_option( $opt, $data, '', 'no' );
        } else {
            update_option( $opt, $data, false );
        }
        // update_option() also returns false for an unchanged value. Verify
        // persistence rather than treating an idempotent write as failure.
        if ( function_exists( 'wp_cache_delete' ) ) {
            wp_cache_delete( $opt, 'options' );
            wp_cache_delete( 'alloptions', 'options' );
        }
        return get_option( $opt, null ) === $data;
    }

    private static function read_db( $key ) {
        $opt = self::db_option_for( $key );
        if ( ! $opt ) {
            return null;
        }
        $value = get_option( $opt, null );
        return ( $value === null || $value === false ) ? null : $value;
    }

    private static function delete_db( $key ) {
        $opt = self::db_option_for( $key );
        if ( $opt ) {
            delete_option( $opt );
        }
    }

    // -----------------------------------------------------------------------
    // Diagnostic + recovery
    // -----------------------------------------------------------------------

    public static function get_status() {
        $disk_writable = self::is_disk_writable();
        $mode          = self::get_mode();
        $keys_state    = array();
        $fallback_keys = array();

        foreach ( array_keys( self::key_map() ) as $key ) {
            if ( $key === 'pairing_lock' ) {
                $keys_state[ $key ] = self::read_persistent( $key ) !== null ? 'db' : 'absent';
                continue; // Intentional DB-only storage is never a disk fallback.
            }
            $disk_path = self::disk_path_for( $key );
            $on_disk   = $disk_path && file_exists( $disk_path );
            $on_db     = self::read_db( $key ) !== null;
            $location  = $on_disk ? 'disk' : ( $on_db ? 'db' : 'absent' );
            $keys_state[ $key ] = $location;
            if ( ! $on_disk && $on_db ) {
                $fallback_keys[] = $key;
            }
        }

        return array(
            'mode'          => $mode,
            'disk_writable' => $disk_writable,
            'keys'          => $keys_state,
            'fallback_keys' => $fallback_keys,
            'last_recovery' => get_option( self::OPTION_LAST_RECOVERY, '' ),
            'probe_at'      => current_time( 'mysql' ),
        );
    }

    /**
     * Daily cron handler. Only operates if the operator opted into disk.
     * Migrates DB-fallback rows back to disk whenever permissions allow.
     */
    public static function attempt_recovery() {
        self::migrate_legacy_pairing_lock();
        if ( self::get_mode() !== self::MODE_DISK ) {
            return array( 'migrated' => 0, 'reason' => 'mode_not_disk_required' );
        }
        if ( ! self::is_disk_writable( true ) ) {
            return array( 'migrated' => 0, 'reason' => 'disk_still_unwritable' );
        }

        $migrated = 0;
        foreach ( array_keys( self::key_map() ) as $key ) {
            if ( $key === 'pairing_lock' ) {
                continue;
            }
            $value = self::read_db( $key );
            if ( $value === null ) {
                continue;
            }
            if ( self::write_disk( $key, $value ) ) {
                self::delete_db( $key );
                $migrated++;
            }
        }
        if ( $migrated > 0 ) {
            update_option( self::OPTION_LAST_RECOVERY, current_time( 'mysql' ), false );
        }
        return array( 'migrated' => $migrated );
    }
}
