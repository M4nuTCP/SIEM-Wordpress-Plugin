<?php
if ( ! defined( 'ABSPATH' ) ) { exit; }

class SIEMWP_PHP_Upload_Alert extends SIEMWP_Alert_Base {
    
    private $processed_files = array(); // Cache to avoid duplicates
    private $deduplication_window = 300;
    
    public function __construct() {
        $this->alert_type = 'php_file_uploaded';
        parent::__construct();
    }
    
    protected function register_hooks() {
        add_action('add_attachment', array($this, 'check_uploaded_file'), 10, 1);
        add_filter('wp_handle_upload', array($this, 'check_file_upload'), 10, 2);
        add_filter('wp_handle_sideload', array($this, 'check_file_upload'), 10, 2);
    }
    
    public function check_uploaded_file($attachment_id) {
        $file = get_attached_file($attachment_id);
        
        if (!$file) {
            return;
        }
        
        $this->evaluate(array(
            'file_path' => $file,
            'attachment_id' => $attachment_id,
            'source' => 'media_library'
        ));
    }
    
    public function check_file_upload($file, $type) {
        if (!empty($file['file'])) {
            $this->evaluate(array(
                'file_path' => $file['file'],
                'source' => 'direct_upload',
                'type' => $file['type'] ?? 'unknown'
            ));
        }
        return $file;
    }
    
    protected function evaluate($data) {
        $file_path = $data['file_path'];
        $filename = basename($file_path);
        $extension = strtolower(pathinfo($filename, PATHINFO_EXTENSION));
        
        $upload_dir = wp_upload_dir();
        $is_in_uploads = strpos($file_path, $upload_dir['basedir']) === 0;
        
        if (!$is_in_uploads) {
            return;
        }

        $file_content = @file_get_contents($file_path);
        $is_php_code = false;
        $has_malicious_php_indicators = false;
        
        if ($file_content !== false) {
            $is_php_code = $this->contains_php_code($file_content);
            $has_malicious_php_indicators = $this->contains_malicious_php_indicators($file_content);
        }

        $risk_profile = $this->classify_uploaded_file($extension, $is_php_code, $has_malicious_php_indicators);
        if ($risk_profile === null) {
            return;
        }

        $file_evidence = $this->build_file_evidence($file_path, $upload_dir, $data);
        $mitigation = $this->maybe_install_uploads_execution_block($upload_dir, $risk_profile, $file_path);

        if ($this->is_duplicate_upload_event($file_path, $filename)) {
            return;
        }
        
        $user_info = $this->get_current_user_info();
        $sha256_short = !empty($file_evidence['file_sha256']) ? substr($file_evidence['file_sha256'], 0, 12) : 'unavailable';
        
        $alert_data = array(
            'severity' => $risk_profile['severity'],
            'title' => $risk_profile['title'],
            'message' => sprintf(
                '%s "%s" was uploaded to "%s" by user "%s" (ID: %d). SHA-256: %s',
                $risk_profile['label'],
                $filename,
                $file_evidence['relative_path'],
                $user_info['user_login'],
                $user_info['user_id'],
                $sha256_short
            ),
            'details' => array_merge(
                $file_evidence,
                array(
                'file_extension' => $extension,
                'file_category' => $risk_profile['category'],
                'upload_time' => current_time('mysql'),
                'user_id' => $user_info['user_id'],
                'user_login' => $user_info['user_login'],
                'user_email' => $user_info['user_email'],
                'user_ip' => $user_info['user_ip'],
                'ip_address' => $user_info['user_ip'],
                'contains_php_code' => $is_php_code,
                'contains_malicious_php_indicators' => $has_malicious_php_indicators,
                'risk_assessment' => $risk_profile['risk'],
                'mitigation' => $mitigation,
                'mitigation_status' => $mitigation['status'],
                'mitigation_action' => $mitigation['action'],
                'mitigation_reason' => isset($mitigation['reason']) ? $mitigation['reason'] : null,
                'attachment_id' => isset($data['attachment_id']) ? $data['attachment_id'] : null,
                'source' => $data['source'],
                'deduplication_applied' => true
                )
            )
        );
        
        $this->create_alert($alert_data);
        
        siemwp_log('[SIEM WordPress] File upload alert created: ' . $filename . ' [' . $risk_profile['category'] . ']');
    }

    private function classify_uploaded_file($extension, $is_php_code, $has_malicious_php_indicators) {
        if (!$this->is_php_upload_extension($extension)) {
            return null;
        }

        if ($is_php_code && $has_malicious_php_indicators) {
            return array(
                'category' => 'executable',
                'severity' => 'critical',
                'title' => 'Suspicious PHP File Uploaded to Uploads Directory',
                'label' => 'Suspicious PHP file',
                'risk' => 'Possible server-side code execution from uploads directory'
            );
        }

        return null;
    }

    private function is_php_upload_extension($extension) {
        $php_extensions = array('php','php3','php4','php5','php6','php7','php8','phtml','phar','pht','phps');
        return in_array(strtolower((string) $extension), $php_extensions, true);
    }

    private function contains_php_code($file_content) {
        if (!is_string($file_content) || $file_content === '') {
            return false;
        }

        $sample = substr($file_content, 0, 262144);
        foreach (array('<?php', '<?=', '<script language="php"') as $indicator) {
            if (stripos($sample, $indicator) !== false) {
                return true;
            }
        }

        return false;
    }

    private function contains_malicious_php_indicators($file_content) {
        if (!is_string($file_content) || $file_content === '') {
            return false;
        }

        $sample = substr($file_content, 0, 262144);
        $patterns = array(
            '/\b(?:eval|assert|system|shell_exec|exec|passthru|popen|proc_open|pcntl_exec)\s*\(/i',
            '/\b(?:base64_decode|gzinflate|gzuncompress|str_rot13)\s*\(/i',
            '/\b(?:move_uploaded_file|file_put_contents|fwrite)\s*\(/i',
            '/\$_(?:GET|POST|REQUEST|COOKIE|FILES|SERVER)\s*\[/i',
            '/\b(?:chmod|chown|unlink|rename)\s*\(/i',
        );

        foreach ($patterns as $pattern) {
            if (preg_match($pattern, $sample)) {
                return true;
            }
        }

        return false;
    }

    private function maybe_install_uploads_execution_block($upload_dir, $risk_profile, $file_path) {
        if (!isset($risk_profile['category']) || $risk_profile['category'] !== 'executable') {
            return array(
                'status' => 'not_applicable',
                'action' => 'none',
                'reason' => 'file_category_not_executable',
            );
        }

        if (empty($upload_dir['basedir']) || !is_string($upload_dir['basedir'])) {
            return array(
                'status' => 'failed',
                'action' => 'block_uploads_execution',
                'reason' => 'uploads_base_dir_unavailable',
            );
        }

        $uploads_base = $this->normalize_file_path($upload_dir['basedir']);
        if ($uploads_base === '' || !is_dir($uploads_base)) {
            return array(
                'status' => 'failed',
                'action' => 'block_uploads_execution',
                'reason' => 'uploads_base_dir_missing',
                'path' => $uploads_base,
            );
        }

        $htaccess_path = rtrim($uploads_base, '/\\') . '/.htaccess';
        if (file_exists($htaccess_path) && !is_readable($htaccess_path)) {
            return array(
                'status' => 'failed',
                'action' => 'block_uploads_execution',
                'reason' => 'htaccess_not_readable',
                'path' => $htaccess_path,
            );
        }

        // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_is_writable -- Check the PHP worker's real local permission before changing a security rule; a remote filesystem transport would not test that permission.
        if (file_exists($htaccess_path) && !is_writable($htaccess_path)) {
            return array(
                'status' => 'failed',
                'action' => 'block_uploads_execution',
                'reason' => 'htaccess_not_writable',
                'path' => $htaccess_path,
            );
        }

        // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_is_writable -- The rule must be created by this local worker, without an interactive filesystem credential prompt.
        if (!file_exists($htaccess_path) && !is_writable($uploads_base)) {
            return array(
                'status' => 'failed',
                'action' => 'block_uploads_execution',
                'reason' => 'uploads_base_dir_not_writable',
                'path' => $uploads_base,
            );
        }

        $existing = file_exists($htaccess_path) ? @file_get_contents($htaccess_path) : '';
        if ($existing === false) {
            return array(
                'status' => 'failed',
                'action' => 'block_uploads_execution',
                'reason' => 'htaccess_read_failed',
                'path' => $htaccess_path,
            );
        }

        $marker = 'SIEM WordPress Uploads Execution Block';
        $block_lines = array(
            '# BEGIN ' . $marker,
            '<IfModule mod_authz_core.c>',
            '  <FilesMatch "\\.(?:php[0-9]?|phtml|phar|pht|phps|asp|aspx|jsp|jspx|cgi|pl|py|rb|sh|bash)$">',
            '    Require all denied',
            '  </FilesMatch>',
            '</IfModule>',
            '<IfModule !mod_authz_core.c>',
            '  <FilesMatch "\\.(?:php[0-9]?|phtml|phar|pht|phps|asp|aspx|jsp|jspx|cgi|pl|py|rb|sh|bash)$">',
            '    Order allow,deny',
            '    Deny from all',
            '  </FilesMatch>',
            '</IfModule>',
            '# END ' . $marker,
        );
        $block = implode("\n", $block_lines);
        $pattern = '/# BEGIN ' . preg_quote($marker, '/') . '.*?# END ' . preg_quote($marker, '/') . '/s';

        if (preg_match($pattern, $existing)) {
            $updated = preg_replace($pattern, $block, $existing, 1);
        } else {
            $updated = rtrim((string) $existing, "\r\n");
            $updated = ($updated !== '' ? $updated . "\n\n" : '') . $block . "\n";
        }

        $changed = !($updated === null || $updated === $existing);

        if ($changed) {
            $written = @file_put_contents($htaccess_path, $updated, LOCK_EX);
            if ($written === false) {
                return $this->quarantine_file_after_rule_failure($file_path, $uploads_base, 'htaccess_write_failed', array(
                    'path' => $htaccess_path,
                    'marker' => $marker,
                ));
            }
            siemwp_log('[SIEM WordPress] Installed uploads execution block in ' . $htaccess_path);
        }

        $effectiveness = $this->verify_uploads_execution_block($upload_dir);
        if ($effectiveness['status'] === 'ineffective') {
            return $this->quarantine_file_after_rule_failure($file_path, $uploads_base, $effectiveness['reason'], array(
                'path' => $htaccess_path,
                'marker' => $marker,
                'rule_status' => $changed ? 'applied' : 'already_active',
                'probe_http_status' => $effectiveness['http_status'],
            ));
        }

        return array(
            'status' => $changed ? 'applied' : 'already_active',
            'action' => 'block_uploads_execution',
            'path' => $htaccess_path,
            'marker' => $marker,
            'effectiveness' => $effectiveness['status'],
            'effectiveness_reason' => isset($effectiveness['reason']) ? $effectiveness['reason'] : null,
        );
    }

    private function verify_uploads_execution_block($upload_dir) {
        if (empty($upload_dir['basedir']) || empty($upload_dir['baseurl'])) {
            return array('status' => 'unknown', 'reason' => 'uploads_url_unavailable', 'http_status' => null);
        }

        $uploads_base = $this->normalize_file_path($upload_dir['basedir']);
        // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_is_writable -- The bounded local HTTP probe needs the PHP worker's actual write permission.
        if (!is_dir($uploads_base) || !is_writable($uploads_base)) {
            return array('status' => 'unknown', 'reason' => 'probe_not_writable', 'http_status' => null);
        }

        $probe_token = 'siemwp_exec_probe_' . wp_generate_password(12, false, false);
        $probe_name = 'siem-wordpress-exec-block-test-' . time() . '-' . wp_generate_password(6, false, false) . '.php';
        $probe_path = rtrim($uploads_base, '/\\') . '/' . $probe_name;
        $probe_url = trailingslashit($upload_dir['baseurl']) . rawurlencode($probe_name);

        $written = @file_put_contents($probe_path, '<?php echo "' . $probe_token . '";', LOCK_EX);
        if ($written === false) {
            return array('status' => 'unknown', 'reason' => 'probe_write_failed', 'http_status' => null);
        }

        $response = wp_remote_get($probe_url, array(
            'timeout' => 4,
            'sslverify' => true,
            'redirection' => 0,
        ));
        // phpcs:ignore WordPress.WP.AlternativeFunctions.unlink_unlink -- Remove only our generated local probe; wp_delete_file filters may redirect the deletion target.
        @unlink($probe_path);

        if (is_wp_error($response)) {
            return array('status' => 'unknown', 'reason' => 'probe_http_failed', 'http_status' => null);
        }

        $status_code = (int) wp_remote_retrieve_response_code($response);
        $body = (string) wp_remote_retrieve_body($response);
        if ($status_code >= 200 && $status_code < 300 && strpos($body, $probe_token) !== false) {
            return array('status' => 'ineffective', 'reason' => 'server_executes_php_in_uploads', 'http_status' => $status_code);
        }

        return array('status' => 'effective', 'reason' => null, 'http_status' => $status_code);
    }

    private function quarantine_file_after_rule_failure($file_path, $uploads_base, $reason, $extra) {
        $absolute_path = $this->normalize_file_path($file_path);
        if (!file_exists($absolute_path) || !is_file($absolute_path) || !is_readable($absolute_path)) {
            return array_merge(array(
                'status' => 'failed',
                'action' => 'quarantine_file',
                'reason' => $reason,
                'quarantine_error' => 'source_not_readable',
                'original_path' => $absolute_path,
            ), $extra);
        }

        $quarantine_dir = rtrim($uploads_base, '/\\') . '/siem-wordpress-quarantine';
        if (!is_dir($quarantine_dir) && !wp_mkdir_p($quarantine_dir)) {
            return array_merge(array(
                'status' => 'failed',
                'action' => 'quarantine_file',
                'reason' => $reason,
                'quarantine_error' => 'quarantine_dir_unavailable',
                'original_path' => $absolute_path,
            ), $extra);
        }

        @file_put_contents(rtrim($quarantine_dir, '/\\') . '/index.php', '<?php // Silence is golden.' . "\n", LOCK_EX);
        @file_put_contents(rtrim($quarantine_dir, '/\\') . '/.htaccess', "Deny from all\n", LOCK_EX);

        $safe_name = preg_replace('/[^A-Za-z0-9._-]/', '_', basename($absolute_path));
        $target = rtrim($quarantine_dir, '/\\') . '/' . time() . '-' . $safe_name . '.quarantine';
        // phpcs:ignore WordPress.WP.AlternativeFunctions.rename_rename -- Atomic local rename removes an executable from service immediately; a remote filesystem move cannot provide this boundary.
        $moved = @rename($absolute_path, $target);
        if (!$moved) {
            // phpcs:ignore WordPress.WP.AlternativeFunctions.unlink_unlink -- The fallback must verify removal of the exact source, without deletion filters changing the path.
            $moved = @copy($absolute_path, $target) && @unlink($absolute_path);
        }

        if (!$moved) {
            return array_merge(array(
                'status' => 'failed',
                'action' => 'quarantine_file',
                'reason' => $reason,
                'quarantine_error' => 'move_failed',
                'original_path' => $absolute_path,
            ), $extra);
        }

        siemwp_log('[SIEM WordPress] Quarantined executable upload after rule fallback: ' . $absolute_path);

        return array_merge(array(
            'status' => 'quarantined',
            'action' => 'quarantine_file',
            'reason' => $reason,
            'original_path' => $absolute_path,
            'quarantine_path' => $target,
        ), $extra);
    }

    private function build_file_evidence($file_path, $upload_dir, $data) {
        $absolute_path = $this->normalize_file_path($file_path);
        $uploads_base = isset($upload_dir['basedir']) ? $this->normalize_file_path($upload_dir['basedir']) : '';
        $relative_path = $this->build_relative_upload_path($absolute_path, $uploads_base);
        $file_exists = file_exists($absolute_path);
        $file_readable = is_readable($absolute_path) && is_file($absolute_path);
        $file_size = is_readable($absolute_path) ? @filesize($absolute_path) : false;
        $file_mtime = $file_exists ? @filemtime($absolute_path) : false;
        $hashes = $this->calculate_file_hashes($absolute_path);
        $mime_type = $this->detect_file_mime_type($absolute_path, $data);

        $evidence = array(
            'filename' => basename($absolute_path),
            'file_name' => basename($absolute_path),
            'file_path' => $absolute_path,
            'absolute_path' => $absolute_path,
            'relative_path' => $relative_path,
            'uploads_base_dir' => $uploads_base,
            'file_exists' => $file_exists,
            'file_readable' => $file_readable,
            'file_size' => $file_size !== false ? (int) $file_size : null,
            'file_mime_type' => $mime_type,
            'file_modified_at' => $file_mtime ? gmdate('c', (int) $file_mtime) : null,
            'file_sha256' => $hashes['sha256'],
            'file_md5' => $hashes['md5'],
            'hash_status' => $hashes['status'],
            'hash_error' => $hashes['error'],
            'hash_algorithm' => 'sha256',
            'hash' => $hashes['sha256'],
            'hashes' => array(
                'sha256' => $hashes['sha256'],
                'md5' => $hashes['md5'],
            ),
        );

        if (!empty($upload_dir['baseurl']) && $relative_path !== '') {
            $evidence['file_url'] = trailingslashit($upload_dir['baseurl']) . str_replace('%2F', '/', rawurlencode($relative_path));
        }

        return $evidence;
    }

    private function normalize_file_path($path) {
        $real_path = realpath($path);
        $normalized = $real_path ? $real_path : $path;
        return str_replace('\\', '/', (string) $normalized);
    }

    private function build_relative_upload_path($absolute_path, $uploads_base) {
        if ($uploads_base !== '' && strpos($absolute_path, rtrim($uploads_base, '/') . '/') === 0) {
            return ltrim(substr($absolute_path, strlen(rtrim($uploads_base, '/'))), '/');
        }

        return basename($absolute_path);
    }

    private function calculate_file_hashes($file_path) {
        if (!file_exists($file_path)) {
            return array(
                'sha256' => null,
                'md5' => null,
                'status' => 'unavailable',
                'error' => 'file_missing',
            );
        }

        if (!is_file($file_path)) {
            return array(
                'sha256' => null,
                'md5' => null,
                'status' => 'unavailable',
                'error' => 'not_a_regular_file',
            );
        }

        if (!is_readable($file_path)) {
            return array(
                'sha256' => null,
                'md5' => null,
                'status' => 'unavailable',
                'error' => 'file_not_readable',
            );
        }

        return array(
            'sha256' => hash_file('sha256', $file_path),
            'md5' => md5_file($file_path),
            'status' => 'available',
            'error' => null,
        );
    }

    private function detect_file_mime_type($file_path, $data) {
        if (!empty($data['type']) && is_string($data['type'])) {
            return $data['type'];
        }

        if (function_exists('wp_check_filetype')) {
            $checked = wp_check_filetype($file_path);
            if (!empty($checked['type'])) {
                return $checked['type'];
            }
        }

        if (function_exists('mime_content_type') && is_readable($file_path)) {
            $mime_type = @mime_content_type($file_path);
            if (is_string($mime_type) && $mime_type !== '') {
                return $mime_type;
            }
        }

        return null;
    }

    private function is_duplicate_upload_event($file_path, $filename) {
        $file_fingerprint = $file_path;
        if (file_exists($file_path)) {
            $file_fingerprint .= '|' . filesize($file_path) . '|' . filemtime($file_path);
        }

        $file_hash = md5($file_fingerprint);
        $transient_key = 'siemwp_php_upload_' . $file_hash;
        $current_time = time();

        if (isset($this->processed_files[$file_hash])) {
            $time_diff = $current_time - $this->processed_files[$file_hash];
            if ($time_diff < $this->deduplication_window) {
                siemwp_log('[SIEM WordPress] Skipping duplicate upload detection: ' . $filename . ' (memory cache)');
                return true;
            }
        }

        if (get_transient($transient_key)) {
            siemwp_log('[SIEM WordPress] Skipping duplicate upload detection: ' . $filename . ' (transient cache)');
            return true;
        }

        $this->processed_files[$file_hash] = $current_time;
        set_transient($transient_key, true, $this->deduplication_window);
        $this->clean_processed_files_cache();

        return false;
    }

    public static function restore_quarantined_file($payload) {
        $paths = self::validate_quarantine_payload($payload, true);
        if (is_wp_error($paths)) {
            return $paths;
        }

        if (file_exists($paths['original_path'])) {
            return new WP_Error('target_exists', 'Original path already exists; refusing to overwrite it.');
        }

        $parent_dir = dirname($paths['original_path']);
        if (!is_dir($parent_dir) && !wp_mkdir_p($parent_dir)) {
            return new WP_Error('target_parent_unavailable', 'Original directory is not available.');
        }

        // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_is_writable -- The validated local restore target must be writable by this worker, without remote transport or credential prompts.
        if (!is_writable($parent_dir)) {
            return new WP_Error('target_parent_not_writable', 'Original directory is not writable.');
        }

        $hash_check = self::validate_expected_hash($paths['quarantine_path'], $payload);
        if (is_wp_error($hash_check)) {
            return $hash_check;
        }

        // phpcs:ignore WordPress.WP.AlternativeFunctions.rename_rename -- Atomically restore only the validated local path after its evidence hash and containment checks.
        $moved = @rename($paths['quarantine_path'], $paths['original_path']);
        if (!$moved) {
            // phpcs:ignore WordPress.WP.AlternativeFunctions.unlink_unlink -- A restore succeeds only when the exact quarantined source is removed; wp_delete_file has no usable success result on supported WordPress versions.
            $moved = @copy($paths['quarantine_path'], $paths['original_path']) && @unlink($paths['quarantine_path']);
        }

        if (!$moved) {
            return new WP_Error('restore_failed', 'Could not restore the quarantined file.');
        }

        // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_chmod -- Normalize permissions on the exact local restored inode; never request interactive filesystem credentials in a REST action.
        @chmod($paths['original_path'], 0644);
        siemwp_log('[SIEM WordPress] Restored quarantined upload: ' . $paths['original_path']);

        return array(
            'status' => 'restored',
            'original_path' => $paths['original_path'],
            'quarantine_path' => $paths['quarantine_path'],
            'sha256' => hash_file('sha256', $paths['original_path']),
            'restored_at' => current_time('mysql'),
        );
    }

    public static function delete_quarantined_file($payload) {
        $paths = self::validate_quarantine_payload($payload, false);
        if (is_wp_error($paths)) {
            return $paths;
        }

        $delete_path = '';
        $delete_source = '';

        if (!empty($paths['quarantine_path']) && file_exists($paths['quarantine_path'])) {
            $delete_path = $paths['quarantine_path'];
            $delete_source = 'quarantine';
        } elseif (!empty($paths['original_path']) && file_exists($paths['original_path'])) {
            if (!self::is_executable_upload_path($paths['original_path'])) {
                return new WP_Error('original_path_not_executable', 'Original path is not an executable upload.');
            }
            $delete_path = $paths['original_path'];
            $delete_source = 'original';
        }

        if ($delete_path === '') {
            return new WP_Error('file_missing', 'No quarantined or original file exists.');
        }

        $hash_check = self::validate_expected_hash($delete_path, $payload);
        if (is_wp_error($hash_check)) {
            return $hash_check;
        }

        // phpcs:ignore WordPress.WP.AlternativeFunctions.unlink_unlink -- After realpath containment and evidence-hash checks, require a boolean deletion result for the exact local target, without a filter changing it.
        if (!@unlink($delete_path)) {
            return new WP_Error('delete_failed', 'Could not delete the file.');
        }

        siemwp_log('[SIEM WordPress] Deleted quarantined upload source=' . $delete_source . ': ' . $delete_path);

        return array(
            'status' => 'deleted',
            'deleted_path' => $delete_path,
            'deleted_source' => $delete_source,
            'deleted_at' => current_time('mysql'),
        );
    }

    private static function validate_quarantine_payload($payload, $require_quarantine) {
        $upload_dir = wp_upload_dir();
        if (empty($upload_dir['basedir'])) {
            return new WP_Error('uploads_base_unavailable', 'Uploads base directory is unavailable.');
        }

        $uploads_base = self::normalize_path_static($upload_dir['basedir']);
        if ($uploads_base === '' || !is_dir($uploads_base)) {
            return new WP_Error('uploads_base_missing', 'Uploads base directory is missing.');
        }

        $quarantine_base = rtrim($uploads_base, '/\\') . '/siem-wordpress-quarantine';
        $original_path = isset($payload['original_path']) ? self::normalize_existing_or_parent_path((string) $payload['original_path']) : '';
        $quarantine_path = isset($payload['quarantine_path']) ? self::normalize_existing_or_parent_path((string) $payload['quarantine_path']) : '';

        if ($original_path === null || $quarantine_path === null) {
            return new WP_Error('invalid_path', 'File path is invalid.');
        }

        if ($original_path !== '' && !self::path_is_inside($original_path, $uploads_base)) {
            return new WP_Error('original_path_outside_uploads', 'Original path is outside uploads.');
        }

        if ($original_path !== '' && self::path_is_inside($original_path, $quarantine_base)) {
            return new WP_Error('original_path_is_quarantine', 'Original path cannot point to quarantine.');
        }

        if ($quarantine_path !== '') {
            if (!self::path_is_inside($quarantine_path, $quarantine_base)) {
                return new WP_Error('quarantine_path_outside_quarantine', 'Quarantine path is outside quarantine.');
            }
            if (substr($quarantine_path, -11) !== '.quarantine') {
                return new WP_Error('invalid_quarantine_extension', 'Quarantine file must use the .quarantine suffix.');
            }
        } elseif ($require_quarantine) {
            return new WP_Error('missing_quarantine_path', 'Quarantine path is required.');
        }

        if ($require_quarantine && (!file_exists($quarantine_path) || !is_file($quarantine_path) || !is_readable($quarantine_path))) {
            return new WP_Error('quarantine_not_readable', 'Quarantine file is missing or unreadable.');
        }

        if ($original_path === '' && $require_quarantine) {
            return new WP_Error('missing_original_path', 'Original path is required.');
        }

        return array(
            'uploads_base' => $uploads_base,
            'quarantine_base' => $quarantine_base,
            'original_path' => $original_path,
            'quarantine_path' => $quarantine_path,
        );
    }

    private static function validate_expected_hash($file_path, $payload) {
        if (!is_file($file_path) || !is_readable($file_path)) {
            return new WP_Error('file_not_readable', 'File is not readable.');
        }

        $expected_sha256 = isset($payload['file_sha256']) ? strtolower(trim((string) $payload['file_sha256'])) : '';
        if ($expected_sha256 !== '') {
            $actual_sha256 = strtolower(hash_file('sha256', $file_path));
            if (!hash_equals($expected_sha256, $actual_sha256)) {
                return new WP_Error('sha256_mismatch', 'File SHA-256 does not match the alert evidence.');
            }
            return true;
        }

        $expected_md5 = isset($payload['file_md5']) ? strtolower(trim((string) $payload['file_md5'])) : '';
        if ($expected_md5 !== '') {
            $actual_md5 = strtolower(md5_file($file_path));
            if (!hash_equals($expected_md5, $actual_md5)) {
                return new WP_Error('md5_mismatch', 'File MD5 does not match the alert evidence.');
            }
        }

        return true;
    }

    private static function is_executable_upload_path($path) {
        $extension = strtolower(pathinfo($path, PATHINFO_EXTENSION));
        $executable_extensions = array(
            'php','php3','php4','php5','php6','php7','php8','phtml','phar','pht','phps'
        );

        if (!in_array($extension, $executable_extensions, true)) {
            return false;
        }

        $sample = @file_get_contents($path, false, null, 0, 4096);
        if ($sample === false) {
            return false;
        }

        if (!preg_match('/<\?(?:php|=)|<script\s+language=["\']php["\']/i', $sample)) {
            return false;
        }

        return preg_match(
            '/\b(?:eval|assert|system|shell_exec|exec|passthru|popen|proc_open|pcntl_exec|base64_decode|gzinflate|gzuncompress|str_rot13)\s*\(|\$_(?:GET|POST|REQUEST|COOKIE|FILES|SERVER)\s*\[/i',
            $sample
        ) === 1;
    }

    private static function normalize_path_static($path) {
        $path = str_replace("\0", '', (string) $path);
        $real_path = realpath($path);
        $normalized = $real_path ? $real_path : $path;
        return str_replace('\\', '/', $normalized);
    }

    private static function normalize_existing_or_parent_path($path) {
        $path = str_replace("\0", '', (string) $path);
        $path = str_replace('\\', '/', $path);
        if ($path === '') {
            return '';
        }

        $real_path = realpath($path);
        if ($real_path) {
            return str_replace('\\', '/', $real_path);
        }

        $basename = basename($path);
        if ($basename === '' || $basename === '.' || $basename === '..') {
            return null;
        }

        $parent = realpath(dirname($path));
        if (!$parent) {
            return null;
        }

        return rtrim(str_replace('\\', '/', $parent), '/\\') . '/' . $basename;
    }

    private static function path_is_inside($path, $base) {
        $path = rtrim(self::normalize_path_static($path), '/\\');
        $base = rtrim(self::normalize_path_static($base), '/\\');
        return $path === $base || strpos($path, $base . '/') === 0;
    }
    
    /**
     * Clear the cache of processed files.
     */
    private function clean_processed_files_cache() {
        $current_time = time();
        $cache_expiry = $this->deduplication_window;
        
        foreach ($this->processed_files as $hash => $timestamp) {
            if (($current_time - $timestamp) > $cache_expiry) {
                unset($this->processed_files[$hash]);
            }
        }
    }
}
