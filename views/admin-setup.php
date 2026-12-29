<?php
if ( ! defined( 'ABSPATH' ) ) { exit; }

// Pre-check storage permissions before showing the pairing form. The result
// drives whether the operator must explicitly pick a storage mode (red state)
// or just sees a green confirmation (disk is writable).
$siemwp_setup_disk_writable = false;
$siemwp_setup_uploads_path  = '';
if ( class_exists( 'SIEMWP_Storage' ) ) {
    $siemwp_setup_disk_writable = SIEMWP_Storage::is_disk_writable( true );
    $siemwp_setup_uploads        = wp_upload_dir( null, false );
    if ( is_array( $siemwp_setup_uploads ) && ! empty( $siemwp_setup_uploads['basedir'] ) ) {
        $siemwp_setup_uploads_path = trailingslashit( $siemwp_setup_uploads['basedir'] ) . 'siem-wordpress-data';
    }
}
?>
<div class="wrap siem-wordpress-setup-wrap">
    <hr class="wp-header-end">
    <div class="siem-wordpress-setup-shell">
        <section class="siem-wordpress-setup-hero">
            <div class="siem-wordpress-setup-hero-copy">
                <img src="<?php echo esc_url(plugin_dir_url(siemwp_plugin_path('siem-wordpress.php')) . 'assets/logo.svg'); ?>" alt="SIEM WordPress" class="siem-wordpress-setup-logo" />
                <h1>SIEM WordPress</h1>
                <p>Connect this site to your SIEM WordPress panel.</p>
            </div>
        </section>

        <div id="siem-wordpress-messages"></div>

        <?php include siemwp_plugin_path( 'views/admin-backend-settings.php' ); ?>

        <?php if ( isset( $status ) && $status === 'disconnected' ) : ?>
            <div class="notice notice-info" style="margin-bottom:18px;border-left:4px solid var(--primary);padding:12px 14px;background:#f3f6ff;">
                <p style="margin:0;color:#0F172A;">
                    <strong><?php esc_html_e( 'Plugin disconnected.', 'siem-wordpress' ); ?></strong>
                    <?php esc_html_e( 'The credentials have been kept so that your SIEM WordPress panel can reconnect this site remotely with its "Reconnect" option. You can also pair it again manually below with a new Site ID and Pairing Code.', 'siem-wordpress' ); ?>
                </p>
            </div>
        <?php endif; ?>

        <div class="siem-wordpress-setup-grid">
            <section class="card siem-wordpress-setup-card siem-wordpress-setup-connect">
                <header class="siem-wordpress-setup-card-header">
                    <h2><?php esc_html_e( 'SIEM WordPress Pairing', 'siem-wordpress' ); ?></h2>
                </header>

                <div id="siem-wordpress-storage-precheck" class="siem-wordpress-storage-precheck"
                     data-disk-writable="<?php echo $siemwp_setup_disk_writable ? '1' : '0'; ?>">
                    <?php if ( $siemwp_setup_disk_writable ) : ?>
                        <div class="siem-wordpress-storage-status siem-wordpress-storage-status--ok">
                            <span class="siem-wordpress-storage-status-dot" aria-hidden="true">●</span>
                            <span class="siem-wordpress-storage-status-text">Storage: disk access OK</span>
                        </div>
                    <?php else : ?>
                        <div class="siem-wordpress-storage-status siem-wordpress-storage-status--warn">
                            <span class="siem-wordpress-storage-status-dot" aria-hidden="true">●</span>
                            <span class="siem-wordpress-storage-status-text">Storage check required before connecting</span>
                        </div>
                        <p class="siem-wordpress-storage-explain">
                            SIEM WordPress needs to persist firewall rules. The folder
                            <code><?php echo esc_html( $siemwp_setup_uploads_path ); ?></code>
                            is not writable from PHP right now. Pick one option to continue:
                        </p>

                        <div class="siem-wordpress-storage-options" role="radiogroup" aria-label="Storage mode">
                            <label class="siem-wordpress-storage-option">
                                <input type="radio" name="storage_mode" value="disk_required" />
                                <span class="siem-wordpress-storage-option-title">Give permissions to <code>/siem-wordpress-data</code> <em>(recommended)</em></span>
                                <span class="siem-wordpress-storage-option-help">
                                    Run this on your server (SSH):<br/>
                                    <code>chmod 755 <?php echo esc_html( $siemwp_setup_uploads_path ); ?></code><br/>
                                    Or via cPanel/FTP: set the folder permissions to 755 (rwxr-xr-x). Then click "Re-check permissions" below.
                                </span>
                            </label>

                            <label class="siem-wordpress-storage-option">
                                <input type="radio" name="storage_mode" value="db_forced" />
                                <span class="siem-wordpress-storage-option-title">Use database fallback</span>
                                <span class="siem-wordpress-storage-option-help">
                                    The firewall keeps working — rules are stored in the WordPress database instead of on disk. Slightly slower for very large IP lists.
                                </span>
                            </label>
                        </div>

                        <div class="siem-wordpress-storage-actions">
                            <button type="button" id="siem-wordpress-storage-recheck" class="button">Re-check permissions</button>
                            <span id="siem-wordpress-storage-recheck-status" class="siem-wordpress-storage-recheck-status" aria-live="polite"></span>
                        </div>
                    <?php endif; ?>
                </div>

                <?php
                // Assisted connection card. The linking token arrives by POST from
                // the panel, stays in a transient and is never printed here: the
                // browser only gets the verified identity and a WordPress nonce.
                // The confirmation is a plain POST and PHP redeems the token.
                if ( isset( $siemwp_link_notice ) && is_array( $siemwp_link_notice ) ) : ?>
                    <div class="notice notice-<?php echo $siemwp_link_notice['type'] === 'success' ? 'success' : 'error'; ?>" style="margin:0 0 16px;">
                        <p><?php echo esc_html( $siemwp_link_notice['message'] ); ?></p>
                    </div>
                <?php endif; ?>

                <?php if ( ! empty( $siemwp_link_error ) ) : ?>
                    <div class="notice notice-error" style="margin:0 0 16px;">
                        <p><?php echo esc_html( $siemwp_link_error ); ?></p>
                        <p style="margin-top:0;">
                            <?php esc_html_e( 'You can generate a new connection link from the panel, or pair manually below.', 'siem-wordpress' ); ?>
                        </p>
                    </div>
                <?php endif; ?>

                <?php if ( ! empty( $siemwp_link_preview ) ) : ?>
                <div id="siem-wordpress-link-card" style="margin:0 0 18px;border:1px solid var(--primary);border-radius:10px;padding:16px 18px;background:#f3f6ff;">
                    <h3 style="margin:0 0 6px;color:#0F172A;"><?php esc_html_e( 'Your SIEM WordPress panel requests to connect this site', 'siem-wordpress' ); ?></h3>
                    <?php
                    $siemwp_link_org    = isset( $siemwp_link_preview['org_name'] ) ? trim( (string) $siemwp_link_preview['org_name'] ) : '';
                    $siemwp_link_domain = isset( $siemwp_link_preview['registered_domain'] ) ? trim( (string) $siemwp_link_preview['registered_domain'] ) : '';
                    if ( $siemwp_link_org !== '' || $siemwp_link_domain !== '' ) : ?>
                        <p id="siem-wordpress-link-identity" style="margin:0 0 8px;color:#0F172A;font-weight:600;">
                            <?php
                            printf(
                                /* translators: 1: organization name, 2: registered domain */
                                esc_html__( '“%1$s” requests to connect this site (%2$s)', 'siem-wordpress' ),
                                esc_html( $siemwp_link_org ),
                                esc_html( $siemwp_link_domain )
                            );
                            ?>
                        </p>
                    <?php endif; ?>
                    <p style="margin:0 0 14px;color:#334155;">
                        <?php esc_html_e( 'Confirm below and this WordPress will be paired automatically — no Site ID or Pairing Code needed.', 'siem-wordpress' ); ?>
                    </p>
                    <form id="siem-wordpress-link-form" class="siem-wordpress-setup-form" method="post" action="<?php echo esc_url( admin_url( 'admin.php?page=siem-wordpress' ) ); ?>" style="margin:0;">
                        <?php wp_nonce_field( 'siemwp_link_confirm', 'siemwp_link_nonce' ); ?>
                        <input type="hidden" name="siemwp_link_confirm" value="1" />
                        <input type="hidden" name="storage_mode" id="siem-wordpress-link-storage-mode-hidden" value="<?php echo $siemwp_setup_disk_writable ? 'disk_required' : ''; ?>" />
                        <?php
                        // The redemption requires the operator's WordPress
                        // password, checked with wp_check_password(): the nonce
                        // and the hidden fields are in the DOM, the password is
                        // not. The field is always empty and is never stored.
                        ?>
                        <div class="siem-wordpress-setup-field" style="margin:0 0 14px;">
                            <label for="siem-wordpress-link-password"><?php esc_html_e( 'Your WordPress password', 'siem-wordpress' ); ?></label>
                            <input type="password" id="siem-wordpress-link-password" name="siemwp_link_password" class="siem-wordpress-setup-input" autocomplete="current-password" required />
                            <p class="description" style="margin:6px 0 0;color:#64748b;">
                                <?php esc_html_e( 'Re-enter the password of your WordPress account to authorize this connection.', 'siem-wordpress' ); ?>
                            </p>
                        </div>
                        <div class="siem-wordpress-setup-actions" style="display:flex;align-items:center;gap:14px;">
                            <button type="submit" id="siem-wordpress-link-submit" class="button button-primary siem-wordpress-setup-submit siem-wordpress-link-submit"<?php echo $siemwp_setup_disk_writable ? '' : ' disabled aria-disabled="true"'; ?>><?php esc_html_e( 'Connect now', 'siem-wordpress' ); ?></button>
                            <a href="<?php echo esc_url( wp_nonce_url( admin_url( 'admin.php?page=siem-wordpress&siemwp_link_cancel=1' ), 'siemwp_link_cancel' ) ); ?>" class="siem-wordpress-link-cancel"><?php esc_html_e( 'Cancel', 'siem-wordpress' ); ?></a>
                        </div>
                    </form>
                </div>
                <script>
                (function () {
                    // Ignores submits without a recent user gesture. This is not
                    // the security barrier: the server checks the password.
                    var form = document.getElementById('siem-wordpress-link-form');
                    if (!form) { return; }
                    var btn = document.getElementById('siem-wordpress-link-submit');
                    var gestureAt = 0;

                    function remember(ev) {
                        // Strict comparison: isTrusted can be undefined in old browsers.
                        if (ev && ev.isTrusted === false) { return; }
                        gestureAt = new Date().getTime();
                    }

                    if (btn) {
                        btn.addEventListener('click', remember, true);
                        btn.addEventListener('keydown', remember, true);
                    }

                    form.addEventListener('submit', function (ev) {
                        var age = new Date().getTime() - gestureAt;
                        gestureAt = 0;                    // one gesture, one submit
                        if (age >= 0 && age <= 5000) { return; }
                        if (ev.preventDefault) { ev.preventDefault(); }
                        if (ev.stopImmediatePropagation) { ev.stopImmediatePropagation(); }
                    }, true);
                })();
                </script>
                <div id="siem-wordpress-link-divider" style="display:flex;align-items:center;gap:10px;margin:0 0 16px;color:#64748b;font-size:12px;text-transform:uppercase;letter-spacing:.4px;">
                    <span style="flex:1;height:1px;background:#e2e8f0;" aria-hidden="true"></span>
                    <span><?php esc_html_e( 'or connect manually', 'siem-wordpress' ); ?></span>
                    <span style="flex:1;height:1px;background:#e2e8f0;" aria-hidden="true"></span>
                </div>
                <?php endif; ?>

                <form id="siem-wordpress-form" class="siem-wordpress-setup-form">
                    <input type="hidden" name="nonce" value="<?php echo esc_attr( wp_create_nonce( 'siemwp_nonce' ) ); ?>" />
                    <input type="hidden" name="storage_mode" id="siem-wordpress-storage-mode-hidden" value="<?php echo $siemwp_setup_disk_writable ? 'disk_required' : ''; ?>" />

                    <div class="siem-wordpress-setup-field">
                        <label for="site_id">Site ID</label>
                        <input type="text" id="site_id" name="site_id" class="siem-wordpress-setup-input" placeholder="e.g. 00000000-0000-4000-8000-000000000001" value="<?php echo esc_attr( isset( $siemwp_prefill_site_id ) ? $siemwp_prefill_site_id : '' ); ?>" required />
                    </div>

                    <div class="siem-wordpress-setup-field">
                        <label for="pair_code">Pairing Code</label>
                        <input type="text" id="pair_code" name="pair_code" class="siem-wordpress-setup-input" placeholder="8 character code" maxlength="8" value="<?php echo esc_attr( isset( $siemwp_prefill_pair_code ) ? $siemwp_prefill_pair_code : '' ); ?>" required />
                    </div>

                    <div class="siem-wordpress-setup-field">
                        <label for="public_ip_whitelist">Whitelist IP <span class="siem-wordpress-optional">(optional)</span></label>
                        <input type="text" id="public_ip_whitelist" name="public_ip_whitelist" class="siem-wordpress-setup-input" placeholder="e.g. 203.0.113.10" />
                    </div>

                    <div class="siem-wordpress-setup-actions">
                        <button type="submit" class="button button-primary siem-wordpress-setup-submit"<?php echo $siemwp_setup_disk_writable ? '' : ' disabled aria-disabled="true"'; ?>>Connect to SIEM WordPress</button>
                    </div>
                </form>
            </section>

            <aside class="card siem-wordpress-setup-card siem-wordpress-setup-info">
                <div class="siem-wordpress-setup-info-icon">
                    <svg xmlns="http://www.w3.org/2000/svg" width="32" height="32" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><circle cx="12" cy="12" r="10"/><path d="M12 16v-4"/><path d="M12 8h.01"/></svg>
                </div>
                <h3>Where do I get these credentials?</h3>
                <ol>
                    <?php $siemwp_panel_url = (string) get_option( 'siemwp_panel_origin', '' ); ?>
                    <li>Sign in to your SIEM WordPress panel<?php if ( $siemwp_panel_url !== '' ) : ?> at <a href="<?php echo esc_url( $siemwp_panel_url ); ?>" target="_blank" rel="noopener noreferrer"><?php echo esc_html( preg_replace( '#^https?://#', '', rtrim( $siemwp_panel_url, '/' ) ) ); ?></a><?php endif; ?></li>
                    <li>Go to <strong>Sites</strong> and create a new site</li>
                    <li>Copy the Site ID and Pairing Code</li>
                    <li>Paste them here and click <strong>Connect</strong></li>
                </ol>
                <?php if ( $siemwp_panel_url !== '' ) : ?>
                <div class="siem-wordpress-setup-actions">
                    <a href="<?php echo esc_url( $siemwp_panel_url ); ?>" target="_blank" rel="noopener noreferrer" class="siem-wordpress-setup-info-btn">Open your panel</a>
                </div>
                <?php endif; ?>
            </aside>
        </div>
    </div>
</div>

<script>
(function () {
    var precheck = document.getElementById('siem-wordpress-storage-precheck');
    if (!precheck) return;

    // Both pairing forms (assisted link card + manual) share the storage
    // gating: same hidden storage_mode value, same enabled/disabled state.
    var hiddens = [
        document.getElementById('siem-wordpress-storage-mode-hidden'),
        document.getElementById('siem-wordpress-link-storage-mode-hidden')
    ].filter(function (el) { return !!el; });
    var submits = Array.prototype.slice.call(document.querySelectorAll('.siem-wordpress-setup-submit'));
    var recheck = document.getElementById('siem-wordpress-storage-recheck');
    var statusEl = document.getElementById('siem-wordpress-storage-recheck-status');
    var radios  = precheck.querySelectorAll('input[name="storage_mode"]');

    function syncSubmitState() {
        var diskWritable = precheck.getAttribute('data-disk-writable') === '1';
        if (diskWritable) {
            hiddens.forEach(function (hidden) { hidden.value = 'disk_required'; });
            submits.forEach(function (submit) { submit.disabled = false; submit.removeAttribute('aria-disabled'); });
            return;
        }
        var picked = '';
        radios.forEach(function (r) { if (r.checked) picked = r.value; });
        hiddens.forEach(function (hidden) { hidden.value = picked; });
        submits.forEach(function (submit) {
            if (picked) { submit.disabled = false; submit.removeAttribute('aria-disabled'); }
            else { submit.disabled = true; submit.setAttribute('aria-disabled', 'true'); }
        });
    }

    radios.forEach(function (r) { r.addEventListener('change', syncSubmitState); });
    syncSubmitState();

    if (recheck) {
        recheck.addEventListener('click', function () {
            recheck.disabled = true;
            if (statusEl) statusEl.textContent = 'Checking…';
            var nonceField = document.querySelector('#siem-wordpress-form input[name="nonce"]');
            var nonce = nonceField ? nonceField.value : '';
            var ajaxUrl = (window.ajaxurl) ? window.ajaxurl : '/wp-admin/admin-ajax.php';
            var body = 'action=siemwp_storage_recheck&nonce=' + encodeURIComponent(nonce);
            fetch(ajaxUrl, {
                method: 'POST',
                credentials: 'same-origin',
                headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
                body: body
            }).then(function (r) { return r.json(); })
              .then(function (json) {
                  recheck.disabled = false;
                  if (json && json.success && json.data && json.data.disk_writable) {
                      // Reload the page so the green state renders fully.
                      if (statusEl) statusEl.textContent = '✓ Permissions OK — reloading…';
                      window.location.reload();
                  } else {
                      if (statusEl) statusEl.textContent = '✗ Still not writable. Adjust permissions and try again.';
                  }
              }).catch(function () {
                  recheck.disabled = false;
                  if (statusEl) statusEl.textContent = '✗ Re-check failed. Try again.';
              });
        });
    }
})();
</script>
