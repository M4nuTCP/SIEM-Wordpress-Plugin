<?php
if ( ! defined( 'ABSPATH' ) ) { exit; }

$siemwp_mode_label = array(
    'auto'          => __( 'Auto (legacy)', 'siem-wordpress' ),
    'disk_required' => __( 'Disk (preferred)', 'siem-wordpress' ),
    'db_forced'     => __( 'Database (fallback)', 'siem-wordpress' ),
);
$siemwp_mode = isset( $siemwp_storage_status['mode'] ) ? $siemwp_storage_status['mode'] : 'auto';
$siemwp_disk_writable = ! empty( $siemwp_storage_status['disk_writable'] );
$siemwp_keys = isset( $siemwp_storage_status['keys'] ) && is_array( $siemwp_storage_status['keys'] ) ? $siemwp_storage_status['keys'] : array();
$siemwp_last_recovery = isset( $siemwp_storage_status['last_recovery'] ) ? $siemwp_storage_status['last_recovery'] : '';
?>
<div class="wrap siem-wordpress-setup-wrap">
    <hr class="wp-header-end">
    <div class="siem-wordpress-setup-shell">
        <section class="siem-wordpress-setup-hero">
            <div class="siem-wordpress-setup-hero-copy">
                <h1><?php esc_html_e( 'Storage status', 'siem-wordpress' ); ?></h1>
                <p><?php esc_html_e( 'Where SIEM WordPress is persisting firewall rules and pairing backup right now. Pairing credentials always stay in the database, regardless of the firewall storage mode.', 'siem-wordpress' ); ?></p>
            </div>
        </section>

        <div id="siem-wordpress-storage-messages"></div>

        <section class="card siem-wordpress-setup-card">
            <header class="siem-wordpress-setup-card-header">
                <h2><?php esc_html_e( 'Current state', 'siem-wordpress' ); ?></h2>
            </header>

            <table class="widefat striped">
                <tbody>
                    <tr>
                        <th scope="row" style="width:240px;"><?php esc_html_e( 'Mode', 'siem-wordpress' ); ?></th>
                        <td>
                            <strong><?php echo esc_html( isset( $siemwp_mode_label[ $siemwp_mode ] ) ? $siemwp_mode_label[ $siemwp_mode ] : $siemwp_mode ); ?></strong>
                            <code style="margin-left:8px;"><?php echo esc_html( $siemwp_mode ); ?></code>
                        </td>
                    </tr>
                    <tr>
                        <th scope="row"><?php esc_html_e( 'Disk writable now?', 'siem-wordpress' ); ?></th>
                        <td>
                            <?php if ( $siemwp_disk_writable ) : ?>
                                <span class="siem-wordpress-storage-status siem-wordpress-storage-status--ok"><span class="siem-wordpress-storage-status-dot" aria-hidden="true">●</span><span class="siem-wordpress-storage-status-text"><?php esc_html_e( 'Yes', 'siem-wordpress' ); ?></span></span>
                            <?php else : ?>
                                <span class="siem-wordpress-storage-status siem-wordpress-storage-status--warn"><span class="siem-wordpress-storage-status-dot" aria-hidden="true">●</span><span class="siem-wordpress-storage-status-text"><?php esc_html_e( 'No — using DB fallback for new writes', 'siem-wordpress' ); ?></span></span>
                            <?php endif; ?>
                            <?php if ( ! empty( $siemwp_storage_path ) ) : ?>
                                <div style="margin-top:6px;color:var(--t2);font-size:13px;">
                                    <code><?php echo esc_html( $siemwp_storage_path ); ?></code>
                                </div>
                            <?php endif; ?>
                        </td>
                    </tr>
                    <tr>
                        <th scope="row"><?php esc_html_e( 'Stored data', 'siem-wordpress' ); ?></th>
                        <td>
                            <?php if ( empty( $siemwp_keys ) ) : ?>
                                <em><?php esc_html_e( 'No persisted data yet.', 'siem-wordpress' ); ?></em>
                            <?php else : ?>
                                <ul style="margin:0;list-style:disc;padding-left:18px;">
                                    <?php foreach ( $siemwp_keys as $siemwp_key => $siemwp_loc ) : ?>
                                        <li>
                                            <code><?php echo esc_html( $siemwp_key ); ?></code>:
                                            <?php
                                            if ( $siemwp_loc === 'disk' ) {
                                                echo '<span style="color:#1f7a35;">' . esc_html__( 'on disk', 'siem-wordpress' ) . '</span>';
                                            } elseif ( $siemwp_loc === 'db' ) {
                                                echo '<span>' . esc_html__( 'in database', 'siem-wordpress' ) . '</span>';
                                            } else {
                                                echo '<span style="color:var(--t2);">' . esc_html__( 'not stored yet', 'siem-wordpress' ) . '</span>';
                                            }
                                            ?>
                                        </li>
                                    <?php endforeach; ?>
                                </ul>
                            <?php endif; ?>
                        </td>
                    </tr>
                    <?php if ( ! empty( $siemwp_last_recovery ) ) : ?>
                        <tr>
                            <th scope="row"><?php esc_html_e( 'Last successful disk recovery', 'siem-wordpress' ); ?></th>
                            <td><code><?php echo esc_html( $siemwp_last_recovery ); ?></code></td>
                        </tr>
                    <?php endif; ?>
                </tbody>
            </table>
        </section>

        <section class="card siem-wordpress-setup-card">
            <header class="siem-wordpress-setup-card-header">
                <h2><?php esc_html_e( 'Actions', 'siem-wordpress' ); ?></h2>
            </header>

            <div class="siem-wordpress-setup-actions" style="display:flex;flex-wrap:wrap;gap:10px;">
                <button type="button" class="button" id="siem-wordpress-storage-recheck-btn" data-nonce="<?php echo esc_attr( wp_create_nonce( 'siemwp_nonce' ) ); ?>">
                    <?php esc_html_e( 'Re-probe disk permissions', 'siem-wordpress' ); ?>
                </button>

                <?php if ( $siemwp_mode !== 'disk_required' ) : ?>
                    <button type="button" class="button" id="siem-wordpress-storage-set-disk" data-mode="disk_required">
                        <?php esc_html_e( 'Switch to disk mode', 'siem-wordpress' ); ?>
                    </button>
                <?php endif; ?>

                <?php if ( $siemwp_mode !== 'db_forced' ) : ?>
                    <button type="button" class="button" id="siem-wordpress-storage-set-db" data-mode="db_forced">
                        <?php esc_html_e( 'Switch to database fallback', 'siem-wordpress' ); ?>
                    </button>
                <?php endif; ?>

                <button type="button" class="button button-primary" id="siem-wordpress-storage-recover-now">
                    <?php esc_html_e( 'Try migrating data back to disk now', 'siem-wordpress' ); ?>
                </button>
            </div>

            <p style="margin-top:14px;color:var(--t2);">
                <?php esc_html_e( 'Tip: if you just changed permissions on the folder, click "Re-probe disk permissions". If the green light shows up, click "Try migrating data back to disk now" to move firewall rules from the database back to disk.', 'siem-wordpress' ); ?>
            </p>
        </section>
    </div>
</div>

<script>
(function () {
    var nonce = document.getElementById('siem-wordpress-storage-recheck-btn');
    nonce = nonce ? nonce.getAttribute('data-nonce') : '';
    var ajaxUrl = (window.ajaxurl) ? window.ajaxurl : '/wp-admin/admin-ajax.php';
    var msgEl = document.getElementById('siem-wordpress-storage-messages');

    function notify(text, kind) {
        if (!msgEl) return;
        var cls = (kind === 'error') ? 'notice notice-error' : 'notice notice-success';
        msgEl.innerHTML = '<div class="' + cls + ' is-dismissible"><p>' + text + '</p></div>';
    }

    function call(action, extra, cb) {
        var body = 'action=' + encodeURIComponent(action) + '&nonce=' + encodeURIComponent(nonce);
        if (extra) {
            for (var k in extra) {
                if (Object.prototype.hasOwnProperty.call(extra, k)) {
                    body += '&' + encodeURIComponent(k) + '=' + encodeURIComponent(extra[k]);
                }
            }
        }
        fetch(ajaxUrl, {
            method: 'POST',
            credentials: 'same-origin',
            headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
            body: body
        }).then(function (r) { return r.json(); })
          .then(function (json) { cb(json); })
          .catch(function () { cb({ success: false, data: 'Network error' }); });
    }

    function bind(id, action, extra, successText) {
        var btn = document.getElementById(id);
        if (!btn) return;
        btn.addEventListener('click', function () {
            btn.disabled = true;
            call(action, extra, function (json) {
                btn.disabled = false;
                if (json && json.success) {
                    notify(successText, 'ok');
                    setTimeout(function () { window.location.reload(); }, 800);
                } else {
                    notify((json && json.data) ? json.data : 'Action failed', 'error');
                }
            });
        });
    }

    bind('siem-wordpress-storage-recheck-btn', 'siemwp_storage_recheck', null, 'Permissions re-checked.');
    bind('siem-wordpress-storage-set-disk', 'siemwp_storage_set_mode', { mode: 'disk_required' }, 'Mode set to disk.');
    bind('siem-wordpress-storage-set-db', 'siemwp_storage_set_mode', { mode: 'db_forced' }, 'Mode set to database fallback.');
    bind('siem-wordpress-storage-recover-now', 'siemwp_storage_recovery_now', null, 'Recovery attempt finished.');
})();
</script>
