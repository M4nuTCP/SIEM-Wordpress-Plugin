<?php
if ( ! defined( 'ABSPATH' ) ) { exit; }

// Backend configuration card: Core base URL, rotation public key and panel origin.
// Constants defined in wp-config.php take precedence and lock their field.
$siemwp_bk_const_url = defined( 'SIEMWP_BASE_URL' ) && siemwp_normalize_base_url( constant( 'SIEMWP_BASE_URL' ) ) !== '';
$siemwp_bk_const_key = defined( 'SIEMWP_ROTATION_PUBLIC_KEY' ) && siemwp_normalize_rotation_key( constant( 'SIEMWP_ROTATION_PUBLIC_KEY' ) ) !== '';
$siemwp_bk_url       = siemwp_base_url();
$siemwp_bk_key       = siemwp_rotation_public_key();
$siemwp_bk_panel     = (string) get_option( 'siemwp_panel_origin', '' );
$siemwp_bk_saved     = isset( $_GET['siemwp_backend_saved'] ) ? sanitize_key( wp_unslash( $_GET['siemwp_backend_saved'] ) ) : ''; // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- display-only flag.
?>
<section class="card siem-wordpress-settings-panel siem-wordpress-backend-settings" id="siem-wordpress-backend-settings">
    <header class="siem-wordpress-settings-header">
        <div>
            <h2><?php echo esc_html__( 'Backend', 'siem-wordpress' ); ?></h2>
            <p><?php echo esc_html__( 'Address of your SIEM WordPress Core. No remote call is made until a backend URL is configured.', 'siem-wordpress' ); ?></p>
        </div>
    </header>

    <?php if ( $siemwp_bk_saved === '1' ) : ?>
        <div class="notice notice-success inline"><p><?php echo esc_html__( 'Backend settings saved.', 'siem-wordpress' ); ?></p></div>
    <?php elseif ( $siemwp_bk_saved === 'invalid' ) : ?>
        <div class="notice notice-error inline"><p><?php echo esc_html__( 'Some values were not valid and were ignored (URL must be http(s); the key must be the base64 of a 32-byte Ed25519 public key).', 'siem-wordpress' ); ?></p></div>
    <?php endif; ?>

    <form method="post" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>">
        <input type="hidden" name="action" value="siemwp_save_backend" />
        <?php wp_nonce_field( 'siemwp_save_backend', 'siemwp_backend_nonce' ); ?>

        <p>
            <label for="siemwp_base_url"><strong><?php echo esc_html__( 'Backend URL', 'siem-wordpress' ); ?></strong></label><br />
            <input type="url" class="regular-text code" id="siemwp_base_url" name="siemwp_base_url"
                   placeholder="https://YOUR-PROJECT.supabase.co/functions/v1"
                   value="<?php echo esc_attr( $siemwp_bk_url ); ?>" <?php echo $siemwp_bk_const_url ? "disabled" : ""; ?> />
            <?php if ( $siemwp_bk_const_url ) : ?>
                <br /><em><?php echo esc_html__( 'Set by the SIEMWP_BASE_URL constant in wp-config.php.', 'siem-wordpress' ); ?></em>
            <?php endif; ?>
        </p>
        <p>
            <label for="siemwp_rotation_public_key"><strong><?php echo esc_html__( 'Rotation public key (Ed25519, base64)', 'siem-wordpress' ); ?></strong></label><br />
            <input type="text" class="regular-text code" id="siemwp_rotation_public_key" name="siemwp_rotation_public_key"
                   value="<?php echo esc_attr( $siemwp_bk_key ); ?>" aria-describedby="siemwp_rotation_public_key_help" <?php echo $siemwp_bk_const_key ? "disabled" : ""; ?> />
            <?php if ( $siemwp_bk_const_key ) : ?>
                <br /><em><?php echo esc_html__( 'Set by the SIEMWP_ROTATION_PUBLIC_KEY constant in wp-config.php.', 'siem-wordpress' ); ?></em>
            <?php endif; ?>
            <br /><em id="siemwp_rotation_public_key_help"><?php echo esc_html( $siemwp_bk_key === '' ? __( 'Empty: signed credential-rotation commands are disabled.', 'siem-wordpress' ) : __( 'Signed credential-rotation commands are enabled.', 'siem-wordpress' ) ); ?></em>
        </p>
        <p>
            <label for="siemwp_panel_origin"><strong><?php echo esc_html__( 'Panel origin (assisted connection)', 'siem-wordpress' ); ?></strong></label><br />
            <input type="url" class="regular-text code" id="siemwp_panel_origin" name="siemwp_panel_origin"
                   placeholder="https://panel.example.com" value="<?php echo esc_attr( $siemwp_bk_panel ); ?>" aria-describedby="siemwp_panel_origin_help" />
            <br /><em id="siemwp_panel_origin_help"><?php echo esc_html__( 'Only needed to accept the assisted-connection handoff from your panel. Empty rejects it.', 'siem-wordpress' ); ?></em>
        </p>
        <p><button type="submit" class="button button-primary"><?php echo esc_html__( 'Save backend settings', 'siem-wordpress' ); ?></button></p>
    </form>
</section>
