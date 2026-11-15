<?php
/**
 * Admin menu and shared page furniture.
 *
 * @package LynbroAntiSpam
 */

defined( 'ABSPATH' ) || exit;

/**
 * Register our pages under the shared Lynbro menu.
 *
 * @return void
 */
function lynbro_antispam_admin_menu() {
	$waiting = current_user_can( 'manage_options' ) ? lynbro_antispam_unseen_held_count() : 0;
	$bubble  = '';
	if ( $waiting > 0 ) {
		// The same markup core uses for pending comments, so it looks and reads
		// the same — and it is the only place we ask for attention: no notice,
		// no e-mail, nothing on other screens.
		$bubble = sprintf(
			' <span class="awaiting-mod count-%1$d"><span class="pending-count" aria-hidden="true">%1$d</span><span class="screen-reader-text">%2$s</span></span>',
			(int) $waiting,
			esc_html(
				sprintf(
					/* translators: %s: number of held form messages. */
					_n( '%s held form message to look at', '%s held form messages to look at', $waiting, 'lynbro-antispam-guard' ),
					number_format_i18n( $waiting )
				)
			)
		);
	}
	Lynbro_Admin_Menu::add(
		array(
			'slug'       => 'lynbro-antispam',
			'page_title' => __( 'Anti-Spam', 'lynbro-antispam-guard' ),
			'menu_title' => esc_html__( 'Anti-Spam', 'lynbro-antispam-guard' ) . $bubble,
			'capability' => 'manage_options',
			'callback'   => 'lynbro_antispam_render_dashboard',
		)
	);
	Lynbro_Admin_Menu::add(
		array(
			'slug'       => 'lynbro-antispam-settings',
			'page_title' => __( 'Anti-Spam settings', 'lynbro-antispam-guard' ),
			'menu_title' => __( 'Anti-Spam settings', 'lynbro-antispam-guard' ),
			'capability' => 'manage_options',
			'callback'   => 'lynbro_antispam_render_settings',
			'hidden'     => true,
		)
	);
	Lynbro_Admin_Menu::add(
		array(
			'slug'       => 'lynbro-antispam-log',
			'page_title' => __( 'Anti-Spam log', 'lynbro-antispam-guard' ),
			'menu_title' => __( 'Anti-Spam log', 'lynbro-antispam-guard' ),
			'capability' => 'manage_options',
			'callback'   => 'lynbro_antispam_render_log_page',
			'hidden'     => true,
		)
	);
}
add_action( 'admin_menu', 'lynbro_antispam_admin_menu', 20 );

/**
 * The tab strip shared by our screens.
 *
 * @param string $current Slug of the active page.
 * @return void
 */
function lynbro_antispam_tabs( $current ) {
	$tabs = array(
		'lynbro-antispam'          => __( 'Overview', 'lynbro-antispam-guard' ),
		'lynbro-antispam-settings' => __( 'Settings', 'lynbro-antispam-guard' ),
		'lynbro-antispam-log'      => __( 'Log', 'lynbro-antispam-guard' ),
	);
	echo '<nav class="nav-tab-wrapper lynbro-tabs">';
	foreach ( $tabs as $slug => $label ) {
		printf(
			'<a href="%s" class="nav-tab%s">%s</a>',
			esc_url( admin_url( 'admin.php?page=' . $slug ) ),
			$slug === $current ? ' nav-tab-active' : '',
			esc_html( $label )
		);
	}
	echo '</nav>';

	if ( lynbro_antispam_switched_off() ) {
		printf(
			'<div class="notice notice-warning inline"><p>%s</p></div>',
			wp_kses(
				__( 'Anti-Spam is switched off in <code>wp-config.php</code> (<code>LYNBRO_ANTISPAM_DISABLE</code>). Nothing is guarded and nothing is logged until that line is removed.', 'lynbro-antispam-guard' ),
				array( 'code' => array() )
			)
		);
	}
}

/**
 * Our own admin stylesheet, on our screens only.
 *
 * @param string $hook Current admin page hook.
 * @return void
 */
function lynbro_antispam_admin_assets( $hook ) {
	if ( false === strpos( (string) $hook, 'lynbro-antispam' ) ) {
		return;
	}
	// The shared shell registers its stylesheet as 'lynbro-core-admin'. Naming a
	// handle that does not exist does not raise anything: WordPress simply
	// declines to print our stylesheet, and every screen ships unstyled. Only a
	// screenshot ever shows it.
	wp_enqueue_style(
		'lynbro-antispam-admin',
		LYNBRO_ANTISPAM_URL . 'admin/antispam-admin.css',
		array( 'lynbro-core-admin' ),
		lynbro_antispam_asset_ver( 'admin/antispam-admin.css' )
	);
}
add_action( 'admin_enqueue_scripts', 'lynbro_antispam_admin_assets', 20 );
