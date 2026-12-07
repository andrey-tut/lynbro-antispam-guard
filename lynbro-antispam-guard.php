<?php
/**
 * Plugin Name:       Lynbro Antispam Guard
 * Plugin URI:        https://plugins.lynbro.dk/lynbro-antispam-guard
 * Description:       Stop comment, login and form spam with local checks that need no account and no external service — plus an optional challenge from Cloudflare Turnstile, Google reCAPTCHA v3 or hCaptcha on your own keys. Every blocked attempt is logged with the reason and can be released in one click.
 * Version:           0.4.6
 * Requires at least: 6.2
 * Requires PHP:      7.4
 * Author:            Lynbro
 * Author URI:        https://lynbro.dk
 * License:           GPLv2 or later
 * License URI:       https://www.gnu.org/licenses/gpl-2.0.html
 * Text Domain:       lynbro-antispam-guard
 * Domain Path:       /languages
 *
 * @package LynbroAntiSpam
 */

defined( 'ABSPATH' ) || exit;

define( 'LYNBRO_ANTISPAM_VERSION', '0.4.6' );
define( 'LYNBRO_ANTISPAM_FILE', __FILE__ );
define( 'LYNBRO_ANTISPAM_DIR', plugin_dir_path( __FILE__ ) );
define( 'LYNBRO_ANTISPAM_URL', plugin_dir_url( __FILE__ ) );
define( 'LYNBRO_ANTISPAM_SLUG', 'lynbro-antispam-guard' );

/**
 * Cache-busting version for an asset: plugin version plus the file's mtime, so
 * an updated file is never served stale from a browser cache.
 *
 * @param string $relative_path Path relative to the plugin root.
 * @return string
 */
function lynbro_antispam_asset_ver( $relative_path ) {
	$file  = LYNBRO_ANTISPAM_DIR . ltrim( $relative_path, '/' );
	$mtime = is_readable( $file ) ? (int) filemtime( $file ) : 0;
	return $mtime ? LYNBRO_ANTISPAM_VERSION . '.' . $mtime : LYNBRO_ANTISPAM_VERSION;
}

require_once LYNBRO_ANTISPAM_DIR . 'includes/options.php';
require_once LYNBRO_ANTISPAM_DIR . 'includes/log.php';
require_once LYNBRO_ANTISPAM_DIR . 'includes/token.php';
require_once LYNBRO_ANTISPAM_DIR . 'includes/checks.php';
require_once LYNBRO_ANTISPAM_DIR . 'includes/engine.php';
require_once LYNBRO_ANTISPAM_DIR . 'includes/challenge.php';
require_once LYNBRO_ANTISPAM_DIR . 'includes/import-turnstile.php';
require_once LYNBRO_ANTISPAM_DIR . 'includes/turnstile.php';
require_once LYNBRO_ANTISPAM_DIR . 'includes/field.php';
require_once LYNBRO_ANTISPAM_DIR . 'includes/stats.php';
require_once LYNBRO_ANTISPAM_DIR . 'includes/privacy.php';
require_once LYNBRO_ANTISPAM_DIR . 'includes/integrations/loader.php';
require_once LYNBRO_ANTISPAM_DIR . 'includes/lynbro-core/lynbro-shell.php';

if ( is_admin() ) {
	require_once LYNBRO_ANTISPAM_DIR . 'admin/menu.php';
	require_once LYNBRO_ANTISPAM_DIR . 'admin/settings.php';
	require_once LYNBRO_ANTISPAM_DIR . 'admin/dashboard.php';
	require_once LYNBRO_ANTISPAM_DIR . 'admin/log-page.php';
}

/**
 * Activation: seed defaults and create the attempt log table.
 *
 * @param bool $network_wide Whether activation is network-wide.
 * @return void
 */
function lynbro_antispam_activate( $network_wide = false ) {
	if ( $network_wide && is_multisite() ) {
		foreach ( get_sites(
			array(
				'fields' => 'ids',
				'number' => 0,
			)
		) as $blog_id ) {
			switch_to_blog( $blog_id );
			lynbro_antispam_activate_site();
			restore_current_blog();
		}
		return;
	}
	lynbro_antispam_activate_site();
}
register_activation_hook( __FILE__, 'lynbro_antispam_activate' );

/**
 * Per-site activation work.
 *
 * @return void
 */
function lynbro_antispam_activate_site() {
	add_option( 'lynbro_antispam_version', LYNBRO_ANTISPAM_VERSION );

	if ( false === get_option( LYNBRO_ANTISPAM_OPTION, false ) ) {
		add_option( LYNBRO_ANTISPAM_OPTION, lynbro_antispam_default_options() );
	}
	lynbro_antispam_ensure_secret();
	lynbro_antispam_create_table();
	// Scheduled here too, not only on the next admin page view: a plugin switched
	// on from WP-CLI or a deploy script would otherwise keep every log row until
	// someone happens to open the dashboard.
	if ( ! wp_next_scheduled( 'lynbro_antispam_prune_log' ) ) {
		wp_schedule_event( time() + HOUR_IN_SECONDS, 'daily', 'lynbro_antispam_prune_log' );
	}
}

/**
 * New site on a multisite network gets the same setup.
 *
 * @param int|WP_Site $site Site ID or object.
 * @return void
 */
function lynbro_antispam_on_new_site( $site ) {
	if ( ! is_plugin_active_for_network( plugin_basename( __FILE__ ) ) ) {
		return;
	}
	switch_to_blog( is_object( $site ) ? (int) $site->blog_id : (int) $site );
	lynbro_antispam_activate_site();
	restore_current_blog();
}
add_action( 'wp_initialize_site', 'lynbro_antispam_on_new_site', 20 );

/**
 * Deactivation: drop scheduled events only. User data is kept until uninstall.
 *
 * @return void
 */
function lynbro_antispam_deactivate() {
	wp_clear_scheduled_hook( 'lynbro_antispam_prune_log' );
}
register_deactivation_hook( __FILE__, 'lynbro_antispam_deactivate' );

/**
 * Keep the log table and options in step after a plugin update, and make sure
 * the retention cron is scheduled.
 *
 * @return void
 */
function lynbro_antispam_maybe_upgrade() {
	if ( get_option( 'lynbro_antispam_version' ) !== LYNBRO_ANTISPAM_VERSION ) {
		lynbro_antispam_create_table();
		lynbro_antispam_ensure_secret();
		lynbro_antispam_upgrade_options();
		update_option( 'lynbro_antispam_version', LYNBRO_ANTISPAM_VERSION );
	}
	if ( ! wp_next_scheduled( 'lynbro_antispam_prune_log' ) ) {
		wp_schedule_event( time() + HOUR_IN_SECONDS, 'daily', 'lynbro_antispam_prune_log' );
	}
}
add_action( 'admin_init', 'lynbro_antispam_maybe_upgrade' );
add_action( 'lynbro_antispam_prune_log', 'lynbro_antispam_prune_log' );
