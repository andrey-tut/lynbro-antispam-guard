<?php
/**
 * Remove everything this plugin created.
 *
 * Runs only when the site owner deletes the plugin, never on deactivation.
 *
 * @package LynbroAntiSpam
 */

defined( 'WP_UNINSTALL_PLUGIN' ) || exit;

/**
 * Drop one site's options and log table.
 *
 * @return void
 */
function lynbro_antispam_uninstall_site() {
	global $wpdb;

	delete_option( 'lynbro_antispam_options' );
	delete_option( 'lynbro_antispam_secret' );
	delete_option( 'lynbro_antispam_version' );
	delete_option( 'lynbro_antispam_challenge_log' );
	delete_option( 'lynbro_antispam_sct_imported' );

	$table = $wpdb->prefix . 'lynbro_antispam_log';
	// phpcs:ignore WordPress.DB.DirectDatabaseQuery -- our own table, passed as a prepared identifier; there is no core API for dropping a table.
	$wpdb->query( $wpdb->prepare( 'DROP TABLE IF EXISTS %i', $table ) );

	wp_clear_scheduled_hook( 'lynbro_antispam_prune_log' );
}

if ( is_multisite() ) {
	foreach ( get_sites(
		array(
			'fields' => 'ids',
			'number' => 0,
		)
	) as $lynbro_antispam_blog_id ) {
		switch_to_blog( $lynbro_antispam_blog_id );
		lynbro_antispam_uninstall_site();
		restore_current_blog();
	}
} else {
	lynbro_antispam_uninstall_site();
}
