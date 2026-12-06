<?php
/**
 * Move from Simple Cloudflare Turnstile.
 *
 * Reads that plugin's options (names from its own source, inc/admin/register-settings.php
 * and inc/whitelist.php) and turns them into our settings: keys, looks, where
 * the challenge appears, and the allow lists. Nothing of the other plugin is
 * changed; the owner deactivates it after checking the result.
 *
 * Kept free of output so the mapping can be unit-tested with a fixture.
 *
 * @package LynbroAntiSpam
 */

defined( 'ABSPATH' ) || exit;

/**
 * Plugin file of Simple Cloudflare Turnstile.
 */
define( 'LYNBRO_ANTISPAM_SCT_PLUGIN', 'simple-cloudflare-turnstile/simple-cloudflare-turnstile.php' );

/**
 * The Simple Cloudflare Turnstile options this importer reads.
 *
 * @return string[]
 */
function lynbro_antispam_sct_option_names() {
	return array(
		'cfturnstile_key',
		'cfturnstile_secret',
		'cfturnstile_theme',
		'cfturnstile_size',
		'cfturnstile_appearance',
		'cfturnstile_language',
		'cfturnstile_login',
		'cfturnstile_register',
		'cfturnstile_reset',
		'cfturnstile_comment',
		'cfturnstile_woo_login',
		'cfturnstile_woo_register',
		'cfturnstile_woo_reset',
		'cfturnstile_woo_checkout',
		'cfturnstile_woo_checkout_pay',
		'cfturnstile_cf7_all',
		'cfturnstile_wpforms',
		'cfturnstile_fluent',
		'cfturnstile_formidable',
		'cfturnstile_forminator',
		'cfturnstile_gravity',
		'cfturnstile_elementor',
		'cfturnstile_jetpack',
		'cfturnstile_kadence',
		'cfturnstile_sureforms',
		'cfturnstile_whitelist_ips',
		'cfturnstile_whitelist_users',
		'cfturnstile_whitelist_agents',
		'cfturnstile_failover',
		'cfturnstile_failsafe_type',
		'cfturnstile_error_message',
	);
}

/**
 * Read the Simple Cloudflare Turnstile options of this site.
 *
 * @return array<string,mixed> Only options that exist.
 */
function lynbro_antispam_sct_read() {
	$out = array();
	foreach ( lynbro_antispam_sct_option_names() as $name ) {
		$value = get_option( $name, null );
		if ( null !== $value ) {
			$out[ $name ] = $value;
		}
	}
	return $out;
}

/**
 * Whether this site has a Simple Cloudflare Turnstile configuration to move.
 *
 * @param array<string,mixed>|null $sct Options; null reads them.
 * @return bool
 */
function lynbro_antispam_sct_found( $sct = null ) {
	$sct = null === $sct ? lynbro_antispam_sct_read() : $sct;
	return '' !== trim( (string) ( $sct['cfturnstile_key'] ?? '' ) );
}

/**
 * Whether Simple Cloudflare Turnstile is active right now.
 *
 * @return bool
 */
function lynbro_antispam_sct_active() {
	if ( ! function_exists( 'is_plugin_active' ) ) {
		require_once ABSPATH . 'wp-admin/includes/plugin.php';
	}
	return is_plugin_active( LYNBRO_ANTISPAM_SCT_PLUGIN ) || function_exists( 'cfturnstile_field' );
}

/**
 * Turn a Simple Cloudflare Turnstile configuration into our settings.
 *
 * @param array<string,mixed> $sct     Its options (see lynbro_antispam_sct_read()).
 * @param array<string,mixed> $current Our current settings.
 * @return array{options:array<string,mixed>,rows:array<int,array<string,string>>,notes:string[]}
 *         `options` is the full new settings array; `rows` is the mapping table
 *         (from, value, to, result); `notes` are things the owner should know.
 */
function lynbro_antispam_sct_plan( $sct, $current ) {
	$on    = static function ( $key ) use ( $sct ) {
		$v = $sct[ $key ] ?? '';
		return '' !== $v && false !== $v && '0' !== (string) $v && 'off' !== (string) $v;
	};
	$new   = $current;
	$rows  = array();
	$notes = array();
	$row   = static function ( $from, $value, $to, $result ) use ( &$rows ) {
		$rows[] = array(
			'from'   => (string) $from,
			'value'  => (string) $value,
			'to'     => (string) $to,
			'result' => (string) $result,
		);
	};
	$yes   = __( 'on', 'lynbro-antispam-guard' );
	$no    = __( 'off', 'lynbro-antispam-guard' );

	// Keys.
	$site_key = preg_replace( '/\s+/', '', (string) ( $sct['cfturnstile_key'] ?? '' ) );
	$secret   = preg_replace( '/\s+/', '', (string) ( $sct['cfturnstile_secret'] ?? '' ) );
	if ( '' !== $site_key && '' !== $secret ) {
		$new['turnstile_site_key'] = $site_key;
		$new['turnstile_secret']   = $secret;
		$new['challenge']          = 'turnstile';
		$row( 'cfturnstile_key', lynbro_antispam_sct_mask( $site_key, 6 ), 'turnstile_site_key', lynbro_antispam_sct_mask( $site_key, 6 ) );
		$row( 'cfturnstile_secret', lynbro_antispam_sct_mask( $secret, 0 ), 'turnstile_secret', lynbro_antispam_sct_mask( $secret, 0 ) );
		$row( '—', '', 'challenge', 'Cloudflare Turnstile' );
	} else {
		$notes[] = __( 'Simple Cloudflare Turnstile has no complete key pair (site key and secret), so the challenge is left as it is.', 'lynbro-antispam-guard' );
	}

	// Looks.
	$theme = strtolower( (string) ( $sct['cfturnstile_theme'] ?? '' ) );
	if ( in_array( $theme, array( 'auto', 'light', 'dark' ), true ) ) {
		$new['challenge_theme'] = $theme;
		$row( 'cfturnstile_theme', $theme, 'challenge_theme', $theme );
	}
	$size = strtolower( (string) ( $sct['cfturnstile_size'] ?? '' ) );
	if ( '' !== $size ) {
		if ( in_array( $size, array( 'normal', 'compact', 'flexible' ), true ) ) {
			$new['challenge_size'] = $size;
			$row( 'cfturnstile_size', $size, 'challenge_size', $size );
		} else {
			$row( 'cfturnstile_size', $size, 'challenge_size', 'normal' );
			$new['challenge_size'] = 'normal';
			/* translators: %s: the invalid size value. */
			$notes[] = sprintf( __( 'The widget size "%s" is not one Cloudflare accepts (normal, compact, flexible); an invalid size silently stops Turnstile from issuing answers, so "normal" is used.', 'lynbro-antispam-guard' ), $size );
		}
	}
	$lang = strtolower( (string) ( $sct['cfturnstile_language'] ?? '' ) );
	if ( '' !== $lang ) {
		$lang                      = preg_match( '/^[a-z]{2,3}(-[a-z]{2,4})?$/', $lang ) ? $lang : 'auto';
		$new['challenge_language'] = $lang;
		$row( 'cfturnstile_language', (string) $sct['cfturnstile_language'], 'challenge_language', $lang );
	}
	if ( isset( $sct['cfturnstile_appearance'] ) && 'always' !== (string) $sct['cfturnstile_appearance'] && '' !== (string) $sct['cfturnstile_appearance'] ) {
		$notes[] = __( 'The widget is always shown here; the "appearance" setting of Simple Cloudflare Turnstile is not carried over.', 'lynbro-antispam-guard' );
	}

	// Where it appears. Old switches only ever switch our guard on: in Simple
	// Cloudflare Turnstile "off" meant "no challenge here", while our protect_*
	// switches also run the local checks (honeypot, form token, timing, links),
	// so "off" must not take those away.
	$core   = array(
		'cfturnstile_login'    => 'protect_login',
		'cfturnstile_register' => 'protect_register',
		'cfturnstile_reset'    => 'protect_lostpass',
		'cfturnstile_comment'  => 'protect_comments',
	);
	$labels = array(
		'protect_login'    => __( 'Log in', 'lynbro-antispam-guard' ),
		'protect_register' => __( 'Registration', 'lynbro-antispam-guard' ),
		'protect_lostpass' => __( 'Lost password', 'lynbro-antispam-guard' ),
		'protect_comments' => __( 'Comments', 'lynbro-antispam-guard' ),
	);
	$left   = __( 'left as it is', 'lynbro-antispam-guard' );
	foreach ( $core as $from => $to ) {
		if ( ! array_key_exists( $from, $sct ) ) {
			continue;
		}
		if ( $on( $from ) ) {
			$new[ $to ] = 1;
			$row( $from, $yes, $to, $yes );
		} else {
			$row( $from, $no, $to, $left );
			/* translators: %s: a form under "Where to guard", e.g. Log in. */
			$notes[] = sprintf( __( 'Simple Cloudflare Turnstile showed no challenge on "%s". That switch under Where to guard is left as it is, so the local checks keep guarding the form; with Turnstile chosen the widget appears there too.', 'lynbro-antispam-guard' ), $labels[ $to ] );
		}
	}
	// Woo account forms and form plugins: only ever switched on. Forms that
	// carried the old [cf7-simple-turnstile] tag were protected without any of
	// these switches, so "off" here must not take protection away.
	foreach ( array( 'cfturnstile_woo_login', 'cfturnstile_woo_register', 'cfturnstile_woo_reset' ) as $from ) {
		if ( $on( $from ) ) {
			$new['protect_woo'] = 1;
			$row( $from, $yes, 'protect_woo', $yes );
		}
	}
	// Only the form plugins this plugin guards (includes/integrations/).
	foreach ( array( 'cfturnstile_cf7_all', 'cfturnstile_wpforms', 'cfturnstile_fluent', 'cfturnstile_formidable', 'cfturnstile_forminator', 'cfturnstile_elementor' ) as $from ) {
		if ( $on( $from ) ) {
			$new['protect_forms'] = 1;
			$row( $from, $yes, 'protect_forms', $yes );
		}
	}
	$unsupported = array(
		'cfturnstile_gravity'   => 'Gravity Forms',
		'cfturnstile_jetpack'   => 'Jetpack Forms',
		'cfturnstile_kadence'   => 'Kadence Forms',
		'cfturnstile_sureforms' => 'SureForms',
	);
	foreach ( $unsupported as $from => $label ) {
		if ( $on( $from ) ) {
			$row( $from, $yes, '—', __( 'not protected', 'lynbro-antispam-guard' ) );
			/* translators: %s: name of a form plugin, e.g. Gravity Forms. */
			$notes[] = sprintf( __( '%s: Simple Cloudflare Turnstile protected these forms, Lynbro Antispam Guard does not. Keep Simple Cloudflare Turnstile active for them, or give them other protection, before you deactivate it.', 'lynbro-antispam-guard' ), $label );
		}
	}
	if ( $on( 'cfturnstile_woo_checkout' ) || $on( 'cfturnstile_woo_checkout_pay' ) ) {
		$row( 'cfturnstile_woo_checkout', $yes, '—', __( 'not protected', 'lynbro-antispam-guard' ) );
		$notes[] = __( 'Simple Cloudflare Turnstile was on the WooCommerce checkout. Lynbro Anti-Spam deliberately leaves the checkout alone: a false positive there costs a sale.', 'lynbro-antispam-guard' );
	}
	$notes[] = __( 'Contact Form 7 forms with the [cf7-simple-turnstile] tag: the tag prints nothing once Simple Cloudflare Turnstile is deactivated, and Lynbro Anti-Spam adds its own widget to the form.', 'lynbro-antispam-guard' );

	// Allow lists.
	$ips = lynbro_antispam_sct_lines( $sct['cfturnstile_whitelist_ips'] ?? '' );
	if ( $ips ) {
		$new['allowlist'] = lynbro_antispam_sanitize_list( implode( "\n", array_merge( lynbro_antispam_sct_lines( $current['allowlist'] ?? '' ), $ips ) ) );
		$row( 'cfturnstile_whitelist_ips', implode( ', ', $ips ), 'allowlist', implode( ', ', $ips ) );
	}
	$agents = lynbro_antispam_sct_lines( $sct['cfturnstile_whitelist_agents'] ?? '' );
	if ( $agents ) {
		$new['allow_agents'] = lynbro_antispam_sanitize_list( implode( "\n", array_merge( lynbro_antispam_sct_lines( $current['allow_agents'] ?? '' ), $agents ) ) );
		$row( 'cfturnstile_whitelist_agents', implode( ', ', $agents ), 'allow_agents', implode( ', ', $agents ) );
	}
	// The old switch skipped only the challenge for signed-in users; our
	// skip_logged_in skips every check, so it is not changed by the import.
	if ( $on( 'cfturnstile_whitelist_users' ) ) {
		$row( 'cfturnstile_whitelist_users', $yes, 'skip_logged_in', $left );
		$notes[] = __( 'Simple Cloudflare Turnstile skipped the challenge for signed-in users. "Skip visitors who are signed in" here skips all checks, not only the challenge, so the import does not change it; set it yourself under Where to guard.', 'lynbro-antispam-guard' );
	}

	// Messages and fail-safe.
	$message = trim( (string) ( $sct['cfturnstile_error_message'] ?? '' ) );
	if ( '' !== $message && '' === (string) ( $current['message'] ?? '' ) ) {
		$new['message'] = sanitize_text_field( $message );
		$row( 'cfturnstile_error_message', $message, 'message', $new['message'] );
	}
	if ( $on( 'cfturnstile_failover' ) || '' !== (string) ( $sct['cfturnstile_failsafe_type'] ?? '' ) ) {
		$notes[] = __( 'Fail-safe: when Cloudflare cannot be reached, Lynbro Anti-Spam always lets the visitor through on its local checks, so the failover setting is not needed.', 'lynbro-antispam-guard' );
	}

	return array(
		'options' => $new,
		'rows'    => $rows,
		'notes'   => $notes,
	);
}

/**
 * Lines of a textarea option, trimmed, no blanks.
 *
 * @param mixed $raw Raw value.
 * @return string[]
 */
function lynbro_antispam_sct_lines( $raw ) {
	$out = array();
	foreach ( preg_split( '/\R/', (string) $raw ) as $line ) {
		$line = trim( sanitize_text_field( $line ) );
		if ( '' !== $line ) {
			$out[] = $line;
		}
	}
	return $out;
}

/**
 * Show a key only partly.
 *
 * @param string $key  Key.
 * @param int    $keep How many leading characters to show.
 * @return string
 */
function lynbro_antispam_sct_mask( $key, $keep ) {
	$key = (string) $key;
	return substr( $key, 0, $keep ) . str_repeat( '•', max( 4, min( 12, strlen( $key ) - $keep ) ) );
}

/**
 * Apply the import (admin-post handler).
 *
 * @return void
 */
function lynbro_antispam_handle_sct_import() {
	if ( ! current_user_can( 'manage_options' ) ) {
		wp_die( esc_html__( 'You do not have sufficient permissions to access this page.', 'lynbro-antispam-guard' ) );
	}
	check_admin_referer( 'lynbro_antispam_sct_import' );
	$plan  = lynbro_antispam_sct_plan( lynbro_antispam_sct_read(), lynbro_antispam_options() );
	$clean = lynbro_antispam_sanitize_options( $plan['options'] );
	update_option( LYNBRO_ANTISPAM_OPTION, $clean );
	lynbro_antispam_flush_options_cache();
	update_option( 'lynbro_antispam_sct_imported', time(), false );
	wp_safe_redirect( admin_url( 'admin.php?page=lynbro-antispam-settings&lynbro_as_imported=1#lynbro-as-import' ) );
	exit;
}
add_action( 'admin_post_lynbro_antispam_sct_import', 'lynbro_antispam_handle_sct_import' );
