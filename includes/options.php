<?php
/**
 * Settings schema, defaults and sanitising.
 *
 * Everything the plugin does is driven by this one option array. There is no
 * hidden state and no remote configuration: a site owner can export it, read it
 * and put it back.
 *
 * @package LynbroAntiSpam
 */

defined( 'ABSPATH' ) || exit;

define( 'LYNBRO_ANTISPAM_OPTION', 'lynbro_antispam_options' );
define( 'LYNBRO_ANTISPAM_SECRET_OPTION', 'lynbro_antispam_secret' );

/**
 * Default settings.
 *
 * Scores are "spam points". A submission is held for review at `review_at` and
 * refused outright at `block_at`. Defaults are deliberately forgiving: a real
 * visitor who types slowly, or whose browser blocks our script, still gets
 * through, because a false positive costs a customer and a spam comment costs
 * a click.
 *
 * @return array<string,mixed>
 */
function lynbro_antispam_default_options() {
	return array(
		'review_at'           => 4,
		'block_at'            => 7,

		// Local checks — each is independently switchable and independently scored.
		'honeypot'            => 1,
		'honeypot_points'     => 10,
		'timetrap'            => 1,
		'timetrap_seconds'    => 3,
		'timetrap_points'     => 4,
		'token'               => 1,
		'token_points'        => 4,
		'token_ttl'           => 3 * HOUR_IN_SECONDS,
		'links'               => 1,
		'links_max'           => 2,
		'links_points'        => 2,
		'keywords'            => 1,
		'keywords_points'     => 4,
		'keywords_list'       => '',
		'disposable'          => 1,
		'disposable_points'   => 4,
		'html_fields'         => 1,
		'html_points'         => 4,
		'script_names'        => 0,
		'script_allowed'      => 'latin',
		'script_points'       => 4,
		'duplicate'           => 1,
		'duplicate_minutes'   => 60,
		'duplicate_points'    => 5,
		'rate_limit'          => 1,
		'rate_limit_max'      => 12,
		'rate_limit_minutes'  => 10,
		'rate_limit_points'   => 7,
		'no_user_agent'       => 1,
		'no_user_agent_pts'   => 3,

		// Lists. One entry per line. IPs accept CIDR, e-mails accept @domain.
		'allowlist'           => '',
		'denylist'            => '',

		// Where the guard applies.
		'protect_comments'    => 1,
		'protect_login'       => 1,
		'protect_register'    => 1,
		'protect_lostpass'    => 1,
		'protect_forms'       => 1,
		'protect_woo'         => 1,
		'skip_logged_in'      => 1,
		'trust_known'         => 1,
		'trust_points'        => -4,

		// Optional challenge provider on the site owner's own keys. Exactly one
		// can be active: none, turnstile, recaptcha (v3) or hcaptcha.
		'challenge'           => 'none',
		'challenge_theme'     => 'auto',
		'challenge_points'    => 10,
		'challenge_pass_pts'  => -3,
		'challenge_size'      => 'normal',
		'challenge_language'  => 'auto',
		// When the provider's script loads: 'lazy' = when a guarded form comes near the
		// screen, is touched or is sent (keeps ~200 KB of challenge code off pages
		// where nobody uses the form); 'page' = with every page, as before 0.4.2.
		'challenge_load'      => 'lazy',
		// Sign-in forms (login, registration, lost password). A widget that sent
		// no answer counts like a missing form token; a failed answer counts
		// auth_challenge_points, below block_at, so it never blocks on its own
		// (oksana.dk was locked out on 2026-09-09 by exactly that).
		'auth_challenge_points' => 6,
		'auth_skip_roles'     => array( 'administrator', 'shop_manager', 'editor', 'wpamelia-provider', 'wpamelia-manager' ),
		// User-agent substrings (uptime monitors, own scripts) that skip the
		// challenge only. The honeypot and the other local checks still apply.
		'allow_agents'        => '',
		'turnstile_site_key'  => '',
		'turnstile_secret'    => '',
		'recaptcha_site_key'  => '',
		'recaptcha_secret'    => '',
		'recaptcha_threshold' => 0.5,
		'recaptcha_action'    => 'submit',
		'hcaptcha_site_key'   => '',
		'hcaptcha_secret'     => '',

		// Log.
		'log_enabled'         => 1,
		'log_allowed'         => 0,
		'log_retention_days'  => 30,
		'store_ip'            => 1,

		'message'             => '',
	);
}

/**
 * Is the plugin switched off in wp-config.php?
 *
 * `define( 'LYNBRO_ANTISPAM_DISABLE', true );` is the way back for someone who
 * cannot reach the admin screen to change a setting: nothing is guarded, no
 * field is added to any form, and nothing is written to the log, until the
 * line is removed. Deactivating over FTP works too, but loses nothing here.
 *
 * @return bool
 */
function lynbro_antispam_switched_off() {
	return defined( 'LYNBRO_ANTISPAM_DISABLE' ) && LYNBRO_ANTISPAM_DISABLE;
}

/**
 * Current settings, defaults filled in for any key a stored option predates.
 *
 * Cached per request in a global so a save can reset it; the option itself is
 * already cached by WordPress.
 *
 * @return array<string,mixed>
 */
function lynbro_antispam_options() {
	if ( ! isset( $GLOBALS['lynbro_antispam_options_cache'] ) ) {
		$stored                                   = get_option( LYNBRO_ANTISPAM_OPTION, array() );
		$GLOBALS['lynbro_antispam_options_cache'] = wp_parse_args(
			lynbro_antispam_migrate_options( is_array( $stored ) ? $stored : array() ),
			lynbro_antispam_default_options()
		);
	}
	return $GLOBALS['lynbro_antispam_options_cache'];
}

/**
 * Bring settings saved by an older version into the current shape.
 *
 * 0.1.0 had a single Turnstile switch (`turnstile`) with its own theme and
 * points. 0.2.0 has one provider choice. A site that had Turnstile on keeps it
 * on, with the same keys, theme and points. Runs on every read until the
 * migrated array has been saved, so the very first front-end request after an
 * update already behaves as before — no admin visit needed.
 *
 * @param array<string,mixed> $stored Stored settings.
 * @return array<string,mixed>
 */
function lynbro_antispam_migrate_options( $stored ) {
	if ( ! is_array( $stored ) || array_key_exists( 'challenge', $stored ) ) {
		return is_array( $stored ) ? $stored : array();
	}
	if ( ! array_key_exists( 'turnstile', $stored ) && ! array_key_exists( 'turnstile_site_key', $stored ) ) {
		return $stored; // Nothing from 0.1.0 to carry over.
	}
	$stored['challenge'] = ! empty( $stored['turnstile'] ) ? 'turnstile' : 'none';
	$renamed             = array(
		'turnstile_theme'    => 'challenge_theme',
		'turnstile_points'   => 'challenge_points',
		'turnstile_pass_pts' => 'challenge_pass_pts',
	);
	foreach ( $renamed as $old => $new ) {
		if ( array_key_exists( $old, $stored ) && ! array_key_exists( $new, $stored ) ) {
			$stored[ $new ] = $stored[ $old ];
		}
		unset( $stored[ $old ] );
	}
	unset( $stored['turnstile'] );
	return $stored;
}

/**
 * Save migrated settings once, after an update.
 *
 * @return void
 */
function lynbro_antispam_upgrade_options() {
	$stored = get_option( LYNBRO_ANTISPAM_OPTION, false );
	if ( ! is_array( $stored ) ) {
		return;
	}
	$migrated = lynbro_antispam_migrate_options( $stored );
	if ( $migrated !== $stored ) {
		update_option( LYNBRO_ANTISPAM_OPTION, $migrated );
		lynbro_antispam_flush_options_cache();
	}
}

/**
 * One setting.
 *
 * @param string $key     Setting name.
 * @param mixed  $default Fallback when the key is unknown.
 * @return mixed
 */
function lynbro_antispam_option( $key, $default = null ) {
	$options = lynbro_antispam_options();
	return array_key_exists( $key, $options ) ? $options[ $key ] : $default;
}

/**
 * Forget the in-request settings cache. Called after a save and by tests.
 *
 * @return void
 */
function lynbro_antispam_flush_options_cache() {
	unset( $GLOBALS['lynbro_antispam_options_cache'] );
}

/**
 * Sanitise a submitted settings array against the schema.
 *
 * Unknown keys are dropped, integers are clamped to sane ranges and free-text
 * lists are cleaned line by line. Nothing here can hold executable content.
 *
 * @param mixed $input Raw input from the settings form.
 * @return array<string,mixed>
 */
function lynbro_antispam_sanitize_options( $input ) {
	$defaults = lynbro_antispam_default_options();
	$input    = is_array( $input ) ? $input : array();
	$out      = array();

	$ranges = array(
		'review_at'          => array( 1, 100 ),
		'block_at'           => array( 1, 200 ),
		'honeypot_points'    => array( 0, 100 ),
		'timetrap_seconds'   => array( 0, 120 ),
		'timetrap_points'    => array( 0, 100 ),
		'token_points'       => array( 0, 100 ),
		'token_ttl'          => array( 300, DAY_IN_SECONDS ),
		'links_max'          => array( 0, 50 ),
		'links_points'       => array( 0, 100 ),
		'keywords_points'    => array( 0, 100 ),
		'disposable_points'  => array( 0, 100 ),
		'html_points'        => array( 0, 100 ),
		'script_points'      => array( 0, 100 ),
		'duplicate_minutes'  => array( 1, 1440 ),
		'duplicate_points'   => array( 0, 100 ),
		'rate_limit_max'     => array( 1, 500 ),
		'rate_limit_minutes' => array( 1, 1440 ),
		'rate_limit_points'  => array( 0, 100 ),
		'no_user_agent_pts'  => array( 0, 100 ),
		'challenge_points'   => array( 0, 100 ),
		'challenge_pass_pts' => array( -50, 0 ),
		'auth_challenge_points' => array( 0, 100 ),
		'trust_points'       => array( -50, 0 ),
		'log_retention_days' => array( 1, 3650 ),
	);

	foreach ( $defaults as $key => $default ) {
		if ( isset( $ranges[ $key ] ) ) {
			$value       = isset( $input[ $key ] ) ? (int) $input[ $key ] : (int) $default;
			$out[ $key ] = max( $ranges[ $key ][0], min( $ranges[ $key ][1], $value ) );
			continue;
		}
		if ( is_int( $default ) ) { // Remaining integers are 0/1 switches.
			$out[ $key ] = empty( $input[ $key ] ) ? 0 : 1;
			continue;
		}
		switch ( $key ) {
			case 'allowlist':
			case 'denylist':
			case 'keywords_list':
			case 'allow_agents':
				$out[ $key ] = lynbro_antispam_sanitize_list( isset( $input[ $key ] ) ? $input[ $key ] : '' );
				break;
			case 'turnstile_site_key':
			case 'turnstile_secret':
			case 'recaptcha_site_key':
			case 'recaptcha_secret':
			case 'hcaptcha_site_key':
			case 'hcaptcha_secret':
				// Keys never contain spaces; a stray one from copy-paste is the
				// most common reason a provider says "invalid secret".
				$out[ $key ] = preg_replace( '/\s+/', '', sanitize_text_field( isset( $input[ $key ] ) ? $input[ $key ] : '' ) );
				break;
			case 'challenge':
				$provider    = isset( $input[ $key ] ) ? sanitize_key( $input[ $key ] ) : 'none';
				$out[ $key ] = ( 'none' === $provider || lynbro_antispam_challenge_provider_info( $provider ) ) ? $provider : 'none';
				break;
			case 'challenge_theme':
				$theme       = isset( $input[ $key ] ) ? sanitize_key( $input[ $key ] ) : 'auto';
				$out[ $key ] = in_array( $theme, array( 'auto', 'light', 'dark' ), true ) ? $theme : 'auto';
				break;
			case 'challenge_size':
				$size        = isset( $input[ $key ] ) ? sanitize_key( $input[ $key ] ) : 'normal';
				$out[ $key ] = in_array( $size, array( 'normal', 'compact', 'flexible' ), true ) ? $size : 'normal';
				break;
			case 'challenge_load':
				$load        = isset( $input[ $key ] ) ? sanitize_key( $input[ $key ] ) : 'lazy';
				$out[ $key ] = 'page' === $load ? 'page' : 'lazy';
				break;
			case 'challenge_language':
				$lang        = isset( $input[ $key ] ) ? strtolower( (string) $input[ $key ] ) : 'auto';
				$out[ $key ] = preg_match( '/^[a-z]{2,3}(-[a-z]{2,4})?$/', $lang ) ? $lang : 'auto';
				break;
			case 'auth_skip_roles':
				$roles       = isset( $input[ $key ] ) ? (array) $input[ $key ] : array();
				$out[ $key ] = array_values( array_unique( array_filter( array_map( 'sanitize_key', array_map( 'strval', $roles ) ) ) ) );
				break;
			case 'recaptcha_threshold':
				$value       = isset( $input[ $key ] ) && is_numeric( $input[ $key ] ) ? (float) $input[ $key ] : (float) $default;
				$out[ $key ] = round( max( 0.0, min( 1.0, $value ) ), 1 );
				break;
			case 'recaptcha_action':
				// Google allows letters, digits, slashes and underscores.
				$action      = isset( $input[ $key ] ) ? preg_replace( '/[^A-Za-z0-9_\/]/', '', (string) $input[ $key ] ) : '';
				$out[ $key ] = '' !== $action ? substr( $action, 0, 60 ) : 'submit';
				break;
			case 'script_allowed':
				$script      = isset( $input[ $key ] ) ? sanitize_key( $input[ $key ] ) : 'latin';
				$out[ $key ] = in_array( $script, array( 'latin', 'latin_cyrillic', 'any' ), true ) ? $script : 'latin';
				break;
			case 'message':
				$out[ $key ] = sanitize_text_field( isset( $input[ $key ] ) ? $input[ $key ] : '' );
				break;
			default:
				$out[ $key ] = $default;
		}
	}

	// A block threshold below the review threshold would make "review" unreachable.
	if ( $out['block_at'] < $out['review_at'] ) {
		$out['block_at'] = $out['review_at'];
	}

	// "Save and test keys" on the settings screen: test what was just typed.
	if ( function_exists( 'lynbro_antispam_maybe_test_keys' ) ) {
		lynbro_antispam_maybe_test_keys( $out );
	}
	return $out;
}

/**
 * Clean a multi-line list: trim, drop blanks and comments, cap the length.
 *
 * @param string $raw Raw textarea content.
 * @return string Normalised, newline-separated list.
 */
function lynbro_antispam_sanitize_list( $raw ) {
	$lines = preg_split( '/\R/', (string) $raw );
	$out   = array();
	foreach ( (array) $lines as $line ) {
		$line = trim( sanitize_text_field( $line ) );
		if ( '' === $line || 0 === strpos( $line, '#' ) ) {
			continue;
		}
		$key = strtolower( $line );
		if ( ! isset( $out[ $key ] ) ) {
			$out[ $key ] = $line;
		}
		if ( count( $out ) >= 2000 ) {
			break;
		}
	}
	return implode( "\n", array_values( $out ) );
}

/**
 * Read a stored list as an array of lower-cased entries.
 *
 * @param string $key Option key holding a newline-separated list.
 * @return string[]
 */
function lynbro_antispam_list( $key ) {
	$raw = (string) lynbro_antispam_option( $key, '' );
	if ( '' === $raw ) {
		return array();
	}
	$out = array();
	foreach ( preg_split( '/\R/', $raw ) as $line ) {
		$line = strtolower( trim( $line ) );
		if ( '' !== $line ) {
			$out[] = $line;
		}
	}
	return $out;
}

/**
 * The per-site secret used to sign form tokens. Created on activation; rotating
 * it simply invalidates tokens that are already in flight.
 *
 * @return string
 */
function lynbro_antispam_ensure_secret() {
	$secret = get_option( LYNBRO_ANTISPAM_SECRET_OPTION, '' );
	if ( ! is_string( $secret ) || strlen( $secret ) < 32 ) {
		$secret = wp_generate_password( 64, false, false );
		update_option( LYNBRO_ANTISPAM_SECRET_OPTION, $secret, false );
	}
	return $secret;
}
