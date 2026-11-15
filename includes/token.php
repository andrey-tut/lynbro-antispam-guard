<?php
/**
 * Form tokens, the honeypot name and the REST endpoint that issues them.
 *
 * The token is stateless and signed with a per-site secret. It carries the
 * moment the *server* issued it, which is what makes the time trap trustworthy:
 * a bot cannot claim it spent thirty seconds on a form it never opened.
 *
 * It is fetched over REST rather than printed into the page, so a full-page
 * cache can serve the same HTML to everyone without freezing a timestamp into
 * it — the reason time traps are usually the first thing to break behind a CDN.
 *
 * @package LynbroAntiSpam
 */

defined( 'ABSPATH' ) || exit;

/**
 * Name of the hidden token field.
 *
 * @return string
 */
function lynbro_antispam_token_name() {
	return 'lynbro_as_token';
}

/**
 * Name of the honeypot field. Deliberately plausible, so a bot's field-name
 * heuristics fill it in.
 *
 * @return string
 */
function lynbro_antispam_honeypot_name() {
	return 'lynbro_as_website';
}

/**
 * Issue a signed token.
 *
 * Format: base64url( timestamp . "." . hmac ). No personal data, nothing that
 * identifies the visitor — it says only "this page was served at this second".
 *
 * @return string
 */
function lynbro_antispam_issue_token() {
	$now  = time();
	$sig  = hash_hmac( 'sha256', (string) $now, lynbro_antispam_ensure_secret() );
	$data = $now . '.' . $sig;
	return rtrim( strtr( base64_encode( $data ), '+/', '-_' ), '=' ); // phpcs:ignore WordPress.PHP.DiscouragedPHPFunctions.obfuscation_base64_encode -- transport encoding for a signed token, not obfuscation.
}

/**
 * Verify a token and return the second it was issued.
 *
 * @param string $token Token from the form.
 * @return int|false Unix timestamp, or false when missing, forged or expired.
 */
function lynbro_antispam_verify_token( $token ) {
	if ( ! is_string( $token ) || '' === $token || strlen( $token ) > 200 ) {
		return false;
	}
	$padded  = strtr( $token, '-_', '+/' );
	$padded .= str_repeat( '=', ( 4 - strlen( $padded ) % 4 ) % 4 );
	$data    = base64_decode( $padded, true ); // phpcs:ignore WordPress.PHP.DiscouragedPHPFunctions.obfuscation_base64_decode -- transport decoding for our own signed token.
	if ( ! is_string( $data ) || false === strpos( $data, '.' ) ) {
		return false;
	}
	list( $issued, $sig ) = explode( '.', $data, 2 );
	if ( ! ctype_digit( $issued ) ) {
		return false;
	}
	$expected = hash_hmac( 'sha256', $issued, lynbro_antispam_ensure_secret() );
	if ( ! hash_equals( $expected, $sig ) ) {
		return false;
	}
	$issued = (int) $issued;
	$age    = time() - $issued;
	$ttl    = (int) lynbro_antispam_option( 'token_ttl' );
	// A token from the future, or one older than its lifetime, is not usable.
	if ( $age < -300 || $age > $ttl ) {
		return false;
	}
	return $issued;
}

/**
 * Register the token endpoint.
 *
 * @return void
 */
function lynbro_antispam_register_rest() {
	register_rest_route(
		'lynbro-antispam/v1',
		'/token',
		array(
			'methods'             => 'GET',
			'callback'            => 'lynbro_antispam_rest_token',
			'permission_callback' => '__return_true', // Public by design: the form is public.
		)
	);
}
add_action( 'rest_api_init', 'lynbro_antispam_register_rest' );

/**
 * Hand out a token.
 *
 * The response must never be cached, and saying so once is not enough.
 * `Cache-Control: no-store` is a request to the cache, and a great many of them
 * decline it: a stock nginx in front of PHP is routinely configured with
 * `fastcgi_ignore_headers Cache-Control`, and then this route is cached like any
 * other page. We measured exactly that on our own servers.
 *
 * A cached token is worse than no token at all. Every visitor is handed the same
 * one, so the time trap measures the age of the cache entry rather than the time
 * a person spent on the form; and once that entry outlives the token's lifetime,
 * *every* submission on the site starts scoring as "no token" and honest people
 * get held. The overview screen watches for that, but not being cached in the
 * first place is better.
 *
 * So we also send the headers those caches do obey, each addressed to the one
 * that ignores the standard one.
 *
 * @return WP_REST_Response
 */
function lynbro_antispam_rest_token() {
	$response = new WP_REST_Response(
		array(
			'token' => lynbro_antispam_issue_token(),
			'field' => lynbro_antispam_token_name(),
		)
	);
	$response->header( 'Cache-Control', 'no-store, max-age=0, no-cache, must-revalidate' );
	$response->header( 'Pragma', 'no-cache' );
	$response->header( 'X-Accel-Expires', '0' );                 // nginx, which ignores the above.
	$response->header( 'X-LiteSpeed-Cache-Control', 'no-cache' ); // LiteSpeed, likewise.
	return $response;
}
