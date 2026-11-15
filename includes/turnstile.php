<?php
/**
 * Cloudflare Turnstile — the names 0.1.0 used.
 *
 * Turnstile is now one of the providers in challenge.php. These wrappers keep
 * the old function names working for any theme or plugin that called them.
 *
 * @package LynbroAntiSpam
 */

defined( 'ABSPATH' ) || exit;

/**
 * Is Turnstile the active, fully configured provider?
 *
 * @return bool
 */
function lynbro_antispam_turnstile_active() {
	return 'turnstile' === lynbro_antispam_challenge_provider();
}

/**
 * Verify a Turnstile answer with Cloudflare.
 *
 * Same contract as before: an unreachable Cloudflare counts as a pass.
 *
 * @param string $token Value of the cf-turnstile-response field.
 * @param string $ip    Client address.
 * @return array{success:bool,codes:string[]}
 */
function lynbro_antispam_turnstile_verify( $token, $ip = '' ) {
	$result = lynbro_antispam_challenge_verify( 'turnstile', (string) $token, (string) $ip );
	return array(
		'success' => in_array( $result['status'], array( 'pass', 'down' ), true ),
		'codes'   => $result['codes'],
	);
}

/**
 * The engine check under its old name.
 *
 * @param array<string,mixed> $context Context.
 * @return array<string,mixed>|null
 */
function lynbro_antispam_check_turnstile( $context ) {
	return lynbro_antispam_check_challenge( $context );
}

/**
 * Enqueue the provider script.
 *
 * @return void
 */
function lynbro_antispam_turnstile_enqueue() {
	lynbro_antispam_challenge_enqueue();
}

/**
 * Markup for the Turnstile widget (empty when another provider is in use).
 *
 * @return string
 */
function lynbro_antispam_turnstile_markup() {
	return lynbro_antispam_turnstile_active() ? lynbro_antispam_challenge_markup() : '';
}
