<?php
/**
 * WordPress login, registration and lost-password forms.
 *
 * On all three, a "hold for review" is treated as a pass: only an outright
 * block stops the attempt. There is nowhere to hold an account sign-up the way
 * a comment waits in moderation, so "held" here would really mean "refused",
 * and refusing is how you lock a real person out of their own site — or out of
 * ever creating an account, if their browser does not run our script. The
 * volume case is covered by the rate limiter, and anything that genuinely looks
 * automated (a filled honeypot, a throwaway address with no token) clears the
 * block threshold on its own.
 *
 * @package LynbroAntiSpam
 */

defined( 'ABSPATH' ) || exit;

/**
 * Our fields on the core auth forms.
 *
 * @return void
 */
function lynbro_antispam_auth_fields() {
	lynbro_antispam_fields();
}
if ( lynbro_antispam_option( 'protect_login' ) ) {
	add_action( 'login_form', 'lynbro_antispam_auth_fields' );
}
if ( lynbro_antispam_option( 'protect_register' ) ) {
	add_action( 'register_form', 'lynbro_antispam_auth_fields' );
}
if ( lynbro_antispam_option( 'protect_lostpass' ) ) {
	add_action( 'lostpassword_form', 'lynbro_antispam_auth_fields' );
}

/**
 * Roles whose sign-in is not scored once the password is right.
 *
 * Owner-chosen (`auth_skip_roles`; default administrator, shop manager, editor
 * and the two Amelia staff roles). The Amelia roles only count while Amelia is
 * active, so a leftover role from an uninstalled booking plugin opens nothing.
 *
 * @return string[]
 */
function lynbro_antispam_auth_skip_roles() {
	$roles  = (array) lynbro_antispam_option( 'auth_skip_roles', array() );
	$amelia = defined( 'AMELIA_VERSION' ) || class_exists( 'AmeliaBooking\\Plugin', false );
	if ( ! $amelia ) {
		$roles = array_diff( $roles, array( 'wpamelia-provider', 'wpamelia-manager', 'wpamelia-customer' ) );
	}
	return array_values( array_map( 'strval', $roles ) );
}

/**
 * Should a sign-in with the right password still be scored?
 *
 * Not for an administrator. By the time we run, the password has already
 * checked out, so the score can only be about the connection — and an owner
 * who signs in from a VPN, a hosting proxy or a fresh browser without our
 * token used to get a "held" entry on every visit, doubling the activity log
 * next to the ordinary sign-in line, for nothing anyone could act on. Guessing
 * passwords is what a limiter like Lynbro Login Guard is for; it runs before
 * the password is checked, which is where that belongs.
 *
 * @param mixed $user The account the credentials matched, if any.
 * @return bool
 */
function lynbro_antispam_login_needs_scoring( $user ) {
	$skip = $user instanceof WP_User && ( user_can( $user, 'manage_options' ) || array_intersect( isset( $user->roles ) ? (array) $user->roles : array(), lynbro_antispam_auth_skip_roles() ) );
	/**
	 * Filter whether a correctly authenticated sign-in is scored at all.
	 *
	 * @param bool  $score Whether to score it.
	 * @param mixed $user  The matched account.
	 */
	return (bool) apply_filters( 'lynbro_antispam_score_login', ! $skip, $user );
}

/**
 * Guard a login attempt.
 *
 * @param null|WP_User|WP_Error $user     Result so far.
 * @param string                $username Submitted username.
 * @return null|WP_User|WP_Error
 */
function lynbro_antispam_check_login( $user, $username ) {
	if ( ! lynbro_antispam_option( 'protect_login' ) ) {
		return $user;
	}
	// Nothing posted means this is an internal authenticate() call, not a form.
	if ( empty( $_POST ) ) { // phpcs:ignore WordPress.Security.NonceVerification.Missing -- presence check only; core handles the login nonce.
		return $user;
	}
	if ( is_wp_error( $user ) ) {
		return $user; // Credentials already failed; no need to score.
	}
	if ( ! lynbro_antispam_login_needs_scoring( $user ) ) {
		return $user;
	}

	$result = lynbro_antispam_guard(
		array(
			'source'  => 'wp-login',
			'author'  => (string) $username,
			'email'   => is_email( $username ) ? $username : '',
			'content' => '',
		)
	);
	if ( lynbro_antispam_is_blocked( $result ) ) {
		return new WP_Error( 'lynbro_antispam_blocked', esc_html( lynbro_antispam_refusal_message( $result ) ) );
	}
	return $user;
}
add_filter( 'authenticate', 'lynbro_antispam_check_login', 30, 2 );

/**
 * Guard a registration.
 *
 * @param WP_Error $errors Errors so far.
 * @param string   $login  Submitted login.
 * @param string   $email  Submitted e-mail.
 * @return WP_Error
 */
function lynbro_antispam_check_register( $errors, $login, $email ) {
	if ( ! lynbro_antispam_option( 'protect_register' ) ) {
		return $errors;
	}
	$result = lynbro_antispam_guard(
		array(
			'source'  => 'wp-register',
			'author'  => (string) $login,
			'email'   => (string) $email,
			'content' => (string) $login,
		)
	);
	if ( lynbro_antispam_is_blocked( $result ) ) {
		$errors->add( 'lynbro_antispam_blocked', esc_html( lynbro_antispam_refusal_message( $result ) ) );
	}
	return $errors;
}
add_filter( 'registration_errors', 'lynbro_antispam_check_register', 20, 3 );

/**
 * Guard a lost-password request.
 *
 * @param WP_Error $errors Errors so far.
 * @return WP_Error
 */
function lynbro_antispam_check_lostpassword( $errors ) {
	if ( ! lynbro_antispam_option( 'protect_lostpass' ) ) {
		return $errors;
	}
	// phpcs:ignore WordPress.Security.NonceVerification.Missing -- core verifies the lost-password nonce; we only read the address to score it.
	$login = isset( $_POST['user_login'] ) ? sanitize_text_field( wp_unslash( $_POST['user_login'] ) ) : '';
	// Staff locked out of their password must always be able to reset it.
	$account = '' !== $login ? get_user_by( is_email( $login ) ? 'email' : 'login', $login ) : false;
	if ( $account && ! lynbro_antispam_login_needs_scoring( $account ) ) {
		return $errors;
	}
	$result = lynbro_antispam_guard(
		array(
			'source'  => 'wp-lostpassword',
			'author'  => $login,
			'email'   => is_email( $login ) ? $login : '',
			'content' => '',
		)
	);
	if ( lynbro_antispam_is_blocked( $result ) ) {
		$errors->add( 'lynbro_antispam_blocked', esc_html( lynbro_antispam_refusal_message( $result ) ) );
	}
	return $errors;
}
add_action( 'lostpassword_post', 'lynbro_antispam_check_lostpassword' );
