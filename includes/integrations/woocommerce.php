<?php
/**
 * WooCommerce: account registration, login, lost password.
 *
 * Checkout is deliberately left alone. A shopper who has filled a cart, entered
 * an address and reached for their card is not a spam risk worth the chance of
 * refusing a paying order — and a false positive there costs a sale, not a
 * comment. Registration follows the same rule as the core one: only an outright
 * block turns someone away, because a shop that will not let a customer create
 * an account has already lost the sale.
 *
 * @package LynbroAntiSpam
 */

defined( 'ABSPATH' ) || exit;

/**
 * Our fields on the WooCommerce account forms.
 *
 * @return void
 */
function lynbro_antispam_woo_fields() {
	lynbro_antispam_fields();
}
add_action( 'woocommerce_register_form', 'lynbro_antispam_woo_fields' );
add_action( 'woocommerce_login_form', 'lynbro_antispam_woo_fields' );
add_action( 'woocommerce_lostpassword_form', 'lynbro_antispam_woo_fields' );

/**
 * Judge a WooCommerce registration.
 *
 * Mind the argument order: WooCommerce passes the *password* third and the
 * e-mail fourth. Taking three arguments here scores the password as if it were
 * an address — and writes it, in clear, into the log.
 *
 * @param WP_Error $errors   Errors so far.
 * @param string   $username Submitted username.
 * @param string   $password Submitted password. Never read, never logged.
 * @param string   $email    Submitted e-mail.
 * @return WP_Error
 */
function lynbro_antispam_woo_register( $errors, $username = '', $password = '', $email = '' ) {
	unset( $password );
	$result = lynbro_antispam_guard(
		array(
			'source'  => 'woo-register',
			'author'  => (string) $username,
			'email'   => (string) $email,
			'content' => (string) $username,
		)
	);
	if ( lynbro_antispam_is_blocked( $result ) ) {
		$errors->add( 'lynbro_antispam_blocked', esc_html( lynbro_antispam_refusal_message( $result ) ) );
	}
	return $errors;
}
add_filter( 'woocommerce_process_registration_errors', 'lynbro_antispam_woo_register', 20, 4 );
