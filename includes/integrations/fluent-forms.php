<?php
/**
 * Fluent Forms.
 *
 * @package LynbroAntiSpam
 */

defined( 'ABSPATH' ) || exit;

/**
 * Our fields just above the submit button.
 *
 * Fluent Forms renders through do_action() inside an output buffer, not through
 * a filter — a callback that returns markup here has its return value thrown
 * away, which is how the honeypot and the token silently went missing.
 *
 * @param array $submit_button Submit button configuration.
 * @param mixed $form          Form object.
 * @return void
 */
function lynbro_antispam_fluent_fields( $submit_button = null, $form = null ) {
	unset( $submit_button, $form );
	lynbro_antispam_fields();
}
/*
 * Fluent Forms 5.0 renamed every hook to the fluentform/* form, and fires the
 * old name only when something is listening — so hooking both would print our
 * fields twice on a modern install.
 */
if ( defined( 'FLUENTFORM_VERSION' ) && version_compare( FLUENTFORM_VERSION, '5.0', '<' ) ) {
	add_action( 'fluentform_render_item_submit_button', 'lynbro_antispam_fluent_fields', 9, 2 );
} else {
	add_action( 'fluentform/render_item_submit_button', 'lynbro_antispam_fluent_fields', 9, 2 );
}

/**
 * Judge a Fluent Forms submission before it is stored.
 *
 * @param array $insert_data Data about to be inserted.
 * @param array $data        Raw submitted values.
 * @param mixed $form        Form object.
 * @return void
 */
function lynbro_antispam_fluent_check( $insert_data, $data = array(), $form = null ) {
	unset( $insert_data );
	// Fluent Forms submits over AJAX with the whole form serialised into one
	// "data" parameter, so $_POST holds nothing we planted: our token and
	// honeypot only exist in the array handed to this hook, and have to be
	// passed on explicitly as the posted values.
	$posted = array();
	$values = array();
	foreach ( (array) $data as $key => $value ) {
		$key = (string) $key;
		if ( is_array( $value ) ) {
			$value = implode( ' ', array_filter( $value, 'is_scalar' ) );
		}
		if ( ! is_scalar( $value ) ) {
			continue;
		}
		$posted[ $key ] = (string) $value;
		// Its own bookkeeping — nonce, referer, embedded post id — travels in the
		// same payload and is not something a visitor wrote. Scoring it would put
		// a nonce in the log where the message should be.
		if ( '' === $key || '_' === $key[0] ) {
			continue;
		}
		$values[ $key ] = (string) $value;
	}
	$sender = lynbro_antispam_guess_sender( $values );

	$form_id = ( is_object( $form ) && isset( $form->id ) ) ? (int) $form->id : 0;
	$result  = lynbro_antispam_guard(
		array(
			'source' => 'fluentform',
			'form'   => $form_id ? 'fluentform-' . $form_id : '',
			'email'  => $sender['email'],
			'author' => $sender['author'],
			'fields' => $values,
			'post'   => $posted,
		)
	);

	if ( lynbro_antispam_is_blocked( $result ) || lynbro_antispam_is_held( $result ) ) {
		$message = lynbro_antispam_refusal_message( $result );
		// The shape Fluent Forms' own front-end reads: a top-level "errors" map
		// keyed by field name, which it prints next to the form.
		wp_send_json(
			array(
				'errors'  => array( 'lynbro-antispam' => array( $message ) ),
				'message' => $message,
			),
			422
		);
	}
}
// A do_action, not a filter: the return value is ignored, and a refused
// submission never comes back from wp_send_json() anyway.
add_action( 'fluentform/before_insert_submission', 'lynbro_antispam_fluent_check', 20, 3 );
