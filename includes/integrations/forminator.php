<?php
/**
 * Forminator forms.
 *
 * @package LynbroAntiSpam
 */

defined( 'ABSPATH' ) || exit;

/**
 * Our fields inside the submit markup.
 *
 * @param string $html    Submit button markup.
 * @param int    $form_id Form id.
 * @return string
 */
function lynbro_antispam_forminator_fields( $html, $form_id = 0 ) {
	unset( $form_id );
	return lynbro_antispam_fields_markup() . $html;
}
add_filter( 'forminator_render_form_submit_markup', 'lynbro_antispam_forminator_fields', 20, 2 );

/**
 * Judge a Forminator submission.
 *
 * @param array $errors     Errors collected so far.
 * @param int   $form_id    Form id.
 * @param array $field_data Submitted fields.
 * @return array
 */
function lynbro_antispam_forminator_errors( $errors, $form_id = 0, $field_data = array() ) {
	$values = array();
	foreach ( (array) $field_data as $key => $field ) {
		$value = isset( $field['value'] ) ? $field['value'] : $field;
		$name  = isset( $field['name'] ) ? (string) $field['name'] : (string) $key;
		if ( is_scalar( $value ) ) {
			$values[ $name ] = (string) $value;
		}
	}
	$sender = lynbro_antispam_guess_sender( $values );

	$result = lynbro_antispam_guard(
		array(
			'source' => 'forminator',
			'form'   => $form_id ? 'forminator-' . (int) $form_id : '',
			'email'  => $sender['email'],
			'author' => $sender['author'],
			'fields' => $values,
		)
	);

	if ( lynbro_antispam_is_blocked( $result ) || lynbro_antispam_is_held( $result ) ) {
		$errors   = is_array( $errors ) ? $errors : array();
		$errors[] = array( 'lynbro-antispam' => lynbro_antispam_refusal_message( $result ) );
	}
	return $errors;
}
add_filter( 'forminator_custom_form_submit_errors', 'lynbro_antispam_forminator_errors', 20, 3 );
