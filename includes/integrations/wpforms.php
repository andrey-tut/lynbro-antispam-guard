<?php
/**
 * WPForms (Lite and full).
 *
 * @package LynbroAntiSpam
 */

defined( 'ABSPATH' ) || exit;

/**
 * Our fields just before the submit button.
 *
 * @param array $form_data Form configuration.
 * @return void
 */
function lynbro_antispam_wpforms_fields( $form_data ) {
	unset( $form_data );
	lynbro_antispam_fields();
}
add_action( 'wpforms_display_submit_before', 'lynbro_antispam_wpforms_fields', 20 );

/**
 * Judge a WPForms submission.
 *
 * @param array $fields    Sanitised field values.
 * @param array $entry     Raw entry.
 * @param array $form_data Form configuration.
 * @return void
 */
function lynbro_antispam_wpforms_process( $fields, $entry, $form_data ) {
	unset( $entry );
	$values = array();
	$email  = '';
	foreach ( (array) $fields as $field ) {
		$value = isset( $field['value'] ) ? $field['value'] : '';
		if ( is_scalar( $value ) ) {
			$values[] = (string) $value;
		}
		if ( ! $email && isset( $field['type'] ) && 'email' === $field['type'] && is_string( $value ) ) {
			$email = $value;
		}
	}

	$form_id = isset( $form_data['id'] ) ? (int) $form_data['id'] : 0;
	$result  = lynbro_antispam_guard(
		array(
			'source' => 'wpforms',
			'form'   => $form_id ? 'wpforms-' . $form_id : '',
			'email'  => $email,
			'fields' => $values,
		)
	);

	if ( lynbro_antispam_is_blocked( $result ) || lynbro_antispam_is_held( $result ) ) {
		wpforms()->process->errors[ $form_id ]['header'] = lynbro_antispam_refusal_message( $result );
	}
}
add_action( 'wpforms_process', 'lynbro_antispam_wpforms_process', 20, 3 );
