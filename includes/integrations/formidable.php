<?php
/**
 * Formidable Forms.
 *
 * Formidable prints a plain <form> and posts it — over AJAX too, when the
 * form is set to submit that way — so our fields travel in $_POST like
 * anywhere else.
 *
 * @package LynbroAntiSpam
 */

defined( 'ABSPATH' ) || exit;

/**
 * Our fields inside the form, before the submit button.
 *
 * @param object $form Form object.
 * @return void
 */
function lynbro_antispam_formidable_fields( $form = null ) {
	$key = ( is_object( $form ) && isset( $form->id ) ) ? 'formidable-' . (int) $form->id : '';
	lynbro_antispam_fields( true, $key );
}
add_action( 'frm_entry_form', 'lynbro_antispam_formidable_fields', 20 );

/**
 * Judge a Formidable submission.
 *
 * Only once the form itself has nothing to complain about: a visitor who
 * missed a required field submits again, and judging every attempt would log
 * the same message twice and count it towards the repeat check.
 *
 * @param array<string,string> $errors Errors so far, keyed by field.
 * @param array<string,mixed>  $values Posted values (item_meta = field id => value).
 * @param array<string,mixed>  $args   Extra arguments.
 * @return array<string,string>
 */
function lynbro_antispam_formidable_validate( $errors, $values = array(), $args = array() ) {
	unset( $args );
	$errors = is_array( $errors ) ? $errors : array();
	if ( $errors || ! is_array( $values ) ) {
		return $errors;
	}
	// A multi-page form validates each page on the way; only the last one is
	// the actual submission.
	foreach ( array_keys( $values ) as $key ) {
		if ( 0 === strpos( (string) $key, 'frm_page_order_' ) ) {
			return $errors;
		}
	}

	$fields = array();
	$meta   = isset( $values['item_meta'] ) && is_array( $values['item_meta'] ) ? $values['item_meta'] : array();
	foreach ( $meta as $field_id => $value ) {
		if ( ! is_numeric( $field_id ) || (int) $field_id < 1 ) {
			continue;
		}
		if ( is_array( $value ) ) {
			$value = implode( ', ', array_filter( $value, 'is_scalar' ) );
		}
		if ( ! is_scalar( $value ) ) {
			continue;
		}
		$name = 'field-' . (int) $field_id;
		if ( class_exists( 'FrmField' ) ) {
			$field = FrmField::getOne( (int) $field_id );
			if ( $field && ! empty( $field->name ) ) {
				$name = (string) $field->name;
			}
			if ( $field && isset( $field->type ) && in_array( $field->type, array( 'password', 'credit_card' ), true ) ) {
				continue;
			}
		}
		$fields[ $name ] = (string) $value;
	}
	$sender  = lynbro_antispam_guess_sender( $fields );
	$form_id = isset( $values['form_id'] ) ? (int) $values['form_id'] : 0;

	$result = lynbro_antispam_guard(
		array(
			'source' => 'formidable',
			'form'   => $form_id ? 'formidable-' . $form_id : '',
			'email'  => $sender['email'],
			'author' => $sender['author'],
			'fields' => $fields,
		)
	);

	if ( lynbro_antispam_is_blocked( $result ) || lynbro_antispam_is_held( $result ) ) {
		// "spam" is the key Formidable uses for its own spam message, shown
		// above the form rather than under a field.
		$errors['spam'] = lynbro_antispam_refusal_message( $result );
	}
	return $errors;
}
add_filter( 'frm_validate_entry', 'lynbro_antispam_formidable_validate', 20, 3 );
