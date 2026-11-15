<?php
/**
 * Elementor Pro forms.
 *
 * @package LynbroAntiSpam
 */

defined( 'ABSPATH' ) || exit;

/**
 * Judge an Elementor form submission.
 *
 * @param object $record       Form record.
 * @param object $ajax_handler Elementor's AJAX handler.
 * @return void
 */
function lynbro_antispam_elementor_validate( $record, $ajax_handler ) {
	$values = array();
	$email  = '';
	if ( is_object( $record ) && method_exists( $record, 'get' ) ) {
		foreach ( (array) $record->get( 'fields' ) as $field ) {
			$value = isset( $field['value'] ) ? $field['value'] : '';
			if ( is_scalar( $value ) ) {
				$values[] = (string) $value;
			}
			if ( ! $email && isset( $field['type'] ) && 'email' === $field['type'] && is_string( $value ) ) {
				$email = $value;
			}
		}
	}

	$result = lynbro_antispam_guard(
		array(
			'source' => 'elementor',
			'form'   => ( is_object( $record ) && method_exists( $record, 'get_form_settings' ) ) ? (string) $record->get_form_settings( 'form_name' ) : '',
			'email'  => $email,
			'fields' => $values,
		)
	);

	if ( ! lynbro_antispam_is_blocked( $result ) && ! lynbro_antispam_is_held( $result ) ) {
		return;
	}
	if ( ! is_object( $ajax_handler ) ) {
		return;
	}
	$message = lynbro_antispam_refusal_message( $result );
	if ( method_exists( $ajax_handler, 'add_error_message' ) ) {
		$ajax_handler->add_error_message( $message );
	}
	// add_error_message() only changes the wording of the response; the
	// submission is refused only once the handler has been told it failed.
	if ( method_exists( $ajax_handler, 'set_success' ) ) {
		$ajax_handler->set_success( false );
	}
}
add_action( 'elementor_pro/forms/validation', 'lynbro_antispam_elementor_validate', 20, 2 );

/**
 * Our fields inside the rendered Elementor form.
 *
 * @param string $content Widget markup.
 * @param object $widget  Widget instance.
 * @return string
 */
function lynbro_antispam_elementor_fields( $content, $widget = null ) {
	if ( ! is_object( $widget ) || ! method_exists( $widget, 'get_name' ) || 'form' !== $widget->get_name() ) {
		return $content;
	}
	return str_replace(
		'<div class="elementor-field-group elementor-column elementor-field-type-submit',
		lynbro_antispam_fields_markup() . '<div class="elementor-field-group elementor-column elementor-field-type-submit',
		$content
	);
}
add_filter( 'elementor/widget/render_content', 'lynbro_antispam_elementor_fields', 20, 2 );
