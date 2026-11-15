<?php
/**
 * Ninja Forms.
 *
 * Ninja Forms builds the form in the browser and submits it as JSON over
 * AJAX, so nothing we print inside its markup would ever be posted. Instead
 * our fields sit next to the form, a small script copies them into the
 * form's "extra" data when it is submitted, and the check reads them from
 * there. The challenge widget is not offered here: local checks only.
 *
 * @package LynbroAntiSpam
 */

defined( 'ABSPATH' ) || exit;

/**
 * Our fields after the form container.
 *
 * @param int $form_id Form id.
 * @return void
 */
function lynbro_antispam_ninja_forms_fields( $form_id = 0 ) {
	$markup = lynbro_antispam_fields_markup( false );
	if ( '' === $markup ) {
		return;
	}
	wp_enqueue_script(
		'lynbro-antispam-ninja-forms',
		LYNBRO_ANTISPAM_URL . 'public/ninja-forms.js',
		array( 'lynbro-antispam' ),
		lynbro_antispam_asset_ver( 'public/ninja-forms.js' ),
		true
	);
	printf( '<div class="lynbro-as-nf" data-form="%d" hidden>', (int) $form_id );
	lynbro_antispam_fields( false );
	echo '</div>';
}
add_action( 'ninja_forms_after_form_display', 'lynbro_antispam_ninja_forms_fields', 20 );

/**
 * Judge a Ninja Forms submission.
 *
 * @param array<string,mixed> $form_data Submitted form data.
 * @return array<string,mixed>
 */
function lynbro_antispam_ninja_forms_check( $form_data ) {
	if ( ! is_array( $form_data ) ) {
		return $form_data;
	}
	// The form's own validation goes first; judge the clean submission only.
	if ( ! empty( $form_data['errors'] ) && ( ! empty( $form_data['errors']['fields'] ) || ! empty( $form_data['errors']['form'] ) ) ) {
		return $form_data;
	}
	$form_id = isset( $form_data['id'] ) ? (int) $form_data['id'] : 0;

	$fields = array();
	foreach ( isset( $form_data['fields'] ) ? (array) $form_data['fields'] : array() as $field_id => $field ) {
		if ( ! is_array( $field ) || ! array_key_exists( 'value', $field ) ) {
			continue;
		}
		$value = $field['value'];
		if ( is_array( $value ) ) {
			$value = implode( ', ', array_filter( $value, 'is_scalar' ) );
		}
		if ( ! is_scalar( $value ) || '' === trim( (string) $value ) ) {
			continue;
		}
		$id   = isset( $field['id'] ) ? (int) $field['id'] : (int) $field_id;
		$name = isset( $field['key'] ) ? (string) $field['key'] : 'field-' . $id;
		$type = isset( $field['type'] ) ? (string) $field['type'] : '';
		if ( function_exists( 'Ninja_Forms' ) && $form_id && $id && ( ! isset( $field['key'] ) || '' === $type ) ) {
			try {
				$model = Ninja_Forms()->form( $form_id )->field( $id )->get();
				if ( $model ) {
					$key  = (string) $model->get_setting( 'key' );
					$name = '' !== $key ? $key : $name;
					$type = (string) $model->get_setting( 'type' );
				}
			} catch ( Exception $e ) {
				unset( $e ); // Keep the generic name.
			}
		}
		if ( in_array( $type, array( 'submit', 'hr', 'html', 'password', 'passwordconfirm', 'creditcard', 'creditcardnumber', 'creditcardcvc' ), true ) ) {
			continue;
		}
		$fields[ $name ] = (string) $value;
	}

	$posted = array();
	if ( isset( $form_data['extra']['lynbro_antispam'] ) && is_array( $form_data['extra']['lynbro_antispam'] ) ) {
		foreach ( $form_data['extra']['lynbro_antispam'] as $key => $value ) {
			if ( is_scalar( $value ) ) {
				$posted[ sanitize_key( (string) $key ) ] = sanitize_text_field( (string) $value );
			}
		}
	}
	$sender = lynbro_antispam_guess_sender( $fields );

	$result = lynbro_antispam_guard(
		array(
			'source'    => 'ninja-forms',
			'form'      => $form_id ? 'ninja-forms-' . $form_id : '',
			'email'     => $sender['email'],
			'author'    => $sender['author'],
			'fields'    => $fields,
			'post'      => $posted,
			'challenge' => false,
		)
	);

	if ( lynbro_antispam_is_blocked( $result ) || lynbro_antispam_is_held( $result ) ) {
		$message = lynbro_antispam_refusal_message( $result );
		$form_data['errors']['form']['lynbro-antispam'] = $message;
		/**
		 * Whether to answer Ninja Forms' AJAX request right here.
		 *
		 * Ninja Forms reads only field errors back out of this filter; a
		 * form-level error put into $form_data is ignored and the submission
		 * goes through. So the refusal is sent the way Ninja Forms answers
		 * its own refusals — the same JSON shape, which its script shows above
		 * the form — and the request ends. Tests switch this off.
		 *
		 * @param bool $respond Whether to respond and stop.
		 */
		if ( apply_filters( 'lynbro_antispam_ninja_forms_respond', wp_doing_ajax() ) ) {
			wp_send_json(
				array(
					'data'   => array( 'form_id' => isset( $form_data['id'] ) ? $form_data['id'] : $form_id ),
					'errors' => array( 'form' => array( 'lynbro-antispam' => esc_html( $message ) ) ),
					'debug'  => array(),
				)
			);
		}
	}
	return $form_data;
}
add_filter( 'ninja_forms_submit_data', 'lynbro_antispam_ninja_forms_check', 20 );
