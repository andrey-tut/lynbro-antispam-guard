<?php
/**
 * Contact Form 7.
 *
 * CF7 has a first-class notion of spam, so a blocked submission is reported
 * through wpcf7_spam rather than as a validation error: the sender sees the
 * form's own spam message and the entry is flagged the way CF7 expects.
 *
 * @package LynbroAntiSpam
 */

defined( 'ABSPATH' ) || exit;

/**
 * Append our fields to every CF7 form.
 *
 * @param string $content Rendered form HTML.
 * @return string
 */
function lynbro_antispam_cf7_fields( $content ) {
	return $content . lynbro_antispam_fields_markup();
}
add_filter( 'wpcf7_form_elements', 'lynbro_antispam_cf7_fields', 20 );

/**
 * Judge a CF7 submission.
 *
 * @param bool   $spam       Whether CF7 already considers this spam.
 * @param object $submission The submission object (CF7 >= 5.8 passes it).
 * @return bool
 */
function lynbro_antispam_cf7_spam( $spam, $submission = null ) {
	if ( $spam ) {
		return true;
	}
	$posted = array();
	if ( ! $submission && class_exists( 'WPCF7_Submission' ) ) {
		$submission = WPCF7_Submission::get_instance();
	}
	if ( $submission && method_exists( $submission, 'get_posted_data' ) ) {
		$posted = (array) $submission->get_posted_data();
	}

	$sender = lynbro_antispam_guess_sender( $posted );

	$form = '';
	if ( function_exists( 'wpcf7_get_current_contact_form' ) ) {
		$contact_form = wpcf7_get_current_contact_form();
		$form         = $contact_form ? 'cf7-' . $contact_form->id() : '';
	}

	$result = lynbro_antispam_guard(
		array(
			'source' => 'cf7',
			'form'   => $form,
			'email'  => $sender['email'],
			'author' => $sender['author'],
			'fields' => $posted,
		)
	);
	return lynbro_antispam_is_blocked( $result ) || lynbro_antispam_is_held( $result );
}
add_filter( 'wpcf7_spam', 'lynbro_antispam_cf7_spam', 20, 2 );
