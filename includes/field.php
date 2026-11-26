<?php
/**
 * The fields we add to a protected form, and the script that fills them.
 *
 * Three things go into every guarded form: a honeypot nobody can see, an empty
 * token field, and — only if the owner chose a provider — the challenge widget
 * (Turnstile, reCAPTCHA v3 or hCaptcha).
 * The token is filled in by JavaScript from the REST endpoint, which keeps the
 * markup itself perfectly cacheable.
 *
 * @package LynbroAntiSpam
 */

defined( 'ABSPATH' ) || exit;

/**
 * The hidden fields, as markup.
 *
 * Safe to call more than once for the same form: the script renders the
 * challenge widget into the first placeholder of a form only, and removes the
 * rest. Pass the same `$form` key from two places to keep the second
 * placeholder out of the markup altogether.
 *
 * @param bool   $with_challenge Include the challenge widget when a provider is
 *                               active. (Named $with_turnstile before 0.2.0.)
 * @param string $form           Optional form key, e.g. "contact".
 * @return string
 */
function lynbro_antispam_fields_markup( $with_challenge = true, $form = '' ) {
	if ( lynbro_antispam_switched_off() ) {
		return '';
	}
	lynbro_antispam_enqueue_public();

	$markup = sprintf(
		'<div class="lynbro-as-fields"><label class="lynbro-as-hp" aria-hidden="true">%1$s<input type="text" name="%2$s" value="" tabindex="-1" autocomplete="off" /></label><input type="hidden" name="%3$s" value="" class="lynbro-as-token" /></div>',
		esc_html__( 'Leave this field empty', 'lynbro-antispam-guard' ),
		esc_attr( lynbro_antispam_honeypot_name() ),
		esc_attr( lynbro_antispam_token_name() )
	);

	if ( $with_challenge ) {
		$markup .= lynbro_antispam_challenge_markup( $form );
	}
	return $markup;
}

/**
 * Print the hidden fields.
 *
 * @param bool   $with_challenge Include the challenge widget when a provider is active.
 * @param string $form           Optional form key, see lynbro_antispam_fields_markup().
 * @return void
 */
function lynbro_antispam_fields( $with_challenge = true, $form = '' ) {
	echo wp_kses(
		lynbro_antispam_fields_markup( $with_challenge, $form ),
		array(
			'div'   => array(
				'class'             => true,
				'data-provider'     => true,
				'data-lynbro-as-id' => true,
			),
			'label' => array(
				'class'       => true,
				'aria-hidden' => true,
			),
			'input' => array(
				'type'              => true,
				'name'              => true,
				'value'             => true,
				'tabindex'          => true,
				'autocomplete'      => true,
				'class'             => true,
				'data-provider'     => true,
				'data-lynbro-as-id' => true,
			),
		)
	);
}

/**
 * Register and enqueue the public assets. Safe to call repeatedly.
 *
 * @return void
 */
function lynbro_antispam_enqueue_public() {
	if ( wp_script_is( 'lynbro-antispam', 'enqueued' ) ) {
		return;
	}
	wp_enqueue_style(
		'lynbro-antispam',
		LYNBRO_ANTISPAM_URL . 'public/antispam.css',
		array(),
		lynbro_antispam_asset_ver( 'public/antispam.css' )
	);
	wp_style_add_data( 'lynbro-antispam', 'path', LYNBRO_ANTISPAM_DIR . 'public/antispam.css' ); // Printed inline by WordPress when small.
	wp_enqueue_script(
		'lynbro-antispam',
		LYNBRO_ANTISPAM_URL . 'public/antispam.js',
		array(),
		lynbro_antispam_asset_ver( 'public/antispam.js' ),
		array(
			'in_footer' => true,
			'strategy'  => 'defer',
		)
	);
	wp_localize_script(
		'lynbro-antispam',
		'lynbroAntiSpam',
		array(
			'endpoint'  => esc_url_raw( rest_url( 'lynbro-antispam/v1/token' ) ),
			'field'     => lynbro_antispam_token_name(),
			'challenge' => lynbro_antispam_challenge_script_settings(),
		)
	);
	lynbro_antispam_challenge_enqueue();
}

/**
 * The message shown when a submission is refused.
 *
 * @param array<string,mixed>|null $result Optional result, so the message can
 *                                         name the reason for a site that wants it.
 * @return string
 */
function lynbro_antispam_refusal_message( $result = null ) {
	$custom = trim( (string) lynbro_antispam_option( 'message' ) );
	if ( '' !== $custom ) {
		return $custom;
	}
	unset( $result );
	return __( 'We could not accept this submission because it looked automated. Please try again, or contact us another way.', 'lynbro-antispam-guard' );
}
