<?php
/**
 * WordPress privacy tools: suggested policy text, personal data export and
 * erasure for the Anti-Spam log.
 *
 * The log holds a sender's name, e-mail address, IP address and message for a
 * few weeks. Tools → Export Personal Data and Tools → Erase Personal Data find
 * those rows by e-mail address, the same as they find comments.
 *
 * @package LynbroAntiSpam
 */

defined( 'ABSPATH' ) || exit;

/**
 * Offer a paragraph for the site's privacy policy (Settings → Privacy → Policy Guide).
 *
 * @return void
 */
function lynbro_antispam_privacy_policy_content() {
	if ( ! function_exists( 'wp_add_privacy_policy_content' ) ) {
		return;
	}
	$days = max( 1, (int) lynbro_antispam_option( 'log_retention_days' ) );

	$text  = '<p class="privacy-policy-tutorial">' . esc_html__( 'Suggested text. It describes what Lynbro Antispam Guard does with its default settings; check it against your own settings and adjust it before you use it.', 'lynbro-antispam-guard' ) . '</p>';
	$text .= '<p><strong class="privacy-policy-tutorial">' . esc_html__( 'Suggested text:', 'lynbro-antispam-guard' ) . ' </strong>';
	$text .= esc_html(
		sprintf(
			/* translators: %s: number of days the record is kept. */
			_n(
				'To keep spam and automated abuse out of our comments, contact forms and sign-in pages, we check what is sent through them on our own server. For that check we record the time, the form used, the name and e-mail address you entered, your IP address, your message and the result of the check. This record is kept on our own server, is not shared with anyone, and is deleted automatically after %s day.',
				'To keep spam and automated abuse out of our comments, contact forms and sign-in pages, we check what is sent through them on our own server. For that check we record the time, the form used, the name and e-mail address you entered, your IP address, your message and the result of the check. This record is kept on our own server, is not shared with anyone, and is deleted automatically after %s days.',
				$days,
				'lynbro-antispam-guard'
			),
			number_format_i18n( $days )
		)
	) . '</p>';

	if ( 'none' !== (string) lynbro_antispam_option( 'challenge' ) ) {
		$name  = lynbro_antispam_challenge_label( (string) lynbro_antispam_option( 'challenge' ) );
		$text .= '<p>' . esc_html(
			sprintf(
				/* translators: %s: name of the challenge service, e.g. Cloudflare Turnstile. */
				__( 'Our forms also use %s to tell people from scripts. Your browser loads it from that company, and when you send a form our server asks it whether the check was passed, sending your IP address with the question.', 'lynbro-antispam-guard' ),
				$name
			)
		) . '</p>';
	}

	wp_add_privacy_policy_content( __( 'Lynbro Antispam Guard', 'lynbro-antispam-guard' ), wp_kses_post( $text ) );
}
add_action( 'admin_init', 'lynbro_antispam_privacy_policy_content' );

/**
 * Register the exporter.
 *
 * @param array<string,array<string,mixed>> $exporters Registered exporters.
 * @return array<string,array<string,mixed>>
 */
function lynbro_antispam_register_exporter( $exporters ) {
	$exporters['lynbro-antispam'] = array(
		'exporter_friendly_name' => __( 'Anti-Spam log', 'lynbro-antispam-guard' ),
		'callback'               => 'lynbro_antispam_export_personal_data',
	);
	return $exporters;
}
add_filter( 'wp_privacy_personal_data_exporters', 'lynbro_antispam_register_exporter' );

/**
 * Register the eraser.
 *
 * @param array<string,array<string,mixed>> $erasers Registered erasers.
 * @return array<string,array<string,mixed>>
 */
function lynbro_antispam_register_eraser( $erasers ) {
	$erasers['lynbro-antispam'] = array(
		'eraser_friendly_name' => __( 'Anti-Spam log', 'lynbro-antispam-guard' ),
		'callback'             => 'lynbro_antispam_erase_personal_data',
	);
	return $erasers;
}
add_filter( 'wp_privacy_personal_data_erasers', 'lynbro_antispam_register_eraser' );

/**
 * Export the log rows for one e-mail address.
 *
 * @param string $email Address.
 * @param int    $page  1-based page.
 * @return array{data:array<int,array<string,mixed>>,done:bool}
 */
function lynbro_antispam_export_personal_data( $email, $page = 1 ) {
	$per_page = 100;
	$rows     = lynbro_antispam_log_for_email( $email, $page, $per_page );
	$labels   = array(
		'block'  => __( 'Refused', 'lynbro-antispam-guard' ),
		'review' => __( 'Held', 'lynbro-antispam-guard' ),
		'allow'  => __( 'Passed', 'lynbro-antispam-guard' ),
	);
	$data     = array();
	foreach ( $rows as $row ) {
		$items  = array(
			array(
				'name'  => __( 'Time (UTC)', 'lynbro-antispam-guard' ),
				'value' => (string) $row->created_at,
			),
			array(
				'name'  => __( 'Where from', 'lynbro-antispam-guard' ),
				'value' => trim( $row->source . ' ' . $row->form ),
			),
			array(
				'name'  => __( 'Name', 'lynbro-antispam-guard' ),
				'value' => (string) $row->author,
			),
			array(
				'name'  => __( 'E-mail', 'lynbro-antispam-guard' ),
				'value' => (string) $row->email,
			),
			array(
				'name'  => __( 'IP address', 'lynbro-antispam-guard' ),
				'value' => (string) $row->ip,
			),
			array(
				'name'  => __( 'What was sent', 'lynbro-antispam-guard' ),
				'value' => (string) $row->excerpt,
			),
			array(
				'name'  => __( 'Verdict', 'lynbro-antispam-guard' ),
				'value' => isset( $labels[ $row->verdict ] ) ? $labels[ $row->verdict ] : (string) $row->verdict,
			),
			array(
				'name'  => __( 'Why', 'lynbro-antispam-guard' ),
				'value' => lynbro_antispam_reasons_text( $row->reasons ),
			),
		);
		$data[] = array(
			'group_id'    => 'lynbro-antispam',
			'group_label' => __( 'Anti-Spam log', 'lynbro-antispam-guard' ),
			'item_id'     => 'lynbro-antispam-' . (int) $row->id,
			'data'        => array_values(
				array_filter(
					$items,
					function ( $item ) {
						return '' !== $item['value'];
					}
				)
			),
		);
	}
	return array(
		'data' => $data,
		'done' => count( $rows ) < $per_page,
	);
}

/**
 * Erase the log rows for one e-mail address.
 *
 * The allow and deny lists are not touched: an entry there is the site
 * owner's own security decision, kept on the basis of protecting the site,
 * and the response says so when the address is on one of them.
 *
 * @param string $email Address.
 * @param int    $page  1-based page (one pass deletes everything).
 * @return array{items_removed:bool,items_retained:bool,messages:string[],done:bool}
 */
function lynbro_antispam_erase_personal_data( $email, $page = 1 ) {
	unset( $page );
	$removed  = lynbro_antispam_log_erase_email( $email );
	$messages = array();
	$retained = false;
	$needle   = strtolower( trim( (string) $email ) );
	foreach ( array( 'allowlist', 'denylist' ) as $list ) {
		if ( '' !== $needle && in_array( $needle, lynbro_antispam_list( $list ), true ) ) {
			$retained   = true;
			$messages[] = 'allowlist' === $list
				? __( 'The address is on the Anti-Spam allow list. It was kept there; remove it in the Anti-Spam settings if it should go.', 'lynbro-antispam-guard' )
				: __( 'The address is on the Anti-Spam deny list. It was kept there to protect the site; remove it in the Anti-Spam settings if it should go.', 'lynbro-antispam-guard' );
		}
	}
	return array(
		'items_removed'  => $removed > 0,
		'items_retained' => $retained,
		'messages'       => $messages,
		'done'           => true,
	);
}

/**
 * The reasons stored on a row, as one line of text in the admin's language.
 *
 * @param string $json Stored reasons.
 * @return string
 */
function lynbro_antispam_reasons_text( $json ) {
	$reasons = json_decode( (string) $json, true );
	$out     = array();
	foreach ( is_array( $reasons ) ? $reasons : array() as $reason ) {
		$code  = isset( $reason['code'] ) ? (string) $reason['code'] : '';
		$known = lynbro_antispam_reason_label( $code );
		$text  = ( $known !== $code || '' === $code ) ? $known : ( isset( $reason['label'] ) ? (string) $reason['label'] : $code );
		if ( ! empty( $reason['detail'] ) ) {
			$text .= ' (' . $reason['detail'] . ')';
		}
		$out[] = $text;
	}
	return implode( '; ', $out );
}
