<?php
/**
 * WordPress comments.
 *
 * A blocked comment is refused with a message; a held one goes to the moderation
 * queue rather than being thrown away, because a comment that merely looks odd
 * still deserves a human glance.
 *
 * @package LynbroAntiSpam
 */

defined( 'ABSPATH' ) || exit;

/**
 * Add our fields to the comment form.
 *
 * @return void
 */
function lynbro_antispam_comment_fields() {
	lynbro_antispam_fields();
}
add_action( 'comment_form_after_fields', 'lynbro_antispam_comment_fields' );
add_action( 'comment_form_logged_in_after', 'lynbro_antispam_comment_fields' );

/**
 * Judge a comment before WordPress stores it.
 *
 * @param array<string,mixed> $commentdata Comment being submitted.
 * @return array<string,mixed>
 */
function lynbro_antispam_check_comment( $commentdata ) {
	$result = lynbro_antispam_guard(
		array(
			'source'  => 'comment',
			'form'    => isset( $commentdata['comment_post_ID'] ) ? 'post-' . (int) $commentdata['comment_post_ID'] : '',
			'email'   => isset( $commentdata['comment_author_email'] ) ? $commentdata['comment_author_email'] : '',
			'author'  => isset( $commentdata['comment_author'] ) ? $commentdata['comment_author'] : '',
			'content' => isset( $commentdata['comment_content'] ) ? $commentdata['comment_content'] : '',
		)
	);

	if ( lynbro_antispam_is_blocked( $result ) ) {
		wp_die(
			esc_html( lynbro_antispam_refusal_message( $result ) ),
			esc_html__( 'Comment not accepted', 'lynbro-antispam-guard' ),
			array(
				'response'  => 403,
				'back_link' => true,
			)
		);
	}

	$GLOBALS['lynbro_antispam_comment_verdict'] = $result['verdict'];
	return $commentdata;
}
add_filter( 'preprocess_comment', 'lynbro_antispam_check_comment', 20 );

/**
 * Send a held comment to moderation.
 *
 * @param int|string $approved    Approval state decided so far.
 * @param array      $commentdata Comment data.
 * @return int|string
 */
function lynbro_antispam_comment_approval( $approved, $commentdata ) {
	unset( $commentdata );
	if ( 'spam' === $approved || 'trash' === $approved ) {
		return $approved;
	}
	if ( isset( $GLOBALS['lynbro_antispam_comment_verdict'] ) && 'review' === $GLOBALS['lynbro_antispam_comment_verdict'] ) {
		return 0; // Hold for moderation.
	}
	return $approved;
}
add_filter( 'pre_comment_approved', 'lynbro_antispam_comment_approval', 20, 2 );
