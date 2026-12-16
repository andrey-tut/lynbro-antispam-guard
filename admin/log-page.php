<?php
/**
 * The log screen.
 *
 * The point of this page is the "Not spam" button. Every anti-spam tool makes
 * mistakes; the ones people resent are the ones that make a mistake invisibly.
 *
 * @package LynbroAntiSpam
 */

defined( 'ABSPATH' ) || exit;

/**
 * Handle a row action before anything is printed.
 *
 * @return void
 */
function lynbro_antispam_handle_log_actions() {
	// phpcs:ignore WordPress.Security.NonceVerification.Recommended -- the nonce is checked below, once we know an action was asked for.
	if ( ! isset( $_GET['page'] ) || 'lynbro-antispam-log' !== $_GET['page'] ) {
		return;
	}
	if ( ! current_user_can( 'manage_options' ) ) {
		return;
	}
	// phpcs:ignore WordPress.Security.NonceVerification.Recommended -- ditto.
	$action = isset( $_GET['as_action'] ) ? sanitize_key( wp_unslash( $_GET['as_action'] ) ) : '';
	if ( '' === $action ) {
		return;
	}
	$id = isset( $_GET['id'] ) ? absint( wp_unslash( $_GET['id'] ) ) : 0; // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- ditto.
	check_admin_referer( 'lynbro_antispam_log_' . $action . '_' . $id );

	$notice = '';
	switch ( $action ) {
		case 'release':
			if ( lynbro_antispam_log_release( $id ) ) {
				$notice = 'released';
			}
			break;
		case 'delete':
			lynbro_antispam_log_delete( array( $id ) );
			$notice = 'deleted';
			break;
		case 'clear':
			lynbro_antispam_log_truncate();
			$notice = 'cleared';
			break;
		case 'forward':
			$notice = lynbro_antispam_log_forward( $id ) ? 'forwarded' : 'forward_failed';
			break;
		case 'export':
			lynbro_antispam_log_export_csv( lynbro_antispam_log_view_args() );
			exit;
	}
	// Back to the exact view they were triaging: releasing one row on page three
	// of the held list should not dump them at the top of an unfiltered log.
	$back = array_merge(
		array(
			'page'      => 'lynbro-antispam-log',
			'as_notice' => $notice,
		),
		lynbro_antispam_log_view_args()
	);
	if ( 'clear' === $action ) {
		unset( $back['paged'] ); // Nothing left to page through.
	}
	wp_safe_redirect( add_query_arg( $back, admin_url( 'admin.php' ) ) );
	exit;
}
add_action( 'admin_init', 'lynbro_antispam_handle_log_actions' );

/**
 * Send one logged message to the signed-in admin's own inbox.
 *
 * A held form message never reached anyone: the form plugin treated it as
 * spam and sent nothing. This puts it where the admin answers customers, with
 * Reply-To set to the sender, so answering is one click in their mail program.
 * Only ever on the admin's own click, and only to their own address.
 *
 * @param int $id Row id.
 * @return bool Whether wp_mail() accepted it.
 */
function lynbro_antispam_log_forward( $id ) {
	$row  = lynbro_antispam_log_get( $id );
	$user = wp_get_current_user();
	if ( ! $row || ! $user || ! is_email( $user->user_email ) || '' === trim( (string) $row->excerpt ) ) {
		return false;
	}
	$site   = wp_specialchars_decode( get_bloginfo( 'name' ), ENT_QUOTES );
	$sender = $row->author ? $row->author : ( $row->email ? $row->email : $row->ip );
	/* translators: 1: site name, 2: sender name or address. */
	$subject = sprintf( __( '[%1$s] Held message from %2$s', 'lynbro-antispam-guard' ), $site, $sender );

	$row_time = strtotime( (string) $row->created_at . ' UTC' );
	$lines    = array(
		/* translators: %s: date and time the message arrived. */
		sprintf( __( 'This message was held by Lynbro Antispam Guard on %s, so the form did not send it to you. You asked for it from the Anti-Spam log.', 'lynbro-antispam-guard' ), $row_time ? wp_date( get_option( 'date_format' ) . ' H:i', $row_time ) : $row->created_at ),
		'',
		/* translators: %s: sender name and address. */
		sprintf( __( 'From: %s', 'lynbro-antispam-guard' ), trim( $row->author . ( $row->email ? ' <' . $row->email . '>' : '' ) ) ),
		/* translators: %s: form plugin and form id. */
		sprintf( __( 'Form: %s', 'lynbro-antispam-guard' ), trim( $row->source . ' ' . $row->form ) ),
		'',
		(string) $row->excerpt,
	);
	$headers  = array();
	if ( $row->email && is_email( $row->email ) ) {
		$name      = preg_replace( '/[\r\n"<>]+/', ' ', (string) $row->author );
		$headers[] = 'Reply-To: ' . ( '' !== trim( $name ) ? '"' . trim( $name ) . '" ' : '' ) . '<' . $row->email . '>';
	}
	return (bool) wp_mail( $user->user_email, $subject, implode( "\n", $lines ), $headers );
}

/**
 * Stream the log (the current filter and search) as a CSV file.
 *
 * Cells that a spreadsheet would read as a formula get a leading apostrophe,
 * so a message that starts with "=" stays text when the file is opened.
 *
 * @param array<string,string|int> $view Current filter and search.
 * @return void
 */
function lynbro_antispam_log_export_csv( $view ) {
	$verdict = isset( $view['verdict'] ) ? (string) $view['verdict'] : 'stopped';
	$data    = lynbro_antispam_log_query(
		array(
			'verdict'  => 'all' === $verdict ? '' : $verdict,
			'search'   => isset( $view['s'] ) ? (string) $view['s'] : '',
			'paged'    => 1,
			'per_page' => 5000,
		)
	);

	nocache_headers();
	header( 'Content-Type: text/csv; charset=utf-8' );
	header( 'Content-Disposition: attachment; filename=lynbro-antispam-log-' . gmdate( 'Y-m-d' ) . '.csv' );

	$cell = function ( $value ) {
		$value = (string) $value;
		return ( '' !== $value && ! is_numeric( $value ) && false !== strpos( "=+-@\t\r", $value[0] ) ) ? "'" . $value : $value;
	};
	$out  = fopen( 'php://output', 'w' ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fopen -- streaming a download to the browser, not touching the file system.
	fwrite( $out, "\xEF\xBB\xBF" ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fwrite -- UTF-8 mark so spreadsheets read æøå correctly.
	fputcsv( $out, array( 'time_utc', 'source', 'form', 'verdict', 'score', 'ip', 'email', 'name', 'reasons', 'message', 'put_back' ), ',', '"', '\\' );
	foreach ( $data['rows'] as $row ) {
		fputcsv(
			$out,
			array_map(
				$cell,
				array(
					$row->created_at,
					$row->source,
					$row->form,
					$row->verdict,
					$row->score,
					$row->ip,
					$row->email,
					$row->author,
					lynbro_antispam_reasons_text( $row->reasons ),
					$row->excerpt,
					$row->released ? 'yes' : 'no',
				)
			),
			',',
			'"',
			'\\'
		);
	}
	fclose( $out ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fclose -- see fopen above.
}

/**
 * The filter, search and page the admin is currently looking at.
 *
 * Read-only navigation state, carried through row actions so the screen comes
 * back where it was.
 *
 * @return array<string,string|int>
 */
function lynbro_antispam_log_view_args() {
	$args = array();
	// phpcs:disable WordPress.Security.NonceVerification.Recommended -- read-only listing state, used only to rebuild the same view.
	if ( isset( $_GET['verdict'] ) ) {
		$args['verdict'] = sanitize_key( wp_unslash( $_GET['verdict'] ) );
	}
	if ( isset( $_GET['s'] ) && '' !== $_GET['s'] ) {
		$args['s'] = sanitize_text_field( wp_unslash( $_GET['s'] ) );
	}
	if ( isset( $_GET['paged'] ) && absint( wp_unslash( $_GET['paged'] ) ) > 1 ) {
		$args['paged'] = absint( wp_unslash( $_GET['paged'] ) );
	}
	// phpcs:enable
	return $args;
}

/**
 * A nonced action URL for one row, keeping the current view.
 *
 * @param string $action Action name.
 * @param int    $id     Row id.
 * @return string
 */
function lynbro_antispam_log_action_url( $action, $id = 0 ) {
	return wp_nonce_url(
		add_query_arg(
			array_merge(
				array(
					'page'      => 'lynbro-antispam-log',
					'as_action' => $action,
					'id'        => (int) $id,
				),
				lynbro_antispam_log_view_args()
			),
			admin_url( 'admin.php' )
		),
		'lynbro_antispam_log_' . $action . '_' . (int) $id
	);
}

/**
 * Render the log.
 *
 * @return void
 */
function lynbro_antispam_render_log_page() {
	if ( ! current_user_can( 'manage_options' ) ) {
		wp_die( esc_html__( 'You do not have permission to view this page.', 'lynbro-antispam-guard' ) );
	}

	// phpcs:disable WordPress.Security.NonceVerification.Recommended -- read-only filters on a listing screen.
	$verdict = isset( $_GET['verdict'] ) ? sanitize_key( wp_unslash( $_GET['verdict'] ) ) : 'stopped';
	$search  = isset( $_GET['s'] ) ? sanitize_text_field( wp_unslash( $_GET['s'] ) ) : '';
	$paged   = isset( $_GET['paged'] ) ? max( 1, absint( wp_unslash( $_GET['paged'] ) ) ) : 1;
	$notice  = isset( $_GET['as_notice'] ) ? sanitize_key( wp_unslash( $_GET['as_notice'] ) ) : '';
	// phpcs:enable

	$per_page = 25;
	$data     = lynbro_antispam_log_query(
		array(
			'verdict'  => 'all' === $verdict ? '' : $verdict,
			'search'   => $search,
			'paged'    => $paged,
			'per_page' => $per_page,
		)
	);
	$pages    = (int) ceil( $data['total'] / $per_page );

	$notices = array(
		'released'       => __( 'Put back, and the sender was added to your allow list.', 'lynbro-antispam-guard' ),
		'deleted'        => __( 'Entry deleted.', 'lynbro-antispam-guard' ),
		'cleared'        => __( 'The log is empty.', 'lynbro-antispam-guard' ),
		'forwarded'      => __( 'Sent to your own e-mail address. Answering it replies to the sender.', 'lynbro-antispam-guard' ),
		'forward_failed' => __( 'The message could not be sent. Check that this site can send e-mail.', 'lynbro-antispam-guard' ),
	);
	$failed  = array( 'forward_failed' );

	// The bubble on the menu counts held form messages since this visit.
	lynbro_antispam_mark_log_seen();
	?>
	<div class="wrap lynbro-wrap">
		<h1><?php esc_html_e( 'Anti-Spam log', 'lynbro-antispam-guard' ); ?></h1>
		<?php lynbro_antispam_tabs( 'lynbro-antispam-log' ); ?>

		<?php if ( isset( $notices[ $notice ] ) ) : ?>
			<div class="notice <?php echo in_array( $notice, $failed, true ) ? 'notice-error' : 'notice-success'; ?> is-dismissible"><p><?php echo esc_html( $notices[ $notice ] ); ?></p></div>
		<?php endif; ?>

		<form method="get" class="lynbro-as-filters">
			<input type="hidden" name="page" value="lynbro-antispam-log" />
			<label class="screen-reader-text" for="lynbro-as-verdict"><?php esc_html_e( 'Show which verdicts', 'lynbro-antispam-guard' ); ?></label>
			<select name="verdict" id="lynbro-as-verdict">
				<option value="stopped" <?php selected( $verdict, 'stopped' ); ?>><?php esc_html_e( 'Stopped (refused and held)', 'lynbro-antispam-guard' ); ?></option>
				<option value="all" <?php selected( $verdict, 'all' ); ?>><?php esc_html_e( 'Every verdict', 'lynbro-antispam-guard' ); ?></option>
				<option value="block" <?php selected( $verdict, 'block' ); ?>><?php esc_html_e( 'Refused', 'lynbro-antispam-guard' ); ?></option>
				<option value="review" <?php selected( $verdict, 'review' ); ?>><?php esc_html_e( 'Held', 'lynbro-antispam-guard' ); ?></option>
				<option value="allow" <?php selected( $verdict, 'allow' ); ?>><?php esc_html_e( 'Passed', 'lynbro-antispam-guard' ); ?></option>
			</select>
			<label class="screen-reader-text" for="lynbro-as-search"><?php esc_html_e( 'Search the log', 'lynbro-antispam-guard' ); ?></label>
			<input type="search" name="s" id="lynbro-as-search" value="<?php echo esc_attr( $search ); ?>"
				placeholder="<?php esc_attr_e( 'e-mail, name, address or text', 'lynbro-antispam-guard' ); ?>" />
			<?php submit_button( __( 'Filter', 'lynbro-antispam-guard' ), 'secondary', '', false ); ?>
			<?php if ( $data['total'] > 0 ) : ?>
				<a class="button" href="<?php echo esc_url( lynbro_antispam_log_action_url( 'export' ) ); ?>"><?php esc_html_e( 'Download CSV', 'lynbro-antispam-guard' ); ?></a>
			<?php endif; ?>
			<a class="button button-link-delete lynbro-as-clear"
				href="<?php echo esc_url( lynbro_antispam_log_action_url( 'clear' ) ); ?>"
				onclick="return confirm( '<?php echo esc_js( __( 'Delete every entry in the log?', 'lynbro-antispam-guard' ) ); ?>' );">
				<?php esc_html_e( 'Empty the log', 'lynbro-antispam-guard' ); ?>
			</a>
		</form>

		<?php if ( 'review' === $verdict || 'stopped' === $verdict ) : ?>
			<p class="description"><?php esc_html_e( 'A held comment waits under Comments → Pending. A held contact-form message was not sent to you by the form — open it here, then send it to your own inbox or reply to the sender.', 'lynbro-antispam-guard' ); ?></p>
		<?php endif; ?>

		<div class="lynbro-as-scroll" role="region" tabindex="0" aria-label="<?php esc_attr_e( 'Anti-Spam log', 'lynbro-antispam-guard' ); ?>">
		<table class="widefat striped lynbro-as-log">
			<thead>
				<tr>
					<th><?php esc_html_e( 'When', 'lynbro-antispam-guard' ); ?></th>
					<th><?php esc_html_e( 'Where from', 'lynbro-antispam-guard' ); ?></th>
					<th><?php esc_html_e( 'Sender', 'lynbro-antispam-guard' ); ?></th>
					<th><?php esc_html_e( 'Verdict', 'lynbro-antispam-guard' ); ?></th>
					<th><?php esc_html_e( 'Why', 'lynbro-antispam-guard' ); ?></th>
					<th><?php esc_html_e( 'Actions', 'lynbro-antispam-guard' ); ?></th>
				</tr>
			</thead>
			<tbody>
			<?php if ( ! $data['rows'] ) : ?>
				<tr><td colspan="6">
					<?php
					if ( '' !== $search ) {
						printf(
							/* translators: %s: the search term. */
							esc_html__( 'Nothing in the log matches “%s”.', 'lynbro-antispam-guard' ),
							esc_html( $search )
						);
					} elseif ( 'allow' === $verdict ) {
						esc_html_e( 'Nothing has passed through the guard yet.', 'lynbro-antispam-guard' );
					} elseif ( 'all' === $verdict ) {
						esc_html_e( 'The log is empty. It fills up as submissions arrive.', 'lynbro-antispam-guard' );
					} else {
						esc_html_e( 'Nothing has been stopped. Switch the filter to "Every verdict" to see what passed.', 'lynbro-antispam-guard' );
					}
					?>
				</td></tr>
			<?php endif; ?>
			<?php foreach ( $data['rows'] as $row ) : ?>
				<?php
				$reasons = json_decode( (string) $row->reasons, true );
				$reasons = is_array( $reasons ) ? $reasons : array();
				$labels  = array(
					'block'  => __( 'Refused', 'lynbro-antispam-guard' ),
					'review' => __( 'Held', 'lynbro-antispam-guard' ),
					'allow'  => __( 'Passed', 'lynbro-antispam-guard' ),
				);
				?>
				<?php $row_class = 'lynbro-as-row lynbro-as-' . $row->verdict . ( $row->released ? ' lynbro-as-released' : '' ); ?>
				<tr class="<?php echo esc_attr( $row_class ); ?>">
					<?php
					// wp_date(), not get_date_from_gmt(): the latter formats through
					// PHP and leaves the month name in English on a Danish site.
					$row_time = strtotime( (string) $row->created_at . ' UTC' );
					?>
					<td data-label="<?php esc_attr_e( 'When', 'lynbro-antispam-guard' ); ?>"><?php echo esc_html( $row_time ? wp_date( get_option( 'date_format' ) . ' H:i', $row_time ) : (string) $row->created_at ); ?></td>
					<td data-label="<?php esc_attr_e( 'Where from', 'lynbro-antispam-guard' ); ?>">
						<?php echo esc_html( $row->source ); ?>
						<?php if ( $row->form ) : ?>
							<br /><span class="description"><?php echo esc_html( $row->form ); ?></span>
						<?php endif; ?>
					</td>
					<td data-label="<?php esc_attr_e( 'Sender', 'lynbro-antispam-guard' ); ?>">
						<?php echo esc_html( $row->author ? $row->author : '—' ); ?>
						<?php if ( $row->email ) : ?>
							<br /><span class="description"><?php echo esc_html( $row->email ); ?></span>
						<?php endif; ?>
						<?php if ( $row->ip ) : ?>
							<br /><span class="description"><?php echo esc_html( $row->ip ); ?></span>
						<?php endif; ?>
					</td>
					<td data-label="<?php esc_attr_e( 'Verdict', 'lynbro-antispam-guard' ); ?>">
						<strong><?php echo esc_html( isset( $labels[ $row->verdict ] ) ? $labels[ $row->verdict ] : $row->verdict ); ?></strong><br />
						<span class="description">
							<?php
							printf(
								/* translators: %d: spam points scored. */
								esc_html( _n( '%d point', '%d points', (int) $row->score, 'lynbro-antispam-guard' ) ),
								(int) $row->score
							);
							?>
						</span>
						<?php if ( $row->released ) : ?>
							<br /><span class="description"><?php esc_html_e( 'put back', 'lynbro-antispam-guard' ); ?></span>
						<?php endif; ?>
					</td>
					<td data-label="<?php esc_attr_e( 'Why', 'lynbro-antispam-guard' ); ?>">
						<?php if ( ! $reasons ) : ?>
							—
						<?php else : ?>
							<ul class="lynbro-as-reasons-list">
							<?php foreach ( $reasons as $reason ) : ?>
								<?php
								// The label is rendered here rather than read from the row, so
								// the log reads in the admin's language even for entries that
								// were written while a visitor was browsing in another one.
								$code  = isset( $reason['code'] ) ? (string) $reason['code'] : '';
								$known = lynbro_antispam_reason_label( $code );
								$text  = ( $known !== $code || '' === $code )
									? $known
									: ( isset( $reason['label'] ) ? (string) $reason['label'] : $code );
								?>
								<li>
									<?php echo esc_html( $text ); ?>
									<?php if ( ! empty( $reason['detail'] ) ) : ?>
										<span class="description">(<?php echo esc_html( $reason['detail'] ); ?>)</span>
									<?php endif; ?>
								</li>
							<?php endforeach; ?>
							</ul>
						<?php endif; ?>
						<?php if ( $row->excerpt ) : ?>
							<?php $is_form = lynbro_antispam_is_form_source( $row->source ); ?>
							<details<?php echo ( $is_form && 'review' === $row->verdict && ! $row->released ) ? ' open' : ''; ?>><summary><?php esc_html_e( 'What was sent', 'lynbro-antispam-guard' ); ?></summary>
								<pre class="lynbro-as-excerpt"><?php echo esc_html( (string) $row->excerpt ); ?></pre>
							</details>
						<?php endif; ?>
					</td>
					<td data-label="<?php esc_attr_e( 'Actions', 'lynbro-antispam-guard' ); ?>">
						<?php if ( ! $row->released && 'allow' !== $row->verdict ) : ?>
							<a href="<?php echo esc_url( lynbro_antispam_log_action_url( 'release', (int) $row->id ) ); ?>">
								<?php esc_html_e( 'Not spam', 'lynbro-antispam-guard' ); ?>
							</a><br />
						<?php endif; ?>
						<?php if ( 'allow' !== $row->verdict && lynbro_antispam_is_form_source( $row->source ) && '' !== trim( (string) $row->excerpt ) ) : ?>
							<a href="<?php echo esc_url( lynbro_antispam_log_action_url( 'forward', (int) $row->id ) ); ?>">
								<?php esc_html_e( 'Send to my inbox', 'lynbro-antispam-guard' ); ?>
							</a><br />
						<?php endif; ?>
						<?php if ( 'allow' !== $row->verdict && $row->email && is_email( $row->email ) ) : ?>
							<a href="<?php echo esc_url( 'mailto:' . $row->email . '?subject=' . rawurlencode( wp_specialchars_decode( get_bloginfo( 'name' ), ENT_QUOTES ) ) ); ?>">
								<?php esc_html_e( 'Reply by e-mail', 'lynbro-antispam-guard' ); ?>
							</a><br />
						<?php endif; ?>
						<a class="lynbro-as-delete" href="<?php echo esc_url( lynbro_antispam_log_action_url( 'delete', (int) $row->id ) ); ?>">
							<?php esc_html_e( 'Delete', 'lynbro-antispam-guard' ); ?>
						</a>
					</td>
				</tr>
			<?php endforeach; ?>
			</tbody>
		</table>
		</div>

		<?php if ( $pages > 1 ) : ?>
			<div class="tablenav"><div class="tablenav-pages">
				<?php
				echo wp_kses_post(
					paginate_links(
						array(
							'base'      => add_query_arg( 'paged', '%#%', remove_query_arg( array( 'as_notice', 'paged' ) ) ),
							'format'    => '',
							'current'   => $paged,
							'total'     => $pages,
							'prev_text' => '&laquo;',
							'next_text' => '&raquo;',
						)
					)
				);
				?>
			</div></div>
		<?php endif; ?>
	</div>
	<?php
}
