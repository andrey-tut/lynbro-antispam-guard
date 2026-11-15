<?php
/**
 * The attempt log.
 *
 * One table, one row per checked submission that was not simply waved through.
 * It exists so that the answer to "why did my customer's message vanish?" is a
 * sentence on screen rather than a shrug — and so a wrong call can be undone.
 *
 * @package LynbroAntiSpam
 */

defined( 'ABSPATH' ) || exit;

/**
 * Fully-qualified log table name.
 *
 * @return string
 */
function lynbro_antispam_table() {
	global $wpdb;
	return $wpdb->prefix . 'lynbro_antispam_log';
}

/**
 * Create or update the log table.
 *
 * @return void
 */
function lynbro_antispam_create_table() {
	global $wpdb;
	require_once ABSPATH . 'wp-admin/includes/upgrade.php';

	$table   = lynbro_antispam_table();
	$collate = $wpdb->get_charset_collate();

	$sql = "CREATE TABLE {$table} (
		id bigint(20) unsigned NOT NULL AUTO_INCREMENT,
		created_at datetime NOT NULL,
		source varchar(40) NOT NULL DEFAULT '',
		form varchar(100) NOT NULL DEFAULT '',
		verdict varchar(10) NOT NULL DEFAULT '',
		score smallint(6) NOT NULL DEFAULT 0,
		ip varchar(45) NOT NULL DEFAULT '',
		email varchar(200) NOT NULL DEFAULT '',
		author varchar(200) NOT NULL DEFAULT '',
		content_hash char(64) NOT NULL DEFAULT '',
		excerpt text NULL,
		reasons text NULL,
		released tinyint(1) NOT NULL DEFAULT 0,
		PRIMARY KEY  (id),
		KEY created_at (created_at),
		KEY ip_created (ip(45), created_at),
		KEY hash_created (content_hash, created_at),
		KEY verdict (verdict)
	) {$collate};";

	dbDelta( $sql );
}

/**
 * Record a checked submission.
 *
 * @param array<string,mixed> $result Result from lynbro_antispam_evaluate().
 * @return int Inserted row id, or 0 when logging is off or the insert failed.
 */
function lynbro_antispam_log_result( $result ) {
	if ( ! lynbro_antispam_option( 'log_enabled' ) ) {
		return 0;
	}
	if ( 'allow' === $result['verdict'] && ! lynbro_antispam_option( 'log_allowed' ) ) {
		// Still record the fingerprint and address, or duplicate and rate-limit
		// checks would only ever see traffic that already looked bad.
		$result['reasons'] = array();
	}

	global $wpdb;
	$context = $result['context'];
	$reasons = array();
	foreach ( (array) $result['reasons'] as $reason ) {
		$reasons[] = array(
			'code'   => $reason['code'],
			'label'  => $reason['label'],
			'points' => (int) $reason['points'],
			'detail' => (string) $reason['detail'],
		);
	}

	$ok = $wpdb->insert( // phpcs:ignore WordPress.DB.DirectDatabaseQuery -- own table, no core API for it.
		lynbro_antispam_table(),
		array(
			'created_at'   => current_time( 'mysql', true ),
			'source'       => substr( (string) $context['source'], 0, 40 ),
			'form'         => substr( (string) $context['form'], 0, 100 ),
			'verdict'      => substr( (string) $result['verdict'], 0, 10 ),
			'score'        => (int) $result['score'],
			'ip'           => lynbro_antispam_option( 'store_ip' ) ? substr( (string) $context['ip'], 0, 45 ) : '',
			'email'        => substr( (string) $context['email'], 0, 200 ),
			'author'       => substr( (string) $context['author'], 0, 200 ),
			'content_hash' => lynbro_antispam_content_hash( $context['content'] ),
			'excerpt'      => lynbro_antispam_log_text( $context ),
			'reasons'      => wp_json_encode( $reasons ),
			'released'     => 0,
		),
		array( '%s', '%s', '%s', '%s', '%d', '%s', '%s', '%s', '%s', '%s', '%s', '%d' )
	);
	return $ok ? (int) $wpdb->insert_id : 0;
}

/**
 * Held form messages that arrived since the current admin last opened the log.
 *
 * Counted for the menu bubble only. Looks back at most 14 days, so an admin
 * who never opens the log is not shown a number that only grows.
 *
 * @return int
 */
function lynbro_antispam_unseen_held_count() {
	static $count = null;
	if ( null !== $count ) {
		return $count;
	}
	$count = 0;
	if ( ! lynbro_antispam_option( 'log_enabled' ) || lynbro_antispam_switched_off() ) {
		return $count;
	}
	$since = gmdate( 'Y-m-d H:i:s', time() - 14 * DAY_IN_SECONDS );
	$seen  = (string) get_user_meta( get_current_user_id(), 'lynbro_antispam_log_seen', true );
	if ( '' !== $seen && $seen > $since ) {
		$since = $seen;
	}
	global $wpdb;
	// phpcs:ignore WordPress.DB.DirectDatabaseQuery -- own table; counted once per admin page view.
	$rows = $wpdb->get_col(
		$wpdb->prepare(
			'SELECT source FROM %i WHERE verdict = %s AND released = 0 AND created_at > %s ORDER BY id DESC LIMIT 100',
			lynbro_antispam_table(),
			'review',
			$since
		)
	);
	foreach ( (array) $rows as $source ) {
		if ( lynbro_antispam_is_form_source( $source ) ) {
			++$count;
		}
	}
	return $count;
}

/**
 * Remember that the current admin has looked at the log.
 *
 * @return void
 */
function lynbro_antispam_mark_log_seen() {
	update_user_meta( get_current_user_id(), 'lynbro_antispam_log_seen', gmdate( 'Y-m-d H:i:s' ) );
}

/**
 * Log rows for one e-mail address, for the personal data exporter.
 *
 * @param string $email    Address.
 * @param int    $page     1-based page.
 * @param int    $per_page Rows per page.
 * @return object[]
 */
function lynbro_antispam_log_for_email( $email, $page = 1, $per_page = 100 ) {
	global $wpdb;
	$per_page = max( 1, (int) $per_page );
	$offset   = max( 0, ( (int) $page - 1 ) * $per_page );
	// phpcs:ignore WordPress.DB.DirectDatabaseQuery -- own table; privacy tools request.
	$rows = $wpdb->get_results(
		$wpdb->prepare(
			'SELECT * FROM %i WHERE email = %s ORDER BY id ASC LIMIT %d OFFSET %d',
			lynbro_antispam_table(),
			strtolower( (string) $email ),
			$per_page,
			$offset
		)
	);
	return is_array( $rows ) ? $rows : array();
}

/**
 * Delete every log row for one e-mail address, for the personal data eraser.
 *
 * @param string $email Address.
 * @return int Rows deleted.
 */
function lynbro_antispam_log_erase_email( $email ) {
	global $wpdb;
	// phpcs:ignore WordPress.DB.DirectDatabaseQuery -- own table; privacy tools request.
	return (int) $wpdb->delete( lynbro_antispam_table(), array( 'email' => strtolower( (string) $email ) ), array( '%s' ) );
}

/**
 * How many times this fingerprint arrived in the last N minutes.
 *
 * @param string $hash    Content hash.
 * @param int    $minutes Look-back window.
 * @return int
 */
function lynbro_antispam_log_count_hash( $hash, $minutes ) {
	if ( '' === $hash ) {
		return 0;
	}
	global $wpdb;
	$since = gmdate( 'Y-m-d H:i:s', time() - ( max( 1, (int) $minutes ) * MINUTE_IN_SECONDS ) );
	$table = lynbro_antispam_table();
	// phpcs:disable WordPress.DB.DirectDatabaseQuery -- our own table; there is no core API for it.
	return (int) $wpdb->get_var(
		$wpdb->prepare(
			'SELECT COUNT(*) FROM %i WHERE content_hash = %s AND created_at >= %s AND released = 0',
			$table,
			$hash,
			$since
		)
	);
	// phpcs:enable
}

/**
 * How many submissions arrived from this address in the last N minutes.
 *
 * @param string $ip      Client address.
 * @param int    $minutes Look-back window.
 * @return int
 */
function lynbro_antispam_log_count_ip( $ip, $minutes ) {
	if ( '' === $ip ) {
		return 0;
	}
	global $wpdb;
	$since = gmdate( 'Y-m-d H:i:s', time() - ( max( 1, (int) $minutes ) * MINUTE_IN_SECONDS ) );
	$table = lynbro_antispam_table();
	// phpcs:disable WordPress.DB.DirectDatabaseQuery -- our own table; there is no core API for it.
	return (int) $wpdb->get_var(
		$wpdb->prepare(
			'SELECT COUNT(*) FROM %i WHERE ip = %s AND created_at >= %s',
			$table,
			$ip,
			$since
		)
	);
	// phpcs:enable
}

/**
 * A page of log rows for the admin screen.
 *
 * @param array<string,mixed> $args verdict, source, search, paged, per_page.
 * @return array{rows:array<int,object>,total:int}
 */
function lynbro_antispam_log_query( $args = array() ) {
	global $wpdb;
	$args = wp_parse_args(
		$args,
		array(
			'verdict'  => 'stopped',
			'source'   => '',
			'search'   => '',
			'paged'    => 1,
			'per_page' => 25,
		)
	);

	// One static query whose conditions switch themselves off with an empty
	// value — `( %s = '' OR … )` — so the SQL is a literal and every value,
	// the table name included, is a placeholder. No clause is ever assembled.
	if ( 'stopped' === $args['verdict'] ) {
		// The default view: what the guard acted on. Everything it waved through
		// is still recorded, but burying twenty refusals under two hundred
		// uneventful rows helps nobody.
		$verdicts = array( 'block', 'review' );
	} elseif ( in_array( $args['verdict'], array( 'block', 'review', 'allow' ), true ) ) {
		$verdicts = array( $args['verdict'], $args['verdict'] );
	} else {
		$verdicts = array( '', '' );
	}
	$source   = substr( (string) $args['source'], 0, 40 );
	$search   = (string) $args['search'];
	$like     = '' !== $search ? '%' . $wpdb->esc_like( $search ) . '%' : '';
	$table    = lynbro_antispam_table();
	$per_page = max( 1, min( 5000, (int) $args['per_page'] ) );
	$offset   = max( 0, ( (int) $args['paged'] - 1 ) * $per_page );

	// phpcs:disable WordPress.DB.DirectDatabaseQuery -- our own table; no core API for it.
	$total = (int) $wpdb->get_var(
		$wpdb->prepare(
			"SELECT COUNT(*) FROM %i WHERE ( %s = '' OR verdict IN ( %s, %s ) ) AND ( %s = '' OR source = %s ) AND ( %s = '' OR email LIKE %s OR author LIKE %s OR ip LIKE %s OR excerpt LIKE %s )",
			$table,
			$verdicts[0],
			$verdicts[0],
			$verdicts[1],
			$source,
			$source,
			$like,
			$like,
			$like,
			$like,
			$like
		)
	);
	$rows  = $wpdb->get_results(
		$wpdb->prepare(
			"SELECT * FROM %i WHERE ( %s = '' OR verdict IN ( %s, %s ) ) AND ( %s = '' OR source = %s ) AND ( %s = '' OR email LIKE %s OR author LIKE %s OR ip LIKE %s OR excerpt LIKE %s ) ORDER BY created_at DESC, id DESC LIMIT %d OFFSET %d",
			$table,
			$verdicts[0],
			$verdicts[0],
			$verdicts[1],
			$source,
			$source,
			$like,
			$like,
			$like,
			$like,
			$like,
			$per_page,
			$offset
		)
	);
	// phpcs:enable

	return array(
		'rows'  => is_array( $rows ) ? $rows : array(),
		'total' => $total,
	);
}

/**
 * One row by id.
 *
 * @param int $id Row id.
 * @return object|null
 */
function lynbro_antispam_log_get( $id ) {
	global $wpdb;
	$table = lynbro_antispam_table();
	// phpcs:ignore WordPress.DB.DirectDatabaseQuery -- our own table; both the name and the id are prepared.
	return $wpdb->get_row( $wpdb->prepare( 'SELECT * FROM %i WHERE id = %d', $table, (int) $id ) );
}

/**
 * Mark a row released — the owner says this one was a real person.
 *
 * The row stays in the log (released rows no longer count towards duplicate
 * detection) and the sender is added to the allow list so the same visitor is
 * not stopped twice.
 *
 * @param int  $id           Row id.
 * @param bool $add_to_allow Also add the sender to the allow list.
 * @return bool
 */
function lynbro_antispam_log_release( $id, $add_to_allow = true ) {
	global $wpdb;
	$row = lynbro_antispam_log_get( $id );
	if ( ! $row ) {
		return false;
	}
	$wpdb->update( lynbro_antispam_table(), array( 'released' => 1 ), array( 'id' => (int) $id ), array( '%d' ), array( '%d' ) ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery -- own table.

	if ( $add_to_allow ) {
		$entry = $row->email ? $row->email : $row->ip;
		if ( $entry ) {
			$options = lynbro_antispam_options();
			$list    = lynbro_antispam_list( 'allowlist' );
			if ( ! in_array( strtolower( $entry ), $list, true ) ) {
				$list[]               = strtolower( $entry );
				$options['allowlist'] = implode( "\n", $list );
				update_option( LYNBRO_ANTISPAM_OPTION, $options );
				lynbro_antispam_flush_options_cache();
			}
		}
	}
	return true;
}

/**
 * Delete log rows.
 *
 * @param int[] $ids Row ids.
 * @return int Rows deleted.
 */
function lynbro_antispam_log_delete( $ids ) {
	$ids = array_filter( array_map( 'absint', (array) $ids ) );
	if ( ! $ids ) {
		return 0;
	}
	global $wpdb;
	$table   = lynbro_antispam_table();
	$deleted = 0;
	// One call per id through the core API rather than an assembled IN () list:
	// the log screen deletes a single row at a time, so there is nothing to gain
	// from hand-writing SQL that a reader then has to verify.
	foreach ( $ids as $id ) {
		$deleted += (int) $wpdb->delete( $table, array( 'id' => $id ), array( '%d' ) ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery -- our own table.
	}
	return $deleted;
}

/**
 * Empty the log.
 *
 * @return void
 */
function lynbro_antispam_log_truncate() {
	global $wpdb;
	$table = lynbro_antispam_table();
	// phpcs:ignore WordPress.DB.DirectDatabaseQuery -- our own table, passed as a prepared identifier.
	$wpdb->query( $wpdb->prepare( 'DELETE FROM %i', $table ) );
}

/**
 * Drop rows past the retention window. Runs daily.
 *
 * @return int Rows removed.
 */
function lynbro_antispam_prune_log() {
	global $wpdb;
	$days  = max( 1, (int) lynbro_antispam_option( 'log_retention_days' ) );
	$since = gmdate( 'Y-m-d H:i:s', time() - ( $days * DAY_IN_SECONDS ) );
	$table = lynbro_antispam_table();
	// phpcs:ignore WordPress.DB.DirectDatabaseQuery -- our own table; both the name and the cut-off are prepared.
	return (int) $wpdb->query( $wpdb->prepare( 'DELETE FROM %i WHERE created_at < %s', $table, $since ) );
}
