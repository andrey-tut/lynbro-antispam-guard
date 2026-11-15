<?php
/**
 * Aggregates for the dashboard.
 *
 * Read straight from the log table — there is no second store to drift out of
 * step with it.
 *
 * @package LynbroAntiSpam
 */

defined( 'ABSPATH' ) || exit;

/**
 * Totals by verdict over the last N days.
 *
 * @param int $days Look-back window.
 * @return array<string,int> Keys: block, review, allow, total.
 */
function lynbro_antispam_stats_totals( $days = 30 ) {
	global $wpdb;
	$since = gmdate( 'Y-m-d H:i:s', time() - ( max( 1, (int) $days ) * DAY_IN_SECONDS ) );
	$table = lynbro_antispam_table();
	// phpcs:disable WordPress.DB.DirectDatabaseQuery -- our own table; both the name and the cut-off are prepared.
	$rows = $wpdb->get_results(
		$wpdb->prepare( 'SELECT verdict, COUNT(*) AS n FROM %i WHERE created_at >= %s GROUP BY verdict', $table, $since )
	);
	// phpcs:enable
	$out = array(
		'block'  => 0,
		'review' => 0,
		'allow'  => 0,
		'total'  => 0,
	);
	foreach ( (array) $rows as $row ) {
		if ( isset( $out[ $row->verdict ] ) ) {
			$out[ $row->verdict ] = (int) $row->n;
		}
		$out['total'] += (int) $row->n;
	}
	return $out;
}

/**
 * Which checks fired most often.
 *
 * @param int $days  Look-back window.
 * @param int $limit How many reasons to return.
 * @return array<int,array{code:string,count:int}>
 */
function lynbro_antispam_stats_reasons( $days = 30, $limit = 10 ) {
	global $wpdb;
	$since = gmdate( 'Y-m-d H:i:s', time() - ( max( 1, (int) $days ) * DAY_IN_SECONDS ) );
	$table = lynbro_antispam_table();
	// phpcs:disable WordPress.DB.DirectDatabaseQuery -- our own table; both the name and the cut-off are prepared.
	$rows = $wpdb->get_col(
		$wpdb->prepare(
			"SELECT reasons FROM %i WHERE created_at >= %s AND verdict <> 'allow' LIMIT 5000",
			$table,
			$since
		)
	);
	// phpcs:enable
	$counts = array();
	foreach ( (array) $rows as $json ) {
		$reasons = json_decode( (string) $json, true );
		if ( ! is_array( $reasons ) ) {
			continue;
		}
		foreach ( $reasons as $reason ) {
			// A passed challenge and a provider outage are not what stopped anything.
			if ( empty( $reason['code'] ) || in_array( $reason['code'], array( 'turnstile_pass', 'challenge_pass', 'challenge_unreachable' ), true ) ) {
				continue;
			}
			$code            = (string) $reason['code'];
			$counts[ $code ] = isset( $counts[ $code ] ) ? $counts[ $code ] + 1 : 1;
		}
	}
	arsort( $counts );
	$out = array();
	foreach ( array_slice( $counts, 0, (int) $limit, true ) as $code => $count ) {
		$out[] = array(
			'code'  => $code,
			'count' => (int) $count,
		);
	}
	return $out;
}

/**
 * Blocked and held counts per day, for the little chart.
 *
 * @param int $days Number of days.
 * @return array<string,int> Date (Y-m-d) to count.
 */
function lynbro_antispam_stats_daily( $days = 14 ) {
	global $wpdb;
	$days  = max( 1, min( 90, (int) $days ) );
	$since = gmdate( 'Y-m-d 00:00:00', time() - ( $days * DAY_IN_SECONDS ) );
	$table = lynbro_antispam_table();
	// phpcs:disable WordPress.DB.DirectDatabaseQuery -- our own table; both the name and the cut-off are prepared.
	$rows = $wpdb->get_results(
		$wpdb->prepare(
			"SELECT DATE(created_at) AS d, COUNT(*) AS n FROM %i
			 WHERE created_at >= %s AND verdict <> 'allow' GROUP BY DATE(created_at) ORDER BY d ASC",
			$table,
			$since
		)
	);
	// phpcs:enable
	$out = array();
	for ( $i = $days - 1; $i >= 0; $i-- ) {
		$out[ gmdate( 'Y-m-d', time() - ( $i * DAY_IN_SECONDS ) ) ] = 0;
	}
	foreach ( (array) $rows as $row ) {
		$key = (string) $row->d;
		if ( isset( $out[ $key ] ) ) {
			$out[ $key ] = (int) $row->n;
		}
	}
	return $out;
}

/**
 * How often the form token went missing recently.
 *
 * The token is fetched by a small script over the REST API. When that route is
 * unreachable — a security plugin that closes REST to visitors, a PHP notice
 * printed ahead of the JSON — nothing errors anywhere: submissions simply start
 * arriving without a token and honest visitors get held. This is how the site
 * owner finds out, on our own screen, instead of wondering where the messages
 * went.
 *
 * @param int $hours Look-back window.
 * @return array{total:int,missing:int}
 */
function lynbro_antispam_stats_token_health( $hours = 24 ) {
	global $wpdb;
	$since = gmdate( 'Y-m-d H:i:s', time() - ( max( 1, (int) $hours ) * HOUR_IN_SECONDS ) );
	$table = lynbro_antispam_table();
	// phpcs:disable WordPress.DB.DirectDatabaseQuery -- our own table; both the name and the cut-off are prepared.
	$total   = (int) $wpdb->get_var(
		$wpdb->prepare( 'SELECT COUNT(*) FROM %i WHERE created_at >= %s', $table, $since )
	);
	$missing = (int) $wpdb->get_var(
		$wpdb->prepare(
			'SELECT COUNT(*) FROM %i WHERE created_at >= %s AND reasons LIKE %s',
			$table,
			$since,
			'%' . $wpdb->esc_like( '"code":"token"' ) . '%'
		)
	);
	// phpcs:enable
	return array(
		'total'   => $total,
		'missing' => $missing,
	);
}

/**
 * Human label for a reason code.
 *
 * @param string $code Reason code.
 * @return string
 */
function lynbro_antispam_reason_label( $code ) {
	$labels = array(
		'denylist'              => __( 'On the deny list', 'lynbro-antispam-guard' ),
		'honeypot'              => __( 'Honeypot filled in', 'lynbro-antispam-guard' ),
		'token'                 => __( 'Missing or invalid form token', 'lynbro-antispam-guard' ),
		'timetrap'              => __( 'Submitted faster than a person could', 'lynbro-antispam-guard' ),
		'turnstile'             => __( 'Failed Turnstile', 'lynbro-antispam-guard' ),
		'turnstile_pass'        => __( 'Passed Turnstile', 'lynbro-antispam-guard' ),
		'challenge'             => __( 'Failed the challenge', 'lynbro-antispam-guard' ),
		'challenge_pass'        => __( 'Passed the challenge', 'lynbro-antispam-guard' ),
		'challenge_unreachable' => __( 'Challenge provider could not check', 'lynbro-antispam-guard' ),
		'links'                 => __( 'More links than allowed', 'lynbro-antispam-guard' ),
		'keywords'              => __( 'Blocked words', 'lynbro-antispam-guard' ),
		'disposable'            => __( 'Throwaway e-mail', 'lynbro-antispam-guard' ),
		'markup'                => __( 'Script or embed markup', 'lynbro-antispam-guard' ),
		'script'                => __( 'Unexpected alphabet', 'lynbro-antispam-guard' ),
		'no_user_agent'         => __( 'No browser identification', 'lynbro-antispam-guard' ),
		'duplicate'             => __( 'The same text arrived again', 'lynbro-antispam-guard' ),
		'rate_limit'            => __( 'Many submissions from one address', 'lynbro-antispam-guard' ),
		'allowlist'             => __( 'On the allow list', 'lynbro-antispam-guard' ),
		'trusted_user'          => __( 'Signed-in contributor', 'lynbro-antispam-guard' ),
		'known_sender'          => __( 'Has an approved comment here already', 'lynbro-antispam-guard' ),
	);
	return isset( $labels[ $code ] ) ? $labels[ $code ] : $code;
}
