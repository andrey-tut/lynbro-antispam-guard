<?php
/**
 * The scoring engine: turn a submission into a verdict.
 *
 * Every protected entry point funnels through lynbro_antispam_evaluate(). It
 * runs the enabled checks, adds up their points and compares the total to the
 * two thresholds. Nothing here talks to the network unless the site owner has
 * chosen a challenge provider and entered their own keys.
 *
 * @package LynbroAntiSpam
 */

defined( 'ABSPATH' ) || exit;

/**
 * Score a submission.
 *
 * @param array<string,mixed> $context Submission context (see normalize_context).
 * @return array{score:int,verdict:string,reasons:array<int,array<string,mixed>>,context:array<string,mixed>}
 */
function lynbro_antispam_evaluate( $context ) {
	$context = lynbro_antispam_normalize_context( $context );
	$reasons = array();
	$score   = 0;

	/**
	 * Skip the guard entirely for this submission.
	 *
	 * @param bool                $skip    Whether to allow without checking.
	 * @param array<string,mixed> $context Normalised submission context.
	 */
	if ( apply_filters( 'lynbro_antispam_skip', false, $context ) ) {
		return lynbro_antispam_result( 0, array(), $context, 'allow' );
	}

	if ( lynbro_antispam_option( 'skip_logged_in' ) && is_user_logged_in() ) {
		return lynbro_antispam_result( 0, array( lynbro_antispam_reason( 'trusted_user', __( 'Signed-in contributor', 'lynbro-antispam-guard' ), 0 ) ), $context, 'allow' );
	}

	// An allow-list hit ends the evaluation: the owner said this one is fine.
	$allow = lynbro_antispam_list_match( lynbro_antispam_list( 'allowlist' ), $context );
	if ( '' !== $allow ) {
		return lynbro_antispam_result(
			0,
			array( lynbro_antispam_reason( 'allowlist', __( 'On the allow list', 'lynbro-antispam-guard' ), 0, $allow ) ),
			$context,
			'allow'
		);
	}

	foreach ( lynbro_antispam_checks() as $check ) {
		$reason = call_user_func( $check, $context );
		if ( $reason ) {
			$reasons[] = $reason;
			$score    += (int) $reason['points'];
		}
	}

	/**
	 * Adjust the score before the verdict is decided.
	 *
	 * @param int                 $score   Points accumulated so far.
	 * @param array               $reasons Reasons that fired.
	 * @param array<string,mixed> $context Normalised submission context.
	 */
	$score = (int) apply_filters( 'lynbro_antispam_score', $score, $reasons, $context );

	return lynbro_antispam_result( $score, $reasons, $context );
}

/**
 * The enabled checks, in the order they run.
 *
 * @return callable[]
 */
function lynbro_antispam_checks() {
	$checks = array(
		'lynbro_antispam_check_known_sender',
		'lynbro_antispam_check_denylist',
		'lynbro_antispam_check_honeypot',
		'lynbro_antispam_check_token',
		'lynbro_antispam_check_timetrap',
		'lynbro_antispam_check_challenge',
		'lynbro_antispam_check_links',
		'lynbro_antispam_check_keywords',
		'lynbro_antispam_check_disposable',
		'lynbro_antispam_check_markup',
		'lynbro_antispam_check_script',
		'lynbro_antispam_check_user_agent',
		'lynbro_antispam_check_duplicate',
		'lynbro_antispam_check_rate_limit',
	);
	/**
	 * Filter the list of checks. Add your own callable to extend the engine.
	 *
	 * @param callable[] $checks Check callbacks.
	 */
	return apply_filters( 'lynbro_antispam_checks', $checks );
}

/**
 * A commenter this site has already approved before.
 *
 * Someone with an approved comment under the same e-mail address is very
 * likely the same person, so their next comment starts a few points in credit.
 * It is credit, not a pass: a filled-in honeypot still holds the comment, so
 * a script that borrows a regular's address does not walk straight through.
 * Comments only — a contact form has no history to look up.
 *
 * @param array<string,mixed> $context Normalised context.
 * @return array<string,mixed>|null
 */
function lynbro_antispam_check_known_sender( $context ) {
	if ( ! lynbro_antispam_option( 'trust_known' ) || 'comment' !== $context['source'] || '' === $context['email'] ) {
		return null;
	}
	$points = min( 0, (int) lynbro_antispam_option( 'trust_points' ) );
	if ( 0 === $points ) {
		return null;
	}
	$approved = (int) get_comments(
		array(
			'author_email' => $context['email'],
			'status'       => 'approve',
			'type'         => 'comment',
			'count'        => true,
			'number'       => 1,
		)
	);
	if ( $approved < 1 ) {
		return null;
	}
	return lynbro_antispam_reason( 'known_sender', __( 'Has an approved comment here already', 'lynbro-antispam-guard' ), $points );
}

/**
 * Build a reason record.
 *
 * @param string $code   Machine name, stored in the log.
 * @param string $label  Human sentence, shown in the log.
 * @param int    $points Points added to the score.
 * @param string $detail Optional matched value.
 * @return array<string,mixed>
 */
function lynbro_antispam_reason( $code, $label, $points, $detail = '' ) {
	return array(
		'code'   => $code,
		'label'  => $label,
		'points' => (int) $points,
		'detail' => (string) $detail,
	);
}

/**
 * Assemble the final result and pick the verdict.
 *
 * @param int                            $score   Total points.
 * @param array<int,array<string,mixed>> $reasons Reasons that fired.
 * @param array<string,mixed>            $context Normalised context.
 * @param string|null                    $force   Force a verdict, bypassing thresholds.
 * @return array{score:int,verdict:string,reasons:array,context:array}
 */
function lynbro_antispam_result( $score, $reasons, $context, $force = null ) {
	if ( null !== $force ) {
		$verdict = $force;
	} else {
		$block  = (int) lynbro_antispam_option( 'block_at' );
		$review = (int) lynbro_antispam_option( 'review_at' );
		if ( $score >= $block ) {
			$verdict = 'block';
		} elseif ( $score >= $review ) {
			$verdict = 'review';
		} else {
			$verdict = 'allow';
		}
	}
	$result = array(
		'score'   => (int) $score,
		'verdict' => $verdict,
		'reasons' => array_values( $reasons ),
		'context' => $context,
	);
	/**
	 * Filter the finished verdict.
	 *
	 * @param array $result Score, verdict, reasons and context.
	 */
	return apply_filters( 'lynbro_antispam_result', $result );
}

/* -------------------------------------------------------------------------
 * Checks
 * ---------------------------------------------------------------------- */

/**
 * On the deny list.
 *
 * @param array<string,mixed> $context Context.
 * @return array<string,mixed>|null
 */
function lynbro_antispam_check_denylist( $context ) {
	$hit = lynbro_antispam_list_match( lynbro_antispam_list( 'denylist' ), $context );
	return '' === $hit ? null : lynbro_antispam_reason(
		'denylist',
		__( 'On the deny list', 'lynbro-antispam-guard' ),
		100,
		$hit
	);
}

/**
 * The honeypot field was filled in. Only a script fills a field nobody can see.
 *
 * @param array<string,mixed> $context Context.
 * @return array<string,mixed>|null
 */
function lynbro_antispam_check_honeypot( $context ) {
	if ( ! lynbro_antispam_option( 'honeypot' ) ) {
		return null;
	}
	$value = lynbro_antispam_posted( $context, lynbro_antispam_honeypot_name() );
	if ( '' === trim( (string) $value ) ) {
		return null;
	}
	return lynbro_antispam_reason(
		'honeypot',
		__( 'Filled in a field that is hidden from real visitors', 'lynbro-antispam-guard' ),
		(int) lynbro_antispam_option( 'honeypot_points' )
	);
}

/**
 * The signed form token is missing, forged or expired.
 *
 * @param array<string,mixed> $context Context.
 * @return array<string,mixed>|null
 */
function lynbro_antispam_check_token( $context ) {
	if ( ! lynbro_antispam_option( 'token' ) ) {
		return null;
	}
	$token  = (string) lynbro_antispam_posted( $context, lynbro_antispam_token_name() );
	$issued = lynbro_antispam_verify_token( $token );
	if ( false !== $issued ) {
		return null;
	}
	return lynbro_antispam_reason(
		'token',
		'' === $token
			? __( 'Submitted without our form token — the page script never ran', 'lynbro-antispam-guard' )
			: __( 'Form token was invalid or had expired', 'lynbro-antispam-guard' ),
		(int) lynbro_antispam_option( 'token_points' )
	);
}

/**
 * Submitted faster than a human could have read the form.
 *
 * The clock starts when the server issued the token, so it cannot be faked from
 * the browser.
 *
 * @param array<string,mixed> $context Context.
 * @return array<string,mixed>|null
 */
function lynbro_antispam_check_timetrap( $context ) {
	if ( ! lynbro_antispam_option( 'timetrap' ) ) {
		return null;
	}
	// A sign-in is scored only after the password checked out, and password
	// managers fill and send the form in well under the minimum: here speed
	// says nothing, and with a missing widget answer it used to add up to a
	// refusal for a real person.
	if ( in_array( (string) $context['source'], array( 'wp-login', 'woo-login' ), true ) ) {
		return null;
	}
	$issued = lynbro_antispam_verify_token( (string) lynbro_antispam_posted( $context, lynbro_antispam_token_name() ) );
	if ( false === $issued ) {
		return null; // No usable token: that is the token check's business, not ours.
	}
	$elapsed = time() - (int) $issued;
	$minimum = (int) lynbro_antispam_option( 'timetrap_seconds' );
	if ( $elapsed >= $minimum ) {
		return null;
	}
	return lynbro_antispam_reason(
		'timetrap',
		sprintf(
			/* translators: 1: seconds taken, 2: minimum expected seconds. */
			__( 'Sent in %1$ds, faster than the %2$ds a person needs', 'lynbro-antispam-guard' ),
			max( 0, $elapsed ),
			$minimum
		),
		(int) lynbro_antispam_option( 'timetrap_points' ),
		sprintf( '%1$ds / %2$ds', max( 0, $elapsed ), $minimum )
	);
}

/**
 * Too many links for the amount of text.
 *
 * @param array<string,mixed> $context Context.
 * @return array<string,mixed>|null
 */
function lynbro_antispam_check_links( $context ) {
	if ( ! lynbro_antispam_option( 'links' ) ) {
		return null;
	}
	$max   = (int) lynbro_antispam_option( 'links_max' );
	$found = lynbro_antispam_count_links( $context['content'] );
	if ( $found <= $max ) {
		return null;
	}
	$over   = $found - $max;
	$points = min( 12, $over * (int) lynbro_antispam_option( 'links_points' ) );
	return lynbro_antispam_reason(
		'links',
		sprintf(
			/* translators: 1: number of links found, 2: configured maximum. */
			__( 'Contains %1$d links, more than the %2$d allowed', 'lynbro-antispam-guard' ),
			$found,
			$max
		),
		$points,
		sprintf( '%1$d / %2$d', $found, $max )
	);
}

/**
 * Matches one of the blocked words the site owner listed.
 *
 * Plain case-insensitive substring matching — the list holds words, never
 * patterns, so a stray character can never turn into a runaway expression.
 *
 * @param array<string,mixed> $context Context.
 * @return array<string,mixed>|null
 */
function lynbro_antispam_check_keywords( $context ) {
	if ( ! lynbro_antispam_option( 'keywords' ) ) {
		return null;
	}
	$words = lynbro_antispam_list( 'keywords_list' );
	if ( ! $words ) {
		return null;
	}
	$haystack = mb_strtolower( $context['content'] . ' ' . $context['author'] . ' ' . $context['email'] );
	$hits     = array();
	foreach ( $words as $word ) {
		if ( '' !== $word && false !== mb_strpos( $haystack, $word ) ) {
			$hits[] = $word;
			if ( count( $hits ) >= 3 ) {
				break;
			}
		}
	}
	if ( ! $hits ) {
		return null;
	}
	return lynbro_antispam_reason(
		'keywords',
		sprintf(
			/* translators: %s: comma-separated list of matched words. */
			__( 'Contains blocked words: %s', 'lynbro-antispam-guard' ),
			implode( ', ', $hits )
		),
		count( $hits ) * (int) lynbro_antispam_option( 'keywords_points' ),
		implode( ', ', $hits )
	);
}

/**
 * Throwaway e-mail address.
 *
 * @param array<string,mixed> $context Context.
 * @return array<string,mixed>|null
 */
function lynbro_antispam_check_disposable( $context ) {
	if ( ! lynbro_antispam_option( 'disposable' ) || ! $context['email'] ) {
		return null;
	}
	if ( ! lynbro_antispam_is_disposable_email( $context['email'] ) ) {
		return null;
	}
	return lynbro_antispam_reason(
		'disposable',
		__( 'Throwaway e-mail address', 'lynbro-antispam-guard' ),
		(int) lynbro_antispam_option( 'disposable_points' ),
		substr( strrchr( $context['email'], '@' ), 1 )
	);
}

/**
 * Markup that a plain text field should never contain.
 *
 * @param array<string,mixed> $context Context.
 * @return array<string,mixed>|null
 */
function lynbro_antispam_check_markup( $context ) {
	if ( ! lynbro_antispam_option( 'html_fields' ) ) {
		return null;
	}
	if ( ! lynbro_antispam_has_markup( $context['content'] ) ) {
		return null;
	}
	return lynbro_antispam_reason(
		'markup',
		__( 'Contains script or embed markup', 'lynbro-antispam-guard' ),
		(int) lynbro_antispam_option( 'html_points' )
	);
}

/**
 * Written in an alphabet the site does not expect.
 *
 * Off by default: it is the right check for a Danish shop that never hears from
 * a Cyrillic-writing customer, and the wrong one for a multilingual site.
 *
 * @param array<string,mixed> $context Context.
 * @return array<string,mixed>|null
 */
function lynbro_antispam_check_script( $context ) {
	if ( ! lynbro_antispam_option( 'script_names' ) ) {
		return null;
	}
	$allowed = (string) lynbro_antispam_option( 'script_allowed' );
	if ( 'any' === $allowed ) {
		return null;
	}
	$used  = lynbro_antispam_scripts_used( $context['content'] . ' ' . $context['author'] );
	$found = array();
	foreach ( $used as $script => $present ) {
		if ( ! $present ) {
			continue;
		}
		if ( 'latin_cyrillic' === $allowed && 'cyrillic' === $script ) {
			continue;
		}
		$found[] = $script;
	}
	if ( ! $found ) {
		return null;
	}
	return lynbro_antispam_reason(
		'script',
		sprintf(
			/* translators: %s: comma-separated writing systems, e.g. "cyrillic". */
			__( 'Written in an unexpected alphabet: %s', 'lynbro-antispam-guard' ),
			implode( ', ', $found )
		),
		(int) lynbro_antispam_option( 'script_points' )
	);
}

/**
 * No user agent at all — every real browser sends one.
 *
 * @param array<string,mixed> $context Context.
 * @return array<string,mixed>|null
 */
function lynbro_antispam_check_user_agent( $context ) {
	if ( ! lynbro_antispam_option( 'no_user_agent' ) ) {
		return null;
	}
	$ua = trim( (string) $context['ua'] );
	if ( strlen( $ua ) >= 12 ) {
		return null;
	}
	return lynbro_antispam_reason(
		'no_user_agent',
		'' === $ua
			? __( 'Sent no browser identification', 'lynbro-antispam-guard' )
			: __( 'Sent an implausibly short browser identification', 'lynbro-antispam-guard' ),
		(int) lynbro_antispam_option( 'no_user_agent_pts' )
	);
}

/**
 * The same text was already submitted recently.
 *
 * @param array<string,mixed> $context Context.
 * @return array<string,mixed>|null
 */
function lynbro_antispam_check_duplicate( $context ) {
	if ( ! lynbro_antispam_option( 'duplicate' ) ) {
		return null;
	}
	$hash = lynbro_antispam_content_hash( $context['content'] );
	if ( '' === $hash || mb_strlen( trim( (string) $context['content'] ) ) < 20 ) {
		return null; // Short texts collide by coincidence, not by intent.
	}
	$minutes = (int) lynbro_antispam_option( 'duplicate_minutes' );
	$seen    = lynbro_antispam_log_count_hash( $hash, $minutes );
	// Deliberately the *third* identical message, not the second. Pressing send
	// twice because the page gave no confirmation is the most ordinary thing a
	// visitor does; holding that costs a real customer. Three times over is a
	// pattern no one types by hand, and a bot repeating itself is usually
	// scoring on something else as well.
	if ( $seen < 2 ) {
		return null;
	}
	return lynbro_antispam_reason(
		'duplicate',
		sprintf(
			/* translators: 1: how many times the same text arrived, 2: window in minutes. */
			_n( 'The same text already arrived %1$d time in the last %2$d minutes', 'The same text already arrived %1$d times in the last %2$d minutes', $seen, 'lynbro-antispam-guard' ),
			$seen,
			$minutes
		),
		(int) lynbro_antispam_option( 'duplicate_points' ),
		sprintf( '%1$d / %2$d min', $seen, $minutes )
	);
}

/**
 * Too many submissions from one address in a short window.
 *
 * @param array<string,mixed> $context Context.
 * @return array<string,mixed>|null
 */
function lynbro_antispam_check_rate_limit( $context ) {
	if ( ! lynbro_antispam_option( 'rate_limit' ) || '' === $context['ip'] ) {
		return null;
	}
	$minutes = (int) lynbro_antispam_option( 'rate_limit_minutes' );
	$max     = (int) lynbro_antispam_option( 'rate_limit_max' );
	$seen    = lynbro_antispam_log_count_ip( $context['ip'], $minutes );
	if ( $seen < $max ) {
		return null;
	}
	return lynbro_antispam_reason(
		'rate_limit',
		sprintf(
			/* translators: 1: number of submissions, 2: window in minutes. */
			__( '%1$d submissions from this address in %2$d minutes', 'lynbro-antispam-guard' ),
			$seen,
			$minutes
		),
		(int) lynbro_antispam_option( 'rate_limit_points' ),
		sprintf( '%1$d / %2$d min', $seen, $minutes )
	);
}

/**
 * Read a posted value, preferring what the integration handed us.
 *
 * @param array<string,mixed> $context Context.
 * @param string              $key     Field name.
 * @return string
 */
function lynbro_antispam_posted( $context, $key ) {
	if ( isset( $context['post'][ $key ] ) ) {
		return is_scalar( $context['post'][ $key ] ) ? (string) $context['post'][ $key ] : '';
	}
	// phpcs:ignore WordPress.Security.NonceVerification.Missing -- reading a value we planted ourselves; the surrounding form does its own nonce check.
	return isset( $_POST[ $key ] ) && is_scalar( $_POST[ $key ] ) ? sanitize_text_field( wp_unslash( $_POST[ $key ] ) ) : '';
}
