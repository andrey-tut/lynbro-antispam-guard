<?php
/**
 * Optional challenge provider: Cloudflare Turnstile, Google reCAPTCHA v3 or hCaptcha.
 *
 * Off by default and never required: the local checks do the work on their own.
 * A site owner who wants a second opinion picks exactly one provider and enters
 * *their own* keys, so the only outside party involved is the one they signed up
 * with. The provider's answer is one more scored reason in the engine — it adds
 * points when the challenge fails and takes a few away when it passes.
 *
 * If the provider cannot be reached, or rejects our own keys, the visitor is not
 * punished for it: the submission is scored on the local checks alone and the
 * problem is written to a short list on the settings screen.
 *
 * @package LynbroAntiSpam
 */

defined( 'ABSPATH' ) || exit;

define( 'LYNBRO_ANTISPAM_CHALLENGE_LOG', 'lynbro_antispam_challenge_log' );

/**
 * The providers we know, with everything that differs between them.
 *
 * @return array<string,array<string,string>>
 */
function lynbro_antispam_challenge_providers() {
	return array(
		'turnstile' => array(
			'label'  => 'Cloudflare Turnstile',
			'verify' => 'https://challenges.cloudflare.com/turnstile/v0/siteverify', // phpcs:ignore PluginCheck.CodeAnalysis.Offloading.OffloadedContent -- server-side token check, not an asset.
			'script' => 'https://challenges.cloudflare.com/turnstile/v0/api.js?render=explicit&onload=lynbroAntiSpamChallengeReady', // phpcs:ignore PluginCheck.CodeAnalysis.Offloading.OffloadedContent -- the challenge service works only with its own script; opt-in, listed under External Services.
			'field'  => 'cf-turnstile-response',
		),
		'recaptcha' => array(
			'label'  => 'Google reCAPTCHA v3',
			'verify' => 'https://www.google.com/recaptcha/api/siteverify',
			'script' => 'https://www.google.com/recaptcha/api.js?onload=lynbroAntiSpamChallengeReady&render=%s', // phpcs:ignore PluginCheck.CodeAnalysis.Offloading.OffloadedContent -- the challenge service works only with its own script; opt-in, listed under External Services.
			'field'  => 'g-recaptcha-response',
		),
		'hcaptcha'  => array(
			'label'  => 'hCaptcha',
			'verify' => 'https://api.hcaptcha.com/siteverify',
			'script' => 'https://js.hcaptcha.com/1/api.js?render=explicit&onload=lynbroAntiSpamChallengeReady',
			'field'  => 'h-captcha-response',
		),
	);
}

/**
 * One provider's definition.
 *
 * @param string $provider Provider id.
 * @return array<string,string>|null
 */
function lynbro_antispam_challenge_provider_info( $provider ) {
	$all = lynbro_antispam_challenge_providers();
	return isset( $all[ $provider ] ) ? $all[ $provider ] : null;
}

/**
 * Human name of a provider, for the log and the settings screen.
 *
 * @param string $provider Provider id.
 * @return string
 */
function lynbro_antispam_challenge_label( $provider ) {
	$info = lynbro_antispam_challenge_provider_info( $provider );
	return $info ? $info['label'] : (string) $provider;
}

/**
 * The provider in use, or '' when none is chosen or its keys are missing.
 *
 * @return string
 */
function lynbro_antispam_challenge_provider() {
	$provider = (string) lynbro_antispam_option( 'challenge', 'none' );
	if ( ! lynbro_antispam_challenge_provider_info( $provider ) ) {
		return '';
	}
	$keys = lynbro_antispam_challenge_keys( $provider );
	if ( '' === $keys['site_key'] || '' === $keys['secret'] ) {
		return '';
	}
	return $provider;
}

/**
 * Is a challenge provider configured and switched on?
 *
 * @return bool
 */
function lynbro_antispam_challenge_active() {
	return '' !== lynbro_antispam_challenge_provider();
}

/**
 * The stored keys for one provider.
 *
 * @param string $provider Provider id.
 * @return array{site_key:string,secret:string}
 */
function lynbro_antispam_challenge_keys( $provider ) {
	return array(
		'site_key' => trim( (string) lynbro_antispam_option( $provider . '_site_key', '' ) ),
		'secret'   => trim( (string) lynbro_antispam_option( $provider . '_secret', '' ) ),
	);
}

/**
 * The form field the provider's browser script fills with its answer.
 *
 * @param string $provider Provider id.
 * @return string
 */
function lynbro_antispam_challenge_field( $provider ) {
	$info = lynbro_antispam_challenge_provider_info( $provider );
	return $info ? $info['field'] : '';
}

/* -------------------------------------------------------------------------
 * Server-side verification
 * ---------------------------------------------------------------------- */

/**
 * Ask the provider whether a challenge answer is genuine.
 *
 * Answers are single-use, so the verdict is remembered for the rest of the
 * request: an integration that scores the same submission twice must not have
 * the second look fail as "already used".
 *
 * @param string $provider Provider id.
 * @param string $token    The answer the browser posted.
 * @param string $ip       Client address, passed on for the provider's own scoring.
 * @param array  $keys     Optional keys to use instead of the stored ones (key test).
 * @return array{status:string,codes:string[],score:float|null,message:string}
 */
function lynbro_antispam_challenge_verify( $provider, $token, $ip = '', $keys = null ) {
	static $seen = array();

	$info = lynbro_antispam_challenge_provider_info( $provider );
	if ( ! $info ) {
		return lynbro_antispam_challenge_outcome( 'config', array( 'unknown-provider' ) );
	}
	$token = (string) $token;
	if ( '' === $token ) {
		return lynbro_antispam_challenge_outcome( 'fail', array( 'missing-input-response' ) );
	}
	$keys = is_array( $keys ) ? $keys : lynbro_antispam_challenge_keys( $provider );
	$memo = $provider . '|' . md5( $token . '|' . $keys['secret'] );
	if ( isset( $seen[ $memo ] ) ) {
		return $seen[ $memo ];
	}

	$body = array(
		'secret'   => (string) $keys['secret'],
		'response' => $token,
	);
	if ( $ip ) {
		$body['remoteip'] = $ip;
	}
	// hCaptcha checks that the answer was given for this site key, which is the
	// only way a swapped pair of keys shows up before the first visitor fails.
	if ( 'hcaptcha' === $provider && '' !== (string) $keys['site_key'] ) {
		$body['sitekey'] = (string) $keys['site_key'];
	}

	$response = wp_remote_post(
		$info['verify'],
		array(
			'timeout' => 5,
			'body'    => $body,
		)
	);

	$seen[ $memo ] = lynbro_antispam_challenge_parse( $provider, $response );
	return $seen[ $memo ];
}

/**
 * Turn a provider's siteverify reply into one of four outcomes.
 *
 * - pass:   the provider vouches for the visitor.
 * - fail:   the visitor did not pass (no answer, a bad or reused answer, a
 *           reCAPTCHA score under the threshold).
 * - config: our own keys are wrong. Not the visitor's fault.
 * - down:   the provider could not be reached or answered with nonsense.
 *
 * Kept free of side effects so it can be tested without a network.
 *
 * @param string         $provider Provider id.
 * @param array|WP_Error $response Result of wp_remote_post().
 * @return array{status:string,codes:string[],score:float|null,message:string}
 */
function lynbro_antispam_challenge_parse( $provider, $response ) {
	if ( is_wp_error( $response ) ) {
		return lynbro_antispam_challenge_outcome( 'down', array( 'verify-unreachable' ), null, $response->get_error_message() );
	}
	$code = (int) wp_remote_retrieve_response_code( $response );
	if ( $code >= 500 || 0 === $code ) {
		/* translators: %d: HTTP status code. */
		return lynbro_antispam_challenge_outcome( 'down', array( 'verify-unreachable' ), null, sprintf( __( 'HTTP status %d', 'lynbro-antispam-guard' ), $code ) );
	}
	$data = json_decode( (string) wp_remote_retrieve_body( $response ), true );
	if ( ! is_array( $data ) || ! array_key_exists( 'success', $data ) ) {
		/* translators: %d: HTTP status code. */
		return lynbro_antispam_challenge_outcome( 'down', array( 'verify-unreachable' ), null, sprintf( __( 'Unreadable answer, HTTP status %d', 'lynbro-antispam-guard' ), $code ) );
	}

	$codes = array();
	if ( isset( $data['error-codes'] ) ) {
		foreach ( (array) $data['error-codes'] as $error ) {
			if ( is_scalar( $error ) ) {
				$codes[] = sanitize_key( (string) $error );
			}
		}
	}
	$score = ( isset( $data['score'] ) && is_numeric( $data['score'] ) ) ? (float) $data['score'] : null;

	if ( empty( $data['success'] ) ) {
		$codes = $codes ? $codes : array( 'invalid-input-response' );
		return lynbro_antispam_challenge_outcome( lynbro_antispam_challenge_classify( $codes ), $codes, $score );
	}

	if ( 'recaptcha' === $provider ) {
		$expected = (string) lynbro_antispam_option( 'recaptcha_action', 'submit' );
		if ( isset( $data['action'] ) && '' !== $expected && (string) $data['action'] !== $expected ) {
			return lynbro_antispam_challenge_outcome( 'fail', array( 'action-mismatch' ), $score );
		}
		$threshold = (float) lynbro_antispam_option( 'recaptcha_threshold', 0.5 );
		if ( null !== $score && $score < $threshold ) {
			return lynbro_antispam_challenge_outcome( 'fail', array( 'low-score' ), $score );
		}
	}
	return lynbro_antispam_challenge_outcome( 'pass', array(), $score );
}

/**
 * Sort provider error codes into "our keys are wrong", "the provider is having
 * trouble" and "the visitor did not pass".
 *
 * @param string[] $codes Error codes from the provider.
 * @return string config|down|fail
 */
function lynbro_antispam_challenge_classify( $codes ) {
	$config = array( 'missing-input-secret', 'invalid-input-secret', 'sitekey-secret-mismatch', 'invalid-sitekey', 'missing-input-sitekey', 'invalid-keys', 'bad-request' );
	$down   = array( 'internal-error', 'verify-unreachable' );
	foreach ( (array) $codes as $code ) {
		if ( in_array( $code, $config, true ) ) {
			return 'config';
		}
	}
	foreach ( (array) $codes as $code ) {
		if ( in_array( $code, $down, true ) ) {
			return 'down';
		}
	}
	return 'fail';
}

/**
 * Build an outcome record.
 *
 * @param string     $status  pass|fail|config|down.
 * @param string[]   $codes   Error codes.
 * @param float|null $score   reCAPTCHA score, when there is one.
 * @param string     $message Extra detail (transport error text).
 * @return array{status:string,codes:string[],score:float|null,message:string}
 */
function lynbro_antispam_challenge_outcome( $status, $codes = array(), $score = null, $message = '' ) {
	return array(
		'status'  => (string) $status,
		'codes'   => array_values( array_map( 'strval', (array) $codes ) ),
		'score'   => null === $score ? null : (float) $score,
		'message' => (string) $message,
	);
}

/**
 * A sentence for the site owner explaining one provider error code.
 *
 * Shown only in wp-admin. Visitors always get the generic refusal message.
 *
 * @param string $code Error code.
 * @return string
 */
function lynbro_antispam_challenge_error_message( $code ) {
	switch ( (string) $code ) {
		case 'missing-input-secret':
			return __( 'The secret key is empty.', 'lynbro-antispam-guard' );
		case 'invalid-input-secret':
		case 'invalid-keys':
			return __( 'The secret key is wrong: the provider does not recognise it. Copy it again from the provider\'s dashboard.', 'lynbro-antispam-guard' );
		case 'sitekey-secret-mismatch':
		case 'invalid-sitekey':
		case 'missing-input-sitekey':
			return __( 'The site key and the secret key do not belong together. Check that both come from the same site in the provider\'s dashboard.', 'lynbro-antispam-guard' );
		case 'missing-input-response':
			return __( 'No challenge answer arrived with the submission. The widget did not run in the visitor\'s browser.', 'lynbro-antispam-guard' );
		case 'invalid-input-response':
		case 'invalid-or-already-seen-response':
			return __( 'The challenge answer was not valid.', 'lynbro-antispam-guard' );
		case 'timeout-or-duplicate':
		case 'expired-input-response':
		case 'already-seen-response':
			return __( 'The challenge answer had expired or had already been used.', 'lynbro-antispam-guard' );
		case 'bad-request':
			return __( 'The provider refused the request as malformed. Check that the keys contain no extra spaces or characters.', 'lynbro-antispam-guard' );
		case 'internal-error':
			return __( 'The provider reported an error on its side.', 'lynbro-antispam-guard' );
		case 'verify-unreachable':
			return __( 'The provider could not be reached. Submissions were scored on the local checks only.', 'lynbro-antispam-guard' );
		case 'low-score':
			return __( 'reCAPTCHA scored the visitor below your threshold.', 'lynbro-antispam-guard' );
		case 'action-mismatch':
			return __( 'reCAPTCHA reported a different action name than the one set here.', 'lynbro-antispam-guard' );
		case 'unknown-provider':
			return __( 'No challenge provider is selected.', 'lynbro-antispam-guard' );
		default:
			/* translators: %s: error code returned by the provider. */
			return sprintf( __( 'The provider answered with the error code "%s".', 'lynbro-antispam-guard' ), $code );
	}
}

/* -------------------------------------------------------------------------
 * The engine check
 * ---------------------------------------------------------------------- */

/**
 * The challenge check, wired into the engine.
 *
 * A custom form that deliberately renders no widget can say so with
 * `'challenge' => false` in the context it hands to lynbro_antispam_guard().
 * That is decided by the site's own code, never by anything the visitor posts.
 *
 * @param array<string,mixed> $context Context.
 * @return array<string,mixed>|null
 */
function lynbro_antispam_check_challenge( $context ) {
	$provider = lynbro_antispam_challenge_provider();
	if ( '' === $provider ) {
		return null;
	}
	if ( isset( $context['challenge'] ) && false === $context['challenge'] ) {
		return null;
	}
	if ( lynbro_antispam_agent_allowed( $context ) ) {
		return null; // Owner-listed agent (an uptime monitor, an own script): no challenge.
	}
	$auth  = lynbro_antispam_is_auth_source( isset( $context['source'] ) ? (string) $context['source'] : '' );
	$token = (string) lynbro_antispam_posted( $context, lynbro_antispam_challenge_field( $provider ) );
	$label = lynbro_antispam_challenge_label( $provider );
	if ( $auth ) {
		lynbro_antispam_auth_count( '' === $token );
	}
	if ( $auth && '' === $token ) {
		return lynbro_antispam_challenge_missing_reason( $provider, $context, $label );
	}
	$result = lynbro_antispam_challenge_verify( $provider, $token, isset( $context['ip'] ) ? (string) $context['ip'] : '' );
	$detail = $provider . ( $result['codes'] ? ':' . implode( ',', $result['codes'] ) : '' );
	if ( null !== $result['score'] ) {
		$detail .= sprintf( ' score=%.1f', $result['score'] );
	}

	switch ( $result['status'] ) {
		case 'pass':
			return lynbro_antispam_reason(
				'challenge_pass',
				/* translators: %s: provider name, e.g. "Cloudflare Turnstile". */
				sprintf( __( 'Passed the %s challenge', 'lynbro-antispam-guard' ), $label ),
				(int) lynbro_antispam_option( 'challenge_pass_pts' ),
				$detail
			);
		case 'fail':
			if ( in_array( 'low-score', $result['codes'], true ) && null !== $result['score'] ) {
				$text = sprintf(
					/* translators: 1: reCAPTCHA score, 2: configured threshold. */
					__( 'reCAPTCHA score %1$.1f is below the threshold of %2$.1f', 'lynbro-antispam-guard' ),
					$result['score'],
					(float) lynbro_antispam_option( 'recaptcha_threshold', 0.5 )
				);
			} else {
				/* translators: %s: provider name, e.g. "Cloudflare Turnstile". */
				$text = sprintf( __( 'Failed the %s challenge', 'lynbro-antispam-guard' ), $label );
			}
			if ( $auth ) {
				if ( in_array( 'missing-input-response', $result['codes'], true ) ) {
					return lynbro_antispam_challenge_missing_reason( $provider, $context, $label );
				}
				// Sign-in: below block_at by default, so a failed widget alone
				// only holds the attempt, and a hold on sign-in lets it through.
				return lynbro_antispam_reason( 'challenge', $text, (int) lynbro_antispam_option( 'auth_challenge_points' ), $detail );
			}
			return lynbro_antispam_reason( 'challenge', $text, (int) lynbro_antispam_option( 'challenge_points' ), $detail );
		default:
			// "config" or "down": not something the visitor did. Score on the
			// local checks alone and tell the site owner.
			lynbro_antispam_challenge_log_problem( $provider, $result );
			return lynbro_antispam_reason(
				'challenge_unreachable',
				/* translators: %s: provider name, e.g. "Cloudflare Turnstile". */
				sprintf( __( '%s could not check this submission; scored on the local checks only', 'lynbro-antispam-guard' ), $label ),
				0,
				$detail
			);
	}
}

/* -------------------------------------------------------------------------
 * Sign-in fail-safe
 * ---------------------------------------------------------------------- */

/**
 * Is this a sign-in form: login, registration or lost password (WordPress or WooCommerce)?
 *
 * @param string $source Context source.
 * @return bool
 */
function lynbro_antispam_is_auth_source( $source ) {
	$auth = in_array( (string) $source, array( 'wp-login', 'wp-register', 'wp-lostpassword', 'woo-login', 'woo-register', 'woo-lostpassword' ), true );
	/**
	 * Filter whether a context source is a sign-in form, where a missing challenge
	 * answer never blocks on its own.
	 *
	 * @param bool   $auth   Whether it is a sign-in form.
	 * @param string $source Context source.
	 */
	return (bool) apply_filters( 'lynbro_antispam_is_auth_source', $auth, (string) $source );
}

/**
 * A sign-in form arrived without any answer from the challenge widget.
 *
 * The widget did not run, failed to load, or the provider stopped issuing
 * answers (oksana.dk, 2026-09-09: every sign-in was refused, whatever the
 * password). That is the same evidence as a missing form token — "the page
 * script never ran" — so it costs token_points, and nothing at all when the
 * form token is missing too, because then it is one cause counted twice.
 *
 * @param string              $provider Provider id.
 * @param array<string,mixed> $context  Context.
 * @param string              $label    Provider name.
 * @return array<string,mixed>
 */
function lynbro_antispam_challenge_missing_reason( $provider, $context, $label ) {
	$points = (int) lynbro_antispam_option( 'token_points' );
	if ( lynbro_antispam_option( 'token' ) && false === lynbro_antispam_verify_token( (string) lynbro_antispam_posted( $context, lynbro_antispam_token_name() ) ) ) {
		$points = 0;
	}
	return lynbro_antispam_reason(
		'challenge_missing',
		/* translators: %s: provider name, e.g. "Cloudflare Turnstile". */
		sprintf( __( 'No answer from the %s widget on a sign-in form — counted like a missing form token, never as a failed challenge', 'lynbro-antispam-guard' ), $label ),
		$points,
		$provider . ':missing-input-response'
	);
}

/**
 * Whether the visitor's user agent is on the owner's allow_agents list.
 *
 * @param array<string,mixed> $context Context.
 * @return bool
 */
function lynbro_antispam_agent_allowed( $context ) {
	$agents = lynbro_antispam_list( 'allow_agents' );
	if ( ! $agents ) {
		return false;
	}
	$ua = isset( $context['user_agent'] ) ? (string) $context['user_agent'] : '';
	if ( '' === $ua && isset( $_SERVER['HTTP_USER_AGENT'] ) ) {
		$ua = sanitize_text_field( wp_unslash( $_SERVER['HTTP_USER_AGENT'] ) );
	}
	$ua = strtolower( $ua );
	if ( '' === $ua ) {
		return false;
	}
	foreach ( $agents as $agent ) {
		if ( '' !== $agent && false !== strpos( $ua, $agent ) ) {
			return true;
		}
	}
	return false;
}

/**
 * Transient key of the sign-in counter for an hour.
 *
 * @param int $offset Hours back from now.
 * @return string
 */
function lynbro_antispam_auth_counter_key( $offset = 0 ) {
	return 'lynbro_antispam_auth_missing_' . gmdate( 'YmdH', time() - $offset * HOUR_IN_SECONDS );
}

/**
 * Count one scored sign-in, and whether its challenge answer was missing.
 *
 * @param bool $missing No answer from the widget.
 * @return void
 */
function lynbro_antispam_auth_count( $missing ) {
	$key  = lynbro_antispam_auth_counter_key();
	$data = get_transient( $key );
	$data = is_array( $data ) ? $data : array(
		'seen'    => 0,
		'missing' => 0,
	);
	++$data['seen'];
	if ( $missing ) {
		++$data['missing'];
	}
	set_transient( $key, $data, 2 * HOUR_IN_SECONDS );
}

/**
 * Is the widget failing on sign-in forms right now?
 *
 * More than 5 sign-ins in this or the previous hour without a widget answer,
 * and more than half of all scored sign-ins in that hour. Only a warning: the
 * challenge is never switched off by itself.
 *
 * @return array{missing:int,seen:int}|false The worst hour, or false.
 */
function lynbro_antispam_auth_spike() {
	foreach ( array( 0, 1 ) as $offset ) {
		$data = get_transient( lynbro_antispam_auth_counter_key( $offset ) );
		if ( ! is_array( $data ) ) {
			continue;
		}
		$missing = (int) ( $data['missing'] ?? 0 );
		$seen    = (int) ( $data['seen'] ?? 0 );
		if ( $missing > 5 && $missing * 2 > $seen ) {
			return array(
				'missing' => $missing,
				'seen'    => $seen,
			);
		}
	}
	return false;
}

/**
 * Site Health: is the challenge answering on sign-in forms?
 *
 * @param array<string,mixed> $tests Registered tests.
 * @return array<string,mixed>
 */
function lynbro_antispam_site_health_tests( $tests ) {
	$tests['direct']['lynbro_antispam_auth_challenge'] = array(
		'label' => __( 'Anti-Spam challenge on sign-in forms', 'lynbro-antispam-guard' ),
		'test'  => 'lynbro_antispam_site_health_auth',
	);
	return $tests;
}
add_filter( 'site_status_tests', 'lynbro_antispam_site_health_tests' );

/**
 * The Site Health test itself.
 *
 * @return array<string,mixed>
 */
function lynbro_antispam_site_health_auth() {
	$spike  = lynbro_antispam_challenge_active() ? lynbro_antispam_auth_spike() : false;
	$result = array(
		'label'       => __( 'The challenge widget answers on sign-in forms', 'lynbro-antispam-guard' ),
		'status'      => 'good',
		'badge'       => array(
			'label' => __( 'Security', 'lynbro-antispam-guard' ),
			'color' => 'blue',
		),
		'description' => '<p>' . esc_html__( 'Log in, registration and lost-password forms get answers from the challenge widget, or no challenge is in use.', 'lynbro-antispam-guard' ) . '</p>',
		'actions'     => '',
		'test'        => 'lynbro_antispam_auth_challenge',
	);
	if ( $spike ) {
		$result['label']       = __( 'Turnstile is not issuing tokens on the sign-in page — check the widget and the keys', 'lynbro-antispam-guard' );
		$result['status']      = 'recommended';
		$result['badge']['color'] = 'orange';
		$result['description'] = '<p>' . esc_html(
			sprintf(
				/* translators: 1: sign-ins without a widget answer, 2: sign-ins checked. */
				__( '%1$d of %2$d sign-ins in the last hour arrived without an answer from the challenge widget. Lynbro Anti-Spam does not lock anyone out for that, but the widget is not protecting the form.', 'lynbro-antispam-guard' ),
				(int) $spike['missing'],
				(int) $spike['seen']
			)
		) . '</p>';
		$result['actions']     = sprintf( '<p><a href="%s">%s</a></p>', esc_url( admin_url( 'admin.php?page=lynbro-antispam-settings#lynbro-as-challenge' ) ), esc_html__( 'Check the challenge settings', 'lynbro-antispam-guard' ) );
	}
	return $result;
}

/* -------------------------------------------------------------------------
 * Problems list (shown on the settings screen)
 * ---------------------------------------------------------------------- */

/**
 * Remember that the provider could not judge a submission.
 *
 * A short, capped list in one non-autoloaded option. Repeats of the same problem
 * within a minute are counted on the newest entry instead of adding rows, so an
 * outage cannot turn into a write per visitor.
 *
 * @param string $provider Provider id.
 * @param array  $result   Outcome from lynbro_antispam_challenge_verify().
 * @return void
 */
function lynbro_antispam_challenge_log_problem( $provider, $result ) {
	$log  = lynbro_antispam_challenge_problems();
	$code = $result['codes'] ? (string) $result['codes'][0] : 'verify-unreachable';
	$now  = time();

	if ( $log && $log[0]['provider'] === $provider && $log[0]['code'] === $code && ( $now - (int) $log[0]['t'] ) < MINUTE_IN_SECONDS ) {
		$log[0]['count'] = (int) $log[0]['count'] + 1;
		$log[0]['t']     = $now;
	} else {
		array_unshift(
			$log,
			array(
				't'        => $now,
				'provider' => (string) $provider,
				'status'   => (string) $result['status'],
				'code'     => substr( $code, 0, 60 ),
				'message'  => substr( (string) $result['message'], 0, 200 ),
				'count'    => 1,
			)
		);
	}
	update_option( LYNBRO_ANTISPAM_CHALLENGE_LOG, array_slice( $log, 0, 30 ), false );
}

/**
 * Recent provider problems, newest first.
 *
 * @return array<int,array<string,mixed>>
 */
function lynbro_antispam_challenge_problems() {
	$log = get_option( LYNBRO_ANTISPAM_CHALLENGE_LOG, array() );
	return is_array( $log ) ? array_values( $log ) : array();
}

/* -------------------------------------------------------------------------
 * Key test
 * ---------------------------------------------------------------------- */

/**
 * Check a provider's secret key without a real visitor.
 *
 * We send a made-up answer. With a working secret every provider replies
 * "invalid response"; with a wrong one it replies "invalid secret". That is
 * enough to tell the two apart. The site key itself only gets checked in the
 * browser (and, for hCaptcha, against the secret).
 *
 * @param string $provider Provider id.
 * @param string $site_key Site key.
 * @param string $secret   Secret key.
 * @return array{ok:bool,message:string,codes:string[]}
 */
function lynbro_antispam_challenge_test_keys( $provider, $site_key, $secret ) {
	$info = lynbro_antispam_challenge_provider_info( $provider );
	if ( ! $info ) {
		return array(
			'ok'      => false,
			'message' => lynbro_antispam_challenge_error_message( 'unknown-provider' ),
			'codes'   => array(),
		);
	}
	if ( '' === trim( (string) $site_key ) || '' === trim( (string) $secret ) ) {
		return array(
			'ok'      => false,
			'message' => __( 'Enter both the site key and the secret key first.', 'lynbro-antispam-guard' ),
			'codes'   => array(),
		);
	}
	$result = lynbro_antispam_challenge_verify(
		$provider,
		'lynbro-antispam-key-test-' . wp_generate_password( 12, false, false ),
		'',
		array(
			'site_key' => trim( (string) $site_key ),
			'secret'   => trim( (string) $secret ),
		)
	);
	return lynbro_antispam_challenge_explain_test( $provider, $result );
}

/**
 * Read the result of a key test.
 *
 * @param string $provider Provider id.
 * @param array  $result   Outcome from lynbro_antispam_challenge_verify().
 * @return array{ok:bool,message:string,codes:string[]}
 */
function lynbro_antispam_challenge_explain_test( $provider, $result ) {
	$label = lynbro_antispam_challenge_label( $provider );
	if ( 'down' === $result['status'] ) {
		return array(
			'ok'      => false,
			'message' => sprintf(
				/* translators: 1: provider name, 2: error detail. */
				__( 'Could not reach %1$s to test the keys: %2$s', 'lynbro-antispam-guard' ),
				$label,
				'' !== $result['message'] ? $result['message'] : lynbro_antispam_challenge_error_message( 'verify-unreachable' )
			),
			'codes'   => $result['codes'],
		);
	}
	if ( 'config' === $result['status'] ) {
		$messages = array_unique( array_map( 'lynbro_antispam_challenge_error_message', $result['codes'] ) );
		return array(
			'ok'      => false,
			/* translators: 1: provider name, 2: what is wrong. */
			'message' => sprintf( __( '%1$s did not accept the keys. %2$s', 'lynbro-antispam-guard' ), $label, implode( ' ', $messages ) ),
			'codes'   => $result['codes'],
		);
	}
	if ( 'pass' === $result['status'] ) {
		return array(
			'ok'      => true,
			/* translators: %s: provider name. */
			'message' => sprintf( __( '%s accepted the secret key. These look like test keys: every answer passes, so switch to your real keys before going live.', 'lynbro-antispam-guard' ), $label ),
			'codes'   => array(),
		);
	}
	// Only Turnstile judges the secret before the answer. reCAPTCHA and
	// hCaptcha return "invalid-input-response" for a dummy answer even when
	// the secret is wrong (checked against both on 2026-11-03), so for them a
	// dummy answer proves the service is reachable and nothing more.
	if ( 'turnstile' !== $provider ) {
		return array(
			'ok'          => true,
			'unconfirmed' => true,
			'message'     => sprintf(
				/* translators: %s: provider name. */
				__( '%s answered, but it only checks a secret key together with a real visitor\'s answer. Send a protected form once yourself: a wrong secret key then shows up under "Recent provider problems" below, and a wrong site key shows up as a widget error on the page.', 'lynbro-antispam-guard' ),
				$label
			),
			'codes'       => $result['codes'],
		);
	}
	return array(
		'ok'      => true,
		/* translators: %s: provider name. */
		'message' => sprintf( __( '%s accepted the secret key. Open a page with a protected form to check that the widget appears; a wrong site key shows up there.', 'lynbro-antispam-guard' ), $label ),
		'codes'   => $result['codes'],
	);
}

/* -------------------------------------------------------------------------
 * Browser side: markup and script
 * ---------------------------------------------------------------------- */

/**
 * Markup for the challenge placeholder.
 *
 * Our script renders the widget into it explicitly, and only into the first
 * placeholder inside any one form — so an integration plus a custom call in the
 * same form still give the visitor a single widget. A caller that knows its form
 * may also pass a key: a second placeholder for the same key in one request is
 * not printed at all.
 *
 * @param string $form Optional form key, e.g. "contact".
 * @return string
 */
function lynbro_antispam_challenge_markup( $form = '' ) {
	static $counter = 0;
	static $forms   = array();

	$provider = lynbro_antispam_challenge_provider();
	if ( '' === $provider ) {
		return '';
	}
	$form = sanitize_key( (string) $form );
	if ( '' !== $form ) {
		if ( isset( $forms[ $form ] ) ) {
			return '';
		}
		$forms[ $form ] = true;
	}
	++$counter;
	$id = 'lynbro-as-ch-' . $counter;

	if ( 'recaptcha' === $provider ) {
		// reCAPTCHA v3 has no widget: the script asks Google for a score token
		// in the background and puts it here.
		return sprintf(
			'<input type="hidden" name="%1$s" value="" class="lynbro-as-challenge lynbro-as-recaptcha" data-provider="recaptcha" data-lynbro-as-id="%2$s" />',
			esc_attr( lynbro_antispam_challenge_field( $provider ) ),
			esc_attr( $id )
		);
	}
	return sprintf(
		'<div class="lynbro-as-challenge lynbro-as-%1$s" data-provider="%1$s" data-lynbro-as-id="%2$s"></div>',
		esc_attr( $provider ),
		esc_attr( $id )
	);
}

/**
 * Settings the browser script needs for the provider.
 *
 * @return array<string,string>
 */
function lynbro_antispam_challenge_script_settings() {
	$provider = lynbro_antispam_challenge_provider();
	if ( '' === $provider ) {
		return array();
	}
	$keys = lynbro_antispam_challenge_keys( $provider );
	return array(
		'provider' => $provider,
		'siteKey'  => $keys['site_key'],
		'theme'    => (string) lynbro_antispam_option( 'challenge_theme', 'auto' ),
		'size'     => (string) lynbro_antispam_option( 'challenge_size', 'normal' ),
		'language' => (string) lynbro_antispam_option( 'challenge_language', 'auto' ),
		'action'   => (string) lynbro_antispam_option( 'recaptcha_action', 'submit' ),
		// Lazy loading: the browser script adds the provider's script itself, when
		// a guarded form is near the screen, touched or sent (see public/antispam.js).
		'script'   => lynbro_antispam_challenge_lazy() ? lynbro_antispam_challenge_script_url( $provider ) : '',
	);
}

/**
 * Whether the provider's script waits for the form (default) or loads with the page.
 *
 * @return bool
 */
function lynbro_antispam_challenge_lazy() {
	$lazy = 'page' !== (string) lynbro_antispam_option( 'challenge_load', 'lazy' );
	/**
	 * Load the challenge provider's script only when a guarded form is used.
	 *
	 * @param bool $lazy True (default): on view, focus or submit of the form; false: with the page.
	 */
	return (bool) apply_filters( 'lynbro_antispam_challenge_lazy', $lazy );
}

/**
 * The provider's script address, with the site key where the provider wants it.
 *
 * @param string $provider Provider id.
 * @return string
 */
function lynbro_antispam_challenge_script_url( $provider ) {
	$info = lynbro_antispam_challenge_provider_info( $provider );
	if ( ! $info ) {
		return '';
	}
	$src = $info['script'];
	if ( 'recaptcha' === $provider ) {
		$keys = lynbro_antispam_challenge_keys( $provider );
		$src  = sprintf( $src, rawurlencode( $keys['site_key'] ) );
	}
	return $src;
}

/**
 * Enqueue the provider's script — only when the site loads it with the page.
 * Lazy (the default) leaves it to public/antispam.js, which adds it once, async,
 * when a guarded form is near the screen, touched or sent. WordPress prints a
 * handle once, and one handle is shared by every provider so two can never load.
 *
 * @return void
 */
function lynbro_antispam_challenge_enqueue() {
	$provider = lynbro_antispam_challenge_provider();
	if ( '' === $provider || lynbro_antispam_challenge_lazy() ) {
		return;
	}
	wp_enqueue_script( 'lynbro-antispam-challenge', lynbro_antispam_challenge_script_url( $provider ), array( 'lynbro-antispam' ), LYNBRO_ANTISPAM_VERSION, array( 'in_footer' => true, 'strategy' => 'async' ) );
}
