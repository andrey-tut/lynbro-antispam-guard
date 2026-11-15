<?php
/**
 * The individual spam checks.
 *
 * Every check is a small, pure-ish function over the submission context that
 * returns points and a human-readable reason, or null when it has nothing to
 * say. They are deliberately independent: one noisy check can be switched off
 * without weakening the rest, and the log always names which one fired.
 *
 * @package LynbroAntiSpam
 */

defined( 'ABSPATH' ) || exit;

/**
 * Normalise a submission into the shape every check expects.
 *
 * @param array<string,mixed> $context Raw context from an integration.
 * @return array<string,mixed>
 */
function lynbro_antispam_normalize_context( $context ) {
	$defaults = array(
		'source'  => 'unknown',
		'form'    => '',
		'ip'      => lynbro_antispam_client_ip(),
		'ua'      => isset( $_SERVER['HTTP_USER_AGENT'] ) ? sanitize_text_field( wp_unslash( $_SERVER['HTTP_USER_AGENT'] ) ) : '',
		'email'   => '',
		'author'  => '',
		'content' => '',
		'fields'  => array(),
		'post'    => array(),
	);
	$context  = wp_parse_args( is_array( $context ) ? $context : array(), $defaults );

	// When an integration hands us raw fields, derive the text we score from them.
	// Our own hidden fields are dropped first: the token is a different string on
	// every page load, so leaving it in would give every submission a unique
	// fingerprint and quietly disable duplicate detection.
	if ( '' === $context['content'] && ! empty( $context['fields'] ) ) {
		$ours  = array_flip( lynbro_antispam_own_field_names() );
		$parts = array();
		foreach ( (array) $context['fields'] as $key => $value ) {
			if ( is_string( $key ) && isset( $ours[ $key ] ) ) {
				continue;
			}
			if ( is_scalar( $value ) ) {
				$parts[] = (string) $value;
			}
		}
		$context['content'] = implode( "\n", $parts );
	}
	// Only something that is actually an address goes in the address field. An
	// integration that hands us the wrong argument — a username, or worse, a
	// password — must not get it written into the log under "e-mail".
	$context['email'] = is_string( $context['email'] ) ? strtolower( trim( $context['email'] ) ) : '';
	if ( '' !== $context['email'] && ! is_email( $context['email'] ) ) {
		$context['email'] = '';
	}
	return $context;
}

/**
 * The field names this plugin adds to a form.
 *
 * They are stripped before a submission is scored — they are our bookkeeping,
 * not something the visitor wrote.
 *
 * @return string[]
 */
function lynbro_antispam_own_field_names() {
	return array(
		lynbro_antispam_token_name(),
		lynbro_antispam_honeypot_name(),
		'cf-turnstile-response',
		'g-recaptcha-response',
		'h-captcha-response',
	);
}

/**
 * Guess the sender's e-mail and name from a form's submitted fields.
 *
 * Form builders do not agree on field names, and most of them let the site
 * owner rename everything, so this is a best effort: a value that is a valid
 * address is the e-mail, and a text field whose name mentions "name" is the
 * sender. Getting it wrong only means the log shows one column less.
 *
 * @param array<string,mixed> $fields Submitted fields, keyed by field name.
 * @return array{email:string,author:string}
 */
function lynbro_antispam_guess_sender( $fields ) {
	$email  = '';
	$author = '';
	$ours   = array_flip( lynbro_antispam_own_field_names() );

	foreach ( (array) $fields as $key => $value ) {
		if ( is_array( $value ) ) {
			$value = reset( $value );
		}
		if ( ! is_scalar( $value ) ) {
			continue;
		}
		$value = trim( (string) $value );
		$name  = is_string( $key ) ? strtolower( $key ) : '';
		if ( '' === $value || isset( $ours[ $key ] ) ) {
			continue;
		}
		if ( '' === $email && is_email( $value ) ) {
			$email = $value;
			continue;
		}
		if ( '' === $author && '' !== $name && false !== strpos( $name, 'name' ) && mb_strlen( $value ) <= 100 ) {
			$author = $value;
		}
	}
	return array(
		'email'  => $email,
		'author' => $author,
	);
}

/**
 * The visitor's IP address.
 *
 * REMOTE_ADDR only. Forwarded headers are trivially spoofed, and trusting them
 * by default would let one attacker walk straight past the rate limiter by
 * inventing a new address per request. Sites behind a proxy can map the real
 * header themselves through the filter below.
 *
 * @return string
 */
function lynbro_antispam_client_ip() {
	$ip = isset( $_SERVER['REMOTE_ADDR'] ) ? sanitize_text_field( wp_unslash( $_SERVER['REMOTE_ADDR'] ) ) : '';
	/**
	 * Filter the client IP, for sites behind a reverse proxy or CDN.
	 *
	 * @param string $ip The address from REMOTE_ADDR.
	 */
	$ip = apply_filters( 'lynbro_antispam_client_ip', $ip );
	return is_string( $ip ) && filter_var( $ip, FILTER_VALIDATE_IP ) ? $ip : '';
}

/**
 * Does an IP fall inside a CIDR range (or equal a plain address)?
 *
 * @param string $ip    Address to test.
 * @param string $range Plain address or CIDR, IPv4 or IPv6.
 * @return bool
 */
function lynbro_antispam_ip_in_range( $ip, $range ) {
	if ( '' === $ip || '' === $range ) {
		return false;
	}
	if ( false === strpos( $range, '/' ) ) {
		return strtolower( $ip ) === strtolower( $range );
	}
	list( $subnet, $bits ) = explode( '/', $range, 2 );
	$bits                  = (int) $bits;
	$ip_bin                = @inet_pton( $ip );
	$net_bin               = @inet_pton( $subnet );
	if ( false === $ip_bin || false === $net_bin || strlen( $ip_bin ) !== strlen( $net_bin ) ) {
		return false;
	}
	$max = strlen( $ip_bin ) * 8;
	if ( $bits < 0 || $bits > $max ) {
		return false;
	}
	$whole = intdiv( $bits, 8 );
	$rest  = $bits % 8;
	if ( $whole > 0 && substr( $ip_bin, 0, $whole ) !== substr( $net_bin, 0, $whole ) ) {
		return false;
	}
	if ( 0 === $rest ) {
		return true;
	}
	$mask = chr( 0xFF << ( 8 - $rest ) & 0xFF );
	return ( $ip_bin[ $whole ] & $mask ) === ( $net_bin[ $whole ] & $mask );
}

/**
 * Does a submission match one of the list entries?
 *
 * An entry matches when it is the visitor's IP or CIDR range, their exact
 * e-mail, or a domain written as "@example.com".
 *
 * @param string[]            $entries List entries, lower-cased.
 * @param array<string,mixed> $context Normalised context.
 * @return string Matching entry, or '' when nothing matched.
 */
function lynbro_antispam_list_match( $entries, $context ) {
	$ip     = (string) $context['ip'];
	$email  = (string) $context['email'];
	$domain = ( $email && strpos( $email, '@' ) !== false ) ? substr( strrchr( $email, '@' ), 1 ) : '';

	foreach ( $entries as $entry ) {
		if ( '' === $entry ) {
			continue;
		}
		if ( 0 === strpos( $entry, '@' ) ) {
			if ( $domain && substr( $entry, 1 ) === $domain ) {
				return $entry;
			}
			continue;
		}
		if ( $email && $entry === $email ) {
			return $entry;
		}
		if ( $ip && lynbro_antispam_ip_in_range( $ip, $entry ) ) {
			return $entry;
		}
	}
	return '';
}

/**
 * Count links in a body of text — both real URLs and BBCode-style markup.
 *
 * @param string $text Text to inspect.
 * @return int
 */
function lynbro_antispam_count_links( $text ) {
	$count  = preg_match_all( '#\b(?:https?://|www\.)[^\s<>"\']+#i', (string) $text );
	$count += preg_match_all( '#\[url[=\]]#i', (string) $text );
	$count += preg_match_all( '#<a\s[^>]*href=#i', (string) $text );
	return (int) $count;
}

/**
 * Which scripts (alphabets) does this text use?
 *
 * @param string $text Text to inspect.
 * @return array<string,bool> Keys: cyrillic, cjk, arabic, hebrew.
 */
function lynbro_antispam_scripts_used( $text ) {
	return array(
		'cyrillic' => (bool) preg_match( '/\p{Cyrillic}/u', (string) $text ),
		'cjk'      => (bool) preg_match( '/[\x{4E00}-\x{9FFF}\x{3040}-\x{30FF}\x{AC00}-\x{D7AF}]/u', (string) $text ),
		'arabic'   => (bool) preg_match( '/\p{Arabic}/u', (string) $text ),
		'hebrew'   => (bool) preg_match( '/\p{Hebrew}/u', (string) $text ),
	);
}

/**
 * Bundled list of throwaway e-mail domains, kept local so the check needs no
 * network call. Site owners extend it through the deny list.
 *
 * It lives under includes/data/ rather than assets/, because assets/ is where
 * the wp.org banner and icon live and the release build strips that directory.
 *
 * @return string[]
 */
function lynbro_antispam_disposable_domains() {
	static $list = null;
	if ( null === $list ) {
		$file = LYNBRO_ANTISPAM_DIR . 'includes/data/disposable-domains.txt';
		$raw  = is_readable( $file ) ? (string) file_get_contents( $file ) : ''; // phpcs:ignore WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents -- local bundled data file, not a remote request.
		$list = array_filter( array_map( 'trim', preg_split( '/\R/', $raw ) ) );
		$list = array_flip( array_map( 'strtolower', $list ) );
	}
	return $list;
}

/**
 * Is this address on a known throwaway domain?
 *
 * @param string $email E-mail address.
 * @return bool
 */
function lynbro_antispam_is_disposable_email( $email ) {
	if ( ! $email || false === strpos( $email, '@' ) ) {
		return false;
	}
	$domain = strtolower( substr( strrchr( $email, '@' ), 1 ) );
	$list   = lynbro_antispam_disposable_domains();
	if ( isset( $list[ $domain ] ) ) {
		return true;
	}
	// Sub-domains of a listed domain count too (mail.10minutemail.com).
	$parts = explode( '.', $domain );
	$left  = count( $parts );
	while ( $left > 2 ) {
		array_shift( $parts );
		--$left;
		if ( isset( $list[ implode( '.', $parts ) ] ) ) {
			return true;
		}
	}
	return false;
}

/**
 * A stable fingerprint of the submitted text, for duplicate detection.
 *
 * Whitespace and case are normalised so that trivially reworded reposts still
 * collide.
 *
 * @param string $content Submitted text.
 * @return string 64-char hash, or '' when there is nothing to fingerprint.
 */
function lynbro_antispam_content_hash( $content ) {
	$normal = preg_replace( '/\s+/u', ' ', mb_strtolower( trim( (string) $content ) ) );
	return ( '' === $normal || null === $normal ) ? '' : hash( 'sha256', $normal );
}

/**
 * Does the text contain markup that a plain text field should never carry?
 *
 * @param string $text Text to inspect.
 * @return bool
 */
function lynbro_antispam_has_markup( $text ) {
	return (bool) preg_match( '#<\s*(script|iframe|object|embed|form|style|meta|link)\b#i', (string) $text );
}

/**
 * The message as the log keeps it: every field the visitor filled in, one per
 * line with its name, so a held contact-form message can be read — and
 * answered — from the log in full. Up to 5,000 characters.
 *
 * Fields whose name says they hold a password or card details are left out:
 * nothing like that belongs in a spam log, whatever form sent it.
 *
 * @param array<string,mixed> $context Normalised context.
 * @return string
 */
function lynbro_antispam_log_text( $context ) {
	$fields = isset( $context['fields'] ) ? (array) $context['fields'] : array();
	if ( ! $fields ) {
		return mb_substr( (string) $context['content'], 0, 5000 );
	}
	$ours  = array_flip( lynbro_antispam_own_field_names() );
	$lines = array();
	foreach ( $fields as $key => $value ) {
		$name = is_string( $key ) ? $key : '';
		if ( isset( $ours[ $name ] ) || 0 === strpos( $name, '_' ) || preg_match( '/pass|pwd|card|cvc|cvv|iban|secret/i', $name ) ) {
			continue;
		}
		if ( is_array( $value ) ) {
			$value = implode( ', ', array_filter( array_map( 'strval', array_filter( $value, 'is_scalar' ) ), 'strlen' ) );
		}
		if ( ! is_scalar( $value ) ) {
			continue;
		}
		$value = trim( (string) $value );
		if ( '' === $value ) {
			continue;
		}
		$lines[] = '' !== $name ? $name . ': ' . $value : $value;
	}
	return mb_substr( implode( "\n", $lines ), 0, 5000 );
}

/**
 * Is this log source a form message, as opposed to a comment or a sign-in?
 *
 * A held comment waits in Comments → Pending, and a held sign-in is let
 * through. A held form message goes nowhere — the form plugin treats it as
 * spam and sends no e-mail — so these are the rows someone has to look at.
 *
 * @param string $source Log source.
 * @return bool
 */
function lynbro_antispam_is_form_source( $source ) {
	$source = (string) $source;
	return ! in_array( $source, array( 'comment', 'wp-login', 'wp-register', 'wp-lostpassword', 'unknown', '' ), true ) && 0 !== strpos( $source, 'woo-' );
}
