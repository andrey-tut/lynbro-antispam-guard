/**
 * Fetches a signed token and puts it into every guarded form on the page, and
 * renders the optional challenge widget (Turnstile, reCAPTCHA v3 or hCaptcha).
 *
 * The token is requested once per page view and reused, so a page with five
 * forms makes one request. Nothing is read from the visitor and nothing is
 * stored: the token says only when the server handed it out.
 *
 * The widget is rendered explicitly by this script, into the first placeholder
 * of each form only. A form that got our fields twice — from an integration and
 * from the theme, say — still shows the visitor a single widget.
 */
( function () {
	'use strict';

	if ( ! window.lynbroAntiSpam ) {
		return;
	}

	var settings = window.lynbroAntiSpam;
	var canFetch = !! ( settings.endpoint && window.fetch );
	var token = '';
	var pending = null;

	function inputs() {
		return document.querySelectorAll( 'input.lynbro-as-token' );
	}

	function fill() {
		if ( ! token ) {
			return;
		}
		var found = inputs();
		for ( var i = 0; i < found.length; i++ ) {
			if ( ! found[ i ].value ) {
				found[ i ].value = token;
			}
		}
	}

	/**
	 * Read the response body as JSON, tolerating anything printed in front of it.
	 *
	 * A single PHP notice from any plugin on the site lands ahead of the JSON and
	 * would otherwise make this throw — after which every submission on the site
	 * scores as "no token" and honest visitors start being held. Recovering from
	 * that is worth five lines.
	 */
	function parse( body ) {
		if ( ! body ) {
			return null;
		}
		try {
			return JSON.parse( body );
		} catch ( e ) {
			var start = body.indexOf( '{' );
			if ( start < 1 ) {
				return null;
			}
			try {
				return JSON.parse( body.slice( start ) );
			} catch ( e2 ) {
				return null;
			}
		}
	}

	function request() {
		if ( ! canFetch ) {
			return;
		}
		if ( token ) {
			fill();
			return;
		}
		if ( pending ) {
			return;
		}
		pending = window
			.fetch( settings.endpoint, { credentials: 'omit', cache: 'no-store' } )
			.then( function ( response ) {
				return response.ok ? response.text() : '';
			} )
			.then( function ( body ) {
				var data = parse( body );
				if ( data && data.token ) {
					token = data.token;
					fill();
				}
			} )
			.catch( function () {
				/* Offline or blocked: the form still submits, it just scores as
				   "no token" and the site's own threshold decides what to do. */
			} )
			.then( function () {
				pending = null;
			} );
	}

	/* ---------------------------------------------------------------------
	 * Challenge widget
	 * ------------------------------------------------------------------ */

	var challenge = settings.challenge && settings.challenge.provider ? settings.challenge : null;
	var recaptchaTimer = null;

	function closestForm( node ) {
		while ( node && node.nodeName !== 'FORM' ) {
			node = node.parentNode;
		}
		return node || null;
	}

	function providerReady() {
		if ( ! challenge ) {
			return false;
		}
		if ( challenge.provider === 'turnstile' ) {
			return !! ( window.turnstile && window.turnstile.render );
		}
		if ( challenge.provider === 'hcaptcha' ) {
			return !! ( window.hcaptcha && window.hcaptcha.render );
		}
		if ( challenge.provider === 'recaptcha' ) {
			return !! ( window.grecaptcha && window.grecaptcha.execute );
		}
		return false;
	}

	/* reCAPTCHA v3 answers expire after two minutes, so every placeholder on the
	   page is refilled well before that. One request fills them all. */
	function refreshRecaptcha() {
		if ( ! providerReady() ) {
			return;
		}
		window.grecaptcha.ready( function () {
			window.grecaptcha
				.execute( challenge.siteKey, { action: challenge.action || 'submit' } )
				.then( function ( answer ) {
					var found = document.querySelectorAll( 'input.lynbro-as-recaptcha[data-lynbro-as-state="ready"]' );
					for ( var i = 0; i < found.length; i++ ) {
						found[ i ].value = answer;
					}
				} );
		} );
	}

	function renderOne( node ) {
		var options = { sitekey: challenge.siteKey };
		if ( challenge.provider === 'recaptcha' ) {
			node.setAttribute( 'data-lynbro-as-state', 'ready' );
			if ( ! recaptchaTimer ) {
				recaptchaTimer = window.setInterval( refreshRecaptcha, 90000 );
			}
			return;
		}
		if ( challenge.theme && challenge.theme !== 'auto' ) {
			options.theme = challenge.theme;
		} else if ( challenge.provider === 'turnstile' ) {
			options.theme = 'auto';
		}
		try {
			var id = challenge.provider === 'turnstile'
				? window.turnstile.render( node, options )
				: window.hcaptcha.render( node, options );
			node.setAttribute( 'data-lynbro-as-widget', String( id ) );
			node.setAttribute( 'data-lynbro-as-state', 'ready' );
		} catch ( e ) {
			/* A wrong site key or a blocked script: the form still submits and the
			   server scores it on the local checks plus a failed challenge. */
			node.setAttribute( 'data-lynbro-as-state', 'error' );
		}
	}

	/* Every placeholder is looked at once. The first in a form is rendered; any
	   further one in the same form is removed, so there is never a second widget
	   (or a second, unsolved answer field) for the server to read. */
	function renderChallenges() {
		if ( ! providerReady() ) {
			return;
		}
		var nodes = document.querySelectorAll( '.lynbro-as-challenge:not([data-lynbro-as-state])' );
		var fresh = false;
		for ( var i = 0; i < nodes.length; i++ ) {
			var node = nodes[ i ];
			var form = closestForm( node );
			var taken = form ? form.querySelector( '.lynbro-as-challenge[data-lynbro-as-state]' ) : null;
			if ( taken && taken !== node ) {
				node.parentNode.removeChild( node );
				continue;
			}
			renderOne( node );
			fresh = true;
		}
		if ( fresh && challenge.provider === 'recaptcha' ) {
			refreshRecaptcha();
		}
	}

	/* Answers are single-use. After a form is sent — by a full page load or by an
	   AJAX form plugin that leaves the page in place — the widget gets a new one,
	   so a second attempt (a typo fixed, a second message) is not refused. */
	function resetChallenge( form ) {
		if ( ! form || ! providerReady() ) {
			return;
		}
		var node = form.querySelector( '.lynbro-as-challenge[data-lynbro-as-state="ready"]' );
		if ( ! node ) {
			return;
		}
		if ( challenge.provider === 'recaptcha' ) {
			refreshRecaptcha();
			return;
		}
		var id = node.getAttribute( 'data-lynbro-as-widget' );
		try {
			if ( challenge.provider === 'turnstile' ) {
				window.turnstile.reset( id );
			} else {
				window.hcaptcha.reset( id );
			}
		} catch ( e ) {
			/* Widget already gone with the form: nothing to reset. */
		}
	}

	function watchSubmits() {
		document.addEventListener(
			'submit',
			function ( event ) {
				var form = event.target;
				window.setTimeout( function () {
					resetChallenge( form );
				}, 4000 );
			},
			true
		);
		// Contact Form 7 tells us when its AJAX round trip is over.
		document.addEventListener( 'wpcf7submit', function ( event ) {
			var target = event.target;
			var form = target && target.nodeName === 'FORM' ? target : closestForm( target );
			if ( ! form && target && target.querySelector ) {
				form = target.querySelector( 'form' );
			}
			resetChallenge( form );
		} );
	}

	// The provider calls this when its script has loaded (onload=… in its URL).
	window.lynbroAntiSpamChallengeReady = function () {
		renderChallenges();
	};

	function start() {
		if ( inputs().length ) {
			request();
		}
		if ( challenge ) {
			renderChallenges();
			watchSubmits();
		}

		// Forms rendered later — AJAX, multi-step, block editor — get it too.
		if ( window.MutationObserver && document.body ) {
			new window.MutationObserver( function () {
				if ( inputs().length ) {
					request();
				}
				if ( challenge ) {
					renderChallenges();
				}
			} ).observe( document.body, { childList: true, subtree: true } );
		}
	}

	if ( 'loading' === document.readyState ) {
		document.addEventListener( 'DOMContentLoaded', start );
	} else {
		start();
	}
} )();
