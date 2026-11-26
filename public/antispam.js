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
 *
 * The provider's script (~200 KB for Turnstile) is loaded lazily by default:
 * once, async, when a guarded form comes near the screen, is touched or is
 * sent. A form sent before its answer is ready waits for it (up to 8 s) and is
 * then sent again the normal way, so AJAX form plugins see one ordinary submit.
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
	var providerRequested = false;
	/* The provider cannot give an answer on this page: its script was blocked
	   (an ad blocker, a network filter) or the widget reported an error or an
	   unsupported browser. A held submit then goes at once, not after WAIT_MS,
	   and the server decides on its local checks, as it does without an answer. */
	var providerFailed = false;
	var WAIT_MS = 8000;

	/* Add the provider's script once (lazy mode: settings carry its address). In
	   "with every page" mode WordPress already printed it and this does nothing. */
	function loadProvider() {
		if ( providerRequested || ! challenge || ! challenge.script ) {
			return;
		}
		providerRequested = true;
		if ( providerReady() ) {
			renderChallenges();
			return;
		}
		var s = document.createElement( 'script' );
		s.src = challenge.script;
		s.async = true;
		s.defer = true;
		s.id = 'lynbro-antispam-challenge-js';
		s.onerror = function () {
			providerFailed = true;
		};
		document.head.appendChild( s );
	}

	function guardedForm( node ) {
		var form = node && node.nodeType === 1 ? closestForm( node ) : null;
		return form && form.querySelector( '.lynbro-as-challenge' ) ? form : null;
	}

	/* The answer the provider has put into a form so far ('' = not yet). */
	function formFailed( form ) {
		return !! form.querySelector( '.lynbro-as-challenge[data-lynbro-as-state="error"], .lynbro-as-challenge[data-lynbro-as-failed]' );
	}

	function answerIn( form ) {
		var node = form.querySelector( '.lynbro-as-challenge[data-lynbro-as-state="ready"]' );
		if ( ! node ) {
			return '';
		}
		if ( challenge.provider === 'recaptcha' ) {
			return node.value || '';
		}
		var field = node.querySelector( 'input[name="cf-turnstile-response"], textarea[name="h-captcha-response"], input[name="h-captcha-response"]' );
		return field && field.value ? field.value : '';
	}

	function watchLazy() {
		if ( ! challenge || ! challenge.script ) {
			return;
		}
		// Near the screen: 300 px ahead, so it is usually solved before anyone types.
		if ( window.IntersectionObserver ) {
			var io = new window.IntersectionObserver( function ( entries ) {
				for ( var i = 0; i < entries.length; i++ ) {
					if ( entries[ i ].isIntersecting ) {
						io.disconnect();
						loadProvider();
						return;
					}
				}
			}, { rootMargin: '300px 0px' } );
			var observe = function () {
				var nodes = document.querySelectorAll( '.lynbro-as-challenge' );
				for ( var j = 0; j < nodes.length; j++ ) {
					io.observe( closestForm( nodes[ j ] ) || nodes[ j ] );
				}
			};
			observe();
			watchLazy.observe = observe;
		} else {
			loadProvider();
		}
		// Touched: focus, tap or a key in a guarded form.
		[ 'focusin', 'pointerdown', 'touchstart', 'keydown' ].forEach( function ( type ) {
			document.addEventListener( type, function ( event ) {
				if ( guardedForm( event.target ) ) {
					loadProvider();
				}
			}, { capture: true, passive: true } );
		} );
	}

	/* Sent before the answer arrived (autofill + a quick click): hold this submit,
	   load and render, then send the form again once there is an answer — or after
	   WAIT_MS anyway, and the server's own threshold decides, as before. */
	function holdEarlySubmits() {
		if ( ! challenge || ! challenge.script ) {
			return;
		}
		document.addEventListener( 'submit', function ( event ) {
			var form = event.target;
			if ( ! form || form.nodeName !== 'FORM' || ! form.querySelector( '.lynbro-as-challenge' ) ) {
				return;
			}
			if ( form.getAttribute( 'data-lynbro-as-release' ) === '1' ) {
				form.removeAttribute( 'data-lynbro-as-release' );
				return;
			}
			if ( answerIn( form ) ) {
				return;
			}
			event.preventDefault();
			event.stopImmediatePropagation();
			var submitter = event.submitter || null;
			loadProvider();
			var started = Date.now();
			var timer = window.setInterval( function () {
				if ( answerIn( form ) || providerFailed || formFailed( form ) || Date.now() - started > WAIT_MS ) {
					window.clearInterval( timer );
					form.setAttribute( 'data-lynbro-as-release', '1' );
					if ( form.requestSubmit ) {
						form.requestSubmit( submitter && submitter.form === form ? submitter : undefined );
					} else {
						form.submit();
					}
				}
			}, 150 );
		}, true );
	}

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
		if ( challenge.provider === 'turnstile' || challenge.provider === 'hcaptcha' ) {
			// The widget says it cannot issue an answer (it may still retry and
			// succeed later): a held submit goes now; a later answer clears the mark.
			var failed = function () {
				node.setAttribute( 'data-lynbro-as-failed', '1' );
			};
			options[ 'error-callback' ] = failed;
			options.callback = function () {
				node.removeAttribute( 'data-lynbro-as-failed' );
			};
			if ( challenge.provider === 'turnstile' ) {
				options[ 'unsupported-callback' ] = failed;
			}
		}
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
		/* Only values the server accepted (normal, compact, flexible): an invalid
		   size silently stops Turnstile from issuing answers. */
		if ( challenge.size && challenge.size !== 'normal' ) {
			options.size = challenge.provider === 'hcaptcha' && challenge.size === 'flexible' ? 'normal' : challenge.size;
		}
		if ( challenge.language && challenge.language !== 'auto' && challenge.provider === 'turnstile' ) {
			options.language = challenge.language;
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
			holdEarlySubmits();
			renderChallenges();
			watchSubmits();
			watchLazy();
		}

		// Forms rendered later — AJAX, multi-step, block editor — get it too.
		if ( window.MutationObserver && document.body ) {
			new window.MutationObserver( function () {
				if ( inputs().length ) {
					request();
				}
				if ( challenge ) {
					renderChallenges();
					if ( watchLazy.observe && ! providerRequested ) {
						watchLazy.observe();
					}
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
