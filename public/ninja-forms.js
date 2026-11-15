/**
 * Ninja Forms submits a JSON copy of its own fields, not the form element, so
 * our token and hidden field are handed over in the form's "extra" data just
 * before it is sent. The fields sit in a hidden box next to the form.
 */
( function () {
	'use strict';

	function boxFor( id ) {
		return document.querySelector( '.lynbro-as-nf[data-form="' + String( id ) + '"]' ) ||
			document.querySelector( '.lynbro-as-nf' );
	}

	function attach() {
		var radio = window.nfRadio || ( window.Backbone && window.Backbone.Radio );
		if ( ! radio ) {
			return false;
		}
		radio.channel( 'forms' ).on( 'before:submit', function ( formModel ) {
			var box = boxFor( formModel.get( 'id' ) );
			if ( ! box ) {
				return;
			}
			var data = {};
			var fields = box.querySelectorAll( 'input' );
			for ( var i = 0; i < fields.length; i++ ) {
				if ( fields[ i ].name ) {
					data[ fields[ i ].name ] = fields[ i ].value;
				}
			}
			var extra = formModel.get( 'extra' ) || {};
			extra.lynbro_antispam = data;
			formModel.set( 'extra', extra );
		} );
		return true;
	}

	if ( ! attach() ) {
		document.addEventListener( 'DOMContentLoaded', attach );
	}
}() );
