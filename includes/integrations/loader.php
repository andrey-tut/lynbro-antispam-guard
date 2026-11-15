<?php
/**
 * Wire the guard into whatever is actually installed.
 *
 * Each integration file is loaded only when its host plugin is present, so a
 * site with just comments enabled never pays for the rest.
 *
 * @package LynbroAntiSpam
 */

defined( 'ABSPATH' ) || exit;

/**
 * Load the integrations that apply to this site.
 *
 * @return void
 */
function lynbro_antispam_load_integrations() {
	if ( lynbro_antispam_switched_off() ) {
		return;
	}
	$dir = LYNBRO_ANTISPAM_DIR . 'includes/integrations/';

	if ( lynbro_antispam_option( 'protect_comments' ) ) {
		require_once $dir . 'comments.php';
	}
	if ( lynbro_antispam_option( 'protect_login' ) || lynbro_antispam_option( 'protect_register' ) || lynbro_antispam_option( 'protect_lostpass' ) ) {
		require_once $dir . 'wp-auth.php';
	}
	if ( lynbro_antispam_option( 'protect_forms' ) ) {
		if ( defined( 'WPCF7_VERSION' ) || class_exists( 'WPCF7' ) ) {
			require_once $dir . 'cf7.php';
		}
		if ( defined( 'WPFORMS_VERSION' ) ) {
			require_once $dir . 'wpforms.php';
		}
		if ( class_exists( 'Forminator' ) ) {
			require_once $dir . 'forminator.php';
		}
		if ( defined( 'FLUENTFORM' ) || function_exists( 'wpFluentForm' ) ) {
			require_once $dir . 'fluent-forms.php';
		}
		if ( did_action( 'elementor_pro/init' ) || defined( 'ELEMENTOR_PRO_VERSION' ) ) {
			require_once $dir . 'elementor.php';
		}
		if ( class_exists( 'FrmAppHelper' ) || function_exists( 'load_formidable_forms' ) ) {
			require_once $dir . 'formidable.php';
		}
		if ( class_exists( 'Ninja_Forms' ) || function_exists( 'Ninja_Forms' ) ) {
			require_once $dir . 'ninja-forms.php';
		}
	}
	if ( lynbro_antispam_option( 'protect_woo' ) && class_exists( 'WooCommerce' ) ) {
		require_once $dir . 'woocommerce.php';
	}

	/**
	 * Fires after the built-in integrations are loaded, for third-party ones.
	 */
	do_action( 'lynbro_antispam_integrations_loaded' );
}
add_action( 'plugins_loaded', 'lynbro_antispam_load_integrations', 20 );

/**
 * Run the guard and act on the verdict, the same way everywhere.
 *
 * @param array<string,mixed> $context Submission context.
 * @return array{score:int,verdict:string,reasons:array,context:array}
 */
function lynbro_antispam_guard( $context ) {
	if ( lynbro_antispam_switched_off() ) {
		return lynbro_antispam_result( 0, array(), lynbro_antispam_normalize_context( $context ), 'allow' );
	}
	$result = lynbro_antispam_evaluate( $context );
	lynbro_antispam_log_result( $result );

	/**
	 * Fires once a submission has been judged, whatever the verdict.
	 *
	 * @param array $result Score, verdict, reasons and context.
	 */
	do_action( 'lynbro_antispam_checked', $result );

	return $result;
}

/**
 * Should this submission be refused outright?
 *
 * @param array<string,mixed> $result Result from the guard.
 * @return bool
 */
function lynbro_antispam_is_blocked( $result ) {
	return 'block' === $result['verdict'];
}

/**
 * Should this submission be accepted but held for a human to look at?
 *
 * @param array<string,mixed> $result Result from the guard.
 * @return bool
 */
function lynbro_antispam_is_held( $result ) {
	return 'review' === $result['verdict'];
}
