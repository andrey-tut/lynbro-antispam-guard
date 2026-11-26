<?php
/**
 * Overview screen: what the guard has been doing.
 *
 * @package LynbroAntiSpam
 */

defined( 'ABSPATH' ) || exit;

/**
 * Render the overview.
 *
 * @return void
 */
function lynbro_antispam_render_dashboard() {
	if ( ! current_user_can( 'manage_options' ) ) {
		wp_die( esc_html__( 'You do not have permission to view this page.', 'lynbro-antispam-guard' ) );
	}

	$totals  = lynbro_antispam_stats_totals( 30 );
	$reasons = lynbro_antispam_stats_reasons( 30 );
	$daily   = lynbro_antispam_stats_daily( 14 );
	$peak    = max( 1, max( $daily ) );

	// If nearly everything arrives without a token, the token is not catching
	// spam — it is catching this site. Say so plainly, here, on our own screen.
	$token_health = lynbro_antispam_stats_token_health( 24 );
	$token_broken = lynbro_antispam_option( 'token' )
		&& $token_health['total'] >= 5
		&& $token_health['missing'] >= (int) ceil( $token_health['total'] * 0.8 );
	?>
	<div class="wrap lynbro-wrap">
		<h1><?php esc_html_e( 'Lynbro Antispam Guard', 'lynbro-antispam-guard' ); ?></h1>
		<?php lynbro_antispam_tabs( 'lynbro-antispam' ); ?>

		<p class="lynbro-sub">
			<?php esc_html_e( 'Every check runs on this site. Nothing is sent anywhere unless you choose a challenge provider and enter your own keys.', 'lynbro-antispam-guard' ); ?>
		</p>

		<?php if ( $token_broken ) : ?>
			<div class="notice notice-warning inline lynbro-as-health">
				<p>
					<?php
					printf(
						/* translators: 1: submissions without a token, 2: submissions checked in the same day. */
						esc_html__( '%1$d of the %2$d submissions checked in the last day arrived without a form token. When it is nearly all of them, the token is not catching spam — the small script that fetches it cannot reach this site\'s REST API. Check that /wp-json/ is reachable to visitors, or switch the form-token check off below; the other checks carry on either way.', 'lynbro-antispam-guard' ),
						(int) $token_health['missing'],
						(int) $token_health['total']
					);
					?>
				</p>
			</div>
		<?php endif; ?>

		<?php lynbro_antispam_render_auth_spike_notice(); ?>

		<div class="lynbro-as-stats">
			<div class="lynbro-as-stat">
				<span class="lynbro-as-stat-n"><?php echo esc_html( number_format_i18n( $totals['block'] ) ); ?></span>
				<span class="lynbro-as-stat-l"><?php esc_html_e( 'Refused, last 30 days', 'lynbro-antispam-guard' ); ?></span>
			</div>
			<div class="lynbro-as-stat">
				<span class="lynbro-as-stat-n"><?php echo esc_html( number_format_i18n( $totals['review'] ) ); ?></span>
				<span class="lynbro-as-stat-l"><?php esc_html_e( 'Held for review', 'lynbro-antispam-guard' ); ?></span>
			</div>
			<div class="lynbro-as-stat">
				<span class="lynbro-as-stat-n"><?php echo esc_html( number_format_i18n( $totals['total'] ) ); ?></span>
				<span class="lynbro-as-stat-l"><?php esc_html_e( 'Submissions checked', 'lynbro-antispam-guard' ); ?></span>
			</div>
		</div>

		<h2><?php esc_html_e( 'Last 14 days', 'lynbro-antispam-guard' ); ?></h2>
		<div class="lynbro-as-chart">
			<?php foreach ( $daily as $day => $count ) : ?>
				<span class="lynbro-as-bar" title="<?php echo esc_attr( $day . ': ' . $count ); ?>">
					<span class="lynbro-as-bar-fill" style="height:<?php echo esc_attr( max( 2, (int) round( $count / $peak * 100 ) ) ); ?>%"></span>
				</span>
			<?php endforeach; ?>
		</div>

		<h2><?php esc_html_e( 'What is catching them', 'lynbro-antispam-guard' ); ?></h2>
		<?php if ( ! $reasons ) : ?>
			<p><?php esc_html_e( 'Nothing has been stopped yet. That is a good sign — or the guard has only just been switched on.', 'lynbro-antispam-guard' ); ?></p>
		<?php else : ?>
			<table class="widefat striped lynbro-as-reasons">
				<thead>
					<tr>
						<th><?php esc_html_e( 'Check', 'lynbro-antispam-guard' ); ?></th>
						<th><?php esc_html_e( 'Times it fired', 'lynbro-antispam-guard' ); ?></th>
					</tr>
				</thead>
				<tbody>
				<?php foreach ( $reasons as $reason ) : ?>
					<tr>
						<td><?php echo esc_html( lynbro_antispam_reason_label( $reason['code'] ) ); ?></td>
						<td><?php echo esc_html( number_format_i18n( $reason['count'] ) ); ?></td>
					</tr>
				<?php endforeach; ?>
				</tbody>
			</table>
		<?php endif; ?>

		<p>
			<a class="button button-primary" href="<?php echo esc_url( admin_url( 'admin.php?page=lynbro-antispam-settings' ) ); ?>">
				<?php esc_html_e( 'Settings', 'lynbro-antispam-guard' ); ?>
			</a>
			<a class="button" href="<?php echo esc_url( admin_url( 'admin.php?page=lynbro-antispam-log' ) ); ?>">
				<?php esc_html_e( 'Open the log', 'lynbro-antispam-guard' ); ?>
			</a>
		</p>
	</div>
	<?php
}

/**
 * Warning when the challenge widget is not answering on sign-in forms.
 *
 * @return void
 */
function lynbro_antispam_render_auth_spike_notice() {
	$spike = lynbro_antispam_auth_spike();
	if ( ! $spike ) {
		return;
	}
	?>
	<div class="notice notice-warning inline lynbro-as-health lynbro-as-auth-spike">
		<p>
			<?php
			printf(
				/* translators: 1: sign-ins without a widget answer, 2: sign-ins checked in the same hour, 3: provider name. */
				esc_html__( '%3$s is not issuing answers on the sign-in page: %1$d of %2$d sign-ins in the last hour arrived without one. Nobody is locked out because of it, but the widget is not protecting the form — check the keys with "Save and test keys" and that the widget shows on wp-login.php.', 'lynbro-antispam-guard' ),
				(int) $spike['missing'],
				(int) $spike['seen'],
				esc_html( lynbro_antispam_challenge_label( lynbro_antispam_challenge_provider() ) )
			);
			?>
		</p>
	</div>
	<?php
}
