<?php
/**
 * Settings screen.
 *
 * Grouped the way a site owner thinks about the problem — where to guard, how
 * strict to be, which checks to run — rather than the way the code is laid out.
 *
 * @package LynbroAntiSpam
 */

defined( 'ABSPATH' ) || exit;

/**
 * Register the setting.
 *
 * @return void
 */
function lynbro_antispam_register_settings() {
	register_setting(
		'lynbro_antispam',
		LYNBRO_ANTISPAM_OPTION,
		array(
			'type'              => 'array',
			'sanitize_callback' => 'lynbro_antispam_sanitize_options',
			'default'           => lynbro_antispam_default_options(),
		)
	);
	if ( function_exists( 'lynbro_tools_register_keys' ) ) {
		lynbro_tools_register_keys( 'lynbro-antispam-settings', array( LYNBRO_ANTISPAM_OPTION ) );
	}
}
add_action( 'admin_init', 'lynbro_antispam_register_settings' );

/**
 * A checkbox bound to one setting.
 *
 * @param string $key   Setting key.
 * @param string $label Label text.
 * @param string $help  Optional explanation.
 * @return void
 */
function lynbro_antispam_checkbox( $key, $label, $help = '' ) {
	$options = lynbro_antispam_options();
	printf(
		'<p><label><input type="checkbox" name="%1$s[%2$s]" value="1" %3$s /> %4$s</label>%5$s</p>',
		esc_attr( LYNBRO_ANTISPAM_OPTION ),
		esc_attr( $key ),
		checked( ! empty( $options[ $key ] ), true, false ),
		esc_html( $label ),
		$help ? '<br /><span class="description">' . esc_html( $help ) . '</span>' : ''
	);
}

/**
 * A number input bound to one setting.
 *
 * @param string $key    Setting key.
 * @param string $label  Label text.
 * @param int    $min    Minimum.
 * @param int    $max    Maximum.
 * @param string $suffix Unit shown after the field.
 * @return void
 */
function lynbro_antispam_number( $key, $label, $min = 0, $max = 100, $suffix = '' ) {
	$options = lynbro_antispam_options();
	printf(
		'<p><label>%1$s <input type="number" name="%2$s[%3$s]" value="%4$s" min="%5$d" max="%6$d" class="small-text" /> %7$s</label></p>',
		esc_html( $label ),
		esc_attr( LYNBRO_ANTISPAM_OPTION ),
		esc_attr( $key ),
		esc_attr( (string) ( isset( $options[ $key ] ) ? $options[ $key ] : 0 ) ),
		(int) $min,
		(int) $max,
		esc_html( $suffix )
	);
}

/**
 * A textarea bound to one list setting.
 *
 * @param string $key   Setting key.
 * @param string $label Label text.
 * @param string $help  Explanation.
 * @return void
 */
function lynbro_antispam_textarea( $key, $label, $help = '' ) {
	$options = lynbro_antispam_options();
	printf(
		'<p><label for="lynbro-as-%2$s"><strong>%1$s</strong></label><br />'
		. '<textarea id="lynbro-as-%2$s" name="%3$s[%2$s]" rows="6" class="large-text code">%4$s</textarea>'
		. '%5$s</p>',
		esc_html( $label ),
		esc_attr( $key ),
		esc_attr( LYNBRO_ANTISPAM_OPTION ),
		esc_textarea( (string) ( isset( $options[ $key ] ) ? $options[ $key ] : '' ) ),
		$help ? '<span class="description">' . esc_html( $help ) . '</span>' : ''
	);
}

/**
 * Render the settings screen.
 *
 * @return void
 */
function lynbro_antispam_render_settings() {
	if ( ! current_user_can( 'manage_options' ) ) {
		wp_die( esc_html__( 'You do not have permission to view this page.', 'lynbro-antispam-guard' ) );
	}
	$options = lynbro_antispam_options();
	?>
	<div class="wrap lynbro-wrap">
		<h1><?php esc_html_e( 'Anti-Spam settings', 'lynbro-antispam-guard' ); ?></h1>
		<?php lynbro_antispam_tabs( 'lynbro-antispam-settings' ); ?>

		<?php
		// WordPress prints "Settings saved." by itself only on the Settings menu
		// pages. On a page of our own we have to say it, or pressing Save looks
		// like it did nothing at all.
		// phpcs:ignore WordPress.Security.NonceVerification.Recommended -- core sets this flag on its own redirect, after options.php has already verified the nonce.
		if ( isset( $_GET['settings-updated'] ) ) :
			?>
			<div class="notice notice-success is-dismissible">
				<p><?php esc_html_e( 'Settings saved.', 'lynbro-antispam-guard' ); ?></p>
			</div>
			<?php
		endif;
		?>

		<form method="post" action="options.php">
			<?php settings_fields( 'lynbro_antispam' ); ?>

			<h2><?php esc_html_e( 'How strict', 'lynbro-antispam-guard' ); ?></h2>
			<p class="description">
				<?php esc_html_e( 'Each check that fires adds points. Reach the first number and the submission is held for you to look at; reach the second and it is refused outright.', 'lynbro-antispam-guard' ); ?>
			</p>
			<?php
			lynbro_antispam_number( 'review_at', __( 'Hold for review at', 'lynbro-antispam-guard' ), 1, 100, __( 'points', 'lynbro-antispam-guard' ) );
			lynbro_antispam_number( 'block_at', __( 'Refuse at', 'lynbro-antispam-guard' ), 1, 200, __( 'points', 'lynbro-antispam-guard' ) );
			?>
			<p>
				<label for="lynbro-as-message"><strong><?php esc_html_e( 'Message shown when a submission is refused', 'lynbro-antispam-guard' ); ?></strong></label><br />
				<input type="text" id="lynbro-as-message" class="large-text"
					name="<?php echo esc_attr( LYNBRO_ANTISPAM_OPTION ); ?>[message]"
					value="<?php echo esc_attr( (string) $options['message'] ); ?>"
					placeholder="<?php echo esc_attr( lynbro_antispam_refusal_message() ); ?>" />
			</p>

			<h2><?php esc_html_e( 'Where to guard', 'lynbro-antispam-guard' ); ?></h2>
			<?php
			lynbro_antispam_checkbox( 'protect_comments', __( 'Comments', 'lynbro-antispam-guard' ) );
			lynbro_antispam_checkbox( 'protect_login', __( 'Log in', 'lynbro-antispam-guard' ) );
			lynbro_antispam_checkbox( 'protect_register', __( 'Registration', 'lynbro-antispam-guard' ) );
			lynbro_antispam_checkbox( 'protect_lostpass', __( 'Lost password', 'lynbro-antispam-guard' ) );
			lynbro_antispam_checkbox( 'protect_forms', __( 'Contact forms', 'lynbro-antispam-guard' ), __( 'Contact Form 7, WPForms, Forminator, Fluent Forms, Formidable Forms, Ninja Forms and Elementor forms, when they are installed.', 'lynbro-antispam-guard' ) );
			lynbro_antispam_checkbox( 'protect_woo', __( 'WooCommerce account forms', 'lynbro-antispam-guard' ), __( 'Registration, log in and lost password. Checkout is never guarded — a paying customer must never be turned away.', 'lynbro-antispam-guard' ) );
			lynbro_antispam_checkbox( 'skip_logged_in', __( 'Skip visitors who are signed in', 'lynbro-antispam-guard' ) );
			lynbro_antispam_checkbox( 'trust_known', __( 'Give credit to commenters you have approved before', 'lynbro-antispam-guard' ), __( 'A comment from an e-mail address that already has an approved comment here starts with the points below taken off. It is credit, not a free pass: a filled-in hidden field still holds the comment.', 'lynbro-antispam-guard' ) );
			lynbro_antispam_number( 'trust_points', __( 'Credit', 'lynbro-antispam-guard' ), -50, 0, __( 'points', 'lynbro-antispam-guard' ) );
			?>

			<h2><?php esc_html_e( 'Checks', 'lynbro-antispam-guard' ); ?></h2>
			<table class="form-table" role="presentation">
				<tbody>
				<tr>
					<th scope="row"><?php esc_html_e( 'Hidden field', 'lynbro-antispam-guard' ); ?></th>
					<td>
						<?php
						lynbro_antispam_checkbox( 'honeypot', __( 'Catch anything that fills in a field real visitors cannot see', 'lynbro-antispam-guard' ) );
						lynbro_antispam_number( 'honeypot_points', __( 'Points', 'lynbro-antispam-guard' ), 0, 100 );
						?>
					</td>
				</tr>
				<tr>
					<th scope="row"><?php esc_html_e( 'Form token', 'lynbro-antispam-guard' ); ?></th>
					<td>
						<?php
						lynbro_antispam_checkbox( 'token', __( 'Require the signed token our script fetches when the page loads', 'lynbro-antispam-guard' ) );
						lynbro_antispam_number( 'token_points', __( 'Points', 'lynbro-antispam-guard' ), 0, 100 );
						?>
					</td>
				</tr>
				<tr>
					<th scope="row"><?php esc_html_e( 'Speed', 'lynbro-antispam-guard' ); ?></th>
					<td>
						<?php
						lynbro_antispam_checkbox( 'timetrap', __( 'Flag forms sent faster than a person could fill them', 'lynbro-antispam-guard' ) );
						lynbro_antispam_number( 'timetrap_seconds', __( 'Minimum', 'lynbro-antispam-guard' ), 0, 120, __( 'seconds', 'lynbro-antispam-guard' ) );
						lynbro_antispam_number( 'timetrap_points', __( 'Points', 'lynbro-antispam-guard' ), 0, 100 );
						?>
					</td>
				</tr>
				<tr>
					<th scope="row"><?php esc_html_e( 'Links', 'lynbro-antispam-guard' ); ?></th>
					<td>
						<?php
						lynbro_antispam_checkbox( 'links', __( 'Flag submissions stuffed with links', 'lynbro-antispam-guard' ) );
						lynbro_antispam_number( 'links_max', __( 'Allowed links', 'lynbro-antispam-guard' ), 0, 50 );
						lynbro_antispam_number( 'links_points', __( 'Points per extra link', 'lynbro-antispam-guard' ), 0, 100 );
						?>
					</td>
				</tr>
				<tr>
					<th scope="row"><?php esc_html_e( 'Blocked words', 'lynbro-antispam-guard' ); ?></th>
					<td>
						<?php
						lynbro_antispam_checkbox( 'keywords', __( 'Flag submissions containing words you list', 'lynbro-antispam-guard' ) );
						lynbro_antispam_number( 'keywords_points', __( 'Points per word', 'lynbro-antispam-guard' ), 0, 100 );
						lynbro_antispam_textarea( 'keywords_list', __( 'Words', 'lynbro-antispam-guard' ), __( 'One per line. Plain words and phrases — matched anywhere in the text, ignoring case.', 'lynbro-antispam-guard' ) );
						?>
					</td>
				</tr>
				<tr>
					<th scope="row"><?php esc_html_e( 'Throwaway e-mail', 'lynbro-antispam-guard' ); ?></th>
					<td>
						<?php
						lynbro_antispam_checkbox( 'disposable', __( 'Flag addresses on known throwaway domains', 'lynbro-antispam-guard' ), __( 'The list ships with the plugin and is checked on your own server.', 'lynbro-antispam-guard' ) );
						lynbro_antispam_number( 'disposable_points', __( 'Points', 'lynbro-antispam-guard' ), 0, 100 );
						?>
					</td>
				</tr>
				<tr>
					<th scope="row"><?php esc_html_e( 'Markup', 'lynbro-antispam-guard' ); ?></th>
					<td>
						<?php
						lynbro_antispam_checkbox( 'html_fields', __( 'Flag script or embed markup inside plain text fields', 'lynbro-antispam-guard' ) );
						lynbro_antispam_number( 'html_points', __( 'Points', 'lynbro-antispam-guard' ), 0, 100 );
						?>
					</td>
				</tr>
				<tr>
					<th scope="row"><?php esc_html_e( 'Alphabet', 'lynbro-antispam-guard' ); ?></th>
					<td>
						<?php lynbro_antispam_checkbox( 'script_names', __( 'Flag writing in an alphabet you never expect', 'lynbro-antispam-guard' ), __( 'Useful for a single-market site. Leave this off if you hear from customers in several languages.', 'lynbro-antispam-guard' ) ); ?>
						<p>
							<label>
								<?php esc_html_e( 'Alphabets you do expect', 'lynbro-antispam-guard' ); ?>
								<select name="<?php echo esc_attr( LYNBRO_ANTISPAM_OPTION ); ?>[script_allowed]">
									<option value="latin" <?php selected( $options['script_allowed'], 'latin' ); ?>><?php esc_html_e( 'Latin only', 'lynbro-antispam-guard' ); ?></option>
									<option value="latin_cyrillic" <?php selected( $options['script_allowed'], 'latin_cyrillic' ); ?>><?php esc_html_e( 'Latin and Cyrillic', 'lynbro-antispam-guard' ); ?></option>
									<option value="any" <?php selected( $options['script_allowed'], 'any' ); ?>><?php esc_html_e( 'Any', 'lynbro-antispam-guard' ); ?></option>
								</select>
							</label>
						</p>
						<?php lynbro_antispam_number( 'script_points', __( 'Points', 'lynbro-antispam-guard' ), 0, 100 ); ?>
					</td>
				</tr>
				<tr>
					<th scope="row"><?php esc_html_e( 'Repeats', 'lynbro-antispam-guard' ); ?></th>
					<td>
						<?php
						lynbro_antispam_checkbox( 'duplicate', __( 'Flag the same text arriving over and over', 'lynbro-antispam-guard' ), __( 'Counted from the third identical message. Someone who presses send twice because nothing confirmed the first one is never stopped for it.', 'lynbro-antispam-guard' ) );
						lynbro_antispam_number( 'duplicate_minutes', __( 'Within', 'lynbro-antispam-guard' ), 1, 1440, __( 'minutes', 'lynbro-antispam-guard' ) );
						lynbro_antispam_number( 'duplicate_points', __( 'Points', 'lynbro-antispam-guard' ), 0, 100 );
						?>
					</td>
				</tr>
				<tr>
					<th scope="row"><?php esc_html_e( 'Volume', 'lynbro-antispam-guard' ); ?></th>
					<td>
						<?php
						lynbro_antispam_checkbox( 'rate_limit', __( 'Flag many submissions from one address', 'lynbro-antispam-guard' ) );
						lynbro_antispam_number( 'rate_limit_max', __( 'More than', 'lynbro-antispam-guard' ), 1, 500, __( 'submissions', 'lynbro-antispam-guard' ) );
						lynbro_antispam_number( 'rate_limit_minutes', __( 'Within', 'lynbro-antispam-guard' ), 1, 1440, __( 'minutes', 'lynbro-antispam-guard' ) );
						lynbro_antispam_number( 'rate_limit_points', __( 'Points', 'lynbro-antispam-guard' ), 0, 100 );
						?>
					</td>
				</tr>
				<tr>
					<th scope="row"><?php esc_html_e( 'Browser', 'lynbro-antispam-guard' ); ?></th>
					<td>
						<?php
						lynbro_antispam_checkbox( 'no_user_agent', __( 'Flag requests that send no browser identification', 'lynbro-antispam-guard' ) );
						lynbro_antispam_number( 'no_user_agent_pts', __( 'Points', 'lynbro-antispam-guard' ), 0, 100 );
						?>
					</td>
				</tr>
				</tbody>
			</table>

			<h2><?php esc_html_e( 'Lists', 'lynbro-antispam-guard' ); ?></h2>
			<?php
			lynbro_antispam_textarea(
				'allowlist',
				__( 'Always allow', 'lynbro-antispam-guard' ),
				__( 'One per line: an e-mail address, a whole domain written as @example.com, an IP address or a CIDR range. A match ends the checks immediately.', 'lynbro-antispam-guard' )
			);
			lynbro_antispam_textarea(
				'denylist',
				__( 'Always refuse', 'lynbro-antispam-guard' ),
				__( 'Same format. A match refuses the submission whatever the other checks say.', 'lynbro-antispam-guard' )
			);
			lynbro_antispam_textarea(
				'allow_agents',
				__( 'Skip the challenge for these browsers', 'lynbro-antispam-guard' ),
				__( 'One per line: part of a user agent, for example an uptime monitor. Only the challenge is skipped; the hidden field and the other checks still apply.', 'lynbro-antispam-guard' )
			);
			?>

			<h2 id="lynbro-as-challenge"><?php esc_html_e( 'Challenge provider', 'lynbro-antispam-guard' ); ?></h2>
			<p class="description">
				<?php esc_html_e( 'Optional. Off by default and never required — the checks above work on their own. Choose one provider and enter the keys from your own account with it. The visitor\'s browser then talks to that provider directly, and your server asks it whether the challenge was passed.', 'lynbro-antispam-guard' ); ?>
			</p>
			<p class="description">
				<?php
				printf(
					/* translators: %s: the PHP line to put in wp-config.php */
					esc_html__( 'Locked out of wp-admin? Add %s to wp-config.php: nothing is checked until you remove it again.', 'lynbro-antispam-guard' ),
					"<code>define( 'LYNBRO_ANTISPAM_DISABLE', true );</code>"
				);
				?>
			</p>
			<?php lynbro_antispam_render_sct_import(); ?>
			<?php lynbro_antispam_render_key_test_result(); ?>
			<?php lynbro_antispam_render_challenge_settings( $options ); ?>
			<?php lynbro_antispam_render_challenge_problems(); ?>

			<h2><?php esc_html_e( 'Log', 'lynbro-antispam-guard' ); ?></h2>
			<?php
			lynbro_antispam_checkbox( 'log_enabled', __( 'Keep a log of checked submissions', 'lynbro-antispam-guard' ), __( 'The log is what lets you see why something was stopped, and put it back if the guard got it wrong.', 'lynbro-antispam-guard' ) );
			lynbro_antispam_checkbox( 'log_allowed', __( 'Also record the reasons for submissions that passed', 'lynbro-antispam-guard' ) );
			lynbro_antispam_checkbox( 'store_ip', __( 'Store the sender\'s IP address', 'lynbro-antispam-guard' ), __( 'Needed for the volume check and for allow-listing by address. Switch it off to keep less personal data.', 'lynbro-antispam-guard' ) );
			lynbro_antispam_number( 'log_retention_days', __( 'Delete log entries after', 'lynbro-antispam-guard' ), 1, 3650, __( 'days', 'lynbro-antispam-guard' ) );
			?>

			<?php submit_button(); ?>
		</form>
		<?php lynbro_antispam_render_sct_import_form(); ?>

		<?php
		if ( function_exists( 'lynbro_render_tools_section' ) ) {
			lynbro_render_tools_section( array( LYNBRO_ANTISPAM_OPTION ), 'lynbro-antispam-settings' );
		}
		?>
	</div>
	<?php
}

/**
 * The provider choice and each provider's keys.
 *
 * @param array<string,mixed> $options Current settings.
 * @return void
 */
function lynbro_antispam_render_challenge_settings( $options ) {
	$name    = LYNBRO_ANTISPAM_OPTION;
	$current = (string) $options['challenge'];
	$choices = array(
		'none'      => array(
			__( 'None — local checks only', 'lynbro-antispam-guard' ),
			__( 'Nothing is loaded from outside and nothing is sent anywhere.', 'lynbro-antispam-guard' ),
		),
		'turnstile' => array(
			'Cloudflare Turnstile',
			__( 'Usually invisible; shows a small check box only when Cloudflare is unsure. Keys: Cloudflare dashboard → Turnstile.', 'lynbro-antispam-guard' ),
		),
		'recaptcha' => array(
			'Google reCAPTCHA v3',
			__( 'No widget: Google scores each visit from 0.0 (bot) to 1.0 (person) in the background. Use v3 keys from the reCAPTCHA admin console — v2 keys do not work here.', 'lynbro-antispam-guard' ),
		),
		'hcaptcha'  => array(
			'hCaptcha',
			__( 'Shows a check box; some visitors get a picture puzzle. Keys: hCaptcha dashboard → Sites, and your account secret.', 'lynbro-antispam-guard' ),
		),
	);
	?>
	<fieldset class="lynbro-as-providers">
		<legend class="screen-reader-text"><?php esc_html_e( 'Challenge provider', 'lynbro-antispam-guard' ); ?></legend>
		<?php foreach ( $choices as $value => $choice ) : ?>
			<div class="lynbro-as-provider">
				<p>
					<label>
						<input type="radio" name="<?php echo esc_attr( $name ); ?>[challenge]" value="<?php echo esc_attr( $value ); ?>" <?php checked( $current, $value ); ?> />
						<strong><?php echo esc_html( $choice[0] ); ?></strong>
					</label>
					<br /><span class="description"><?php echo esc_html( $choice[1] ); ?></span>
				</p>
				<?php if ( 'none' !== $value ) : ?>
					<table class="form-table" role="presentation">
						<tbody>
						<tr>
							<th scope="row"><label for="lynbro-as-<?php echo esc_attr( $value ); ?>-site"><?php esc_html_e( 'Site key', 'lynbro-antispam-guard' ); ?></label></th>
							<td><input type="text" id="lynbro-as-<?php echo esc_attr( $value ); ?>-site" class="regular-text code"
								name="<?php echo esc_attr( $name ); ?>[<?php echo esc_attr( $value ); ?>_site_key]"
								value="<?php echo esc_attr( (string) $options[ $value . '_site_key' ] ); ?>" autocomplete="off" spellcheck="false" /></td>
						</tr>
						<tr>
							<th scope="row"><label for="lynbro-as-<?php echo esc_attr( $value ); ?>-secret"><?php esc_html_e( 'Secret key', 'lynbro-antispam-guard' ); ?></label></th>
							<td><input type="password" id="lynbro-as-<?php echo esc_attr( $value ); ?>-secret" class="regular-text code"
								name="<?php echo esc_attr( $name ); ?>[<?php echo esc_attr( $value ); ?>_secret]"
								value="<?php echo esc_attr( (string) $options[ $value . '_secret' ] ); ?>" autocomplete="new-password" spellcheck="false" /></td>
						</tr>
						<?php if ( 'recaptcha' === $value ) : ?>
							<tr>
								<th scope="row"><label for="lynbro-as-recaptcha-threshold"><?php esc_html_e( 'Score threshold', 'lynbro-antispam-guard' ); ?></label></th>
								<td>
									<input type="number" id="lynbro-as-recaptcha-threshold" class="small-text" min="0" max="1" step="0.1"
										name="<?php echo esc_attr( $name ); ?>[recaptcha_threshold]"
										value="<?php echo esc_attr( number_format( (float) $options['recaptcha_threshold'], 1, '.', '' ) ); ?>" />
									<p class="description"><?php esc_html_e( 'A visit scored below this counts as a failed challenge. 0.5 is Google\'s own suggestion; lower it if real visitors get stopped.', 'lynbro-antispam-guard' ); ?></p>
								</td>
							</tr>
							<tr>
								<th scope="row"><label for="lynbro-as-recaptcha-action"><?php esc_html_e( 'Action name', 'lynbro-antispam-guard' ); ?></label></th>
								<td>
									<input type="text" id="lynbro-as-recaptcha-action" class="regular-text code"
										name="<?php echo esc_attr( $name ); ?>[recaptcha_action]"
										value="<?php echo esc_attr( (string) $options['recaptcha_action'] ); ?>" />
									<p class="description"><?php esc_html_e( 'Shown in the reCAPTCHA admin console next to the scores. Letters, digits, slashes and underscores.', 'lynbro-antispam-guard' ); ?></p>
								</td>
							</tr>
						<?php endif; ?>
						</tbody>
					</table>
				<?php endif; ?>
			</div>
		<?php endforeach; ?>
	</fieldset>

	<table class="form-table" role="presentation">
		<tbody>
		<tr>
			<th scope="row"><label for="lynbro-as-challenge-theme"><?php esc_html_e( 'Appearance', 'lynbro-antispam-guard' ); ?></label></th>
			<td>
				<select id="lynbro-as-challenge-theme" name="<?php echo esc_attr( $name ); ?>[challenge_theme]">
					<option value="auto" <?php selected( $options['challenge_theme'], 'auto' ); ?>><?php esc_html_e( 'Match the visitor\'s theme', 'lynbro-antispam-guard' ); ?></option>
					<option value="light" <?php selected( $options['challenge_theme'], 'light' ); ?>><?php esc_html_e( 'Light', 'lynbro-antispam-guard' ); ?></option>
					<option value="dark" <?php selected( $options['challenge_theme'], 'dark' ); ?>><?php esc_html_e( 'Dark', 'lynbro-antispam-guard' ); ?></option>
				</select>
				<p class="description"><?php esc_html_e( 'Turnstile and hCaptcha. reCAPTCHA v3 shows no widget.', 'lynbro-antispam-guard' ); ?></p>
			</td>
		</tr>
		<tr>
			<th scope="row"><label for="lynbro-as-challenge-size"><?php esc_html_e( 'Widget size', 'lynbro-antispam-guard' ); ?></label></th>
			<td>
				<select id="lynbro-as-challenge-size" name="<?php echo esc_attr( $name ); ?>[challenge_size]">
					<option value="normal" <?php selected( $options['challenge_size'], 'normal' ); ?>><?php esc_html_e( 'Normal', 'lynbro-antispam-guard' ); ?></option>
					<option value="compact" <?php selected( $options['challenge_size'], 'compact' ); ?>><?php esc_html_e( 'Compact', 'lynbro-antispam-guard' ); ?></option>
					<option value="flexible" <?php selected( $options['challenge_size'], 'flexible' ); ?>><?php esc_html_e( 'Full width of the form (Turnstile)', 'lynbro-antispam-guard' ); ?></option>
				</select>
				<label for="lynbro-as-challenge-language" style="margin-left:1em"><?php esc_html_e( 'Language', 'lynbro-antispam-guard' ); ?></label>
				<input type="text" id="lynbro-as-challenge-language" class="small-text code" maxlength="8"
					name="<?php echo esc_attr( $name ); ?>[challenge_language]"
					value="<?php echo esc_attr( (string) $options['challenge_language'] ); ?>" />
				<p class="description"><?php esc_html_e( 'Language: "auto" follows the visitor\'s browser; or a code such as da, en or uk (Turnstile).', 'lynbro-antispam-guard' ); ?></p>
			</td>
		</tr>
		<tr>
			<th scope="row"><label for="lynbro-as-challenge-load"><?php esc_html_e( 'Load the widget', 'lynbro-antispam-guard' ); ?></label></th>
			<td>
				<select id="lynbro-as-challenge-load" name="<?php echo esc_attr( $name ); ?>[challenge_load]">
					<option value="lazy" <?php selected( $options['challenge_load'], 'lazy' ); ?>><?php esc_html_e( 'When the form is near the screen or used (faster pages)', 'lynbro-antispam-guard' ); ?></option>
					<option value="page" <?php selected( $options['challenge_load'], 'page' ); ?>><?php esc_html_e( 'With every page', 'lynbro-antispam-guard' ); ?></option>
				</select>
				<p class="description"><?php esc_html_e( 'The provider\'s script is about 200 KB. Loaded when needed, it costs nothing on pages where nobody scrolls to the form; a form sent before the answer is ready waits a moment for it.', 'lynbro-antispam-guard' ); ?></p>
			</td>
		</tr>
		<tr>
			<th scope="row"><?php esc_html_e( 'Points', 'lynbro-antispam-guard' ); ?></th>
			<td>
				<?php
				lynbro_antispam_number( 'challenge_points', __( 'Failed challenge', 'lynbro-antispam-guard' ), 0, 100, __( 'points', 'lynbro-antispam-guard' ) );
				lynbro_antispam_number( 'challenge_pass_pts', __( 'Passed challenge', 'lynbro-antispam-guard' ), -50, 0, __( 'points', 'lynbro-antispam-guard' ) );
				?>
				<p class="description"><?php esc_html_e( 'If the provider cannot be reached, or does not accept your keys, the visitor is not held responsible: the submission is scored on the local checks alone and the problem is listed below.', 'lynbro-antispam-guard' ); ?></p>
			</td>
		</tr>
		<tr id="lynbro-as-signin">
			<th scope="row"><?php esc_html_e( 'Sign-in forms', 'lynbro-antispam-guard' ); ?></th>
			<td>
				<?php lynbro_antispam_number( 'auth_challenge_points', __( 'Failed challenge on log in, registration and lost password', 'lynbro-antispam-guard' ), 0, 100, __( 'points', 'lynbro-antispam-guard' ) ); ?>
				<p class="description"><?php esc_html_e( 'Nobody is locked out because a widget did not load: on these forms a missing answer counts like a missing form token, and a failed one counts the points above — below "Refuse at" by default, so it only refuses together with another sign such as a filled hidden field.', 'lynbro-antispam-guard' ); ?></p>
				<p><strong><?php esc_html_e( 'Not checked after a correct password', 'lynbro-antispam-guard' ); ?></strong></p>
				<?php lynbro_antispam_render_role_choices( $options ); ?>
			</td>
		</tr>
		</tbody>
	</table>
	<p>
		<button type="submit" class="button" name="lynbro_antispam_test_keys" value="1"><?php esc_html_e( 'Save and test keys', 'lynbro-antispam-guard' ); ?></button>
		<span class="description"><?php esc_html_e( 'Saves the settings and asks the selected provider whether it accepts the secret key.', 'lynbro-antispam-guard' ); ?></span>
	</p>
	<?php
}

/**
 * After "Save and test keys": test the keys that were just saved.
 *
 * Called from the sanitize callback. options.php has already checked the nonce
 * and the capability by then; we check the capability again because the
 * callback can also be reached from code. The result waits in a short-lived
 * per-user transient for the screen the browser is sent back to.
 *
 * @param array<string,mixed> $clean Sanitised settings about to be stored.
 * @return void
 */
function lynbro_antispam_maybe_test_keys( $clean ) {
	static $done = false;
	// phpcs:ignore WordPress.Security.NonceVerification.Missing -- options.php verified the settings nonce before calling the sanitize callback.
	if ( $done || empty( $_POST['lynbro_antispam_test_keys'] ) || ! current_user_can( 'manage_options' ) ) {
		return;
	}
	$done     = true;
	$provider = (string) $clean['challenge'];
	if ( 'none' === $provider ) {
		$result = array(
			'ok'      => false,
			'message' => __( 'Choose a challenge provider first, then test its keys.', 'lynbro-antispam-guard' ),
			'codes'   => array(),
		);
	} else {
		$result = lynbro_antispam_challenge_test_keys( $provider, (string) $clean[ $provider . '_site_key' ], (string) $clean[ $provider . '_secret' ] );
	}
	set_transient( 'lynbro_antispam_keytest_' . get_current_user_id(), $result, 5 * MINUTE_IN_SECONDS );
}

/**
 * Show the result of the last key test, once.
 *
 * @return void
 */
function lynbro_antispam_render_key_test_result() {
	$key    = 'lynbro_antispam_keytest_' . get_current_user_id();
	$result = get_transient( $key );
	if ( ! is_array( $result ) || ! isset( $result['message'] ) ) {
		return;
	}
	delete_transient( $key );
	if ( ! empty( $result['unconfirmed'] ) ) {
		$class = 'notice-warning';
		$title = __( 'Service reached; secret key not confirmed yet.', 'lynbro-antispam-guard' );
	} elseif ( ! empty( $result['ok'] ) ) {
		$class = 'notice-success';
		$title = __( 'Keys work.', 'lynbro-antispam-guard' );
	} else {
		$class = 'notice-error';
		$title = __( 'Keys do not work.', 'lynbro-antispam-guard' );
	}
	printf(
		'<div class="notice inline %1$s lynbro-as-keytest"><p><strong>%2$s</strong> %3$s</p></div>',
		esc_attr( $class ),
		esc_html( $title ),
		esc_html( (string) $result['message'] )
	);
}

/**
 * Recent times the provider could not judge a submission.
 *
 * @return void
 */
function lynbro_antispam_render_challenge_problems() {
	$problems = array_slice( lynbro_antispam_challenge_problems(), 0, 10 );
	if ( ! $problems ) {
		return;
	}
	?>
	<h3><?php esc_html_e( 'Recent provider problems', 'lynbro-antispam-guard' ); ?></h3>
	<p class="description"><?php esc_html_e( 'These submissions were scored on the local checks only.', 'lynbro-antispam-guard' ); ?></p>
	<table class="widefat striped lynbro-as-problems">
		<thead>
			<tr>
				<th scope="col"><?php esc_html_e( 'When', 'lynbro-antispam-guard' ); ?></th>
				<th scope="col"><?php esc_html_e( 'Provider', 'lynbro-antispam-guard' ); ?></th>
				<th scope="col"><?php esc_html_e( 'What happened', 'lynbro-antispam-guard' ); ?></th>
				<th scope="col"><?php esc_html_e( 'Times', 'lynbro-antispam-guard' ); ?></th>
			</tr>
		</thead>
		<tbody>
		<?php foreach ( $problems as $problem ) : ?>
			<tr>
				<td><?php echo esc_html( wp_date( get_option( 'date_format' ) . ' ' . get_option( 'time_format' ), (int) $problem['t'] ) ); ?></td>
				<td><?php echo esc_html( lynbro_antispam_challenge_label( (string) $problem['provider'] ) ); ?></td>
				<td>
					<?php echo esc_html( lynbro_antispam_challenge_error_message( (string) $problem['code'] ) ); ?>
					<?php if ( '' !== (string) $problem['message'] ) : ?>
						<br /><code><?php echo esc_html( (string) $problem['message'] ); ?></code>
					<?php endif; ?>
				</td>
				<td><?php echo esc_html( number_format_i18n( (int) $problem['count'] ) ); ?></td>
			</tr>
		<?php endforeach; ?>
		</tbody>
	</table>
	<?php
}

/**
 * Role check boxes for auth_skip_roles.
 *
 * @param array<string,mixed> $options Current settings.
 * @return void
 */
function lynbro_antispam_render_role_choices( $options ) {
	$names   = function_exists( 'wp_roles' ) ? wp_roles()->get_names() : array();
	$chosen  = (array) $options['auth_skip_roles'];
	$amelia  = array(
		'wpamelia-provider' => __( 'Amelia employee', 'lynbro-antispam-guard' ),
		'wpamelia-manager'  => __( 'Amelia manager', 'lynbro-antispam-guard' ),
		'shop_manager'      => __( 'Shop manager (WooCommerce)', 'lynbro-antispam-guard' ),
	);
	$choices = array_merge( $amelia, $names );
	if ( isset( $names['shop_manager'] ) ) {
		$choices['shop_manager'] = $names['shop_manager'];
	}
	foreach ( $chosen as $role ) {
		if ( ! isset( $choices[ $role ] ) ) {
			$choices[ $role ] = $role;
		}
	}
	unset( $choices['administrator'] );
	printf( '<input type="hidden" name="%s[auth_skip_roles][]" value="" />', esc_attr( LYNBRO_ANTISPAM_OPTION ) );
	echo '<p><label><input type="checkbox" checked disabled /> ' . esc_html__( 'Administrator (always)', 'lynbro-antispam-guard' ) . '</label></p>';
	foreach ( $choices as $role => $label ) {
		printf(
			'<p><label><input type="checkbox" name="%1$s[auth_skip_roles][]" value="%2$s" %3$s /> %4$s</label></p>',
			esc_attr( LYNBRO_ANTISPAM_OPTION ),
			esc_attr( $role ),
			checked( in_array( $role, $chosen, true ), true, false ),
			esc_html( translate_user_role( $label ) )
		);
	}
	echo '<p class="description">' . esc_html__( 'Their sign-in is never held or refused once the password is right; guessing passwords is a job for a login limiter. Amelia roles count only while Amelia is active.', 'lynbro-antispam-guard' ) . '</p>';
}

/**
 * "Move from Simple Cloudflare Turnstile": mapping table and Apply button.
 *
 * @return void
 */
function lynbro_antispam_render_sct_import() {
	$sct = lynbro_antispam_sct_read();
	if ( ! lynbro_antispam_sct_found( $sct ) ) {
		return;
	}
	$options = lynbro_antispam_options();
	$active  = lynbro_antispam_sct_active();
	$plan    = lynbro_antispam_sct_plan( $sct, $options );
	// phpcs:ignore WordPress.Security.NonceVerification.Recommended -- display-only flag set by our own redirect after a nonce-checked import.
	$done = isset( $_GET['lynbro_as_imported'] );
	?>
	<div id="lynbro-as-import" class="lynbro-as-import">
		<h3><?php esc_html_e( 'Move from Simple Cloudflare Turnstile', 'lynbro-antispam-guard' ); ?></h3>
		<?php if ( $done ) : ?>
			<div class="notice notice-success inline"><p><?php esc_html_e( 'Imported. Click "Save and test keys" below to check the keys, sign in once in a private window, then deactivate Simple Cloudflare Turnstile.', 'lynbro-antispam-guard' ); ?></p></div>
		<?php endif; ?>
		<?php if ( $active && 'none' !== (string) $options['challenge'] ) : ?>
			<div class="notice notice-warning inline"><p><?php esc_html_e( 'Simple Cloudflare Turnstile and this challenge are both active, so visitors get two widgets on the same form. Deactivate Simple Cloudflare Turnstile once you have checked the import.', 'lynbro-antispam-guard' ); ?></p></div>
		<?php endif; ?>
		<p class="description"><?php esc_html_e( 'Its keys, looks, places and allow lists, carried over as shown. Simple Cloudflare Turnstile itself is not changed.', 'lynbro-antispam-guard' ); ?></p>
		<div class="lynbro-as-table-scroll">
		<table class="widefat striped lynbro-as-import-map">
			<thead><tr>
				<th scope="col"><?php esc_html_e( 'Simple Cloudflare Turnstile', 'lynbro-antispam-guard' ); ?></th>
				<th scope="col"><?php esc_html_e( 'Value', 'lynbro-antispam-guard' ); ?></th>
				<th scope="col"><?php esc_html_e( 'Lynbro Anti-Spam', 'lynbro-antispam-guard' ); ?></th>
				<th scope="col"><?php esc_html_e( 'Becomes', 'lynbro-antispam-guard' ); ?></th>
			</tr></thead>
			<tbody>
			<?php foreach ( $plan['rows'] as $row ) : ?>
				<tr>
					<td><code><?php echo esc_html( $row['from'] ); ?></code></td>
					<td><?php echo esc_html( $row['value'] ); ?></td>
					<td><code><?php echo esc_html( $row['to'] ); ?></code></td>
					<td><?php echo esc_html( $row['result'] ); ?></td>
				</tr>
			<?php endforeach; ?>
			</tbody>
		</table>
		</div>
		<?php if ( $plan['notes'] ) : ?>
			<ul class="lynbro-as-import-notes">
				<?php foreach ( $plan['notes'] as $note ) : ?>
					<li><?php echo esc_html( $note ); ?></li>
				<?php endforeach; ?>
			</ul>
		<?php endif; ?>
		<p>
			<button type="submit" class="button button-primary" form="lynbro-as-import-form"><?php esc_html_e( 'Apply import', 'lynbro-antispam-guard' ); ?></button>
		</p>
	</div>
	<?php
}

/**
 * The import form lives outside the settings form (forms cannot nest); the
 * Apply button points to it with the form attribute.
 *
 * @return void
 */
function lynbro_antispam_render_sct_import_form() {
	if ( ! lynbro_antispam_sct_found() ) {
		return;
	}
	?>
	<form id="lynbro-as-import-form" method="post" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>">
		<input type="hidden" name="action" value="lynbro_antispam_sct_import" />
		<?php wp_nonce_field( 'lynbro_antispam_sct_import' ); ?>
	</form>
	<?php
}
