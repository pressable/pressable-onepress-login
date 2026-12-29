<?php
/**
 * Pressable_OnePress_Login_Plugin class
 */
final class Pressable_OnePress_Login_Plugin {
	/** Constructor for the class. Registers hooks only; every eligibility decision is deferred. */
	public function __construct() {
		// https://developer.wordpress.org/reference/hooks/plugins_loaded/
		add_action( 'plugins_loaded', array( $this, 'handle_server_login_request' ) );

		// Display OnePress error messages on the login page.
		add_filter( 'login_message', array( $this, 'display_onepress_error' ) );
	}

	/**
	 * Decide whether this request is a OnePress login, then handle it.
	 * Registers allowed_redirect_hosts only once the request carries a parseable token.
	 */
	public function handle_server_login_request() {
		// The eligibility check reads $GLOBALS['pagenow'], which wp-settings.php does not create
		// until it requires wp-includes/vars.php. A network-activated plugin on a multisite is
		// included BEFORE that line, so checking at construction time read an undefined global:
		// a PHP warning on every request, and a check that could never pass, which left OnePress
		// login silently dead on those installs. Per-site activation happens after vars.php, which
		// is why single sites never saw it. Deciding here, on plugins_loaded, is after vars.php in
		// every supported WordPress version. Do not move this back into the constructor, and do not
		// paper over it with a null-coalesce on $pagenow -- that hides the dead login rather than
		// fixing it.
		if ( ! $this->is_ready_to_handle_mpcp_login_request() ) {
			return;
		}

		// Get the Auth Token from the request.
		$base64_token = $_REQUEST['mpcp_token'];

		// A query parameter need not be a string: `?mpcp_token[]=x` makes this an array, and passing
		// an array to base64_decode() is a TypeError on PHP 8 -- an uncaught fatal on the login page,
		// for an unauthenticated request anyone can send. MPCP encodes
		// "<wp_user_id>-<64 hex chars>-<site_id>-<md5 of the user agent>", which is at most about 160
		// base64 bytes even with implausibly large ids, so 512 leaves roughly 3x headroom while still
		// bounding what an unauthenticated caller can hand to the parsing below.
		if ( ! is_string( $base64_token ) || 512 < strlen( $base64_token ) ) {
			return;
		}

		// Base64 Decode the provided token. Without the $strict argument this always returns a string.
		$token_details = base64_decode( $base64_token );

		// Get reference to user_id, token and site_id. Fewer than four fields cannot be a token this
		// plugin is able to validate, so bail before destructuring rather than emit an undefined-key
		// warning per missing field. Extra fields are tolerated: list() drops them, exactly as released
		// 1.4.0 did, so a token that version accepted is not newly rejected here.
		$token_parts = explode( '-', $token_details );

		if ( 4 > count( $token_parts ) ) {
			return;
		}

		// $site_id is MPCP's own site id, not a WordPress blog_id. One MPCP site is one whole WordPress
		// install, so on multisite it names the network. It is deliberately not compared with
		// get_current_blog_id(): the token names no blog, so there is nothing to bind to. Accepting a
		// token at any blog in the network is correct, because users and their sessions are network-wide
		// and each blog still enforces its own capabilities. The value is only passed to the
		// onepress_login_custom_redirect_url filter.
		list( $user_id, $token, $site_id, $user_agent ) = $token_parts;

		// Whitelist MPCP hostname for redirecting on errors. Registered once the envelope has the right
		// shape, which is what the error redirects below need; the token itself is not validated until
		// further down, so this says nothing about the request being genuine.
		add_filter( 'allowed_redirect_hosts', array( $this, 'allowed_redirect_hosts' ) );

		// Reference to the WP User.
		$user = new WP_User( $user_id );

		// Reference the stored user meta value. The token is consumed further down, only once it has
		// been proven valid: deleting it here, as the plugin used to, let any unauthenticated request
		// naming a user id destroy that user's pending token and break their genuine OnePress click.
		$user_meta_value = get_user_meta( $user->ID, 'mpcp_auth_token', true );

		// Verify token is set on user, and that it is the record MPCP writes. A partial or non-array
		// record would otherwise reach the offset reads below as a warning per field, and a
		// non-numeric exp compares as a string in PHP 8, which would read as "never expired".
		if ( empty( $user_meta_value )
			|| ! is_array( $user_meta_value )
			|| ! isset( $user_meta_value['exp'], $user_meta_value['value'] )
			|| ! is_numeric( $user_meta_value['exp'] ) ) {
			error_log( sprintf( 'OnePress Login user meta value (mpcp_auth_token) not found for user (%d), please try again.', $user->ID ) );

			// Usually a token that was already used, so it reads the same as losing the race for one.
			$message = 'Invalid authentication token provided, please try again.';

			wp_safe_redirect(
				add_query_arg(
					'one_click_error',
					rawurlencode( $message ),
					$this->filter_redirect_url( $site_id, $user )
				)
			);

			exit;
		}

		// Validate expiration time on token.
		$time = time();
		if ( $user_meta_value['exp'] < $time ) {
			error_log( sprintf( 'OnePress Login authentication token has expired (exp_time: %d, time: %s), please try again.', $user_meta_value['exp'], $time ) );

			$message = 'Authentication token has expired, please try again.';

			wp_safe_redirect(
				add_query_arg(
					'one_click_error',
					rawurlencode( $message ),
					$this->filter_redirect_url( $site_id, $user )
				)
			);

			exit;
		}

		// Validate user agent is matching. A request can legitimately carry no User-Agent header, and
		// md5( null ) is deprecated in PHP 8.1+, so coalesce before hashing.
		$request_user_agent = isset( $_SERVER['HTTP_USER_AGENT'] ) ? $_SERVER['HTTP_USER_AGENT'] : '';

		if ( md5( $request_user_agent ) !== $user_agent ) {
			// Truncated: the header is unbounded attacker input, and an unbounded value here would put
			// the log volume this release exists to remove straight back into the site's error log.
			error_log( sprintf( 'OnePress Login could not validate user agent (%s), please try again.', substr( $request_user_agent, 0, 100 ) ) );

			$message = 'Sorry, we could not validate your request user agent, please try again.';

			wp_safe_redirect(
				add_query_arg(
					'one_click_error',
					rawurlencode( $message ),
					$this->filter_redirect_url( $site_id, $user )
				)
			);

			exit;
		}

		// Validate URL token with stored token value.
		if ( md5( $token ) !== $user_meta_value['value'] ) {
			// The supplied token is a credential and never goes in the log: a request can carry a token
			// that is valid for a different user, and the log is readable to anyone with site access.
			error_log( 'OnePress Login invalid authentication token provided, please try again.' );

			$message = 'Invalid authentication token provided, please try again.';

			wp_safe_redirect(
				add_query_arg(
					'one_click_error',
					rawurlencode( $message ),
					$this->filter_redirect_url( $site_id, $user )
				)
			);

			exit;
		}

		if ( ! $this->consume_token( $user->ID, $user_meta_value ) ) {
			error_log( 'OnePress Login authentication token could not be consumed, please try again.' );

			$message = 'Invalid authentication token provided, please try again.';

			wp_safe_redirect(
				add_query_arg(
					'one_click_error',
					rawurlencode( $message ),
					$this->filter_redirect_url( $site_id, $user )
				)
			);

			exit;
		}

		// Set cookie for user.
		wp_set_auth_cookie( $user->ID );

		// Handle login action.
		do_action( 'wp_login', $user->user_login, $user );

		// Apply login redirect filter.
		$redirect_to = apply_filters( 'login_redirect', get_dashboard_url( $user->ID ), '', $user );

		// Redirect to the user's dashboard url.
		wp_safe_redirect( $redirect_to );

		exit;
	}

	/**
	 * Spend the validated token so that at most one request can log in with it.
	 *
	 * One DELETE that matches on the stored value is the whole check: the database lets a single
	 * request remove the record, and a record MPCP has since replaced with a newer token no longer
	 * matches, so it survives. delete_user_meta() cannot do this. It selects row ids first and then
	 * deletes by id, which would remove the newer token, and a site plugin can short-circuit it
	 * through the delete_user_metadata filter into reporting a delete that never happened.
	 *
	 * More than one row is still a single winner: concurrent first-time logins can leave duplicate
	 * records, MPCP's next update gives them all the same value, and one statement removes them all.
	 *
	 * @param int   $user_id WordPress user id.
	 * @param array $record  The mpcp_auth_token record that was validated.
	 *
	 * @return bool True only when this request removed the record. False if it was already gone,
	 *              was replaced, or the query failed. Callers must refuse the login, not retry.
	 */
	private function consume_token( $user_id, $record ) {
		global $wpdb;

		$deleted = $wpdb->delete(
			$wpdb->usermeta,
			array(
				'user_id'    => $user_id,
				'meta_key'   => 'mpcp_auth_token',
				'meta_value' => maybe_serialize( $record ),
			),
			array( '%d', '%s', '%s' )
		);

		// A direct write bypasses the user meta cache. Evict it on failure too: a request that lost
		// the race may have just cached the record the winner deleted.
		wp_cache_delete( $user_id, 'user_meta' );

		return is_int( $deleted ) && 0 < $deleted;
	}

	/**
	 * Whitelist hosts that are allowed to be redirected to.
	 *
	 * @param array $hosts Allowed hosts list.
	 *
	 * @return array Collection of allowed hosts with MPCP host added.
	 */
	public function allowed_redirect_hosts( $hosts ) {
		$default_additional_hosts = array(
			'my.pressable.com',
		);

		// Apply a new filter to allow adding custom hosts
		$additional_hosts = apply_filters( 'onepress_login_additional_hosts', $default_additional_hosts );

		// A site's own filter can return anything; array_merge() with a non-array is a TypeError, which
		// would take down every redirect on the request rather than just this one site's extra hosts.
		if ( ! is_array( $additional_hosts ) ) {
			$additional_hosts = $default_additional_hosts;
		}

		return array_merge( $hosts, $additional_hosts );
	}

	/**
	 * Display OnePress error message on the WordPress login page.
	 *
	 * @param string $message Existing login message HTML.
	 *
	 * @return string Login message HTML with error appended if present.
	 */
	public function display_onepress_error( $message ) {
		// 512 bytes clears the longest message this plugin produces once URL-encoded, while bounding what
		// an unauthenticated caller can push through rawurldecode() and onto the login page.
		if ( isset( $_GET['one_click_error'] )
			&& is_string( $_GET['one_click_error'] )
			&& '' !== $_GET['one_click_error']
			&& 512 >= strlen( $_GET['one_click_error'] ) ) {
			$error = esc_html( rawurldecode( $_GET['one_click_error'] ) );
			$message .= '<div id="login_error"><strong>OnePress Login:</strong> ' . $error . '</div>';
		}

		return $message;
	}

	/**
	 * Decide if request should be handled
	 *
	 * @return bool True if eligible, False if not.
	 */
	private function is_ready_to_handle_mpcp_login_request() {
		// Do not handle if WP is installing, or running a cron or handling AJAX request or if WPCLI request.
		if ( wp_installing() || wp_doing_cron() || wp_doing_ajax() || ( defined( 'WP_CLI' ) && WP_CLI ) ) {
			return false;
		}

		// Must include the MPCP login path with mpcp_token.
		if ( 'wp-login.php' === $GLOBALS['pagenow'] && isset( $_REQUEST['mpcp_token'] ) ) {
			return true;
		}

		return false;
	}

	/**
	 * Filter for allowing customers to adjust the redirect url.
	 *
	 * @param $site_id
	 * @param $user
	 *
	 * @return string Redirect Url.
	 */
	private function filter_redirect_url( $site_id, $user ) {
		$default_redirect_url = wp_login_url();

		$redirect_url = apply_filters( 'onepress_login_custom_redirect_url', $default_redirect_url, $site_id, $user );

		// add_query_arg() treats false as "the current request URI", so a site filter returning false
		// would bounce the browser back to the token-bearing URL it just failed on, and round again.
		if ( ! is_string( $redirect_url ) || '' === $redirect_url ) {
			return $default_redirect_url;
		}

		return $redirect_url;
	}
}
