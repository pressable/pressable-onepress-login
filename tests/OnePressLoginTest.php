<?php

use PHPUnit\Framework\TestCase;

final class OnePressLoginTest extends TestCase {
	const USER_ID    = 7;
	const SITE_ID    = 1625195;
	const USER_AGENT = 'Test Browser';
	const DASHBOARD  = 'https://example.test/wp-admin/';

	/** @var string */
	private $error_log;

	protected function setUp(): void {
		$GLOBALS['fake_wp'] = new Fake_WordPress();
		$GLOBALS['wpdb']    = new Fake_WPDB();
		$GLOBALS['pagenow'] = 'wp-login.php';

		$_REQUEST                   = array();
		$_GET                       = array();
		$_SERVER['HTTP_USER_AGENT'] = self::USER_AGENT;

		$this->error_log = tempnam( sys_get_temp_dir(), 'onepress' );
		ini_set( 'error_log', $this->error_log );
	}

	protected function tearDown(): void {
		unlink( $this->error_log );
	}

	public function test_valid_token_logs_in_and_is_consumed() {
		$this->store( 'good' );

		$this->assertSame( self::DASHBOARD, $this->redeem( 'good' ) );
		$this->assertSame( array( self::USER_ID ), $GLOBALS['fake_wp']->cookies );
		$this->assertSame( array( 'wp_login' ), $GLOBALS['fake_wp']->actions );
		$this->assertSame( array(), $GLOBALS['wpdb']->rows );
		$this->assertCacheEvicted();
	}

	public function test_token_cannot_be_redeemed_twice() {
		$this->store( 'good' );
		$this->redeem( 'good' );

		$this->assertRefused( 'Invalid authentication token', $this->redeem( 'good' ) );
		$this->assertCount( 1, $GLOBALS['fake_wp']->cookies );
	}

	public function test_request_that_loses_the_race_is_refused() {
		$this->store( 'good' );
		$GLOBALS['wpdb']->before_delete = function () {
			$GLOBALS['wpdb']->rows = array();
		};

		$this->assertRefused( 'Invalid authentication token', $this->redeem( 'good' ) );
		$this->assertNoSession();
		$this->assertCacheEvicted();
	}

	public function test_spent_token_neither_logs_in_nor_removes_a_newer_token() {
		$this->store( 'old' );
		$GLOBALS['wpdb']->before_delete = function () {
			$GLOBALS['wpdb']->rows = array();
			$this->store( 'new' );
		};

		$this->assertRefused( 'Invalid authentication token', $this->redeem( 'old' ) );
		$this->assertNoSession();

		$GLOBALS['wpdb']->before_delete = null;
		$this->assertSame( self::DASHBOARD, $this->redeem( 'new' ) );
	}

	public function test_failed_delete_is_refused_and_leaves_the_token_live() {
		$this->store( 'good' );
		$GLOBALS['wpdb']->fail_delete = true;

		$this->assertRefused( 'Invalid authentication token', $this->redeem( 'good' ) );
		$this->assertNoSession();
		$this->assertCacheEvicted();

		$GLOBALS['wpdb']->fail_delete = false;
		$this->assertSame( self::DASHBOARD, $this->redeem( 'good' ) );
	}

	public function test_duplicate_records_are_all_consumed_by_one_login() {
		$this->store( 'good' );
		$GLOBALS['wpdb']->rows[] = $GLOBALS['wpdb']->rows[0];

		$this->assertSame( self::DASHBOARD, $this->redeem( 'good' ) );
		$this->assertSame( array(), $GLOBALS['wpdb']->rows );
	}

	public function test_consuming_leaves_other_records_alone() {
		$this->store( 'good' );
		$other_user            = $GLOBALS['wpdb']->rows[0];
		$other_user['user_id'] = 8;
		$other_key             = $GLOBALS['wpdb']->rows[0];
		$other_key['meta_key'] = 'session_tokens';
		array_push( $GLOBALS['wpdb']->rows, $other_user, $other_key );

		$this->redeem( 'good' );

		$this->assertSame( array( $other_user, $other_key ), $GLOBALS['wpdb']->rows );
	}

	public function test_mpcp_site_id_does_not_limit_where_a_token_is_accepted() {
		$this->store( 'good' );

		$this->assertSame( self::DASHBOARD, $this->redeem( 'good', array( 'site_id' => 999 ) ) );
	}

	/** @dataProvider refused_requests */
	public function test_invalid_request_is_refused_without_consuming_the_token( $message, $record, $envelope ) {
		$this->store( 'good', $record );
		$rows = $GLOBALS['wpdb']->rows;

		$this->assertRefused( $message, $this->redeem( 'good', $envelope ) );
		$this->assertNoSession();
		$this->assertSame( $rows, $GLOBALS['wpdb']->rows );
	}

	public function refused_requests() {
		return array(
			'expired'               => array( 'Authentication token has expired', array( 'exp' => 1 ), array() ),
			'non-numeric expiry'    => array( 'Invalid authentication token', array( 'exp' => 'never' ), array() ),
			'record without a hash' => array( 'Invalid authentication token', array( 'value' => null ), array() ),
			'other user agent'      => array( 'could not validate your request user agent', array(), array( 'user_agent' => 'Other' ) ),
			'wrong token'           => array( 'Invalid authentication token', array( 'value' => md5( 'other' ) ), array() ),
			'other user'            => array( 'Invalid authentication token', array(), array( 'user_id' => 8 ) ),
		);
	}

	public function test_refused_token_is_never_logged() {
		$this->store( 'other' );
		$this->redeem( 'secrettoken' );

		$log = file_get_contents( $this->error_log );
		$this->assertStringContainsString( 'invalid authentication token', $log );
		$this->assertStringNotContainsString( 'secrettoken', $log );
	}

	/** @dataProvider ignored_tokens */
	public function test_malformed_token_is_ignored( $token ) {
		$this->store( 'good' );
		$_REQUEST['mpcp_token'] = $token;

		$this->assertNull( $this->handle_request() );
		$this->assertNoSession();
		$this->assertCount( 1, $GLOBALS['wpdb']->rows );
	}

	public function ignored_tokens() {
		return array(
			'array'          => array( array( 'x' ) ),
			'empty'          => array( '' ),
			'too few fields' => array( base64_encode( '7-good-1' ) ),
			'over 512 bytes' => array( base64_encode( str_repeat( 'a-', 300 ) ) ),
		);
	}

	public function test_only_the_login_page_handles_a_token() {
		$this->store( 'good' );

		$GLOBALS['pagenow'] = 'index.php';
		$this->assertNull( $this->redeem( 'good' ) );

		$GLOBALS['pagenow']             = 'wp-login.php';
		$GLOBALS['fake_wp']->doing_ajax = true;
		$this->assertNull( $this->redeem( 'good' ) );

		$this->assertNoSession();
	}

	public function test_custom_redirect_receives_the_mpcp_site_id() {
		add_filter(
			'onepress_login_custom_redirect_url',
			function ( $url, $site_id ) {
				return 'https://custom.test/' . $site_id;
			},
			10,
			2
		);

		$this->assertStringStartsWith( 'https://custom.test/' . self::SITE_ID . '?', $this->redeem( 'good' ) );
	}

	public function test_unusable_filter_results_fall_back_to_the_defaults() {
		$return_false = function () {
			return false;
		};
		add_filter( 'onepress_login_custom_redirect_url', $return_false );
		add_filter( 'onepress_login_additional_hosts', $return_false );

		$this->assertStringStartsWith( 'https://example.test/wp-login.php?', $this->redeem( 'good' ) );
		$this->assertSame(
			array( 'example.test', 'my.pressable.com' ),
			apply_filters( 'allowed_redirect_hosts', array( 'example.test' ) )
		);
	}

	public function test_login_error_is_escaped_and_bounded() {
		$plugin = new Pressable_OnePress_Login_Plugin();

		$_GET['one_click_error'] = rawurlencode( '<script>' );
		$this->assertStringContainsString( '&lt;script&gt;', $plugin->display_onepress_error( '' ) );

		foreach ( array( array( 'x' ), '', str_repeat( 'a', 513 ) ) as $ignored ) {
			$_GET['one_click_error'] = $ignored;
			$this->assertSame( 'before', $plugin->display_onepress_error( 'before' ) );
		}
	}

	/** Write the record MPCP writes. A null override removes that field. */
	private function store( $token, $overrides = array() ) {
		$record = array_merge(
			array(
				'value' => md5( $token ),
				'exp'   => time() + 30,
			),
			$overrides
		);

		$GLOBALS['wpdb']->rows[] = array(
			'user_id'    => self::USER_ID,
			'meta_key'   => 'mpcp_auth_token',
			'meta_value' => serialize( array_filter( $record ) ),
		);
	}

	/** Send a token envelope and return the redirect location, or null when the request is ignored. */
	private function redeem( $token, $overrides = array() ) {
		$envelope = array_merge(
			array(
				'user_id'    => self::USER_ID,
				'site_id'    => self::SITE_ID,
				'user_agent' => self::USER_AGENT,
			),
			$overrides
		);

		$_REQUEST['mpcp_token'] = rtrim(
			strtr(
				base64_encode( "{$envelope['user_id']}-{$token}-{$envelope['site_id']}-" . md5( $envelope['user_agent'] ) ),
				'+/',
				'-_'
			),
			'='
		);

		return $this->handle_request();
	}

	private function handle_request() {
		try {
			( new Pressable_OnePress_Login_Plugin() )->handle_server_login_request();
		} catch ( Redirected $redirect ) {
			return $redirect->location;
		}
		return null;
	}

	private function assertRefused( $message, $location ) {
		$this->assertStringContainsString( 'one_click_error=', (string) $location );
		$this->assertStringContainsString( $message, rawurldecode( $location ) );
	}

	private function assertNoSession() {
		$this->assertSame( array(), $GLOBALS['fake_wp']->cookies );
		$this->assertSame( array(), $GLOBALS['fake_wp']->actions );
	}

	private function assertCacheEvicted() {
		$this->assertSame( array( array( self::USER_ID, 'user_meta' ) ), $GLOBALS['fake_wp']->evicted );
	}
}
