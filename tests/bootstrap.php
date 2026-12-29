<?php
/**
 * In-memory stand-ins for the WordPress functions the plugin calls.
 *
 * They model only what the plugin relies on. Behaviour that depends on a real database, object cache
 * or load order still has to be checked against a real WordPress install.
 */

/** Thrown by wp_safe_redirect() so that a test regains control before the plugin calls exit. */
final class Redirected extends Exception {
	/** @var string */
	public $location;

	public function __construct( $location ) {
		parent::__construct( $location );
		$this->location = $location;
	}
}

final class WP_User {
	/** @var int */
	public $ID;
	/** @var string */
	public $user_login;

	public function __construct( $id ) {
		$this->ID         = is_numeric( $id ) ? (int) $id : 0;
		$this->user_login = 'user' . $this->ID;
	}
}

/** The wp_usermeta table: rows of user_id, meta_key and serialized meta_value. */
final class Fake_WPDB {
	/** @var string */
	public $usermeta = 'wp_usermeta';
	/** @var array */
	public $rows = array();
	/** @var callable|null Runs just before a delete, standing in for a concurrent request. */
	public $before_delete;
	/** @var bool */
	public $fail_delete = false;

	public function delete( $table, $where, $formats ) {
		if ( $this->before_delete ) {
			call_user_func( $this->before_delete );
		}
		if ( $this->fail_delete ) {
			return false;
		}
		if ( $table !== $this->usermeta || count( $where ) !== count( $formats ) ) {
			throw new InvalidArgumentException( 'Unexpected delete.' );
		}

		$before     = count( $this->rows );
		$this->rows = array_values(
			array_filter(
				$this->rows,
				function ( $row ) use ( $where ) {
					return array_intersect_assoc( $where, $row ) !== $where;
				}
			)
		);

		return $before - count( $this->rows );
	}
}

/** Everything a test can set or inspect, replaced before each test. */
final class Fake_WordPress {
	/** @var array */
	public $filters = array();
	/** @var array */
	public $cookies = array();
	/** @var array */
	public $actions = array();
	/** @var array */
	public $evicted = array();
	/** @var bool */
	public $doing_ajax = false;
}

function add_action( $hook, $callback ) {
	add_filter( $hook, $callback );
}

function add_filter( $hook, $callback, $priority = 10, $accepted_args = 1 ) {
	$GLOBALS['fake_wp']->filters[ $hook ][] = array( $callback, $accepted_args );
}

function apply_filters( $hook, $value, ...$args ) {
	$callbacks = isset( $GLOBALS['fake_wp']->filters[ $hook ] ) ? $GLOBALS['fake_wp']->filters[ $hook ] : array();
	foreach ( $callbacks as list( $callback, $accepted_args ) ) {
		$value = call_user_func_array( $callback, array_slice( array_merge( array( $value ), $args ), 0, $accepted_args ) );
	}
	return $value;
}

function do_action( $hook, ...$args ) {
	$GLOBALS['fake_wp']->actions[] = $hook;
}

function get_user_meta( $user_id, $key, $single ) {
	foreach ( $GLOBALS['wpdb']->rows as $row ) {
		if ( $row['user_id'] === $user_id && $row['meta_key'] === $key ) {
			return maybe_unserialize( $row['meta_value'] );
		}
	}
	return '';
}

/**
 * Unused by the plugin. It is here so that a return to delete_user_meta() fails the tests on
 * behaviour: like core, it deletes whatever record exists by then, not the one that was validated.
 */
function delete_user_meta( $user_id, $key ) {
	if ( $GLOBALS['wpdb']->before_delete ) {
		call_user_func( $GLOBALS['wpdb']->before_delete );
		$GLOBALS['wpdb']->before_delete = null;
	}
	return 0 < (int) $GLOBALS['wpdb']->delete(
		$GLOBALS['wpdb']->usermeta,
		array(
			'user_id'  => $user_id,
			'meta_key' => $key,
		),
		array( '%d', '%s' )
	);
}

function maybe_serialize( $value ) {
	return is_array( $value ) ? serialize( $value ) : $value;
}

function maybe_unserialize( $value ) {
	$array = @unserialize( $value, array( 'allowed_classes' => false ) );
	return is_array( $array ) ? $array : $value;
}

function wp_cache_delete( $key, $group ) {
	$GLOBALS['fake_wp']->evicted[] = array( $key, $group );
	return true;
}

function wp_set_auth_cookie( $user_id ) {
	$GLOBALS['fake_wp']->cookies[] = $user_id;
}

function wp_safe_redirect( $location ) {
	throw new Redirected( $location );
}

function add_query_arg( $key, $value, $url ) {
	return $url . '?' . $key . '=' . $value;
}

function get_dashboard_url( $user_id ) {
	return 'https://example.test/wp-admin/';
}

function wp_login_url() {
	return 'https://example.test/wp-login.php';
}

function wp_installing() {
	return false;
}

function wp_doing_cron() {
	return false;
}

function wp_doing_ajax() {
	return $GLOBALS['fake_wp']->doing_ajax;
}

function esc_html( $text ) {
	return htmlspecialchars( $text, ENT_QUOTES );
}

require_once dirname( __DIR__ ) . '/class-pressable-onepress-login-plugin.php';
