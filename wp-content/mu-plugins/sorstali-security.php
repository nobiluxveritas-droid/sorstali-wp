<?php
/**
 * Plugin Name: SorsTali Security
 * Description: Plugin-free hardening for SorsTali: XML-RPC off, user enumeration blocked, login throttling, security headers, restricted application passwords.
 * Version:     0.1.0
 * Author:      SorsTali
 *
 * Must-use plugin: it cannot be deactivated from wp-admin.
 */

defined( 'ABSPATH' ) || exit;

/* -------------------------------------------------------------------------
 * Settings. Override any of these in wp-config.php.
 * ---------------------------------------------------------------------- */

// Failed logins allowed per IP within the window before a lockout.
defined( 'SORSTALI_LOGIN_MAX_FAILS' ) || define( 'SORSTALI_LOGIN_MAX_FAILS', 5 );
// Window and lockout length, in seconds.
defined( 'SORSTALI_LOGIN_WINDOW' ) || define( 'SORSTALI_LOGIN_WINDOW', 15 * MINUTE_IN_SECONDS );
// Comma-separated user logins allowed to use application passwords (REST API).
// Empty: only administrators.
defined( 'SORSTALI_APP_PASSWORD_USERS' ) || define( 'SORSTALI_APP_PASSWORD_USERS', '' );
// Send HSTS header (only over HTTPS). Turn on once HTTPS works everywhere.
defined( 'SORSTALI_HSTS' ) || define( 'SORSTALI_HSTS', false );

// No theme/plugin file editor in wp-admin, even if wp-config forgot it.
defined( 'DISALLOW_FILE_EDIT' ) || define( 'DISALLOW_FILE_EDIT', true );

/* -------------------------------------------------------------------------
 * XML-RPC and pingbacks: off.
 * ---------------------------------------------------------------------- */

add_filter( 'xmlrpc_enabled', '__return_false' );
add_filter( 'xmlrpc_methods', '__return_empty_array' );
add_filter( 'pings_open', '__return_false', 20 );
add_filter(
	'wp_headers',
	static function ( $headers ) {
		unset( $headers['X-Pingback'] );
		return $headers;
	}
);
remove_action( 'wp_head', 'rsd_link' );
remove_action( 'wp_head', 'wlwmanifest_link' );

/* -------------------------------------------------------------------------
 * Do not reveal the WordPress version.
 * ---------------------------------------------------------------------- */

remove_action( 'wp_head', 'wp_generator' );
add_filter( 'the_generator', '__return_empty_string' );

/* -------------------------------------------------------------------------
 * Block user enumeration.
 * ---------------------------------------------------------------------- */

// ?author=N redirects reveal usernames.
add_action(
	'template_redirect',
	static function () {
		if ( is_user_logged_in() ) {
			return;
		}
		if ( isset( $_GET['author'] ) || is_author() ) { // phpcs:ignore WordPress.Security.NonceVerification
			wp_safe_redirect( home_url( '/' ), 301 );
			exit;
		}
	},
	1
);

// REST users endpoints only for logged-in users who can list users.
add_filter(
	'rest_endpoints',
	static function ( $endpoints ) {
		if ( current_user_can( 'list_users' ) ) {
			return $endpoints;
		}
		foreach ( array_keys( $endpoints ) as $route ) {
			if ( 0 === strpos( $route, '/wp/v2/users' ) ) {
				unset( $endpoints[ $route ] );
			}
		}
		return $endpoints;
	}
);

// Don't put usernames in author sitemaps or oEmbed data.
add_filter(
	'wp_sitemaps_add_provider',
	static function ( $provider, $name ) {
		return 'users' === $name ? false : $provider;
	},
	10,
	2
);
add_filter(
	'oembed_response_data',
	static function ( $data ) {
		unset( $data['author_name'], $data['author_url'] );
		return $data;
	}
);

/* -------------------------------------------------------------------------
 * Generic login errors (no "unknown username" vs "wrong password").
 * ---------------------------------------------------------------------- */

add_filter(
	'login_errors',
	static function () {
		return __( 'Hibás belépési adatok.', 'sorstali' );
	}
);

/* -------------------------------------------------------------------------
 * Login throttling per IP (covers wp-login.php and application passwords).
 * ---------------------------------------------------------------------- */

/**
 * Client IP. Only REMOTE_ADDR: forwarded headers can be forged.
 * If the site sits behind a trusted proxy/CDN, adjust here.
 */
function sorstali_client_ip() {
	$ip = isset( $_SERVER['REMOTE_ADDR'] ) ? sanitize_text_field( wp_unslash( $_SERVER['REMOTE_ADDR'] ) ) : '';
	return filter_var( $ip, FILTER_VALIDATE_IP ) ? $ip : '0.0.0.0';
}

function sorstali_throttle_key() {
	return 'sorstali_fail_' . md5( sorstali_client_ip() );
}

function sorstali_is_locked_out() {
	return (int) get_transient( sorstali_throttle_key() ) >= SORSTALI_LOGIN_MAX_FAILS;
}

function sorstali_register_failure() {
	$key   = sorstali_throttle_key();
	$fails = (int) get_transient( $key ) + 1;
	set_transient( $key, $fails, SORSTALI_LOGIN_WINDOW );
}

add_action( 'wp_login_failed', 'sorstali_register_failure' );
add_action( 'application_password_failed_authentication', 'sorstali_register_failure' );

add_filter(
	'authenticate',
	static function ( $user ) {
		if ( sorstali_is_locked_out() ) {
			return new WP_Error(
				'sorstali_locked',
				__( 'Túl sok sikertelen próbálkozás. Próbáld újra később.', 'sorstali' )
			);
		}
		return $user;
	},
	999
);

// Application-password logins don't pass through 'authenticate'; block here too.
add_action(
	'wp_authenticate_application_password_errors',
	static function ( $error ) {
		if ( sorstali_is_locked_out() ) {
			$error->add( 'sorstali_locked', __( 'Túl sok sikertelen próbálkozás.', 'sorstali' ) );
		}
	}
);

add_action(
	'wp_login',
	static function () {
		delete_transient( sorstali_throttle_key() );
	}
);

/* -------------------------------------------------------------------------
 * Application passwords: only for chosen users (or admins).
 * Requires HTTPS, which WordPress core enforces anyway.
 * ---------------------------------------------------------------------- */

add_filter(
	'wp_is_application_passwords_available_for_user',
	static function ( $available, $user ) {
		if ( ! $available || ! $user instanceof WP_User ) {
			return false;
		}
		$allowed = array_filter( array_map( 'trim', explode( ',', SORSTALI_APP_PASSWORD_USERS ) ) );
		if ( $allowed ) {
			return in_array( $user->user_login, $allowed, true );
		}
		return user_can( $user, 'manage_options' );
	},
	10,
	2
);

/* -------------------------------------------------------------------------
 * Security headers.
 * ---------------------------------------------------------------------- */

add_action(
	'send_headers',
	static function () {
		if ( headers_sent() ) {
			return;
		}
		header( 'X-Content-Type-Options: nosniff' );
		header( 'X-Frame-Options: SAMEORIGIN' );
		header( 'Referrer-Policy: strict-origin-when-cross-origin' );
		header( 'Permissions-Policy: camera=(), microphone=(), geolocation=(), payment=()' );
		header( 'Cross-Origin-Opener-Policy: same-origin' );
		if ( SORSTALI_HSTS && is_ssl() ) {
			header( 'Strict-Transport-Security: max-age=31536000; includeSubDomains' );
		}
	}
);

/* -------------------------------------------------------------------------
 * Front-end cleanup (less surface, fewer requests).
 * ---------------------------------------------------------------------- */

remove_action( 'wp_head', 'print_emoji_detection_script', 7 );
remove_action( 'wp_print_styles', 'print_emoji_styles' );
remove_action( 'admin_print_scripts', 'print_emoji_detection_script' );
remove_action( 'admin_print_styles', 'print_emoji_styles' );
remove_action( 'wp_head', 'wp_shortlink_wp_head' );
