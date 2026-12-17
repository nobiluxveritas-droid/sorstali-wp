<?php
declare(strict_types=1);

/**
 * Loads the throw-away WordPress built by security/tests/env/setup-env.sh.
 * Skips the integration suite when ST_WP_DIR is not set.
 */
$wpDir = getenv('ST_WP_DIR') ?: '';
if ($wpDir === '' || !is_file($wpDir . '/wp-load.php')) {
    return false;
}
// Legacy chat/photo key for the 0.9.38 code paths (test value only).
putenv('SORSTALI_CHAT_KEY=' . base64_encode(str_repeat("\x42", 32)));
$_SERVER['HTTP_HOST'] = '127.0.0.1:8089';
$_SERVER['REQUEST_URI'] = '/';
$_SERVER['REMOTE_ADDR'] = '127.0.0.1';
$_SERVER['SERVER_NAME'] = '127.0.0.1';
define('WP_USE_THEMES', false);
// The in-process suite is not a page visit: keep the 0.9.38 maintenance gate out of it
// (the gate itself is covered by the HTTP tests against the real front controller).
$GLOBALS['wp_filter']['pre_option_sorstali_maintenance_home'][10][] = ['function' => static function () { return '0'; }, 'accepted_args' => 1];
require $wpDir . '/wp-load.php';
require_once ABSPATH . 'wp-admin/includes/user.php';
require_once ABSPATH . 'wp-admin/includes/file.php';
// wp_die() must not end the test process.
add_filter('wp_die_handler', static function () {
    return static function ($message) {
        throw new \RuntimeException('wp_die: ' . (is_string($message) ? $message : 'error'));
    };
});
return true;
