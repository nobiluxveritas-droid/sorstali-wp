<?php
defined('ABSPATH') || exit;

add_action('admin_menu', static function () {
    add_options_page('SorsTali nyitóképernyő', 'SorsTali nyitóképernyő', 'manage_options', 'sorstali-maintenance', static function () {
        if (!current_user_can('manage_options')) {
            return;
        }
        ?>
        <div class="wrap">
            <h1>SorsTali nyitóképernyő</h1>
            <form action="options.php" method="post">
                <?php settings_fields('sorstali_maintenance'); ?>
                <input type="hidden" name="sorstali_maintenance_home" value="0">
                <p><label>
                    <input type="checkbox" name="sorstali_maintenance_home" value="1" <?php checked(get_option('sorstali_maintenance_home', '1'), '1'); ?>>
                    Az átmeneti nyitóképernyő bekapcsolása a teljes nyilvános oldalon
                </label></p>
                <?php submit_button(); ?>
            </form>
        </div>
        <?php
    });
});

add_action('admin_init', static function () {
    register_setting('sorstali_maintenance', 'sorstali_maintenance_home', [
        'sanitize_callback' => static function ($value) { return $value === '1' ? '1' : '0'; },
        'default' => '1',
    ]);
});

add_action('init', static function () {
    if (get_option('sorstali_maintenance_home', '1') !== '1' || wp_doing_cron()
        || (defined('WP_CLI') && WP_CLI)) {
        return;
    }

    $entry = basename($_SERVER['SCRIPT_NAME'] ?? '');
    if ($entry === 'wp-login.php') {
        // Preserve access to the WordPress administration sign-in.
        $action = $_GET['action'] ?? $_POST['action'] ?? '';
        if (!in_array($action, ['register', 'lostpassword', 'retrievepassword', 'rp', 'resetpass'], true)) {
            return;
        }
    }
    if (is_admin() && ((!wp_doing_ajax() && $entry !== 'admin-post.php') || current_user_can('manage_options'))) {
        return;
    }

    // HelloPack's authenticated admin REST requests are not page visits.
    // REST_REQUEST is not defined yet at this early init hook. Match the
    // actual pretty REST URL, then check the resolved route again at dispatch.
    $request_path = wp_parse_url(wp_unslash($_SERVER['REQUEST_URI'] ?? ''), PHP_URL_PATH);
    $hellopack_base = wp_parse_url(rest_url('hellopack/v1/'), PHP_URL_PATH);
    $nonce = $_REQUEST['_wpnonce'] ?? $_SERVER['HTTP_X_WP_NONCE'] ?? '';
    if (is_string($request_path) && is_string($hellopack_base)
        && substr($hellopack_base, -14) === '/hellopack/v1/'
        && strpos($request_path, $hellopack_base) === 0
        && preg_match('~^[A-Za-z0-9_-]+(?:/[A-Za-z0-9_-]+)*/?$~D', substr($request_path, strlen($hellopack_base)))
        && !isset($_GET['rest_route']) && !isset($_POST['rest_route'])
        && is_string($nonce) && $nonce !== ''
        && current_user_can('manage_options')
        && wp_verify_nonce(wp_unslash($nonce), 'wp_rest')) {
        // Fail closed if WordPress resolves the URL to a non-HelloPack route.
        add_action('parse_request', static function ($wp) {
            $route = $wp->query_vars['rest_route'] ?? '';
            if (!is_string($route) || !preg_match('~^/hellopack/v1/[A-Za-z0-9_-]+(?:/[A-Za-z0-9_-]+)*/?$~D', $route)) {
                nocache_headers();
                wp_safe_redirect(home_url('/'), in_array($_SERVER['REQUEST_METHOD'] ?? 'GET', ['GET', 'HEAD'], true) ? 302 : 303, 'SorsTali');
                exit;
            }
        }, 0);
        add_filter('rest_pre_dispatch', static function ($result, $server, $request) {
            if (!preg_match('~^/hellopack/v1/[A-Za-z0-9_-]+(?:/[A-Za-z0-9_-]+)*/?$~D', $request->get_route())
                || !current_user_can('manage_options')) {
                return new WP_Error('sorstali_maintenance_forbidden', 'A kérés karbantartási módban nem engedélyezett.', ['status' => 403]);
            }
            // Do not replace HelloPack's own permission_callback or WP REST authentication.
            return $result;
        }, -1000, 3);
        return;
    }

    $method = $_SERVER['REQUEST_METHOD'] ?? 'GET';
    $landing = home_url('/');
    $uri = wp_unslash($_SERVER['REQUEST_URI'] ?? '');
    nocache_headers();

    if ($uri !== wp_parse_url($landing, PHP_URL_PATH) || !in_array($method, ['GET', 'HEAD'], true)) {
        wp_safe_redirect($landing, in_array($method, ['GET', 'HEAD'], true) ? 302 : 303, 'SorsTali');
        exit;
    }

    status_header(503);
    header('Content-Type: text/html; charset=UTF-8');
    header('Retry-After: 3600');
    if ($method === 'GET') {
        require __DIR__ . '/maintenance-view.php';
    }
    exit;
}, -100);
