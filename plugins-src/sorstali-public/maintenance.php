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
                <?php $mode = sorstali_site_mode(); ?>
                <fieldset>
                    <p><label>
                        <input type="radio" name="sorstali_maintenance_home" value="1" <?php checked($mode, 'maintenance'); ?>>
                        <strong>Nyitóképernyő</strong> – a látogatók csak az átmeneti nyitóképernyőt látják.
                    </label></p>
                    <p><label>
                        <input type="radio" name="sorstali_maintenance_home" value="showcase" <?php checked($mode, 'showcase'); ?>>
                        <strong>Bemutató mód</strong> – a nyilvános oldalak és leírások böngészhetők, de a regisztráció,
                        a tagi felület, az űrlapok és minden adatbevitel zárva van. Tagok adatai nem jelennek meg.
                    </label></p>
                    <p><label>
                        <input type="radio" name="sorstali_maintenance_home" value="0" <?php checked($mode, 'open'); ?>>
                        <strong>Teljesen nyitva</strong> – éles működés, regisztrációval.
                    </label></p>
                </fieldset>
                <?php submit_button(); ?>
            </form>
        </div>
        <?php
    });
});

add_action('admin_init', static function () {
    register_setting('sorstali_maintenance', 'sorstali_maintenance_home', [
        'sanitize_callback' => static function ($value) {
            return in_array($value, ['0', 'showcase'], true) ? $value : '1';
        },
        'default' => '1',
    ]);
});

/**
 * Site mode from the stored option. Any unknown value fails closed to the
 * maintenance screen.
 */
function sorstali_site_mode(): string {
    $value = (string) get_option('sorstali_maintenance_home', '1');
    if ($value === '0') {
        return 'open';
    }
    return $value === 'showcase' ? 'showcase' : 'maintenance';
}

add_action('init', static function () {
    $mode = sorstali_site_mode();
    if ($mode === 'open' || wp_doing_cron() || (defined('WP_CLI') && WP_CLI)) {
        return;
    }
    if ($mode === 'showcase') {
        sorstali_showcase_gate();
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

/**
 * Showcase mode: the public pages and descriptions can be browsed, but
 * registration, the member area, every form and every other write is closed
 * to everyone except administrators. No member data is served.
 */
function sorstali_showcase_gate(): void {
    // REST is decided at dispatch, after WordPress has checked the REST nonce,
    // so an administrator cookie without a nonce counts as anonymous.
    add_filter('rest_pre_dispatch', 'sorstali_showcase_rest', -1000, 3);

    $method = $_SERVER['REQUEST_METHOD'] ?? 'GET';
    $entry = basename($_SERVER['SCRIPT_NAME'] ?? '');
    $request_path = wp_parse_url(wp_unslash($_SERVER['REQUEST_URI'] ?? ''), PHP_URL_PATH);
    $path = is_string($request_path) ? trim($request_path, '/') : '';
    $rest_base = trim((string) wp_parse_url(rest_url(), PHP_URL_PATH), '/');
    $is_rest = isset($_GET['rest_route']) || isset($_POST['rest_route'])
        || ($rest_base !== '' && ($path === $rest_base || strpos($path . '/', $rest_base . '/') === 0));

    if ($is_rest || current_user_can('manage_options')) {
        return;
    }

    if ($entry === 'wp-login.php') {
        // Administrator sign-in stays reachable; account creation and resets do not.
        $action = $_GET['action'] ?? $_POST['action'] ?? '';
        if (in_array($action, ['register', 'lostpassword', 'retrievepassword', 'rp', 'resetpass'], true)) {
            sorstali_showcase_notice();
        }
        return;
    }
    if ($entry === 'admin-ajax.php' || $entry === 'admin-post.php') {
        sorstali_showcase_notice(403);
    }
    if (is_admin()) {
        return;
    }
    if (preg_match('~^(?:register|belepes-utan|forgot-password|reset-password|fiok(?:/.*)?)$~D', $path)) {
        sorstali_showcase_notice();
    }
    if ($path === 'login') {
        return;
    }
    if (!in_array($method, ['GET', 'HEAD'], true)) {
        nocache_headers();
        wp_safe_redirect(home_url('/'), 303, 'SorsTali');
        exit;
    }
    if ($method === 'GET') {
        ob_start('sorstali_showcase_banner');
    }
}

/**
 * @param mixed $result
 * @return mixed
 */
function sorstali_showcase_rest($result, $server, $request) {
    if (current_user_can('manage_options')) {
        return $result;
    }
    if ($request->get_method() === 'GET' && $request->get_route() === '/sorstali/v1/community') {
        // The public community wall would show members' messages: show it empty.
        $response = new WP_REST_Response(['items' => []]);
        $response->header('Cache-Control', 'private, no-store');
        return $response;
    }
    return new WP_Error('sorstali_showcase', 'Az oldal jelenleg bemutató módban van: az űrlapok és a tagi funkciók szünetelnek.', ['status' => 503]);
}

function sorstali_showcase_banner(string $html): string {
    $is_html = true;
    foreach (headers_list() as $header) {
        if (stripos($header, 'content-type:') === 0 && stripos($header, 'text/html') === false) {
            $is_html = false;
        }
    }
    if (!$is_html || stripos($html, '</body>') === false) {
        return $html;
    }
    $banner = '<div role="status" style="position:fixed;left:0;right:0;bottom:0;z-index:2147483647;padding:.6rem 1rem;'
        . 'background:#19233a;color:#fff6ef;font:600 .95rem/1.4 system-ui,sans-serif;text-align:center;box-shadow:0 -4px 18px #0005">'
        . 'Bemutató változat: az oldalak szabadon böngészhetők, a regisztráció és a belépés jelenleg szünetel.</div>';
    $at = strripos($html, '</body>');
    return substr($html, 0, $at) . $banner . substr($html, $at);
}

function sorstali_showcase_notice(int $status = 200): void {
    nocache_headers();
    status_header($status);
    header('Content-Type: text/html; charset=UTF-8');
    header('X-Robots-Tag: noindex, nofollow');
    if (($_SERVER['REQUEST_METHOD'] ?? 'GET') !== 'HEAD') {
        $home = esc_url(home_url('/'));
        echo '<!doctype html><html lang="hu"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">'
            . '<title>Bemutató változat – SorsTali</title><style>body{margin:0;min-height:100vh;display:grid;place-items:center;'
            . 'background:#19233a;color:#fff6ef;font:1.05rem/1.6 system-ui,sans-serif;text-align:center;padding:2rem}'
            . 'h1{font:500 clamp(2rem,6vw,3.4rem)/1.1 Georgia,serif;margin:0 0 1rem}a{color:#f5d1bc}</style></head><body><main>'
            . '<h1>Ez a rész most szünetel</h1><p>A SorsTali jelenleg bemutató változatban látható.<br>'
            . 'A regisztráció, a belépés utáni tagi felület és az űrlapok átmenetileg nem működnek.</p>'
            . '<p><a href="' . $home . '">Vissza a főoldalra</a></p></main></body></html>';
    }
    exit;
}
