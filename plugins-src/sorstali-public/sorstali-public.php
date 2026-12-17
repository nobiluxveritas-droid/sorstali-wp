<?php
/**
 * Plugin Name: SorsTali nyilvános felület
 * Description: A SorsTali React-oldalai a WordPress nyilvános útvonalain.
 * Version: 0.10.0-rc4
 * Requires at least: 6.8
 * Requires PHP: 7.4
 */

defined('ABSPATH') || exit;

require_once __DIR__ . '/maintenance.php';
require_once __DIR__ . '/locations.php';
require_once __DIR__ . '/request-errors.php';
require_once __DIR__ . '/contact-routing.php';
require_once __DIR__ . '/forms.php';
require_once __DIR__ . '/community.php';
require_once __DIR__ . '/retention.php';
require_once __DIR__ . '/editorial.php';
require_once __DIR__ . '/wordpress-pages.php';
require_once __DIR__ . '/cookie-settings.php';
require_once __DIR__ . '/visual-refresh.php';
require_once __DIR__ . '/chat.php';
require_once __DIR__ . '/pair-notifications.php';
require_once __DIR__ . '/matching.php';
require_once __DIR__ . '/account.php';
require_once __DIR__ . '/questionnaire.php';
require_once __DIR__ . '/profile.php';
require_once __DIR__ . '/admin-members.php';
require_once __DIR__ . '/support-chat.php';
require_once __DIR__ . '/member.php';
require_once __DIR__ . '/member-reports.php';
require_once __DIR__ . '/proof-challenge.php';

register_activation_hook(__FILE__, static function () {
    if (is_multisite() || (bool) get_option('users_can_register')) {
        wp_die('A SorsTali aktiválásához önálló WordPress és kikapcsolt nyilvános regisztráció szükséges.');
    }
    if (!is_readable(__DIR__ . '/site/index.html')) {
        wp_die('A SorsTali React build hiányzik a csomagból.');
    }
});

add_action('plugins_loaded', static function () {
    add_filter('pre_option_users_can_register', static function () {
        return '0';
    });
});

add_action('template_redirect', static function () {
    $path = trim((string) wp_parse_url($_SERVER['REQUEST_URI'] ?? '', PHP_URL_PATH), '/');
    if (in_array($path, ['fiok/bemutatkozas', 'fiok/kepek', 'fiok/parositas'], true)) {
        sorstali_member_tools($path);
    }
}, 15);

add_action('template_redirect', static function () {
    if (is_admin() || wp_doing_ajax() || is_preview()
        || isset($_GET['elementor-preview']) || is_feed() || is_embed() || is_search()
        || !in_array($_SERVER['REQUEST_METHOD'] ?? '', ['GET', 'HEAD'], true)) {
        return;
    }

    $request_path = wp_parse_url($_SERVER['REQUEST_URI'] ?? '', PHP_URL_PATH);
    if (!is_string($request_path)) {
        return;
    }
    $path = trim($request_path, '/');
    if (in_array($path, ['fiok/bemutatkozas', 'fiok/kepek', 'fiok/parositas'], true)) {
        return;
    }
    $aliases = ['ilyen-mukodik' => '/mukodes', 'ananke' => '/blog/ananke'];
    if (isset($aliases[$path])) {
        $query = wp_parse_url($_SERVER['REQUEST_URI'], PHP_URL_QUERY);
        wp_safe_redirect(home_url($aliases[$path]) . ($query ? '?' . $query : ''), 301);
        exit;
    }
    if ($path === 'fooldal' && is_page()
        && get_post_meta(get_queried_object_id(), '_sorstali_public_route', true) === '/') {
        wp_safe_redirect(home_url('/'), 301);
        exit;
    }
    $public_page = sorstali_editorial_pages()[$path] ?? null;
    $closed = preg_match('~^(?:register|login|belepes-utan|forgot-password|reset-password|fiok(?:/.*)?|admin(?:/.*)?)$~D', $path);
    $not_found = !$closed && !$public_page;
    if ($not_found && !is_404()) {
        return;
    }

    if ($path === '' && !is_front_page()) {
        return;
    }

    // Published WordPress pages can take over individual public routes.
    if ($path !== '' && !$closed && !is_404() && !is_home() && is_singular()
        && (!$public_page || get_post_meta(get_queried_object_id(), '_sorstali_public_route', true) !== '/' . $path)) {
        return;
    }

    $account_url = home_url('/fiok');
    if (in_array($path, ['login', 'belepes-utan', 'forgot-password', 'reset-password', 'fiok', 'fiok/kerdoiv', 'fiok/chat'], true)) {
        nocache_headers();
        header('X-Robots-Tag: noindex, nofollow');
        if ($path === 'forgot-password' || $path === 'reset-password') {
            wp_safe_redirect(wp_lostpassword_url($account_url));
            exit;
        }
        if (in_array($path, ['fiok', 'fiok/kerdoiv', 'fiok/chat'], true) && !is_user_logged_in()) {
            $destination = home_url('/' . $path);
            if ($path === 'fiok/chat' && ($pair = absint($_GET['beszelgetes'] ?? 0))) {
                $destination = add_query_arg('beszelgetes', $pair, $destination);
            }
            wp_safe_redirect(sorstali_account_url($destination));
            exit;
        }
        if (is_user_logged_in() && in_array($path, ['fiok/kerdoiv', 'fiok/chat'], true)
            && in_array('subscriber', wp_get_current_user()->roles, true)) {
            $next = sorstali_member_next(get_current_user_id());
            if ($path === 'fiok/kerdoiv' && !is_array(get_user_meta(get_current_user_id(), '_sorstali_member_profile', true))) {
                wp_safe_redirect(home_url($next));
                exit;
            }
        }
        if (!in_array($path, ['fiok', 'fiok/kerdoiv', 'fiok/chat'], true)) {
            wp_safe_redirect(is_user_logged_in() ? sorstali_member_account_destination() : sorstali_account_url($account_url));
            exit;
        }
    }

    $html = @file_get_contents(__DIR__ . '/site/index.html');
    if ($html === false) {
        return;
    }

    $asset_base = esc_url(plugins_url('site/', __FILE__));
    $html = str_replace(['src="./', 'href="./', 'content="./'], [
        'src="' . $asset_base, 'href="' . $asset_base, 'content="' . $asset_base,
    ], $html);
    if (strpos($path, 'fiok') === 0 && is_user_logged_in()) {
        $logout = esc_url(wp_logout_url(home_url('/')));
        $meta = '<meta name="sorstali-locations" content="' . esc_url(plugins_url('site/locations/', __FILE__)) . '">'
            . '<meta name="sorstali-logout-url" content="' . $logout . '">'
            . '<meta name="sorstali-profile-url" content="' . esc_url(rest_url('sorstali/v1/profile')) . '">'
            . '<meta name="sorstali-profile-nonce" content="' . esc_attr(wp_create_nonce('wp_rest')) . '">';
        $html = str_replace('</head>', $meta . '</head>', $html);
    }

    if (is_user_logged_in()) {
        nocache_headers();
        $member_id = get_current_user_id();
        $first_name = trim((string) get_user_meta($member_id, 'first_name', true));
        if ($first_name === '') {
            $profile = get_user_meta($member_id, '_sorstali_member_profile', true);
            $name_parts = preg_split('/\s+/u', trim((string) ($profile['full_name'] ?? '')), -1, PREG_SPLIT_NO_EMPTY);
            $first_name = $name_parts ? end($name_parts) : '';
        }
        $ready = sorstali_support_member_ready($member_id)
            && get_user_meta($member_id, '_sorstali_onboarding_approved', true) === '1';
        $meta = '<meta name="sorstali-community-member" content="1">';
        $meta .= '<meta name="sorstali-member-first-name" content="' . esc_attr($first_name) . '">';
        if ($ready) {
            $meta .= '<meta name="sorstali-community-nonce" content="' . esc_attr(wp_create_nonce('wp_rest')) . '">';
        }
        $html = str_replace('</head>', $meta . '</head>', $html);
    }

    if ($path === 'fiok/chat') {
        $meta = '<meta name="sorstali-chat-nonce" content="' . esc_attr(wp_create_nonce('wp_rest')) . '">'
            . '<meta name="sorstali-support-url" content="' . esc_url(rest_url('sorstali/v1/support-chat')) . '">';
        $html = str_replace('</head>', $meta . '</head>', $html);
    }

    if ($path === 'fiok/kerdoiv') {
        $meta = '<meta name="sorstali-questionnaire-url" content="' . esc_url(rest_url('sorstali/v1/questionnaire')) . '">'
            . '<meta name="sorstali-questionnaire-nonce" content="' . esc_attr(wp_create_nonce('wp_rest')) . '">';
        $html = str_replace('</head>', $meta . '</head>', $html);
    }

    if ($public_page) {
        $html = sorstali_editorial_html($html, $path);
    }
    status_header($not_found ? 404 : 200);
    header('Content-Type: text/html; charset=UTF-8');
    if (!(bool) get_option('blog_public') || $closed || $not_found
        || !empty($public_page['noindex']) || sorstali_public_page_setting('_yoast_wpseo_meta-robots-noindex', '') === '1') {
        header('X-Robots-Tag: noindex, nofollow');
    }
    if (($_SERVER['REQUEST_METHOD'] ?? '') !== 'HEAD') {
        // The HTML comes from the build distributed with this plugin.
        $html = sorstali_apply_visual_refresh(sorstali_cookieadmin_html($html));
        echo $html;
    }
    exit;
}, 0);


add_action('admin_head', static function () {
    if (!sorstali_can_moderate_members() && get_current_user_id() !== sorstali_support_moderator()) {
        return;
    }
    ?>
    <style>
    #adminmenu a[href$="page=sorstali-members"],
    #adminmenu a[href$="page=sorstali-pairs"],
    #adminmenu a[href$="page=sorstali-support"]{display:flex;align-items:center;margin:4px 6px;border-radius:9px;background:#403548;color:#fff}
    #adminmenu a[href$="page=sorstali-support"]{background:#823c63}
    #adminmenu .wp-submenu a[href$="page=sorstali-support"]::before{font:16px/1 dashicons;margin-right:.5rem}
    #adminmenu .wp-submenu a[href$="page=sorstali-support"]::before{content:"\f125"}
    </style>
    <?php
});
