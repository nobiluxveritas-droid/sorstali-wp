<?php
defined('ABSPATH') || exit;

add_action('wp_enqueue_scripts', static function () {
    if (wp_script_is('cookieadmin_js', 'enqueued')) {
        wp_enqueue_script('cookieadmin_sorstali_hu', plugins_url('cookie-labels.js', __FILE__), ['cookieadmin_js'], '0.9.27', true);
    }
}, 99);

/** The React pages provide their own HTML, so WordPress theme hooks do not run. */
function sorstali_cookieadmin_html(string $html): string {
    $banner = ['\\CookieAdmin\\Enduser', 'cookieadmin_show_banner'];
    if (!is_callable($banner) || !has_action('wp_footer', $banner)) {
        return $html;
    }

    // Let the plugin and its Pro add-on register their usual frontend dependencies.
    wp_enqueue_scripts();
    if (!wp_script_is('cookieadmin_js', 'enqueued')) {
        return $html;
    }

    ob_start();
    call_user_func($banner);
    $markup = ob_get_clean();
    if ($markup === '') {
        return $html;
    }

    $is_cookieadmin = static function ($handle) {
        return strpos($handle, 'cookieadmin') === 0;
    };
    // Print CookieAdmin and its dependencies without importing theme markup or unrelated scripts.
    $styles = array_values(array_filter(wp_styles()->queue, $is_cookieadmin));
    $scripts = array_values(array_filter(wp_scripts()->queue, $is_cookieadmin));
    ob_start();
    wp_styles()->do_items($styles);
    $head = ob_get_clean();
    ob_start();
    wp_scripts()->do_items($scripts);
    $footer = $markup . ob_get_clean();

    call_user_func(['\\CookieAdmin\\Enduser', 'block_scripts']);
    return str_replace(['</head>', '</body>'], [$head . '</head>', $footer . '</body>'], $html);
}
