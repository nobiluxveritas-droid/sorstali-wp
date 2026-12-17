<?php
defined('ABSPATH') || exit;

// Create editor records for the public app without overwriting existing WordPress pages.
add_action('load-edit.php', static function () {
    if (($_GET['post_type'] ?? '') !== 'page' || !current_user_can('manage_options')
        || get_option('sorstali_public_pages_created')) {
        return;
    }
    $pages = sorstali_editorial_pages();
    if (!$pages || !add_option('sorstali_public_pages_created', 'working', '', false)) {
        return;
    }
    $complete = false;
    try {
        foreach ($pages as $route => $page) {
            $route = (string) $route;
            if ($route === '' && get_option('show_on_front') === 'page' && get_option('page_on_front')) {
                continue;
            }

            $slug = $route === '' ? 'fooldal' : basename($route);
            $existing = get_page_by_path($route === '' ? $slug : $route, OBJECT, 'page');
            if ($existing) {
                if ($route === '' && get_post_meta($existing->ID, '_sorstali_public_route', true) === '/') {
                    update_option('page_on_front', $existing->ID);
                    update_option('show_on_front', 'page');
                }
                continue;
            }

            $parent = $route === $slug || $route === '' ? null : get_page_by_path(dirname($route), OBJECT, 'page');
            if ($route !== '' && $route !== $slug && !$parent) {
                return;
            }

            $metadata = [
                '_sorstali_public_route' => '/' . $route,
                '_yoast_wpseo_title' => $page['title'] . ' · SorsTali',
                '_yoast_wpseo_metadesc' => $page['description'],
            ];
            if (!empty($page['noindex'])) {
                $metadata['_yoast_wpseo_meta-robots-noindex'] = '1';
            }
            $id = wp_insert_post(wp_slash([
                'post_type' => 'page',
                'post_status' => 'publish',
                'post_title' => $page['name'] ?? $page['title'],
                'post_content' => sorstali_editorial_body($page),
                'post_excerpt' => $page['description'],
                'post_name' => $slug,
                'post_parent' => $parent ? $parent->ID : 0,
                'comment_status' => 'closed',
                'ping_status' => 'closed',
                'meta_input' => $metadata,
            ]), true);
            if (is_wp_error($id) || !$id) {
                return;
            }
            if ($route === '') {
                update_option('page_on_front', $id);
                update_option('show_on_front', 'page');
            }
        }
        $complete = true;
    } finally {
        if ($complete) {
            update_option('sorstali_public_pages_created', 'done', false);
        } else {
            delete_option('sorstali_public_pages_created');
        }
    }
});

add_filter('page_link', static function ($url, $id, $sample) {
    if ($sample || get_post_status($id) !== 'publish') {
        return $url;
    }
    $route = get_post_meta($id, '_sorstali_public_route', true);
    return $route !== '' ? home_url($route) : $url;
}, 10, 3);

function sorstali_public_page_setting(string $key, string $fallback): string {
    $id = get_queried_object_id();
    if (!$id || get_post_type($id) !== 'page') {
        return $fallback;
    }
    $value = (string) get_post_meta($id, $key, true);
    if ($value === '') {
        return $fallback;
    }
    if (strpos($value, '%%') !== false && function_exists('wpseo_replace_vars')) {
        $value = wpseo_replace_vars($value, get_post($id));
    }
    return $value;
}

add_action('load-edit.php', static function () {
    if (($_GET['post_type'] ?? '') !== 'page' || !current_user_can('manage_options')
        || get_option('sorstali_privacy_access_notice_synced')) {
        return;
    }
    $page = get_page_by_path('adatkezelesi-tajekoztato', OBJECT, 'page');
    if (!$page || get_post_meta($page->ID, '_sorstali_public_route', true) !== '/adatkezelesi-tajekoztato') {
        return;
    }

    $previous = 'Nincs nyilvános tagkatalógus. Az adatlaphoz és a kérdőívhez a közvetítést végző jogosult személy fér hozzá. A korlátozott feladatkörű technikai üzemeltető szükség esetén hibaelhárítást végezhet. Egy másik résztvevő csak a jóváhagyott bemutatkozó kártya tartalmát ismerheti meg, a te elfogadásod után.';
    foreach (sorstali_editorial_pages()['adatkezelesi-tajekoztato']['sections'] ?? [] as $section) {
        if ($section['heading'] !== '4. Ki látja az adataimat?') {
            continue;
        }
        $next = str_replace(esc_html($previous), esc_html($section['text']), $page->post_content);
        if ($next === $page->post_content || !is_wp_error(wp_update_post(wp_slash([
            'ID' => $page->ID, 'post_content' => $next,
        ]), true))) {
            update_option('sorstali_privacy_access_notice_synced', 1, false);
        }
        break;
    }
}, 20);
