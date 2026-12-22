<?php
defined('ABSPATH') || exit;

function sorstali_editorial_pages(): array {
    static $pages;
    if ($pages === null) {
        $path = __DIR__ . '/site/editorial-pages.json';
        $pages = is_readable($path) ? (json_decode(file_get_contents($path), true) ?: []) : [];
    }
    return $pages;
}

function sorstali_editorial_html(string $html, string $path): string {
    $page = sorstali_editorial_pages()[$path] ?? null;
    if (!$page) {
        return $html;
    }
    $url = home_url('/' . $path);
    $title = sorstali_public_page_setting('_yoast_wpseo_title', $page['title'] . ' · SorsTali');
    $description = sorstali_public_page_setting('_yoast_wpseo_metadesc', $page['description']);
    $html = preg_replace('~<title>[^<]*</title>|<(?:meta|link)\b[^>]*(?:name="description"|property="og:[^"]+"|name="twitter:[^"]+"|rel="canonical")[^>]*>~i', '', $html);
    $meta = '<title>' . esc_html($title) . '</title>'
        . '<meta name="description" content="' . esc_attr($description) . '">'
        . '<link rel="canonical" href="' . esc_url($url) . '">'
        . '<meta property="og:title" content="' . esc_attr($title) . '">'
        . '<meta property="og:description" content="' . esc_attr($description) . '">'
        . '<meta property="og:url" content="' . esc_url($url) . '">'
        . '<meta property="og:type" content="' . (!empty($page['article']) ? 'article' : 'website') . '">';
    $image = $page['image'] ?? '';
    if ($image === '' && empty($page['article'])) {
        $image = '65f5d7069_SorsTaliaranyszinuszivemblemaval.png';
    }
    if ($image !== '' && strpos($image, 'https://') !== 0) {
        $image = plugins_url('site/' . basename($image), __FILE__);
    }
    if ($image !== '') {
        $meta .= '<meta property="og:image" content="' . esc_url($image) . '">';
    }
    $meta .= '<meta property="og:site_name" content="SorsTali"><meta property="og:locale" content="hu_HU">';
    if (!empty($page['article'])) {
        $article = [
            '@context' => 'https://schema.org', '@type' => 'BlogPosting',
            'headline' => $page['title'], 'description' => $description, 'inLanguage' => 'hu-HU',
            'url' => $url, 'mainEntityOfPage' => $url, 'dateModified' => $page['modifiedAt'],
            'publisher' => ['@type' => 'Organization', 'name' => 'SorsTali', 'url' => home_url('/')],
        ];
        if ($image !== '') {
            $article['image'] = [$image];
        }
        $meta .= '<script type="application/ld+json">' . wp_json_encode($article, JSON_HEX_TAG | JSON_UNESCAPED_UNICODE) . '</script>';
    }

    return str_replace(['</head>', '<div id="root"></div>'],
        [$meta . '</head>', '<div id="root">' . sorstali_editorial_body($page) . '</div>'], $html);
}

function sorstali_editorial_body(array $page): string {
    $body = '<article><h1>' . esc_html($page['heading'] ?? $page['name'] ?? $page['title']) . '</h1><p>' . esc_html($page['description']) . '</p>';
    foreach ($page['sections'] as $section) {
        if ($section['heading'] !== '') {
            $body .= '<h2>' . esc_html($section['heading']) . '</h2>';
        }
        $body .= '<p>' . esc_html($section['text']) . '</p>';
    }
    foreach ($page['links'] as $link) {
        $body .= '<p><a href="' . esc_url($link['url']) . '">' . esc_html($link['label']) . '</a></p>';
    }
    return $body . '</article>';
}



add_action('template_redirect', static function () {
    $path = wp_parse_url($_SERVER['REQUEST_URI'] ?? '', PHP_URL_PATH);
    if ($path !== '/sors-blog-sitemap.xml' || !in_array($_SERVER['REQUEST_METHOD'] ?? '', ['HEAD', 'GET'], true)) {
        return;
    }
    if (!get_option('blog_public')) {
        status_header(404);
        exit;
    }
    status_header(200);
    header('Content-Type: application/xml; charset=UTF-8');
    if (($_SERVER['REQUEST_METHOD'] ?? '') === 'GET') {
        echo '<?xml version="1.0" encoding="UTF-8"?><urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">';
        foreach (sorstali_editorial_pages() as $route => $page) {
            $id = $route === '' ? (int) get_option('page_on_front') : (int) (get_page_by_path($route, OBJECT, 'page')->ID ?? 0);
            if (!empty($page['noindex']) || ($id && get_post_meta($id, '_yoast_wpseo_meta-robots-noindex', true) === '1')) {
                continue;
            }
            echo '<url><loc>' . esc_xml(home_url('/' . $route)) . '</loc>';
            if (!empty($page['modifiedAt'])) {
                echo '<lastmod>' . esc_xml($page['modifiedAt']) . '</lastmod>';
            }
            echo '</url>';
        }
        echo '</urlset>';
    }
    exit;
}, -2);

add_filter('robots_txt', static function ($output, $public) {
    return (bool) $public ? rtrim($output) . "\nSitemap: " . home_url('/sors-blog-sitemap.xml') . "\n" : $output;
}, 20, 2);
