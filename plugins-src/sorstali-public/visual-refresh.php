<?php
defined('ABSPATH') || exit;

/** Individual features can be disabled in the sorstali_visual_refresh option. */
function sorstali_apply_visual_refresh(string $html): string {
    $settings = (array) get_option('sorstali_visual_refresh', []);
    $attributes = '';
    foreach (['navy', 'panel-depth', 'button-depth', 'wordmark'] as $feature) {
        if (!array_key_exists($feature, $settings) || $settings[$feature]) {
            $attributes .= ' data-sorstali-' . $feature;
        }
    }
    if ($attributes === '') {
        return $html;
    }
    $url = esc_url(add_query_arg('ver', '0.9.24', plugins_url('visual-refresh.css', __FILE__)));
    $html = str_replace('<html lang=', '<html' . $attributes . ' lang=', $html);
    return str_replace('</head>', '<link rel="stylesheet" href="' . $url . '">' . '</head>', $html);
}
