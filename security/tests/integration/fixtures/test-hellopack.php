<?php
/**
 * TEST FIXTURE ONLY. Stand-in for the HelloPack Client REST route used by the
 * 0.9.38 maintenance-mode regression tests (POST /wp-json/hellopack/v1/health).
 */
add_action('rest_api_init', static function () {
    register_rest_route('hellopack/v1', '/health', [
        'methods' => ['GET', 'POST'],
        'permission_callback' => static function () { return current_user_can('manage_options'); },
        'callback' => static function () { return ['status' => 'ok', 'source' => 'test-fixture']; },
    ]);
});
