<?php
defined('ABSPATH') || exit;

add_action('init', static function () {
    register_post_type('sorstali_community', [
        'label' => 'SorsTali közösségi üzenetek',
        'public' => false,
        'show_ui' => true,
        'show_in_rest' => false,
        'exclude_from_search' => true,
        'supports' => ['title', 'editor'],
        'capability_type' => ['sorstali_community_message', 'sorstali_community_messages'],
        'capabilities' => array_fill_keys([
            'edit_post', 'read_post', 'delete_post', 'edit_posts', 'edit_others_posts', 'publish_posts',
            'read_private_posts', 'delete_posts', 'delete_private_posts', 'delete_published_posts',
            'delete_others_posts', 'edit_private_posts', 'edit_published_posts', 'create_posts',
        ], 'sorstali_moderate_community'),
        'map_meta_cap' => false,
    ]);
});
add_filter('map_meta_cap', static function ($caps, $cap) {
    return $cap === 'sorstali_moderate_community' ? ['manage_options'] : $caps;
}, 10, 2);

add_action('rest_api_init', static function () {
    register_rest_route('sorstali/v1', '/community', [
        [
            'methods' => 'GET',
            'permission_callback' => '__return_true',
            'callback' => 'sorstali_community_messages',
        ],
        [
            'methods' => 'POST',
            'permission_callback' => static function () { return is_user_logged_in(); },
            'callback' => 'sorstali_community_submit',
        ],
    ]);
});

function sorstali_community_messages(): WP_REST_Response {
    $rows = get_posts([
        'post_type' => 'sorstali_community', 'post_status' => 'publish',
        'posts_per_page' => 35, 'orderby' => ['date' => 'DESC', 'ID' => 'DESC'],
    ]);
    $items = array_map(static function ($post) {
        return [
            'id' => $post->ID,
            'display_name' => sanitize_text_field($post->post_title),
            'body' => sanitize_textarea_field($post->post_content),
            'created_date' => get_post_time('c', true, $post),
        ];
    }, $rows);
    return sorstali_questionnaire_response(['items' => $items]);
}

function sorstali_community_submit(WP_REST_Request $request) {
    $user_id = get_current_user_id();
    $profile = get_user_meta($user_id, '_sorstali_member_profile', true);
    $name = is_array($profile) ? sanitize_text_field($profile['display_name'] ?? '') : '';
    if ($name === '' || !sorstali_support_member_ready($user_id)
        || get_user_meta($user_id, '_sorstali_onboarding_approved', true) !== '1') {
        return new WP_Error('member_incomplete', 'Üzenetet a jelentkezés jóváhagyása után küldhetsz.', ['status' => 403]);
    }
    $input = $request->get_json_params();
    $raw = is_array($input) ? ($input['body'] ?? '') : '';
    $body = is_string($raw) && strlen($raw) <= 2000 ? sanitize_textarea_field($raw) : '';
    if ($body === '' || preg_match_all('/./us', $body) > 500 || ($input['acknowledge_public'] ?? false) !== true) {
        return new WP_Error('invalid_message', 'Írj legfeljebb 500 karaktert, és jelöld be a nyilvános megjelenés tudomásulvételét.', ['status' => 400]);
    }
    if (preg_match('/https?:\/\/|www\.|[\w.+-]+@[\w.-]+\.[a-z]{2,}|(?:\+?\d[\s().-]*){7,}/iu', $body)) {
        return new WP_Error('contact_details', 'Kérjük, üzenetben ne adj meg linket, e-mail-címet vagy telefonszámot.', ['status' => 400]);
    }

    $key = 'sorstali_community_' . $user_id;
    if (get_transient($key)) {
        return new WP_Error('rate_limited', 'Kérjük, várj egy percet a következő üzenettel.', ['status' => 429]);
    }
    set_transient($key, 1, MINUTE_IN_SECONDS);
    $post = wp_insert_post(wp_slash([
        'post_type' => 'sorstali_community', 'post_author' => $user_id,
        'post_title' => $name, 'post_content' => $body, 'post_status' => 'pending',
    ]), true);
    if (is_wp_error($post) || !$post) {
        delete_transient($key);
        return new WP_Error('not_saved', 'Az üzenetet nem sikerült menteni.', ['status' => 500]);
    }
    return sorstali_questionnaire_response(['status' => 'pending']);
}
