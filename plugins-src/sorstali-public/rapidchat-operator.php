<?php
defined('ABSPATH') || exit;

add_action('admin_init', static function () {
    if (!current_user_can('manage_options') || !function_exists('rapidchat_register_tables')
        || get_option('sorstali_rapidchat_ananke_migrated')) {
        return;
    }
    global $wpdb;
    $user = get_user_by('email', 'sorstali@gmail.com');
    if (!$user || empty($wpdb->rapidchat_accounts)) {
        return;
    }
    // RapidChat stores its own snapshot of the WP user's name on account creation.
    $where = ['wp_user_id' => $user->ID, 'email' => $user->user_email];
    $wpdb->update($wpdb->rapidchat_accounts, ['full_name' => 'Ananké'], $where, ['%s'], ['%d', '%s']);
    $name = $wpdb->get_var($wpdb->prepare('SELECT full_name FROM %i WHERE wp_user_id = %d AND email = %s',
        $wpdb->rapidchat_accounts, $user->ID, $user->user_email));
    if ($name === 'Ananké') {
        update_option('sorstali_rapidchat_ananke_migrated', '1', false);
    }
});

add_filter('rapidchat_visitor_agent_name', static function ($public_name, $stored_name) {
    return $stored_name === 'Ananké' ? 'Ananké' : $public_name;
}, 100, 2);
