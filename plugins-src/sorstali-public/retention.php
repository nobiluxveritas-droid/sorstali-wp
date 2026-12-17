<?php
defined('ABSPATH') || exit;

add_action('init', static function () {
    if (!wp_next_scheduled('sorstali_retention_cleanup')) {
        wp_schedule_event(time() + HOUR_IN_SECONDS, 'hourly', 'sorstali_retention_cleanup');
    }
    $user = wp_get_current_user();
    if (!in_array('subscriber', $user->roles, true) || !sorstali_incomplete_application($user->ID)) {
        return;
    }
    $last = (int) get_user_meta($user->ID, '_sorstali_last_application_activity', true);
    if ($last < time() - HOUR_IN_SECONDS) {
        update_user_meta($user->ID, '_sorstali_last_application_activity', time());
    }
}, 20);

function sorstali_incomplete_application(int $id): bool {
    return (bool) get_user_meta($id, '_sorstali_registration_documents', true)
        && get_user_meta($id, '_sorstali_onboarding_approved', true) !== '1'
        && !get_user_meta($id, '_sorstali_application_submitted_at', true)
        && !sorstali_support_member_ready($id);
}

function sorstali_proof_complete(int $id): bool {
    return (bool) get_user_meta($id, '_sorstali_proof_verified_at', true)
        || (bool) get_user_meta($id, '_sorstali_photo_proof', true);
}

function sorstali_mark_proof_verified(int $id): void {
    if (get_user_meta($id, '_sorstali_photo_proof', true)) {
        update_user_meta($id, '_sorstali_proof_verified_at', time());
        if (get_user_meta($id, '_sorstali_proof_verified_at', true)) {
            delete_user_meta($id, '_sorstali_photo_proof');
            delete_user_meta($id, '_sorstali_proof_uploaded_at');
            sorstali_proof_forget($id);
        }
    }
}

add_action('sorstali_retention_cleanup', static function () {
    $now = time();
    $cutoff = $now - 90 * DAY_IN_SECONDS;
    // Traverse large installs in batches without relying on a mutable row offset.
    global $wpdb;
    $cursor = (int) get_option('sorstali_retention_cursor', 0);
    $ids = $wpdb->get_col($wpdb->prepare(
        "SELECT DISTINCT user_id FROM {$wpdb->usermeta} WHERE user_id > %d AND meta_key IN (%s, %s) ORDER BY user_id ASC LIMIT 200",
        $cursor, '_sorstali_registration_documents', '_sorstali_photo_proof'
    ));
    foreach ($ids as $id) {
        $id = (int) $id;
        if (sorstali_support_member_ready($id)) {
            add_user_meta($id, '_sorstali_application_submitted_at', $now, true);
        }
        $proof = get_user_meta($id, '_sorstali_photo_proof', true);
        if ($proof) {
            $uploaded = (int) get_user_meta($id, '_sorstali_proof_uploaded_at', true);
            if (get_user_meta($id, '_sorstali_onboarding_approved', true) === '1') {
                sorstali_mark_proof_verified($id);
            } elseif (!$uploaded) {
                add_user_meta($id, '_sorstali_proof_uploaded_at', $now, true);
            } elseif ($uploaded <= $cutoff && delete_user_meta($id, '_sorstali_photo_proof', $proof)) {
                delete_user_meta($id, '_sorstali_proof_uploaded_at', $uploaded);
                sorstali_proof_forget($id);
            }
        }

        $user = get_userdata($id);
        if (!$user || $user->roles !== ['subscriber'] || !sorstali_incomplete_application($id)) {
            continue;
        }
        $last = (int) get_user_meta($id, '_sorstali_last_application_activity', true);
        $last = max($last, (int) get_user_meta($id, '_sorstali_retention_started', true));
        if (!$last) {
            add_user_meta($id, '_sorstali_retention_started', $now, true);
        } elseif ($last <= $cutoff
            && (int) get_user_meta($id, '_sorstali_last_application_activity', true) <= $cutoff
            && sorstali_incomplete_application($id)) {
            require_once ABSPATH . 'wp-admin/includes/user.php';
            wp_delete_user($id);
        }
    }
    update_option('sorstali_retention_cursor', count($ids) === 200 ? (int) end($ids) : 0, false);
});
