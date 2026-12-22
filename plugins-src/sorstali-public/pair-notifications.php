<?php
defined('ABSPATH') || exit;

function sorstali_schedule_pair_open_mail(int $pair_id, int $attempt = 1): bool {
    $args = [$pair_id, $attempt];
    if (wp_next_scheduled('sorstali_pair_open_mail', $args)) {
        return true;
    }
    $delay = $attempt === 1 ? 1 : 300 * ($attempt - 1);
    return (bool) wp_schedule_single_event(time() + $delay, 'sorstali_pair_open_mail', $args);
}

add_action('sorstali_pair_open_mail', 'sorstali_send_pair_open_mail', 10, 2);

function sorstali_send_pair_open_mail(int $pair_id, int $attempt): void {
    global $wpdb;
    $lock = 'st-pair-mail-' . md5($wpdb->posts . ':' . $pair_id);
    if ((string) $wpdb->get_var($wpdb->prepare('SELECT GET_LOCK(%s, 3)', $lock)) !== '1') {
        if ($attempt < 4) {
            sorstali_schedule_pair_open_mail($pair_id, $attempt + 1);
        }
        return;
    }
    try {
        wp_cache_delete($pair_id, 'post_meta');
        $first = (int) get_post_meta($pair_id, '_sorstali_a', true);
        if (!sorstali_pair_message_key() || !sorstali_pair_chat_allowed($pair_id, $first)) {
            return;
        }
        $link = add_query_arg('beszelgetes', $pair_id, home_url('/fiok/chat'));
        $retry = false;
        foreach (['a', 'b'] as $side) {
            $sent_key = '_sorstali_open_mail_sent_' . $side;
            if (get_post_meta($pair_id, $sent_key, true)) {
                continue;
            }
            $member = get_userdata((int) get_post_meta($pair_id, '_sorstali_' . $side, true));
            if (!$member || !is_email($member->user_email)) {
                continue;
            }
            $subject = 'Megnyílt a privát beszélgetésed a SorsTalin';
            $message = "Szia!\n\nMindketten elfogadtátok a bemutatást. A másik tag is igent mondott, így megnyílt a privát beszélgetésetek.\n\nNyisd meg a SorsChatet a fiókodban:\n$link\n\nÜdv,\nA SorsTali csapata";
            if (wp_mail($member->user_email, $subject, $message)) {
                update_post_meta($pair_id, $sent_key, '1');
            } else {
                $retry = true;
            }
        }
        if ($retry && $attempt < 4) {
            sorstali_schedule_pair_open_mail($pair_id, $attempt + 1);
        }
    } finally {
        $wpdb->get_var($wpdb->prepare('SELECT RELEASE_LOCK(%s)', $lock));
    }
}
