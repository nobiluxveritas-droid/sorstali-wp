<?php
declare(strict_types=1);

namespace SorsTali\Security\WP;

/**
 * Server-side relationship facts used by the vault policy. Reads the
 * SorsTali pair records directly; never trusts request parameters.
 */
final class Relations
{
    /** @var array<string,bool> */
    private static $cache = [];

    public static function sharePair(int $actor, int $subject): bool
    {
        if ($actor <= 0 || $subject <= 0 || $actor === $subject) {
            return false;
        }
        $key = min($actor, $subject) . '-' . max($actor, $subject);
        if (isset(self::$cache[$key])) {
            return self::$cache[$key];
        }
        global $wpdb;
        $ids = $wpdb->get_col($wpdb->prepare(
            "SELECT p.ID FROM {$wpdb->posts} p
             JOIN {$wpdb->postmeta} a ON a.post_id = p.ID AND a.meta_key = '_sorstali_a'
             JOIN {$wpdb->postmeta} b ON b.post_id = p.ID AND b.meta_key = '_sorstali_b'
             WHERE p.post_type = 'sorstali_pair' AND p.post_status = 'private'
               AND ((a.meta_value = %s AND b.meta_value = %s) OR (a.meta_value = %s AND b.meta_value = %s))",
            (string) $actor, (string) $subject, (string) $subject, (string) $actor
        ));
        $ok = false;
        foreach ($ids as $id) {
            $id = (int) $id;
            // Pair-level rules of the plugin's sorstali_pair_members_allowed(), re-implemented here WITHOUT
            // reading vault-backed member data (that would recurse into the vault policy): released by
            // Ananke, not closed, nobody declined, both members approved.
            if (get_post_meta($id, '_sorstali_closed', true)
                || (get_post_meta($id, '_sorstali_chat_released', true) !== '1' && get_post_meta($id, '_sorstali_external_chat', true) !== '1')
                || get_post_meta($id, '_sorstali_accept_a', true) === 'no' || get_post_meta($id, '_sorstali_accept_b', true) === 'no'
                || get_user_meta($actor, '_sorstali_onboarding_approved', true) !== '1'
                || get_user_meta($subject, '_sorstali_onboarding_approved', true) !== '1') {
                continue;
            }
            $ok = true;
            break;
        }
        return self::$cache[$key] = $ok;
    }

    public static function flush(): void
    {
        self::$cache = [];
    }
}
