<?php
declare(strict_types=1);

namespace SorsTali\Security\WP;

/**
 * Narrow, reversible automatic restriction of ONE account after an access
 * anomaly (e.g. bulk reads): its sessions are destroyed and, until the
 * restriction expires or an administrator lifts it, it can only see its own
 * data. Never applied to the whole administration and never deletes data.
 */
final class Restrictions
{
    public const META = '_sorstali_security_restricted_until';

    public static function restrict(int $userId, int $seconds, string $reason): void
    {
        if ($userId <= 0) {
            return;
        }
        update_user_meta($userId, self::META, time() + $seconds);
        \WP_Session_Tokens::get_instance($userId)->destroy_all();
        Services::audit_event('account:restrict', 'wp:' . $userId, 'allow', ['reason' => $reason, 'window' => $seconds]);
    }

    public static function lift(int $userId): void
    {
        delete_user_meta($userId, self::META);
        Services::audit_event('account:unrestrict', 'wp:' . $userId);
    }

    public static function isRestricted(int $userId): bool
    {
        return (int) get_user_meta($userId, self::META, true) > time();
    }

    /** Revoke every session of a user (password change, incident response, admin action). */
    public static function revokeSessions(int $userId, string $reason): void
    {
        \WP_Session_Tokens::get_instance($userId)->destroy_all();
        Services::audit_event('session:revoke_all', 'wp:' . $userId, 'allow', ['reason' => $reason]);
    }
}
