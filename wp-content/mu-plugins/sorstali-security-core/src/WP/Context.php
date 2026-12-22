<?php
declare(strict_types=1);

namespace SorsTali\Security\WP;

use SorsTali\Security\Vault\AccessContext;

/**
 * Builds the vault AccessContext from server-side state only: the WordPress
 * session (validated auth cookie), the user's roles, and where in the
 * application the request runs. Request parameters never choose the purpose.
 */
final class Context
{
    /** @var string|null */
    private static $correlation;
    /** @var string[] explicit purpose stack (set by trusted code paths) */
    private static $stack = [];
    /** @var int WP user id being created in the current user_register hook */
    private static $registering = 0;

    public static function beginRegistration(int $userId): void
    {
        self::$registering = $userId;
    }

    public static function endRegistration(): void
    {
        self::$registering = 0;
    }

    public static function correlationId(): string
    {
        if (self::$correlation === null) {
            self::$correlation = bin2hex(random_bytes(8));
        }
        return self::$correlation;
    }

    public static function actor(): string
    {
        if (self::isCli()) {
            return 'system:cli';
        }
        if (function_exists('wp_doing_cron') && wp_doing_cron()) {
            return 'system:cron';
        }
        $id = function_exists('get_current_user_id') ? get_current_user_id() : 0;
        return $id > 0 ? 'wp:' . $id : 'anon';
    }

    /** Run $fn with an explicit purpose (e.g. matching, moderation). */
    public static function with(string $purpose, callable $fn)
    {
        self::$stack[] = $purpose;
        try {
            return $fn();
        } finally {
            array_pop(self::$stack);
        }
    }

    public static function forSubject(int $subjectWpId, string $op = 'read'): AccessContext
    {
        $cid = self::correlationId();
        if (self::isCli()) {
            return AccessContext::system('cli', end(self::$stack) ?: AccessContext::MIGRATION);
        }
        if (function_exists('wp_doing_cron') && wp_doing_cron()) {
            return AccessContext::system('cron', AccessContext::SYSTEM);
        }
        $user = wp_get_current_user();
        $id = (int) $user->ID;
        if (self::$registering > 0 && self::$registering === $subjectWpId && $op === 'write') {
            return new AccessContext($id > 0 ? 'wp:' . $id : 'anon', $id, (array) $user->roles, AccessContext::REGISTRATION, $cid);
        }
        $roles = array_values((array) $user->roles);
        if ($id > 0 && Restrictions::isRestricted($id)) {
            // Restricted after an anomaly: only own data.
            return new AccessContext('wp:' . $id, $id, ['restricted'], $id === $subjectWpId ? AccessContext::SELF : 'restricted', $cid);
        }
        if (self::$stack) {
            return new AccessContext('wp:' . $id, $id, $roles, (string) end(self::$stack), $cid, '', RecentAuth::ok());
        }
        if ($id > 0 && $id === $subjectWpId) {
            return new AccessContext('wp:' . $id, $id, $roles, AccessContext::SELF, $cid);
        }
        $staff = (bool) array_intersect($roles, ['administrator', 'sorstali_moderator']);
        if ($staff && is_admin()) {
            $page = isset($_GET['page']) && is_string($_GET['page']) ? $_GET['page'] : '';
            return new AccessContext('wp:' . $id, $id, $roles, $page === 'sorstali-pairs' ? AccessContext::MATCHING : AccessContext::MODERATION, $cid);
        }
        if ($staff && self::isStaffMemberRoute()) {
            return new AccessContext('wp:' . $id, $id, $roles, AccessContext::MODERATION, $cid);
        }
        // Any other cross-member read is only legitimate between released pair members.
        return new AccessContext($id > 0 ? 'wp:' . $id : 'anon', $id, $roles, AccessContext::PAIR_VIEW, $cid);
    }

    public static function isCli(): bool
    {
        return defined('WP_CLI') && WP_CLI;
    }

    /** Moderator chat and photo views served on the front end (/fiok/kepek?member=, support REST). */
    private static function isStaffMemberRoute(): bool
    {
        $uri = (string) wp_parse_url($_SERVER['REQUEST_URI'] ?? '', PHP_URL_PATH);
        return strpos($uri, '/fiok/kepek') !== false || strpos($uri, '/sorstali/v1/support-chat') !== false;
    }
}
