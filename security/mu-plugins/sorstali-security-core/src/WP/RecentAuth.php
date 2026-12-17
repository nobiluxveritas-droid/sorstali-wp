<?php
declare(strict_types=1);

namespace SorsTali\Security\WP;

/** Re-authentication check for sensitive operations (export, break-glass, lockdown, re-baseline). */
final class RecentAuth
{
    public static function ok(int $maxAge = 900): bool
    {
        if (!function_exists('wp_get_session_token') || !is_user_logged_in()) {
            return false;
        }
        $token = wp_get_session_token();
        $session = \WP_Session_Tokens::get_instance(get_current_user_id())->get($token);
        return is_array($session) && isset($session['login']) && (time() - (int) $session['login']) <= $maxAge;
    }

    /** URL that forces a fresh login and comes back. */
    public static function url(string $back): string
    {
        return add_query_arg(['reauth' => '1', 'redirect_to' => rawurlencode($back)], wp_login_url());
    }
}
