<?php
declare(strict_types=1);

namespace SorsTali\Security\WP;

/**
 * Is two-factor authentication actually configured for this user?
 *
 * Detection of the WP 2FA plugin state. ASSUMPTION (to verify on staging
 * with the installed WP 2FA 4.3.0): WP 2FA stores the enabled method in the
 * user meta key "wp_2fa_enabled_methods" (e.g. "totp", "email", "backup_codes").
 * The check can be replaced by the filter "sorstali_security_two_factor_satisfied".
 */
final class TwoFactor
{
    public static function satisfied(int $userId): bool
    {
        $method = get_user_meta($userId, 'wp_2fa_enabled_methods', true);
        $ok = is_string($method) ? $method !== '' : !empty($method);
        $required = Config::get('2FA_METHODS', '');
        if ($ok && $required !== '') {
            $ok = in_array(is_string($method) ? $method : '', Config::list('2FA_METHODS'), true);
        }
        return (bool) apply_filters('sorstali_security_two_factor_satisfied', $ok, $userId);
    }
}
