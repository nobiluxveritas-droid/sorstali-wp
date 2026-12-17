<?php
declare(strict_types=1);

namespace SorsTali\Security\WP;

/**
 * Reversible emergency stop ("vészleállítás").
 *
 * Engaged by either:
 *  - the file named in SORSTALI_LOCKDOWN_FILE (outside the web root), or
 *  - the option sorstali_security_lockdown, which an administrator can SET
 *    from the incident panel after re-authentication.
 * Disengaging needs server access (remove the file) or WP-CLI; doing it
 * raises a P1 alarm, so a compromised admin cannot quietly switch it off.
 *
 * Effects: vault denies everything except a member reading their own data,
 * SorsTali member REST routes answer 503, registrations and application
 * passwords are blocked. Nothing is deleted.
 */
final class Lockdown
{
    public static function active(): bool
    {
        $file = (string) Config::get('LOCKDOWN_FILE', '');
        if ($file !== '' && file_exists($file)) {
            return true;
        }
        return function_exists('get_option') && (int) get_option('sorstali_security_lockdown', 0) > 0;
    }

    public static function engage(string $reason): void
    {
        update_option('sorstali_security_lockdown', time(), true);
        Services::raise('LOCKDOWN_ENGAGED', 'guardian', 'Vészleállítás bekapcsolva', ['reason' => $reason]);
    }

    /** CLI only. */
    public static function release(): void
    {
        delete_option('sorstali_security_lockdown');
        Services::raise('PROTECTION_DISABLED', 'guardian', 'Vészleállítás kikapcsolva', ['reason' => 'cli_release']);
    }
}
