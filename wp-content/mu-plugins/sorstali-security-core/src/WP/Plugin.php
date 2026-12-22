<?php
declare(strict_types=1);

namespace SorsTali\Security\WP;

/**
 * Wires the components into WordPress. Safe defaults:
 *  - nothing changes for member data until SORSTALI_VAULT_MODE is set
 *  - policy, 2FA requirement, outbound filter and CSP start in report/monitor mode
 */
final class Plugin
{
    public static function boot(): void
    {
        if (!function_exists('add_action')) {
            return;
        }
        Guardian::register();
        RestGuard::register();
        SetupAdmin::register();
        if (Services::configured()) {
            MetaBridge::register();
            Photos::register();
            Privacy::register();
            ChatCrypto::register();
            AlarmAdmin::register();
            // Every new member gets a vault identity at registration.
            add_action('user_register', static function ($id) {
                Context::beginRegistration((int) $id);
                try {
                    Services::vault()->provision((int) $id, 'system:registration');
                } catch (\Throwable $e) {
                    Services::raise('POLICY_VIOLATION', 'vault', 'Regisztrációkor a Vault-azonosító nem jött létre', ['code' => 'provision_failed'],
                        'provision', 'P2');
                    if (Config::vaultMode() === 'vault') {
                        throw $e; // no account without protected storage
                    }
                }
            }, -1000);
            add_action('user_register', static function () {
                Context::endRegistration();
            }, PHP_INT_MAX);
            add_filter('cron_schedules', static function ($s) {
                $s['sorstali_five_minutes'] = ['interval' => 300, 'display' => 'SorsTali 5 perc'];
                return $s;
            });
            add_action('init', static function () {
                if (!wp_next_scheduled('sorstali_security_tick')) {
                    wp_schedule_event(time() + 60, 'sorstali_five_minutes', 'sorstali_security_tick');
                }
            });
            add_action('sorstali_security_tick', [Heartbeat::class, 'tick']);
            // Session revocation on password change and role change (in addition to core behaviour).
            add_action('after_password_reset', static function ($user) {
                if ($user instanceof \WP_User) {
                    Restrictions::revokeSessions((int) $user->ID, 'password_reset');
                }
            });
            add_action('set_user_role', static function ($id, $role, $old) {
                if ((array) $old !== [$role] && get_current_user_id() !== (int) $id) {
                    Restrictions::revokeSessions((int) $id, 'role_change');
                }
            }, 20, 3);
        }
        if (defined('WP_CLI') && WP_CLI && class_exists('WP_CLI')) {
            \WP_CLI::add_command('sorstali-security', Cli::class);
        }
    }

    /** Helper for the SorsTali public plugin (feature-detected with function_exists). */
    public static function vaultPhotosEnabled(): bool
    {
        return Photos::enabled();
    }
}
