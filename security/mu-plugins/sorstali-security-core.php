<?php
/**
 * Plugin Name: SorsTali Security Core
 * Description: Secure Vault (per-member envelope encryption), Security Core (REST gate, object-level access, sessions), Guardian (integrity, privileged-change monitoring, emergency lockdown) and SorsTali Alarm.
 * Version: 0.1.0-rc1
 * Requires PHP: 7.4
 * Author: SorsTali
 *
 * Install as a must-use plugin: copy this file and the sorstali-security-core/
 * directory into wp-content/mu-plugins/. Configuration: wp-config.php
 * constants only (see docs/security/DEPLOYMENT_GUIDE.md).
 */

defined('ABSPATH') || exit;

if (!function_exists('sodium_crypto_aead_xchacha20poly1305_ietf_encrypt')) {
    // Fail visibly for admins; never fall back to unencrypted storage.
    add_action('admin_notices', static function () {
        if (current_user_can('manage_options')) {
            echo '<div class="notice notice-error"><p>SorsTali Security Core: a PHP Sodium bővítmény hiányzik, a titkosított tárolás nem indul el.</p></div>';
        }
    });
    if (defined('SORSTALI_VAULT_MODE') && SORSTALI_VAULT_MODE === 'vault') {
        // Data lives in the vault: without crypto the member area must not run.
        add_action('init', static function () {
            if (!is_admin() && !wp_doing_cron()) {
                status_header(503);
                exit('Átmenetileg nem elérhető.');
            }
        }, 0);
    }
    return;
}

require_once __DIR__ . '/sorstali-security-core/autoload.php';
\SorsTali\Security\WP\Plugin::boot();

/* Functions used by the SorsTali public plugin (feature-detected). */
function sorstali_security_photos_enabled(): bool
{
    return \SorsTali\Security\WP\Photos::enabled();
}

/** @return true|WP_Error */
function sorstali_security_store_photo(int $user_id, string $slot, array $file)
{
    return \SorsTali\Security\WP\Photos::store($user_id, $slot, $file);
}

function sorstali_security_read_photo(int $user_id, string $slot): ?string
{
    return \SorsTali\Security\WP\Photos::read($user_id, $slot);
}

function sorstali_security_send_photo_headers(): void
{
    \SorsTali\Security\WP\Photos::sendHeaders();
}

/** @return int[] */
function sorstali_security_member_search(string $term): array
{
    return \SorsTali\Security\WP\SearchIndex::search($term);
}

/** Run trusted code with an explicit vault purpose (e.g. 'matching'). */
function sorstali_security_with_purpose(string $purpose, callable $fn)
{
    return \SorsTali\Security\WP\Context::with($purpose, $fn);
}
