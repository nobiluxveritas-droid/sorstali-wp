<?php
declare(strict_types=1);

namespace SorsTali\Security\WP;

use SorsTali\Security\Vault\AccessContext;

/**
 * GDPR support through WordPress' own privacy tools (Tools > Export/Erase
 * Personal Data), so requests are verified by e-mail confirmation and logged
 * by core:
 *  - exporter: the member's vault fields (photos listed, not embedded)
 *  - eraser:   crypto-shredding of the member's vault identity
 * Deleting a WordPress user always shreds the vault identity too.
 */
final class Privacy
{
    public static function register(): void
    {
        add_filter('wp_privacy_personal_data_exporters', static function (array $exporters) {
            $exporters['sorstali-vault'] = ['exporter_friendly_name' => 'SorsTali titkosított adatok', 'callback' => [self::class, 'export']];
            return $exporters;
        });
        add_filter('wp_privacy_personal_data_erasers', static function (array $erasers) {
            $erasers['sorstali-vault'] = ['eraser_friendly_name' => 'SorsTali titkosított adatok', 'callback' => [self::class, 'erase']];
            return $erasers;
        });
        add_action('delete_user', static function ($userId) {
            if (!Services::configured()) {
                return;
            }
            try {
                Services::vault()->shred((int) $userId, Context::actor());
            } catch (\Throwable $e) {
                Services::raise('POLICY_VIOLATION', 'vault', 'Fióktörléskor a titkosított adatok törlése sikertelen', ['code' => 'shred_failed'],
                    'shred|' . $userId, 'P2');
                throw $e; // keep the WordPress user until the vault side is cleaned, never leave orphaned data silently
            }
        }, 1);
    }

    /** @return array{data:array<int,array<string,mixed>>,done:bool} */
    public static function export(string $email, int $page = 1): array
    {
        $user = get_user_by('email', $email);
        if (!$user || !current_user_can('export_others_personal_data') || !Services::configured()) {
            return ['data' => [], 'done' => true];
        }
        // The request was verified by WordPress (confirmation link) and is run by an administrator.
        $ctx = new AccessContext(Context::actor(), get_current_user_id(), (array) wp_get_current_user()->roles,
            AccessContext::BREAK_GLASS, Context::correlationId(), 'GDPR adathozzáférési kérelem (WP privacy tool)', RecentAuth::ok());
        $items = [];
        foreach (['profile', 'questionnaire', 'introduction', 'registration_location'] as $field) {
            try {
                $v = Services::vault()->get($ctx, (int) $user->ID, $field);
            } catch (\Throwable $e) {
                continue;
            }
            if ($v !== null) {
                $items[] = ['name' => $field, 'value' => wp_json_encode(MetaBridge::decode($v), JSON_UNESCAPED_UNICODE | JSON_PRETTY_PRINT)];
            }
        }
        $subject = Services::vault()->subjectByWpId((int) $user->ID);
        if ($subject) {
            $items[] = ['name' => 'Belső azonosító', 'value' => (string) $subject['internal_code']];
        }
        Services::raise('BREAK_GLASS_ACCESS', 'privacy', 'GDPR adatexport készült', ['purpose' => 'dsar_export'], 'dsar|' . $user->ID, 'P4');
        return ['data' => [['group_id' => 'sorstali-vault', 'group_label' => 'SorsTali', 'item_id' => 'vault-' . $user->ID, 'data' => $items]],
            'done' => true];
    }

    /** @return array{items_removed:bool,items_retained:bool,messages:string[],done:bool} */
    public static function erase(string $email, int $page = 1): array
    {
        $user = get_user_by('email', $email);
        if (!$user || !current_user_can('erase_others_personal_data') || !Services::configured()) {
            return ['items_removed' => false, 'items_retained' => false, 'messages' => [], 'done' => true];
        }
        $removed = Services::vault()->shred((int) $user->ID, Context::actor());
        return ['items_removed' => $removed, 'items_retained' => false,
            'messages' => $removed ? ['A titkosított SorsTali-adatok kulcsai megsemmisítve.'] : [], 'done' => true];
    }
}
