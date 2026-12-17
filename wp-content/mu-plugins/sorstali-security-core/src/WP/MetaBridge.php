<?php
declare(strict_types=1);

namespace SorsTali\Security\WP;

use SorsTali\Security\Vault\Policy;
use SorsTali\Security\Vault\VaultException;

/**
 * Transparent bridge between the existing SorsTali code (which uses
 * get/update/delete_user_meta) and the Secure Vault, so the business logic
 * keeps working unchanged.
 *
 * SORSTALI_VAULT_MODE:
 *   off    - no interception (0.9.38 behaviour)
 *   shadow - WordPress keeps the plaintext meta as before AND every write is
 *            mirrored into the vault (migration phase, fully reversible)
 *   vault  - the vault is the source of truth; wp_usermeta only keeps a
 *            marker ("st-vault:v1") so existence queries still work
 *
 * Failure policy (fail secure, no data loss):
 *   - policy denial      -> value appears absent to that caller (+ audit/alarm)
 *   - vault unavailable / integrity failure -> RuntimeException: the request
 *     (or cron run) stops; nothing is written or deleted on a wrong reading.
 */
final class MetaBridge
{
    public const MARKER = 'st-vault:v1';

    /** meta key => vault field */
    public const MAP = [
        '_sorstali_member_profile' => 'profile',
        '_sorstali_ananke_v3' => 'questionnaire',
        '_sorstali_introduction' => 'introduction',
        '_sorstali_registration_location' => 'registration_location',
    ];

    /** @var bool */
    private static $bypass = false;

    public static function register(): void
    {
        $mode = Config::vaultMode();
        if ($mode === 'off') {
            return;
        }
        if ($mode === 'vault') {
            add_filter('get_user_metadata', [self::class, 'onGet'], 1, 4);
            add_filter('update_user_metadata', [self::class, 'onUpdate'], 1, 5);
            add_filter('add_user_metadata', [self::class, 'onAdd'], 1, 5);
            add_filter('delete_user_metadata', [self::class, 'onDelete'], 1, 5);
        } else {
            add_action('added_user_meta', [self::class, 'mirror'], 10, 4);
            add_action('updated_user_meta', [self::class, 'mirror'], 10, 4);
            add_action('deleted_user_meta', [self::class, 'mirrorDelete'], 10, 4);
        }
    }

    public static function field(string $metaKey): ?string
    {
        return self::MAP[$metaKey] ?? null;
    }

    /** Serialize with JSON, never PHP serialize(): the vault never unserializes objects. */
    public static function encode($value): string
    {
        $json = json_encode(['v' => $value], JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES | JSON_PRESERVE_ZERO_FRACTION);
        if ($json === false) {
            throw new \RuntimeException('sorstali_vault_encode_failed');
        }
        return $json;
    }

    /** @return mixed */
    public static function decode(string $json)
    {
        $data = json_decode($json, true, 64);
        if (!is_array($data) || !array_key_exists('v', $data)) {
            throw new \RuntimeException('sorstali_vault_decode_failed');
        }
        $v = $data['v'];
        // WordPress returns scalar meta as strings; keep that contract.
        return is_array($v) ? $v : (is_bool($v) ? ($v ? '1' : '') : (string) $v);
    }

    // --- vault mode -----------------------------------------------------

    /** @return mixed */
    public static function onGet($value, $userId, $metaKey, $single)
    {
        $field = is_string($metaKey) ? self::field($metaKey) : null;
        if ($field === null || self::$bypass) {
            return $value;
        }
        $userId = (int) $userId;
        try {
            $plain = Services::vault()->get(Context::forSubject($userId), $userId, $field);
        } catch (VaultException $e) {
            if ($e->reason() === 'denied' || $e->reason() === 'locked') {
                return $single ? '' : [];
            }
            throw new \RuntimeException('sorstali_vault_' . $e->reason());
        }
        if ($plain === null) {
            // Not in the vault: legacy plaintext (not migrated yet) is returned as before,
            // but a bare marker without a vault record means "absent", never the marker text.
            $raw = self::withBypass(static function () use ($userId, $metaKey) {
                return get_metadata('user', $userId, $metaKey, true);
            });
            if ($raw === self::MARKER) {
                return $single ? '' : [];
            }
            return $value;
        }
        // get_metadata() unwraps [0] itself when $single is true.
        return [self::decode($plain)];
    }

    /** @return bool|null */
    public static function onUpdate($check, $userId, $metaKey, $value, $prev)
    {
        $field = is_string($metaKey) ? self::field($metaKey) : null;
        if ($field === null || self::$bypass) {
            return $check;
        }
        $userId = (int) $userId;
        $value = wp_unslash($value);
        if ($prev !== '' && $prev !== null) {
            $current = get_user_meta($userId, $metaKey, true);
            if ($current !== wp_unslash($prev)) {
                return false;
            }
        }
        self::write($userId, $field, $metaKey, $value);
        return true;
    }

    /** @return bool|int|null */
    public static function onAdd($check, $userId, $metaKey, $value, $unique)
    {
        $field = is_string($metaKey) ? self::field($metaKey) : null;
        if ($field === null || self::$bypass) {
            return $check;
        }
        $userId = (int) $userId;
        if ($unique && self::markerPresent($userId, $metaKey)) {
            return false;
        }
        self::write($userId, $field, $metaKey, wp_unslash($value));
        return true;
    }

    /** @return bool|null */
    public static function onDelete($check, $userId, $metaKey, $value, $deleteAll)
    {
        $field = is_string($metaKey) ? self::field($metaKey) : null;
        if ($field === null || self::$bypass) {
            return $check;
        }
        $userId = (int) $userId;
        if ($value !== '' && $value !== null && get_user_meta($userId, $metaKey, true) !== wp_unslash($value)) {
            return false;
        }
        try {
            Services::vault()->delete(Context::forSubject($userId, 'delete'), $userId, $field);
        } catch (VaultException $e) {
            if ($e->reason() !== 'denied' || Services::vault()->subjectByWpId($userId) !== null) {
                throw new \RuntimeException('sorstali_vault_' . $e->reason());
            }
        }
        self::withBypass(static function () use ($userId, $metaKey) {
            delete_metadata('user', $userId, $metaKey);
        });
        return true;
    }

    private static function write(int $userId, string $field, string $metaKey, $value): void
    {
        try {
            Services::vault()->put(Context::forSubject($userId, 'write'), $userId, $field, self::encode($value));
            if ($field === 'profile' && is_array($value)) {
                SearchIndex::update($userId, $value);
            }
        } catch (VaultException $e) {
            // Never fall back to writing plaintext.
            throw new \RuntimeException('sorstali_vault_' . $e->reason());
        }
        self::withBypass(static function () use ($userId, $metaKey) {
            update_metadata('user', $userId, $metaKey, self::MARKER);
        });
    }

    private static function markerPresent(int $userId, string $metaKey): bool
    {
        return self::withBypass(static function () use ($userId, $metaKey) {
            return metadata_exists('user', $userId, $metaKey);
        });
    }

    /** @return mixed */
    public static function withBypass(callable $fn)
    {
        $prev = self::$bypass;
        self::$bypass = true;
        try {
            return $fn();
        } finally {
            self::$bypass = $prev;
        }
    }

    // --- shadow mode ----------------------------------------------------

    public static function mirror($metaId, $userId, $metaKey, $value): void
    {
        $field = is_string($metaKey) ? self::field($metaKey) : null;
        if ($field === null || $value === self::MARKER) {
            return;
        }
        $userId = (int) $userId;
        try {
            Services::vault()->put(Context::forSubject($userId, 'write'), $userId, $field, self::encode(maybe_unserialize($value)));
            if ($field === 'profile' && is_array($value)) {
                SearchIndex::update($userId, $value);
            }
        } catch (\Throwable $e) {
            // Shadow mode must never break the legacy path; the gap is alarmed and fixed by `wp sorstali-security migrate`.
            Services::raise('POLICY_VIOLATION', 'vault', 'Shadow tükrözés sikertelen', ['field' => $field, 'code' => 'shadow_write'],
                'shadow|' . $field, 'P3');
        }
    }

    public static function mirrorDelete($metaIds, $userId, $metaKey, $value): void
    {
        $field = is_string($metaKey) ? self::field($metaKey) : null;
        if ($field === null) {
            return;
        }
        try {
            Services::vault()->delete(Context::forSubject((int) $userId, 'delete'), (int) $userId, $field);
        } catch (\Throwable $e) {
            Services::raise('POLICY_VIOLATION', 'vault', 'Shadow törlés sikertelen', ['field' => $field], 'shadowdel|' . $field, 'P3');
        }
    }

    public static function knownField(string $field): bool
    {
        return Policy::knownField($field);
    }
}
