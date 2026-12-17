<?php
declare(strict_types=1);

namespace SorsTali\Security\WP;

use SorsTali\Security\Files\ImageSanitizer;
use SorsTali\Security\Vault\VaultException;

/**
 * Member photos in the encrypted private store (per-member DEK, files outside
 * the web root). Used by the SorsTali public plugin (member.php) when
 * SORSTALI_VAULT_MODE is "vault"; usermeta keeps only a marker so the
 * existing "is a photo uploaded?" checks keep working.
 *
 * Who may view which photo is still decided by the plugin's own rules
 * (owner, Ananke/moderator, released pair) AND independently re-checked by the
 * vault policy (pair relationship, proof selfie never shared with members).
 */
final class Photos
{
    public const MARKER = 'st-vault-file:v1';

    /** @var bool */
    private static $deleting = false;

    public static function enabled(): bool
    {
        return Config::vaultMode() === 'vault' && (string) Config::get('PRIVATE_DIR', '') !== '';
    }

    public static function field(string $slot): string
    {
        return 'photo:' . $slot;
    }

    /**
     * @param array<string,mixed> $file one entry of $_FILES
     * @return true|\WP_Error
     */
    public static function store(int $userId, string $slot, array $file, bool $requireUpload = true)
    {
        $path = (string) ($file['tmp_name'] ?? '');
        if (($file['error'] ?? null) !== UPLOAD_ERR_OK || ($requireUpload && !is_uploaded_file($path))) {
            return new \WP_Error('upload', 'A fájl nem érkezett meg. Legfeljebb 25 MB-os képet válassz.');
        }
        $clean = ImageSanitizer::sanitize($path);
        if (!$clean['ok']) {
            Services::raise('UPLOAD_REJECTED', 'photos', 'Elutasított képfeltöltés', ['code' => $clean['error']],
                'upload|' . get_current_user_id());
            return new \WP_Error('format', 'Legalább 64 × 64 képpontos JPG, PNG vagy WebP képet válassz.');
        }
        try {
            Services::vault()->putBlob(Context::forSubject($userId, 'write'), $userId, self::field($slot), $clean['data']);
        } catch (VaultException $e) {
            return new \WP_Error('storage', 'A fényképet nem sikerült menteni. Próbáld újra.');
        }
        MetaBridge::withBypass(static function () use ($userId, $slot) {
            update_metadata('user', $userId, '_sorstali_photo_' . $slot, self::MARKER);
        });
        return true;
    }

    /** @return string|null JPEG bytes, or null when absent / not allowed */
    public static function read(int $userId, string $slot): ?string
    {
        try {
            return Services::vault()->getBlob(Context::forSubject($userId), $userId, self::field($slot));
        } catch (VaultException $e) {
            return null;
        }
    }

    public static function delete(int $userId, string $slot): void
    {
        try {
            Services::vault()->deleteBlob(Context::forSubject($userId, 'delete'), $userId, self::field($slot));
        } catch (VaultException $e) {
            if ($e->reason() !== 'denied') {
                throw new \RuntimeException('sorstali_vault_' . $e->reason());
            }
            return;
        }
        self::$deleting = true;
        try {
            delete_metadata('user', $userId, '_sorstali_photo_' . $slot);
        } finally {
            self::$deleting = false;
        }
    }

    /** Private, short-lived response headers for photo bytes. */
    public static function sendHeaders(): void
    {
        header('Content-Type: image/jpeg');
        header('X-Content-Type-Options: nosniff');
        header('Cache-Control: private, no-store, max-age=0');
        header('Pragma: no-cache');
        header("Content-Security-Policy: default-src 'none'; sandbox");
        header('Content-Disposition: inline; filename="kep.jpg"');
        header('Cross-Origin-Resource-Policy: same-origin');
        header('X-Robots-Tag: noindex, noimageindex');
    }

    public static function register(): void
    {
        if (!self::enabled()) {
            return;
        }
        // Gallery removal and retention clean-up call delete_user_meta(); route photo keys to the vault.
        add_filter('delete_user_metadata', static function ($check, $userId, $metaKey) {
            if (!is_string($metaKey) || strpos($metaKey, '_sorstali_photo_') !== 0) {
                return $check;
            }
            $slot = substr($metaKey, strlen('_sorstali_photo_'));
            if (self::$deleting || !MetaBridge::knownField(self::field($slot))) {
                return $check;
            }
            $raw = get_metadata_raw('user', (int) $userId, $metaKey, true);
            if ($raw !== self::MARKER) {
                return $check; // legacy (not migrated) photo: WordPress deletes it as before
            }
            self::delete((int) $userId, $slot);
            return true;
        }, 1, 3);
    }
}
