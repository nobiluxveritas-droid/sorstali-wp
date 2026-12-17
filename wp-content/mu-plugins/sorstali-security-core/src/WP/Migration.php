<?php
declare(strict_types=1);

namespace SorsTali\Security\WP;

use SorsTali\Security\Vault\AccessContext;

/**
 * Reversible, verifiable migration of the 0.9.38 usermeta data into the vault.
 *
 * Phases (each is a separate, explicit CLI command):
 *   1. copy      - encrypt every legacy value into the vault; legacy stays untouched
 *   2. verify    - decrypt every vault value and compare with the legacy value
 *   3. cutover   - only if verify passed and a backup reference is given:
 *                  legacy values are replaced with markers
 *   R. rollback  - decrypt from the vault and write the legacy values back
 *
 * Plaintext exists only in PHP memory during these steps; nothing is written
 * to temporary files or logs.
 */
final class Migration
{
    /** @return int[] */
    public static function userIds(): array
    {
        global $wpdb;
        $keys = array_merge(array_keys(MetaBridge::MAP), self::photoKeys());
        $in = implode(',', array_fill(0, count($keys), '%s'));
        return array_map('intval', $wpdb->get_col($wpdb->prepare(
            "SELECT DISTINCT user_id FROM {$wpdb->usermeta} WHERE meta_key IN ($in) ORDER BY user_id ASC", $keys)));
    }

    /** @return string[] */
    public static function photoKeys(): array
    {
        $keys = ['_sorstali_photo_profile', '_sorstali_photo_proof'];
        for ($i = 1; $i <= 10; $i++) {
            $keys[] = '_sorstali_photo_gallery_' . $i;
        }
        return $keys;
    }

    /** @return mixed raw legacy value (bypassing the bridge) */
    private static function legacy(int $userId, string $key)
    {
        return MetaBridge::withBypass(static function () use ($userId, $key) {
            return get_metadata_raw('user', $userId, $key, true);
        });
    }

    private static function ctx(): AccessContext
    {
        return AccessContext::system('migration', AccessContext::MIGRATION);
    }

    /** @return array<string,int> */
    public static function copy(bool $dryRun = false): array
    {
        $vault = Services::vault();
        $stats = ['users' => 0, 'fields' => 0, 'photos' => 0, 'skipped_markers' => 0, 'photo_errors' => 0];
        foreach (self::userIds() as $id) {
            $stats['users']++;
            if (!$dryRun) {
                $vault->provision($id, 'system:migration');
            }
            foreach (MetaBridge::MAP as $key => $field) {
                $v = self::legacy($id, $key);
                if ($v === null || $v === '' || $v === false) {
                    continue;
                }
                if ($v === MetaBridge::MARKER) {
                    $stats['skipped_markers']++;
                    continue;
                }
                $stats['fields']++;
                if (!$dryRun) {
                    $vault->put(self::ctx(), $id, $field, MetaBridge::encode($v));
                    if ($field === 'profile' && is_array($v)) {
                        SearchIndex::update($id, $v);
                    }
                }
            }
            foreach (self::photoKeys() as $key) {
                $v = self::legacy($id, $key);
                if (!is_string($v) || $v === '' || $v === Photos::MARKER) {
                    continue;
                }
                $stats['photos']++;
                if ($dryRun) {
                    continue;
                }
                $jpeg = self::decryptLegacyPhoto($v);
                if ($jpeg === null) {
                    $stats['photo_errors']++;
                    continue;
                }
                $slot = substr($key, strlen('_sorstali_photo_'));
                // Store without touching the legacy meta (still needed until cutover).
                $clean = \SorsTali\Security\Files\ImageSanitizer::sanitizeBytes($jpeg);
                if (!$clean['ok']) {
                    $stats['photo_errors']++;
                    continue;
                }
                $vault->putBlob(self::ctx(), $id, Photos::field($slot), $clean['data']);
            }
        }
        Services::audit_event('migration:copy', '', 'allow', ['count' => $stats['fields'], 'subjects' => $stats['users'], 'mode' => $dryRun ? 'dry' : 'run']);
        return $stats;
    }

    /** @return array{checked:int,mismatch:int,missing:int,photos_checked:int,photo_missing:int} */
    public static function verify(): array
    {
        $vault = Services::vault();
        $r = ['checked' => 0, 'mismatch' => 0, 'missing' => 0, 'photos_checked' => 0, 'photo_missing' => 0];
        foreach (self::userIds() as $id) {
            foreach (MetaBridge::MAP as $key => $field) {
                $v = self::legacy($id, $key);
                if ($v === null || $v === '' || $v === false) {
                    continue;
                }
                $stored = $vault->get(self::ctx(), $id, $field);
                if ($v === MetaBridge::MARKER) {
                    if ($stored === null) {
                        $r['missing']++;
                    }
                    continue;
                }
                $r['checked']++;
                if ($stored === null) {
                    $r['missing']++;
                } elseif (MetaBridge::decode($stored) != $v) { // loose: WP returns numeric strings for scalars
                    $r['mismatch']++;
                }
            }
            foreach (self::photoKeys() as $key) {
                $v = self::legacy($id, $key);
                if (!is_string($v) || $v === '') {
                    continue;
                }
                $r['photos_checked']++;
                $slot = substr($key, strlen('_sorstali_photo_'));
                try {
                    if ($vault->getBlob(self::ctx(), $id, Photos::field($slot)) === null) {
                        $r['photo_missing']++;
                    }
                } catch (\Throwable $e) {
                    $r['photo_missing']++;
                }
            }
        }
        return $r;
    }

    /** @return array<string,int> */
    public static function cutover(string $backupRef): array
    {
        if (Config::vaultMode() !== 'vault') {
            throw new \RuntimeException('cutover_requires_vault_mode');
        }
        if (strlen(trim($backupRef)) < 6) {
            throw new \RuntimeException('cutover_requires_backup_reference');
        }
        $v = self::verify();
        if ($v['mismatch'] || $v['missing'] || $v['photo_missing']) {
            throw new \RuntimeException('cutover_verify_failed');
        }
        $n = 0;
        foreach (self::userIds() as $id) {
            foreach (array_merge(array_keys(MetaBridge::MAP), self::photoKeys()) as $key) {
                $legacy = self::legacy($id, $key);
                if ($legacy === null || $legacy === '' || in_array($legacy, [MetaBridge::MARKER, Photos::MARKER], true)) {
                    continue;
                }
                MetaBridge::withBypass(static function () use ($id, $key) {
                    update_metadata('user', $id, $key, strpos($key, '_sorstali_photo_') === 0 ? Photos::MARKER : MetaBridge::MARKER);
                });
                $n++;
            }
        }
        Services::audit_event('migration:cutover', '', 'allow', ['count' => $n, 'reason' => substr($backupRef, 0, 40)]);
        return ['replaced' => $n];
    }

    /** @return array<string,int> */
    public static function rollback(bool $dryRun = false): array
    {
        $vault = Services::vault();
        $r = ['restored' => 0, 'photos' => 0, 'errors' => 0];
        $photoKey = function_exists('sorstali_photo_key') ? sorstali_photo_key() : false;
        foreach (self::userIds() as $id) {
            foreach (MetaBridge::MAP as $key => $field) {
                if (self::legacy($id, $key) !== MetaBridge::MARKER) {
                    continue;
                }
                $stored = $vault->get(self::ctx(), $id, $field);
                if ($stored === null) {
                    $r['errors']++;
                    continue;
                }
                if (!$dryRun) {
                    $value = MetaBridge::decode($stored);
                    MetaBridge::withBypass(static function () use ($id, $key, $value) {
                        update_metadata('user', $id, $key, wp_slash($value));
                    });
                }
                $r['restored']++;
            }
            foreach (self::photoKeys() as $key) {
                if (self::legacy($id, $key) !== Photos::MARKER) {
                    continue;
                }
                $slot = substr($key, strlen('_sorstali_photo_'));
                $jpeg = $vault->getBlob(self::ctx(), $id, Photos::field($slot));
                if ($jpeg === null || !$photoKey) {
                    $r['errors']++;
                    continue;
                }
                if (!$dryRun) {
                    $nonce = random_bytes(SODIUM_CRYPTO_SECRETBOX_NONCEBYTES);
                    $legacy = base64_encode($nonce . sodium_crypto_secretbox($jpeg, $nonce, $photoKey));
                    MetaBridge::withBypass(static function () use ($id, $key, $legacy) {
                        update_metadata('user', $id, $key, $legacy);
                    });
                }
                $r['photos']++;
            }
        }
        Services::audit_event('migration:rollback', '', 'allow', ['count' => $r['restored'], 'mode' => $dryRun ? 'dry' : 'run']);
        return $r;
    }

    private static function decryptLegacyPhoto(string $value): ?string
    {
        if (!function_exists('sorstali_photo_key')) {
            return null;
        }
        $key = sorstali_photo_key();
        $payload = base64_decode($value, true);
        $n = SODIUM_CRYPTO_SECRETBOX_NONCEBYTES;
        if (!$key || !is_string($payload) || strlen($payload) <= $n + SODIUM_CRYPTO_SECRETBOX_MACBYTES) {
            return null;
        }
        $jpeg = sodium_crypto_secretbox_open(substr($payload, $n), substr($payload, 0, $n), $key);
        return $jpeg === false ? null : $jpeg;
    }
}
