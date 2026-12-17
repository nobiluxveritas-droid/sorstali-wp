<?php
declare(strict_types=1);

namespace SorsTali\Security\Crypto;

/**
 * Keyring file, JSON:
 *   {"active":"k2026a","keks":{"k2026a":"<base64 32 bytes>"},"index":"<base64 32 bytes>"}
 *
 * Requirements enforced at load time (fail closed):
 *  - absolute path, regular file, not a symlink
 *  - no group/other permissions (0600 or 0400)
 *  - outside the web root when a web root is given
 *
 * This is the variant-A provider. The WordPress PHP process can read the
 * file, so a full PHP-level compromise also exposes the KEKs. It does protect
 * against database-only leaks, SQL injection and leaked DB backups.
 */
final class FileKeyProvider implements KeyProvider
{
    /** @var array<string,string> */
    private $keks = [];
    /** @var string */
    private $active;
    /** @var string */
    private $indexKey;

    public function __construct(string $path, ?string $webRoot = null)
    {
        if ($path === '' || $path[0] !== '/' || is_link($path) || !is_file($path)) {
            throw new CryptoException('keyring_missing');
        }
        $perms = @fileperms($path);
        if ($perms === false || ($perms & 0077) !== 0) {
            throw new CryptoException('keyring_permissions');
        }
        $real = realpath($path);
        if ($webRoot !== null && $webRoot !== '') {
            $root = realpath($webRoot);
            if ($real === false || ($root !== false && strpos($real, rtrim($root, '/') . '/') === 0)) {
                throw new CryptoException('keyring_inside_webroot');
            }
        }
        $data = json_decode((string) @file_get_contents($path, false, null, 0, 65536), true);
        if (!is_array($data) || !is_string($data['active'] ?? null) || !is_array($data['keks'] ?? null)
            || !is_string($data['index'] ?? null)) {
            throw new CryptoException('keyring_malformed');
        }
        foreach ($data['keks'] as $id => $b64) {
            $key = is_string($b64) ? base64_decode($b64, true) : false;
            if (!is_string($id) || !preg_match('/^[A-Za-z0-9_-]{1,32}$/D', $id) || !is_string($key) || strlen($key) !== 32) {
                throw new CryptoException('keyring_malformed');
            }
            $this->keks[$id] = $key;
        }
        $index = base64_decode($data['index'], true);
        if (!isset($this->keks[$data['active']]) || !is_string($index) || strlen($index) !== 32) {
            throw new CryptoException('keyring_malformed');
        }
        $this->active = $data['active'];
        $this->indexKey = $index;
    }

    /** Create a new keyring file (used by the provisioning CLI, never from a web request). */
    public static function create(string $path, string $kekId = 'k1'): void
    {
        if (file_exists($path) || is_link($path)) {
            throw new CryptoException('keyring_exists');
        }
        $json = json_encode([
            'active' => $kekId,
            'keks' => [$kekId => base64_encode(random_bytes(32))],
            'index' => base64_encode(random_bytes(32)),
            'created_utc' => gmdate('c'),
        ], JSON_PRETTY_PRINT);
        $old = umask(0077);
        try {
            if (file_put_contents($path, $json, LOCK_EX) === false || !chmod($path, 0600)) {
                throw new CryptoException('keyring_write_failed');
            }
        } finally {
            umask($old);
        }
    }

    /** Add a new KEK and make it active; old KEKs stay for unwrapping until re-wrap is verified. */
    public static function addKek(string $path, string $kekId): void
    {
        $data = json_decode((string) file_get_contents($path), true);
        if (!is_array($data) || isset($data['keks'][$kekId]) || !preg_match('/^[A-Za-z0-9_-]{1,32}$/D', $kekId)) {
            throw new CryptoException('keyring_malformed');
        }
        $data['keks'][$kekId] = base64_encode(random_bytes(32));
        $data['active'] = $kekId;
        self::writeAtomic($path, $data);
    }

    /** Remove a retired KEK after every DEK has been re-wrapped (verified by the caller). */
    public static function retireKek(string $path, string $kekId): void
    {
        $data = json_decode((string) file_get_contents($path), true);
        if (!is_array($data) || ($data['active'] ?? '') === $kekId || !isset($data['keks'][$kekId])) {
            throw new CryptoException('kek_cannot_retire');
        }
        unset($data['keks'][$kekId]);
        self::writeAtomic($path, $data);
    }

    private static function writeAtomic(string $path, array $data): void
    {
        $tmp = $path . '.tmp-' . bin2hex(random_bytes(4));
        $old = umask(0077);
        try {
            if (file_put_contents($tmp, json_encode($data, JSON_PRETTY_PRINT), LOCK_EX) === false
                || !chmod($tmp, 0600) || !rename($tmp, $path)) {
                @unlink($tmp);
                throw new CryptoException('keyring_write_failed');
            }
        } finally {
            umask($old);
        }
    }

    public function activeKekId(): string
    {
        return $this->active;
    }

    public function kekIds(): array
    {
        return array_keys($this->keks);
    }

    public function wrap(string $kekId, string $dek, string $aad): string
    {
        return Aead::encrypt($dek, Aead::aad('kek-wrap', $kekId, $aad), $this->kek($kekId));
    }

    public function unwrap(string $kekId, string $wrapped, string $aad): string
    {
        return Aead::decrypt($wrapped, Aead::aad('kek-wrap', $kekId, $aad), $this->kek($kekId));
    }

    public function blindIndex(string $domain, string $value): string
    {
        // Truncated to 16 bytes: enough to avoid accidental collisions at this
        // scale, and a little less precise for an attacker who has the index.
        return substr(hash_hmac('sha256', Aead::aad('blind-index', $domain, $value), $this->indexKey, true), 0, 16);
    }

    private function kek(string $id): string
    {
        if (!isset($this->keks[$id])) {
            throw new CryptoException('kek_unknown');
        }
        return $this->keks[$id];
    }
}
