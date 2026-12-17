<?php
declare(strict_types=1);

namespace SorsTali\Security\Files;

use SorsTali\Security\Vault\BlobStorage;
use SorsTali\Security\Vault\VaultException;

/**
 * Encrypted blobs on disk, outside the web root:
 *   <root>/<subject-uuid>/<field-hash>.v<dek-version>.bin   (0600, dirs 0700)
 *
 * Paths are built only from a validated uuid, a hash of the field name and an
 * integer, so no request value can reach the file system (no path traversal).
 * Contents are ciphertext only; they are useless without the member's DEK.
 */
final class FileBlobStorage implements BlobStorage
{
    /** @var string */
    private $root;

    public function __construct(string $root, ?string $webRoot = null)
    {
        $real = realpath($root);
        if ($real === false || !is_dir($real) || is_link($root)) {
            throw new VaultException('unavailable', 'private_dir_missing');
        }
        if ($webRoot !== null && $webRoot !== '') {
            $docroot = realpath($webRoot);
            if ($docroot !== false && strpos($real . '/', rtrim($docroot, '/') . '/') === 0) {
                throw new VaultException('unavailable', 'private_dir_inside_webroot');
            }
        }
        if ((fileperms($real) & 0077) !== 0) {
            throw new VaultException('unavailable', 'private_dir_permissions');
        }
        $this->root = $real;
    }

    public function read(string $subjectUuid, string $field, int $version): ?string
    {
        $path = $this->path($subjectUuid, $field, $version);
        if (!is_file($path) || is_link($path)) {
            return null;
        }
        $data = file_get_contents($path, false, null, 0, 8 * 1024 * 1024);
        return is_string($data) ? $data : null;
    }

    public function write(string $subjectUuid, string $field, int $version, string $blob): void
    {
        $dir = $this->dir($subjectUuid);
        $old = umask(0077);
        try {
            if (!is_dir($dir) && !mkdir($dir, 0700) && !is_dir($dir)) {
                throw new VaultException('unavailable', 'blob_dir_failed');
            }
            $path = $this->path($subjectUuid, $field, $version);
            $tmp = $dir . '/.tmp-' . bin2hex(random_bytes(8));
            if (file_put_contents($tmp, $blob, LOCK_EX) !== strlen($blob) || !chmod($tmp, 0600) || !rename($tmp, $path)) {
                @unlink($tmp);
                throw new VaultException('unavailable', 'blob_write_failed');
            }
        } finally {
            umask($old);
        }
    }

    public function remove(string $subjectUuid, string $field, ?int $version = null): void
    {
        $prefix = $this->dir($subjectUuid) . '/' . self::fieldName($field) . '.v';
        foreach (glob($prefix . '*.bin') ?: [] as $file) {
            if ($version === null || $file === $prefix . $version . '.bin') {
                @unlink($file);
            }
        }
    }

    public function removeSubject(string $subjectUuid): void
    {
        $dir = $this->dir($subjectUuid);
        foreach (glob($dir . '/*') ?: [] as $file) {
            @unlink($file);
        }
        foreach (glob($dir . '/.tmp-*') ?: [] as $file) {
            @unlink($file);
        }
        @rmdir($dir);
    }

    private function dir(string $uuid): string
    {
        if (!preg_match('/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/D', $uuid)) {
            throw new VaultException('denied', 'invalid_subject');
        }
        return $this->root . '/' . $uuid;
    }

    private function path(string $uuid, string $field, int $version): string
    {
        return $this->dir($uuid) . '/' . self::fieldName($field) . '.v' . max(1, $version) . '.bin';
    }

    private static function fieldName(string $field): string
    {
        return substr(hash('sha256', 'field:' . $field), 0, 24);
    }
}
