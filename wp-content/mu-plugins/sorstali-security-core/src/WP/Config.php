<?php
declare(strict_types=1);

namespace SorsTali\Security\WP;

/**
 * All configuration comes from wp-config.php constants (or environment
 * variables with the same name). Nothing security-relevant is read from the
 * WordPress database, so a SQL injection cannot reconfigure the vault.
 */
final class Config
{
    /** @return mixed */
    public static function get(string $name, $default = null)
    {
        $const = 'SORSTALI_' . $name;
        if (defined($const)) {
            return constant($const);
        }
        $env = getenv($const);
        return $env !== false ? $env : $default;
    }

    public static function bool(string $name, bool $default = false): bool
    {
        $v = self::get($name, $default);
        return is_bool($v) ? $v : in_array(strtolower((string) $v), ['1', 'true', 'yes', 'on'], true);
    }

    /** off | shadow | vault */
    public static function vaultMode(): string
    {
        $m = (string) self::get('VAULT_MODE', 'off');
        return in_array($m, ['off', 'shadow', 'vault'], true) ? $m : 'off';
    }

    /** monitor | enforce */
    public static function policyMode(): string
    {
        return self::get('VAULT_POLICY', 'monitor') === 'enforce' ? 'enforce' : 'monitor';
    }

    /** off | report | enforce */
    public static function mode(string $name, string $default = 'report'): string
    {
        $m = (string) self::get($name, $default);
        return in_array($m, ['off', 'report', 'enforce'], true) ? $m : $default;
    }

    public static function environment(): string
    {
        return (string) self::get('ENV', function_exists('wp_get_environment_type') ? wp_get_environment_type() : 'unknown');
    }

    public static function webRoot(): ?string
    {
        $root = $_SERVER['DOCUMENT_ROOT'] ?? '';
        if ($root === '' && defined('ABSPATH')) {
            $root = ABSPATH;
        }
        return $root !== '' ? $root : null;
    }

    /**
     * Folder for the keyring, encrypted photos and the lockdown flag. Default:
     * "sorstali-private" next to the WordPress folder (on the host this is the
     * home directory, outside public_html). FileKeyProvider and FileBlobStorage
     * refuse to work if it ends up inside the web root.
     */
    public static function privateBase(): string
    {
        $base = (string) self::get('PRIVATE_BASE', '');
        if ($base === '' && defined('ABSPATH')) {
            $base = dirname(rtrim(ABSPATH, '/')) . '/sorstali-private';
        }
        return rtrim($base, '/');
    }

    public static function keyringPath(): string
    {
        return (string) self::get('KEYRING_PATH', '') ?: (self::privateBase() !== '' ? self::privateBase() . '/keyring.json' : '');
    }

    public static function privateDir(): string
    {
        return (string) self::get('PRIVATE_DIR', '') ?: (self::privateBase() !== '' ? self::privateBase() . '/photos' : '');
    }

    public static function lockdownFile(): string
    {
        return (string) self::get('LOCKDOWN_FILE', '') ?: (self::privateBase() !== '' ? self::privateBase() . '/LOCKDOWN' : '');
    }

    /** @return string[] */
    public static function list(string $name): array
    {
        return array_values(array_filter(array_map('trim', explode(',', (string) self::get($name, '')))));
    }
}
