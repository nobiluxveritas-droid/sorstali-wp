<?php
declare(strict_types=1);

namespace SorsTali\Security\WP;

use PDO;
use SorsTali\Security\Alarm\Alarm;
use SorsTali\Security\Alarm\MailChannel;
use SorsTali\Security\Alarm\WebhookChannel;
use SorsTali\Security\Audit\AuditLog;
use SorsTali\Security\Crypto\FileKeyProvider;
use SorsTali\Security\Files\FileBlobStorage;
use SorsTali\Security\Vault\Policy;
use SorsTali\Security\Vault\Vault;
use SorsTali\Security\Vault\VaultException;

/**
 * Lazily built service graph. The vault database uses its own credentials
 * (SORSTALI_VAULT_DSN / _DB_USER / _DB_PASSWORD), never DB_USER/DB_PASSWORD.
 */
final class Services
{
    public const VERSION = '0.1.0';

    /** @var PDO|null */
    private static $db;
    /** @var AuditLog|null */
    private static $audit;
    /** @var Alarm|null */
    private static $alarm;
    /** @var Vault|null */
    private static $vault;
    /** @var string|null */
    private static $error;

    public static function reset(): void
    {
        self::$db = self::$audit = self::$alarm = self::$vault = null;
        self::$error = null;
    }

    public static function configured(): bool
    {
        return (string) Config::get('VAULT_DSN', '') !== '';
    }

    public static function db(): PDO
    {
        if (self::$db) {
            return self::$db;
        }
        $dsn = (string) Config::get('VAULT_DSN', '');
        if ($dsn === '' || !preg_match('/^(mysql|sqlite):/', $dsn)) {
            throw new VaultException('unavailable', 'vault_not_configured');
        }
        $opts = [PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION, PDO::ATTR_EMULATE_PREPARES => false, PDO::ATTR_TIMEOUT => 3];
        if (strpos($dsn, 'mysql:') === 0) {
            $opts[PDO::MYSQL_ATTR_FOUND_ROWS] = true;
            $opts[PDO::MYSQL_ATTR_INIT_COMMAND] = "SET NAMES utf8mb4, time_zone = '+00:00'";
        }
        try {
            self::$db = new PDO($dsn, (string) Config::get('VAULT_DB_USER', ''), (string) Config::get('VAULT_DB_PASSWORD', ''), $opts);
        } catch (\PDOException $e) {
            // Never surface the DSN or driver message (may contain host/user names).
            throw new VaultException('unavailable', 'vault_db_unreachable');
        }
        return self::$db;
    }

    public static function prefix(): string
    {
        $p = (string) Config::get('VAULT_PREFIX', 'stv_');
        return preg_match('/^[a-z0-9_]{1,16}$/D', $p) ? $p : 'stv_';
    }

    public static function audit(): AuditLog
    {
        return self::$audit ?: (self::$audit = new AuditLog(self::db(), self::prefix()));
    }

    public static function alarm(): Alarm
    {
        if (self::$alarm) {
            return self::$alarm;
        }
        $alarm = new Alarm(self::db(), self::audit(), Config::environment(), self::prefix());
        $http = static function (string $url, array $headers, string $body, int $timeout): int {
            if (function_exists('wp_remote_post')) {
                $r = wp_remote_post($url, ['headers' => $headers, 'body' => $body, 'timeout' => $timeout, 'redirection' => 0,
                    'sorstali_alarm' => true]);
                return is_wp_error($r) ? 0 : (int) wp_remote_retrieve_response_code($r);
            }
            return 0;
        };
        foreach (['' => false, 'ESCALATION_' => true] as $p => $esc) {
            $url = (string) Config::get('ALARM_' . $p . 'WEBHOOK_URL', '');
            $secret = (string) Config::get('ALARM_' . $p . 'WEBHOOK_SECRET', '');
            if ($url !== '') {
                try {
                    $alarm->addChannel(new WebhookChannel($esc ? 'escalation' : 'webhook', $url, $secret, $http), $esc);
                } catch (\InvalidArgumentException $e) {
                    self::$error = 'alarm_webhook_invalid';
                }
            }
        }
        $emails = Config::list('ALARM_EMAILS');
        if ($emails) {
            $alarm->addChannel(new MailChannel($emails, static function (array $to, string $subject, string $body): bool {
                return function_exists('wp_mail') && wp_mail($to, $subject, $body);
            }));
        }
        return self::$alarm = $alarm;
    }

    public static function vault(): Vault
    {
        if (self::$vault) {
            return self::$vault;
        }
        try {
            $keys = new FileKeyProvider((string) Config::get('KEYRING_PATH', ''), Config::webRoot());
        } catch (\SorsTali\Security\Crypto\CryptoException $e) {
            self::raise('KEY_ACCESS_ANOMALY', 'vault', 'A kulcstár nem olvasható', ['code' => $e->getMessage()], 'keyring|' . $e->getMessage());
            throw new VaultException('unavailable', $e->getMessage());
        }
        $policy = new Policy([Relations::class, 'sharePair'], array_filter([
            'moderation' => (int) Config::get('QUOTA_MODERATION', 0),
            'pair_view' => (int) Config::get('QUOTA_PAIR_VIEW', 0),
            'matching' => (int) Config::get('QUOTA_MATCHING', 0),
        ]));
        $vault = new Vault(self::db(), $keys, $policy, self::audit(), self::alarm(),
            Config::policyMode() === 'enforce' ? Vault::MODE_ENFORCE : Vault::MODE_MONITOR, self::prefix());
        $dir = (string) Config::get('PRIVATE_DIR', '');
        if ($dir !== '') {
            $vault->setBlobStorage(new FileBlobStorage($dir, Config::webRoot()));
        }
        $vault->setLockdown(Lockdown::active());
        return self::$vault = $vault;
    }

    /** Raise an alarm without ever breaking the calling request. */
    public static function raise(string $type, string $component, string $summary, array $detail = [], ?string $dedup = null,
                                 ?string $severity = null): void
    {
        if (!self::configured()) {
            if (function_exists('error_log')) {
                error_log('[sorstali-alarm] ' . $type . ' ' . $component); // no details: may be in shared logs
            }
            return;
        }
        try {
            self::alarm()->raise($type, $component, $summary, $detail, Context::correlationId(), $dedup, $severity);
        } catch (\Throwable $e) {
            error_log('[sorstali-alarm] delivery_error ' . $type);
        }
    }

    public static function audit_event(string $action, string $subject = '', string $decision = 'allow', array $detail = []): void
    {
        if (!self::configured()) {
            return;
        }
        try {
            self::audit()->append(Context::actor(), $action, $subject, '', $decision, Context::correlationId(), $detail);
        } catch (\Throwable $e) {
            error_log('[sorstali-audit] write_error');
        }
    }
}
