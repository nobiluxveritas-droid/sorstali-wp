<?php
declare(strict_types=1);

namespace SorsTali\Security\WP;

use SorsTali\Security\Crypto\FileKeyProvider;
use SorsTali\Security\Vault\Schema;

/**
 * Operator commands (server shell / WP-CLI only; never exposed over HTTP).
 *
 *   wp sorstali-security status
 *   wp sorstali-security keyring-create <path>
 *   wp sorstali-security install --admin-dsn=<dsn> --admin-user=<u> [--admin-password-env=VAR]
 *   wp sorstali-security provision [--all]
 *   wp sorstali-security migrate [--dry-run]
 *   wp sorstali-security verify
 *   wp sorstali-security cutover --backup-ref=<text> --yes
 *   wp sorstali-security rollback [--dry-run] [--yes]
 *   wp sorstali-security rotate-kek <new-kek-id> --yes
 *   wp sorstali-security retire-kek <kek-id> --yes
 *   wp sorstali-security rotate-dek <wp-user-id>
 *   wp sorstali-security integrity-baseline
 *   wp sorstali-security integrity-scan [--full]
 *   wp sorstali-security audit-verify
 *   wp sorstali-security alarm-test [--severity=P1]
 *   wp sorstali-security tick
 *   wp sorstali-security lockdown <on|off>
 *   wp sorstali-security restrict <user-id> <seconds> | unrestrict <user-id>
 */
final class Cli
{
    public function status(): void
    {
        $this->line('Vault mode: ' . Config::vaultMode() . ' | policy: ' . Config::policyMode() . ' | env: ' . Config::environment());
        $this->line('Lockdown: ' . (Lockdown::active() ? 'ON' : 'off'));
        if (!Services::configured()) {
            $this->line('Vault: not configured');
            return;
        }
        $this->line('Vault health: ' . wp_json_encode(Services::vault()->health()));
        $this->line('Alarm: ' . wp_json_encode(Services::alarm()->health()));
        $chain = Services::audit()->verify();
        $this->line('Audit chain: ' . ($chain['ok'] ? 'OK' : 'BROKEN at ' . $chain['broken_at']) . ' rows=' . $chain['rows'] . ' head=' . $chain['head']);
    }

    /**
     * @param string[] $args *
     * @subcommand keyring-create
     */
    public function keyring_create(array $args): void
    {
        $path = (string) ($args[0] ?? '');
        $root = Config::webRoot();
        if ($root && strpos((string) realpath(dirname($path)) . '/', rtrim((string) realpath($root), '/') . '/') === 0) {
            \WP_CLI::error('The keyring must be outside the web root.');
        }
        FileKeyProvider::create($path);
        $this->line('Keyring created (0600). Back it up OFFLINE, separately from database backups. Path: ' . $path);
    }

    /**
     * Create the vault schema with a separate admin DB account. The runtime
     * account (SORSTALI_VAULT_DB_USER) gets narrow grants afterwards.
     *
     * @param string[] $args
     * @param array<string,string> $assoc
     */
    public function install(array $args, array $assoc): void
    {
        $dsn = (string) ($assoc['admin-dsn'] ?? Config::get('VAULT_DSN', ''));
        $pass = (string) getenv((string) ($assoc['admin-password-env'] ?? 'SORSTALI_VAULT_ADMIN_PASSWORD'));
        $db = new \PDO($dsn, (string) ($assoc['admin-user'] ?? ''), $pass, [\PDO::ATTR_ERRMODE => \PDO::ERRMODE_EXCEPTION]);
        $driver = (string) $db->getAttribute(\PDO::ATTR_DRIVER_NAME);
        foreach (Schema::statements($driver, Services::prefix()) as $sql) {
            try {
                $db->exec($sql);
            } catch (\PDOException $e) {
                if (strpos($e->getMessage(), 'Duplicate key name') === false && strpos($e->getMessage(), 'already exists') === false) {
                    throw $e;
                }
            }
        }
        $up = $db->prepare('INSERT INTO ' . Services::prefix() . 'meta (k, v) VALUES (?, ?)');
        try {
            $up->execute(['schema_version', (string) Schema::VERSION]);
        } catch (\PDOException $e) {
            // upgrade (e.g. v1 -> v2 adds the channels table): record the new version
            $db->prepare('UPDATE ' . Services::prefix() . 'meta SET v = ? WHERE k = ?')->execute([(string) Schema::VERSION, 'schema_version']);
        }
        $this->line('Schema ready. Grants for the runtime account (run as DB admin):');
        if ($driver === 'mysql' && preg_match('/dbname=([A-Za-z0-9_]+)/', $dsn, $m)) {
            foreach (Schema::grants($m[1], (string) Config::get('VAULT_DB_USER', 'sorstali_vault'), 'localhost', Services::prefix()) as $g) {
                $this->line('  ' . $g . ';');
            }
        }
    }

    /** @param array<string,string> $assoc */
    public function provision(array $args, array $assoc): void
    {
        $ids = isset($assoc['all']) ? get_users(['fields' => 'ID']) : array_map('intval', $args);
        $created = 0;
        foreach ($ids as $id) {
            $r = Services::vault()->provision((int) $id, 'system:cli');
            $created += $r['created'] ? 1 : 0;
        }
        $this->line("Provisioned: $created new, " . (count($ids) - $created) . ' existing.');
    }

    /** @param array<string,string> $assoc */
    public function migrate(array $args, array $assoc): void
    {
        $this->line(wp_json_encode(Context::with('migration', static function () use ($assoc) {
            return Migration::copy(isset($assoc['dry-run']));
        })));
    }

    public function verify(): void
    {
        $r = Migration::verify();
        $this->line(wp_json_encode($r));
        if ($r['mismatch'] || $r['missing'] || $r['photo_missing']) {
            \WP_CLI::error('Verification failed: do NOT cut over.');
        }
        \WP_CLI::success('All legacy values are present and identical in the vault.');
    }

    /** @param array<string,string> $assoc */
    public function cutover(array $args, array $assoc): void
    {
        if (!isset($assoc['yes'])) {
            \WP_CLI::error('Add --yes after taking and test-restoring a full backup.');
        }
        $dry = Migration::rollback(true);
        if ($dry['errors']) {
            \WP_CLI::error('Rollback dry run has errors; not cutting over.');
        }
        $this->line(wp_json_encode(Migration::cutover((string) ($assoc['backup-ref'] ?? ''))));
    }

    /** @param array<string,string> $assoc */
    public function rollback(array $args, array $assoc): void
    {
        $dry = isset($assoc['dry-run']) || !isset($assoc['yes']);
        $this->line(($dry ? '[dry run] ' : '') . wp_json_encode(Migration::rollback($dry)));
        if (!$dry) {
            $this->line('Now set SORSTALI_VAULT_MODE to "shadow" or "off" in wp-config.php.');
        }
    }

    /**
     * Re-encrypt stored chat messages with per-conversation keys (legacy keys must stay until approved).
     *
     * [--dry-run]
     *
     * @subcommand migrate-chat
     */
    public function migrate_chat(array $args, array $assoc): void
    {
        if (!ChatCrypto::enabled()) {
            \WP_CLI::error('Set SORSTALI_VAULT_MODE to "vault" first.');
        }
        $this->line(wp_json_encode(ChatMigration::migrate(isset($assoc['dry-run']))));
    }

    /**
     * @subcommand verify-chat
     */
    public function verify_chat(): void
    {
        $r = ChatMigration::verify();
        $this->line(wp_json_encode($r));
        if ($r['sealed_failed'] || $r['legacy_unreadable']) {
            \WP_CLI::error('Some messages cannot be read. Do not remove the legacy keys.');
        }
        \WP_CLI::success($r['legacy'] ? 'Readable; some messages still use the legacy key.' : 'All messages use per-conversation keys.');
    }

    /**
     * Put chat messages back to the 0.9.38 shared-key format.
     *
     * [--yes]
     *
     * @subcommand rollback-chat
     */
    public function rollback_chat(array $args, array $assoc): void
    {
        $dry = !isset($assoc['yes']);
        $this->line(($dry ? '[dry run] ' : '') . wp_json_encode(ChatMigration::rollback($dry)));
    }

    /**
     * New key for one conversation, e.g. pair:123 or support:45.
     *
     * <channel>
     *
     * @subcommand rotate-chat
     */
    public function rotate_chat(array $args): void
    {
        $v = Services::vault()->channelRotate((string) ($args[0] ?? ''), 'system:cli');
        \WP_CLI::success("Conversation key version $v active.");
    }

    /**
     * @param string[] $args @param array<string,string> $assoc *
     * @subcommand rotate-kek
     */
    public function rotate_kek(array $args, array $assoc): void
    {
        if (!isset($assoc['yes'])) {
            \WP_CLI::error('Add --yes. Back up the keyring first.');
        }
        FileKeyProvider::addKek((string) Config::get('KEYRING_PATH'), (string) ($args[0] ?? ''));
        Services::reset();
        $this->line(wp_json_encode(Services::vault()->rewrapAll('system:cli')));
        $this->line('Old KEK kept for safety. Retire it with retire-kek after verifying backups.');
    }

    /**
     * @param string[] $args @param array<string,string> $assoc *
     * @subcommand retire-kek
     */
    public function retire_kek(array $args, array $assoc): void
    {
        $id = (string) ($args[0] ?? '');
        $n = (int) Services::db()->query('SELECT COUNT(*) FROM ' . Services::prefix() . "deks WHERE status <> 'destroyed' AND kek_id = "
            . Services::db()->quote($id))->fetchColumn();
        if ($n > 0 || !isset($assoc['yes'])) {
            \WP_CLI::error($n > 0 ? "$n DEKs still wrapped with $id." : 'Add --yes.');
        }
        FileKeyProvider::retireKek((string) Config::get('KEYRING_PATH'), $id);
        $this->line('Retired ' . $id);
    }

    /**
     * @param string[] $args *
     * @subcommand rotate-dek
     */
    public function rotate_dek(array $args): void
    {
        $this->line('New DEK version: ' . Services::vault()->rotateDek((int) ($args[0] ?? 0), 'system:cli'));
    }

    /**
     * @subcommand integrity-baseline
     */
    public function integrity_baseline(): void
    {
        $this->line('Baseline files: ' . Integrity::baseline());
    }

    /**
     * @param array<string,string> $assoc *
     * @subcommand integrity-scan
     */
    public function integrity_scan(array $args, array $assoc): void
    {
        $this->line(wp_json_encode(Integrity::scan(isset($assoc['full']))));
    }

    /**
     * @subcommand audit-verify
     */
    public function audit_verify(): void
    {
        $r = Services::audit()->verify();
        $this->line(wp_json_encode($r));
        if (!$r['ok']) {
            Services::raise('AUDIT_TAMPER', 'audit', 'Az auditnapló hashlánca megszakadt', ['count' => (int) $r['broken_at']], 'audit-chain');
            \WP_CLI::error('Audit chain broken.');
        }
    }

    /**
     * @param array<string,string> $assoc *
     * @subcommand alarm-test
     */
    public function alarm_test(array $args, array $assoc): void
    {
        if (!Config::bool('ALARM_TEST_ALLOWED')) {
            \WP_CLI::error('Test alerts go to real recipients. Set SORSTALI_ALARM_TEST_ALLOWED=true after the recipients were approved.');
        }
        $this->line(Services::alarm()->raise('TEST_ALERT', 'alarm', 'Próbariasztás (szintetikus)', [], '', null,
            (string) ($assoc['severity'] ?? 'P1'), true));
    }

    public function tick(): void
    {
        $this->line(wp_json_encode(Heartbeat::tick()));
    }

    /** @param string[] $args */
    public function lockdown(array $args): void
    {
        if (($args[0] ?? '') === 'on') {
            Lockdown::engage('cli');
        } elseif (($args[0] ?? '') === 'off') {
            Lockdown::release();
        }
        $this->line('Lockdown: ' . (Lockdown::active() ? 'ON' : 'off') . ((string) Config::get('LOCKDOWN_FILE', '') !== '' ? ' (file flag also checked)' : ''));
    }

    /** @param string[] $args */
    public function restrict(array $args): void
    {
        Restrictions::restrict((int) ($args[0] ?? 0), (int) ($args[1] ?? 3600), 'cli');
    }

    /** @param string[] $args */
    public function unrestrict(array $args): void
    {
        Restrictions::lift((int) ($args[0] ?? 0));
    }

    private function line(string $s): void
    {
        \WP_CLI::line($s);
    }
}
