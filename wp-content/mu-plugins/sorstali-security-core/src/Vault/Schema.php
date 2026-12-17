<?php
declare(strict_types=1);

namespace SorsTali\Security\Vault;

/**
 * Vault database schema. Runs with a separate *admin* DB account during
 * installation only; the runtime account gets the narrow grants printed by
 * grants(). Supports MySQL/MariaDB (production) and SQLite (unit tests).
 */
final class Schema
{
    public const VERSION = 2;

    /** @return string[] */
    public static function statements(string $driver, string $prefix = 'stv_'): array
    {
        $mysql = $driver === 'mysql';
        $pk = $mysql ? 'BIGINT UNSIGNED NOT NULL AUTO_INCREMENT PRIMARY KEY' : 'INTEGER PRIMARY KEY AUTOINCREMENT';
        $blob = $mysql ? 'LONGBLOB' : 'BLOB';
        $bin = static function (int $n) use ($mysql) { return $mysql ? "VARBINARY($n)" : 'BLOB'; };
        $engine = $mysql ? ' ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin' : '';
        $p = $prefix;
        return [
            "CREATE TABLE IF NOT EXISTS {$p}meta (k VARCHAR(64) NOT NULL PRIMARY KEY, v TEXT NOT NULL)$engine",
            "CREATE TABLE IF NOT EXISTS {$p}subjects (
                id $pk,
                subject_uuid CHAR(36) NOT NULL UNIQUE,
                wp_user_id BIGINT NOT NULL UNIQUE,
                internal_code CHAR(20) NOT NULL UNIQUE,
                status VARCHAR(16) NOT NULL DEFAULT 'active',
                created_at BIGINT NOT NULL,
                updated_at BIGINT NOT NULL
            )$engine",
            "CREATE TABLE IF NOT EXISTS {$p}deks (
                subject_uuid CHAR(36) NOT NULL,
                dek_version INT NOT NULL,
                kek_id VARCHAR(32) NOT NULL,
                wrapped " . $bin(255) . " NULL,
                status VARCHAR(16) NOT NULL,
                created_at BIGINT NOT NULL,
                PRIMARY KEY (subject_uuid, dek_version)
            )$engine",
            // v2: conversations (pair chat, support chat). Their keys live in deks under channel_uuid.
            "CREATE TABLE IF NOT EXISTS {$p}channels (
                channel VARCHAR(64) NOT NULL PRIMARY KEY,
                channel_uuid CHAR(36) NOT NULL UNIQUE,
                status VARCHAR(16) NOT NULL DEFAULT 'active',
                created_at BIGINT NOT NULL,
                updated_at BIGINT NOT NULL
            )$engine",
            "CREATE TABLE IF NOT EXISTS {$p}records (
                subject_uuid CHAR(36) NOT NULL,
                field VARCHAR(64) NOT NULL,
                dek_version INT NOT NULL,
                ciphertext $blob NULL,
                updated_at BIGINT NOT NULL,
                PRIMARY KEY (subject_uuid, field)
            )$engine",
            "CREATE TABLE IF NOT EXISTS {$p}blind_index (
                subject_uuid CHAR(36) NOT NULL,
                domain VARCHAR(32) NOT NULL,
                token " . $bin(16) . " NOT NULL,
                PRIMARY KEY (subject_uuid, domain, token)
            )$engine",
            ($mysql
                ? "CREATE INDEX {$p}bi_lookup ON {$p}blind_index (domain, token)"
                : "CREATE INDEX IF NOT EXISTS {$p}bi_lookup ON {$p}blind_index (domain, token)"),
            "CREATE TABLE IF NOT EXISTS {$p}audit (
                seq $pk,
                ts BIGINT NOT NULL,
                actor VARCHAR(64) NOT NULL,
                action VARCHAR(48) NOT NULL,
                subject VARCHAR(64) NOT NULL DEFAULT '',
                purpose VARCHAR(32) NOT NULL DEFAULT '',
                decision VARCHAR(16) NOT NULL,
                correlation_id VARCHAR(40) NOT NULL DEFAULT '',
                detail TEXT NOT NULL,
                prev_hash CHAR(64) NOT NULL,
                hash CHAR(64) NOT NULL
            )$engine",
            ($mysql
                ? "CREATE INDEX {$p}audit_actor ON {$p}audit (actor, ts)"
                : "CREATE INDEX IF NOT EXISTS {$p}audit_actor ON {$p}audit (actor, ts)"),
            "CREATE TABLE IF NOT EXISTS {$p}incidents (
                id $pk,
                public_id VARCHAR(32) NOT NULL UNIQUE,
                dedup_key VARCHAR(64) NOT NULL,
                severity VARCHAR(2) NOT NULL,
                type VARCHAR(48) NOT NULL,
                component VARCHAR(32) NOT NULL,
                summary VARCHAR(255) NOT NULL,
                status VARCHAR(16) NOT NULL,
                count INT NOT NULL DEFAULT 1,
                correlation_id VARCHAR(40) NOT NULL DEFAULT '',
                first_seen BIGINT NOT NULL,
                last_seen BIGINT NOT NULL,
                escalation_level INT NOT NULL DEFAULT 0,
                next_escalation_at BIGINT NULL,
                handled_by VARCHAR(64) NULL,
                handled_at BIGINT NULL,
                note VARCHAR(500) NULL,
                is_test INT NOT NULL DEFAULT 0
            )$engine",
            ($mysql
                ? "CREATE INDEX {$p}incidents_dedup ON {$p}incidents (dedup_key, status)"
                : "CREATE INDEX IF NOT EXISTS {$p}incidents_dedup ON {$p}incidents (dedup_key, status)"),
            "CREATE TABLE IF NOT EXISTS {$p}outbox (
                id $pk,
                incident_id BIGINT NOT NULL,
                channel VARCHAR(16) NOT NULL,
                payload TEXT NOT NULL,
                status VARCHAR(16) NOT NULL,
                attempts INT NOT NULL DEFAULT 0,
                next_attempt_at BIGINT NOT NULL,
                last_error VARCHAR(120) NULL,
                created_at BIGINT NOT NULL,
                sent_at BIGINT NULL
            )$engine",
            "CREATE TABLE IF NOT EXISTS {$p}integrity (
                path_hash CHAR(64) NOT NULL PRIMARY KEY,
                path VARCHAR(512) NOT NULL,
                sha256 CHAR(64) NOT NULL,
                size BIGINT NOT NULL,
                mtime BIGINT NOT NULL DEFAULT 0,
                critical INT NOT NULL DEFAULT 0,
                baseline_at BIGINT NOT NULL
            )$engine",
        ];
    }

    /** Create or upgrade the schema (idempotent) and record its version. */
    public static function install(\PDO $db, string $prefix = 'stv_'): void
    {
        $driver = (string) $db->getAttribute(\PDO::ATTR_DRIVER_NAME);
        foreach (self::statements($driver, $prefix) as $sql) {
            try {
                $db->exec($sql);
            } catch (\PDOException $e) {
                if (strpos($e->getMessage(), 'Duplicate key name') === false && strpos($e->getMessage(), 'already exists') === false) {
                    throw $e;
                }
            }
        }
        try {
            $db->prepare('INSERT INTO ' . $prefix . 'meta (k, v) VALUES (?, ?)')->execute(['schema_version', (string) self::VERSION]);
        } catch (\PDOException $e) {
            $db->prepare('UPDATE ' . $prefix . 'meta SET v = ? WHERE k = ?')->execute([(string) self::VERSION, 'schema_version']);
        }
    }

    public static function installedVersion(\PDO $db, string $prefix = 'stv_'): int
    {
        try {
            $st = $db->prepare('SELECT v FROM ' . $prefix . 'meta WHERE k = ?');
            $st->execute(['schema_version']);
            return (int) $st->fetchColumn();
        } catch (\PDOException $e) {
            return 0;
        }
    }

    /**
     * Grants for the runtime account. The audit log gets no UPDATE/DELETE, so
     * even someone holding the runtime DB password cannot rewrite history
     * through it (they can still add rows; the hash chain makes gaps visible).
     *
     * @return string[]
     */
    public static function grants(string $db, string $user, string $host = 'localhost', string $prefix = 'stv_'): array
    {
        $u = "'" . $user . "'@'" . $host . "'";
        $t = static function (string $name) use ($db, $prefix) { return "`$db`.`$prefix$name`"; };
        return [
            "GRANT SELECT, INSERT, UPDATE ON {$t('meta')} TO $u",
            "GRANT SELECT, INSERT, UPDATE ON {$t('subjects')} TO $u",
            "GRANT SELECT, INSERT, UPDATE ON {$t('deks')} TO $u",
            "GRANT SELECT, INSERT, UPDATE ON {$t('records')} TO $u",
            "GRANT SELECT, INSERT, UPDATE ON {$t('channels')} TO $u",
            "GRANT SELECT, INSERT, DELETE ON {$t('blind_index')} TO $u",
            "GRANT SELECT, INSERT ON {$t('audit')} TO $u",
            "GRANT SELECT, INSERT, UPDATE ON {$t('incidents')} TO $u",
            "GRANT SELECT, INSERT, UPDATE ON {$t('outbox')} TO $u",
            "GRANT SELECT, INSERT, UPDATE, DELETE ON {$t('integrity')} TO $u",
        ];
    }
}
