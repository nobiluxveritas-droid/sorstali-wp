<?php
declare(strict_types=1);

namespace SorsTali\Security\Audit;

use PDO;

/**
 * Append-only, hash-chained audit log in the vault database.
 *
 * Each row stores sha256(prev_hash || canonical row). Any modified, deleted
 * or re-ordered row breaks verification. The runtime DB account has no
 * UPDATE/DELETE grant on this table. The latest chain head is also sent with
 * the external heartbeat, so a full rewrite (with admin DB rights) is visible
 * from outside too.
 *
 * Rows hold pseudonymous ids only (wp:<id>, subject uuid), never names,
 * e-mails, phone numbers, message text, keys or tokens.
 */
final class AuditLog
{
    public const GENESIS = '0000000000000000000000000000000000000000000000000000000000000000';

    /** @var PDO */
    private $db;
    /** @var string */
    private $t;
    /** @var string */
    private $meta;

    public function __construct(PDO $db, string $prefix = 'stv_')
    {
        $this->db = $db;
        $this->t = $prefix . 'audit';
        $this->meta = $prefix . 'meta';
    }

    /** @param array<string,mixed> $detail */
    public function append(string $actor, string $action, string $subject, string $purpose, string $decision,
                           string $correlationId, array $detail = [], ?int $ts = null): string
    {
        $row = [
            'ts' => $ts ?? time(),
            'actor' => substr($actor, 0, 64),
            'action' => substr($action, 0, 48),
            'subject' => substr($subject, 0, 64),
            'purpose' => substr($purpose, 0, 32),
            'decision' => substr($decision, 0, 16),
            'correlation_id' => substr($correlationId, 0, 40),
            'detail' => json_encode(Redactor::detail($detail), JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE) ?: '{}',
        ];
        $mysql = $this->db->getAttribute(PDO::ATTR_DRIVER_NAME) === 'mysql';
        $own = !$this->db->inTransaction();
        if ($own) {
            $this->db->beginTransaction();
        }
        try {
            if ($mysql) {
                // Serialise appenders on a lock row in the meta table. Locking the
                // audit table itself (SELECT ... FOR UPDATE) would need UPDATE or
                // LOCK TABLES on it in MySQL 8, and the runtime account must stay
                // INSERT/SELECT-only there.
                $this->db->exec("INSERT IGNORE INTO {$this->meta} (k, v) VALUES ('audit_lock', '')");
                $this->db->query("SELECT v FROM {$this->meta} WHERE k = 'audit_lock' FOR UPDATE")->fetchColumn();
            }
            $prev = $this->db->query("SELECT hash FROM {$this->t} ORDER BY seq DESC LIMIT 1")->fetchColumn();
            $prev = is_string($prev) ? $prev : self::GENESIS;
            $hash = self::hashRow($prev, $row);
            $st = $this->db->prepare("INSERT INTO {$this->t} (ts, actor, action, subject, purpose, decision, correlation_id, detail, prev_hash, hash)
                VALUES (?,?,?,?,?,?,?,?,?,?)");
            $st->execute([$row['ts'], $row['actor'], $row['action'], $row['subject'], $row['purpose'], $row['decision'],
                $row['correlation_id'], $row['detail'], $prev, $hash]);
            if ($own) {
                $this->db->commit();
            }
            return $hash;
        } catch (\Throwable $e) {
            if ($own && $this->db->inTransaction()) {
                $this->db->rollBack();
            }
            throw $e;
        }
    }

    /** @param array<string,mixed> $row */
    public static function hashRow(string $prev, array $row): string
    {
        $canonical = implode("\x1f", [
            (string) $row['ts'], $row['actor'], $row['action'], $row['subject'], $row['purpose'],
            $row['decision'], $row['correlation_id'], $row['detail'],
        ]);
        return hash('sha256', $prev . "\x1e" . $canonical);
    }

    /**
     * @return array{ok:bool,rows:int,broken_at:?int,head:string}
     */
    public function verify(): array
    {
        $prev = self::GENESIS;
        $n = 0;
        $lastSeq = 0;
        $st = $this->db->query("SELECT * FROM {$this->t} ORDER BY seq ASC");
        while ($r = $st->fetch(PDO::FETCH_ASSOC)) {
            $n++;
            if ((int) $r['seq'] <= $lastSeq || $r['prev_hash'] !== $prev || self::hashRow($prev, $r) !== $r['hash']) {
                return ['ok' => false, 'rows' => $n, 'broken_at' => (int) $r['seq'], 'head' => $prev];
            }
            $lastSeq = (int) $r['seq'];
            $prev = $r['hash'];
        }
        return ['ok' => true, 'rows' => $n, 'broken_at' => null, 'head' => $prev];
    }

    public function head(): string
    {
        $h = $this->db->query("SELECT hash FROM {$this->t} ORDER BY seq DESC LIMIT 1")->fetchColumn();
        return is_string($h) ? $h : self::GENESIS;
    }

    /** Number of distinct subjects an actor touched with $action since $since (bulk-access detection). */
    public function distinctSubjects(string $actor, string $actionPrefix, int $since, string $purpose = ''): int
    {
        $sql = "SELECT COUNT(DISTINCT subject) FROM {$this->t} WHERE actor = ? AND ts >= ? AND action LIKE ? AND decision = 'allow'";
        $args = [$actor, $since, $actionPrefix . '%'];
        if ($purpose !== '') {
            $sql .= ' AND purpose = ?';
            $args[] = $purpose;
        }
        $st = $this->db->prepare($sql);
        $st->execute($args);
        return (int) $st->fetchColumn();
    }

    public function countDecisions(string $actor, string $decision, int $since): int
    {
        $st = $this->db->prepare("SELECT COUNT(*) FROM {$this->t} WHERE actor = ? AND ts >= ? AND decision = ?");
        $st->execute([$actor, $since, $decision]);
        return (int) $st->fetchColumn();
    }
}
