<?php
declare(strict_types=1);

namespace SorsTali\Security\Alarm;

use PDO;
use SorsTali\Security\Audit\AuditLog;
use SorsTali\Security\Audit\Redactor;

/**
 * SorsTali Alarm: incident intake, deduplication, notification outbox with
 * retries and backoff, escalation of unacknowledged incidents.
 *
 *  - P1: notified immediately on every configured channel (first signal is
 *    never suppressed), escalated after 5 and 15 minutes without ack.
 *  - P2: queued for immediate delivery, escalated after 15 minutes.
 *  - P3: collected and sent as a digest.
 *  - P4: audit log only.
 *
 * Messages carry no personal data, tokens or URLs with secrets: only the
 * incident id, severity, type, component, environment and time.
 */
final class Alarm
{
    public const STATUS_OPEN = 'open';
    public const STATUS_ACK = 'acknowledged';
    public const STATUS_RESOLVED = 'resolved';
    public const STATUS_FALSE_POSITIVE = 'false_positive';

    private const BACKOFF = [30, 120, 480, 1800, 3600, 3600, 3600, 3600];

    /** @var PDO */
    private $db;
    /** @var string */
    private $p;
    /** @var AuditLog */
    private $audit;
    /** @var array<string,Channel> */
    private $channels = [];
    /** @var array<string,Channel> */
    private $escalationChannels = [];
    /** @var string */
    private $environment;
    /** @var callable():int */
    private $clock;

    public function __construct(PDO $db, AuditLog $audit, string $environment, string $prefix = 'stv_', ?callable $clock = null)
    {
        $this->db = $db;
        $this->p = $prefix;
        $this->audit = $audit;
        $this->environment = strtoupper(preg_replace('/[^A-Za-z0-9_-]/', '', $environment) ?: 'UNKNOWN');
        $this->clock = $clock ?? static function (): int { return time(); };
    }

    public function addChannel(Channel $c, bool $escalation = false): void
    {
        if ($escalation) {
            $this->escalationChannels[$c->name()] = $c;
        } else {
            $this->channels[$c->name()] = $c;
        }
    }

    public function channelCount(): int
    {
        return count($this->channels);
    }

    /**
     * Raise an event. Returns the public incident id ('' for P4, which is audit-only).
     *
     * @param array<string,mixed> $detail allowlisted, redacted before storage
     */
    public function raise(string $type, string $component, string $summary, array $detail = [],
                          string $correlationId = '', ?string $dedupKey = null, ?string $severity = null, bool $test = false): string
    {
        $now = ($this->clock)();
        $sev = Severity::for($type, $severity);
        $summary = Redactor::text($summary, 200);
        $type = preg_replace('/[^A-Z0-9_]/', '', strtoupper($type)) ?: 'UNKNOWN';
        $component = preg_replace('/[^A-Za-z0-9_-]/', '', $component) ?: 'core';
        $correlationId = $correlationId !== '' ? substr($correlationId, 0, 40) : bin2hex(random_bytes(8));
        $this->audit->append('alarm', 'alarm:' . strtolower($type), '', '', $sev, $correlationId, $detail, $now);
        if ($sev === Severity::P4 && !$test) {
            return '';
        }
        $dedup = hash('sha256', $dedupKey ?? ($type . '|' . $component));

        $st = $this->db->prepare("SELECT * FROM {$this->p}incidents WHERE dedup_key = ? AND status IN ('open','acknowledged')
            ORDER BY id DESC LIMIT 1");
        $st->execute([$dedup]);
        $open = $st->fetch(PDO::FETCH_ASSOC);
        if ($open && $now - (int) $open['last_seen'] < Severity::cooldown($sev) && !$test) {
            $this->db->prepare("UPDATE {$this->p}incidents SET count = count + 1, last_seen = ? WHERE id = ?")
                ->execute([$now, $open['id']]);
            // Upgrade: a repeated event that is now more severe is notified again.
            if (strcmp($sev, $open['severity']) < 0) {
                $this->db->prepare("UPDATE {$this->p}incidents SET severity = ? WHERE id = ?")->execute([$sev, $open['id']]);
                $open['severity'] = $sev;
                $this->enqueue((int) $open['id'], $open, 'upgrade');
                $this->deliver((int) $open['id']);
            }
            return (string) $open['public_id'];
        }

        $publicId = 'ST-INC-' . gmdate('Ymd', $now) . '-' . strtoupper(bin2hex(random_bytes(3))) . ($test ? '-TEST' : '');
        $escalateAt = $sev === Severity::P1 ? $now + 300 : ($sev === Severity::P2 ? $now + 900 : null);
        $this->db->prepare("INSERT INTO {$this->p}incidents (public_id, dedup_key, severity, type, component, summary, status, count,
            correlation_id, first_seen, last_seen, escalation_level, next_escalation_at, is_test) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)")
            ->execute([$publicId, $dedup, $sev, $type, $component, $summary, self::STATUS_OPEN, 1, $correlationId, $now, $now, 0,
                $escalateAt, $test ? 1 : 0]);
        $id = (int) $this->db->lastInsertId();
        $row = $this->incident($id);
        $this->enqueue($id, $row, 'new');
        if ($sev === Severity::P1 || $sev === Severity::P2) {
            // Immediate dispatch attempt; failures stay queued for retry.
            $this->deliver($id);
        }
        return $publicId;
    }

    /** @return array<string,mixed>|null */
    public function incident(int $id): ?array
    {
        $st = $this->db->prepare("SELECT * FROM {$this->p}incidents WHERE id = ?");
        $st->execute([$id]);
        $r = $st->fetch(PDO::FETCH_ASSOC);
        return $r ?: null;
    }

    /** @return array<string,mixed>|null */
    public function incidentByPublicId(string $publicId): ?array
    {
        $st = $this->db->prepare("SELECT * FROM {$this->p}incidents WHERE public_id = ?");
        $st->execute([$publicId]);
        $r = $st->fetch(PDO::FETCH_ASSOC);
        return $r ?: null;
    }

    /** @return array<int,array<string,mixed>> */
    public function listIncidents(int $limit = 100, bool $openOnly = false): array
    {
        $where = $openOnly ? "WHERE status IN ('open','acknowledged')" : '';
        $st = $this->db->query("SELECT * FROM {$this->p}incidents $where ORDER BY severity ASC, last_seen DESC LIMIT " . max(1, min(500, $limit)));
        return $st->fetchAll(PDO::FETCH_ASSOC);
    }

    public function transition(string $publicId, string $status, string $handler, string $note = ''): bool
    {
        if (!in_array($status, [self::STATUS_ACK, self::STATUS_RESOLVED, self::STATUS_FALSE_POSITIVE], true)) {
            return false;
        }
        $row = $this->incidentByPublicId($publicId);
        if (!$row || in_array($row['status'], [self::STATUS_RESOLVED, self::STATUS_FALSE_POSITIVE], true)) {
            return false;
        }
        $now = ($this->clock)();
        $this->db->prepare("UPDATE {$this->p}incidents SET status = ?, handled_by = ?, handled_at = ?, note = ?, next_escalation_at = NULL WHERE id = ?")
            ->execute([$status, substr($handler, 0, 64), $now, Redactor::text($note, 500), $row['id']]);
        $this->audit->append($handler, 'incident:' . $status, '', '', 'allow', (string) $row['correlation_id'], ['code' => $publicId], $now);
        return true;
    }

    /**
     * Periodic work: escalations, retries, P3 digest. Call from cron AND from
     * the external heartbeat request, so it also runs when traffic is low.
     *
     * @return array<string,int>
     */
    public function tick(): array
    {
        $now = ($this->clock)();
        $stats = ['escalated' => 0, 'delivered' => 0, 'failed' => 0, 'digest' => 0];
        $st = $this->db->prepare("SELECT * FROM {$this->p}incidents WHERE status = 'open' AND next_escalation_at IS NOT NULL AND next_escalation_at <= ?");
        $st->execute([$now]);
        foreach ($st->fetchAll(PDO::FETCH_ASSOC) as $row) {
            $level = (int) $row['escalation_level'] + 1;
            $next = $level < 2 ? $now + ($row['severity'] === Severity::P1 ? 600 : 1800) : null;
            $this->db->prepare("UPDATE {$this->p}incidents SET escalation_level = ?, next_escalation_at = ? WHERE id = ?")
                ->execute([$level, $next, $row['id']]);
            $row['escalation_level'] = $level;
            $this->enqueue((int) $row['id'], $row, 'escalation', true);
            $stats['escalated']++;
        }

        // P3 digest: one message for all P3 incidents opened since the last digest.
        $last = (int) ($this->meta('last_digest') ?? 0);
        if ($now - $last >= 3600) {
            $st = $this->db->prepare("SELECT public_id, type, component, count FROM {$this->p}incidents WHERE severity = 'P3' AND first_seen > ?");
            $st->execute([$last]);
            $rows = $st->fetchAll(PDO::FETCH_ASSOC);
            if ($rows) {
                $lines = array_map(static function ($r) { return $r['public_id'] . ' ' . $r['type'] . ' (' . $r['component'] . ') x' . $r['count']; }, $rows);
                $msg = $this->format(['public_id' => 'DIGEST', 'severity' => 'P3', 'type' => 'DIGEST', 'component' => 'alarm',
                    'summary' => count($rows) . ' közepes súlyosságú esemény', 'first_seen' => $now, 'status' => 'open', 'count' => count($rows),
                    'escalation_level' => 0, 'is_test' => 0], 'digest', implode("\n", $lines));
                foreach ($this->channels as $c) {
                    $this->insertOutbox(0, $c->name(), $msg, $now);
                }
                $stats['digest'] = count($rows);
            }
            $this->setMeta('last_digest', (string) $now);
        }

        $r = $this->deliver(null);
        $stats['delivered'] = $r['sent'];
        $stats['failed'] = $r['failed'];
        return $stats;
    }

    /**
     * Deliver due outbox rows (all, or one incident's).
     *
     * @return array{sent:int,failed:int}
     */
    public function deliver(?int $incidentId): array
    {
        $now = ($this->clock)();
        $sql = "SELECT * FROM {$this->p}outbox WHERE status = 'pending' AND next_attempt_at <= ?" . ($incidentId !== null ? ' AND incident_id = ?' : '') . ' ORDER BY id ASC LIMIT 50';
        $st = $this->db->prepare($sql);
        $st->execute($incidentId !== null ? [$now, $incidentId] : [$now]);
        $sent = $failed = 0;
        foreach ($st->fetchAll(PDO::FETCH_ASSOC) as $row) {
            $channel = $this->channels[$row['channel']] ?? $this->escalationChannels[$row['channel']] ?? null;
            // Claim the row first so two concurrent workers never send twice.
            $claim = $this->db->prepare("UPDATE {$this->p}outbox SET status = 'sending' WHERE id = ? AND status = 'pending'");
            $claim->execute([$row['id']]);
            if ($claim->rowCount() !== 1) {
                continue;
            }
            $result = $channel ? $channel->send(json_decode($row['payload'], true) ?: []) : 'channel_missing';
            $attempts = (int) $row['attempts'] + 1;
            if ($result === true) {
                $this->db->prepare("UPDATE {$this->p}outbox SET status = 'sent', attempts = ?, sent_at = ?, last_error = NULL WHERE id = ?")
                    ->execute([$attempts, $now, $row['id']]);
                $sent++;
                continue;
            }
            $failed++;
            $dead = $attempts >= count(self::BACKOFF);
            $this->db->prepare("UPDATE {$this->p}outbox SET status = ?, attempts = ?, next_attempt_at = ?, last_error = ? WHERE id = ?")
                ->execute([$dead ? 'dead' : 'pending', $attempts, $now + self::BACKOFF[min($attempts - 1, count(self::BACKOFF) - 1)],
                    substr((string) $result, 0, 120), $row['id']]);
            $this->audit->append('alarm', 'alarm:delivery_failed', '', '', 'error', '', ['channel' => $row['channel'], 'attempt' => $attempts,
                'code' => (string) $result], $now);
            if ($attempts === 1 || $dead) {
                $this->deliveryFailed((string) $row['channel'], (int) $row['incident_id']);
            }
        }
        return ['sent' => $sent, 'failed' => $failed];
    }

    /** @return array<string,int> */
    public function health(): array
    {
        $q = function (string $sql): int { return (int) $this->db->query($sql)->fetchColumn(); };
        return [
            'open_p1' => $q("SELECT COUNT(*) FROM {$this->p}incidents WHERE status = 'open' AND severity = 'P1' AND is_test = 0"),
            'open_p2' => $q("SELECT COUNT(*) FROM {$this->p}incidents WHERE status = 'open' AND severity = 'P2' AND is_test = 0"),
            'outbox_pending' => $q("SELECT COUNT(*) FROM {$this->p}outbox WHERE status IN ('pending','sending')"),
            'outbox_dead' => $q("SELECT COUNT(*) FROM {$this->p}outbox WHERE status = 'dead'"),
            'channels' => count($this->channels),
        ];
    }

    /** Signed heartbeat body for the external dead-man's-switch monitor. */
    public function heartbeatPayload(string $version): string
    {
        return json_encode([
            'env' => $this->environment,
            'ts' => ($this->clock)(),
            'version' => $version,
            'audit_head' => $this->audit->head(),
            'alarm' => $this->health(),
        ], JSON_UNESCAPED_SLASHES) ?: '{}';
    }

    /** @param array<string,mixed> $row */
    private function enqueue(int $id, array $row, string $reason, bool $escalation = false): void
    {
        if (($row['severity'] ?? '') === Severity::P3 && $reason === 'new') {
            return; // digest
        }
        $msg = $this->format($row, $reason);
        $now = ($this->clock)();
        $targets = $escalation && $this->escalationChannels ? $this->escalationChannels + $this->channels : $this->channels;
        foreach ($targets as $c) {
            $this->insertOutbox($id, $c->name(), $msg, $now);
        }
    }

    /** @param array<string,string> $msg */
    private function insertOutbox(int $id, string $channel, array $msg, int $now): void
    {
        $this->db->prepare("INSERT INTO {$this->p}outbox (incident_id, channel, payload, status, attempts, next_attempt_at, created_at)
            VALUES (?,?,?,?,?,?,?)")->execute([$id, $channel, json_encode($msg, JSON_UNESCAPED_UNICODE), 'pending', 0, $now, $now]);
    }

    private function deliveryFailed(string $channel, int $incidentId): void
    {
        // Report on the *other* channels only; never recurse into the failing one.
        $others = array_diff(array_keys($this->channels), [$channel]);
        $now = ($this->clock)();
        $msg = $this->format(['public_id' => 'ST-ALERT-DELIVERY', 'severity' => 'P2', 'type' => 'ALERT_DELIVERY_FAILED',
            'component' => 'alarm', 'summary' => 'Riasztási csatorna hiba: ' . $channel, 'first_seen' => $now, 'status' => 'open',
            'count' => 1, 'escalation_level' => 0, 'is_test' => 0], 'delivery');
        foreach ($others as $name) {
            $this->insertOutbox($incidentId, $name, $msg, $now);
        }
    }

    /**
     * @param array<string,mixed> $row
     * @return array<string,string>
     */
    private function format(array $row, string $reason, string $extra = ''): array
    {
        $ts = (int) $row['first_seen'];
        $utc = gmdate('Y-m-d H:i:s', $ts) . ' UTC';
        $local = (new \DateTimeImmutable('@' . $ts))->setTimezone(new \DateTimeZone('Europe/Budapest'))->format('Y-m-d H:i:s') . ' Europe/Budapest';
        $test = !empty($row['is_test']);
        $subject = sprintf('[SORSTALI ALARM][%s]%s %s', $row['severity'], $test ? '[TESZT]' : '',
            Redactor::text((string) $row['summary'], 120));
        $lines = [
            'Incidens: ' . $row['public_id'],
            'Idő: ' . $utc . ' / ' . $local,
            'Környezet: ' . $this->environment,
            'Komponens: ' . $row['component'],
            'Típus: ' . $row['type'],
            'Előfordulás: ' . (int) $row['count'],
            'Állapot: vizsgálat szükséges (nem igazolt adatlopás)',
            'Ok: ' . ['new' => 'új esemény', 'escalation' => 'nyugtázatlan, eszkaláció ' . (int) $row['escalation_level'] . '. szint',
                'upgrade' => 'súlyosság emelkedett', 'delivery' => 'csatornahiba', 'digest' => 'összesítő'][$reason],
            'Következő lépés: hitelesített incidenspanel megnyitása, hozzáférés felülvizsgálata.',
        ];
        if ($extra !== '') {
            $lines[] = '';
            $lines[] = Redactor::text($extra, 2000);
        }
        $json = json_encode([
            'incident' => $row['public_id'], 'severity' => $row['severity'], 'type' => $row['type'], 'component' => $row['component'],
            'environment' => $this->environment, 'time_utc' => gmdate('c', $ts), 'reason' => $reason, 'count' => (int) $row['count'],
            'escalation_level' => (int) $row['escalation_level'], 'test' => $test,
        ], JSON_UNESCAPED_SLASHES) ?: '{}';
        return ['subject' => $subject, 'body' => implode("\n", $lines), 'json' => $json];
    }

    private function meta(string $k): ?string
    {
        $st = $this->db->prepare("SELECT v FROM {$this->p}meta WHERE k = ?");
        $st->execute(['alarm_' . $k]);
        $v = $st->fetchColumn();
        return is_string($v) ? $v : null;
    }

    private function setMeta(string $k, string $v): void
    {
        $up = $this->db->prepare("UPDATE {$this->p}meta SET v = ? WHERE k = ?");
        $up->execute([$v, 'alarm_' . $k]);
        if ($up->rowCount() === 0 && $this->meta($k) === null) {
            $this->db->prepare("INSERT INTO {$this->p}meta (k, v) VALUES (?, ?)")->execute(['alarm_' . $k, $v]);
        }
    }
}
