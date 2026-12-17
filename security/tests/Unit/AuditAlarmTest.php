<?php
declare(strict_types=1);

namespace SorsTali\Security\Tests\Unit;

use PHPUnit\Framework\TestCase;
use SorsTali\Security\Alarm\Alarm;
use SorsTali\Security\Alarm\MailChannel;
use SorsTali\Security\Alarm\WebhookChannel;
use SorsTali\Security\Audit\AuditLog;
use SorsTali\Security\Audit\Redactor;
use SorsTali\Security\Tests\Support\Fixture;
use SorsTali\Security\Tests\Support\RecordingChannel;
use SorsTali\Security\Vault\AccessContext;

final class AuditAlarmTest extends TestCase
{
    /** @var int */
    private $now = 1797000000;

    private function alarm(?\PDO &$db = null, ?RecordingChannel &$ch = null, ?RecordingChannel &$esc = null): Alarm
    {
        $db = Fixture::sqlite();
        $audit = new AuditLog($db);
        $alarm = new Alarm($db, $audit, 'staging', 'stv_', function () { return $this->now; });
        $ch = new RecordingChannel('webhook');
        $esc = new RecordingChannel('escalation');
        $alarm->addChannel($ch);
        $alarm->addChannel(new RecordingChannel('email'));
        $alarm->addChannel($esc, true);
        return $alarm;
    }

    public function testAuditChainVerifiesAndDetectsTampering(): void
    {
        $db = Fixture::sqlite();
        $log = new AuditLog($db);
        for ($i = 0; $i < 5; $i++) {
            $log->append('wp:1', 'read:profile', 'uuid-' . $i, 'self', 'allow', 'c');
        }
        self::assertTrue($log->verify()['ok']);
        $db->exec("UPDATE stv_audit SET decision = 'deny' WHERE seq = 3");
        $r = $log->verify();
        self::assertFalse($r['ok']);
        self::assertSame(3, $r['broken_at']);
    }

    public function testAuditDetectsDeletedRow(): void
    {
        $db = Fixture::sqlite();
        $log = new AuditLog($db);
        for ($i = 0; $i < 4; $i++) {
            $log->append('wp:1', 'read:profile', 's', 'self', 'allow', 'c');
        }
        $db->exec('DELETE FROM stv_audit WHERE seq = 2');
        self::assertFalse($log->verify()['ok']);
    }

    public function testAuditStoresNoPersonalData(): void
    {
        $db = Fixture::sqlite();
        $log = new AuditLog($db);
        $log->append('wp:1', 'read:profile', 's', 'self', 'allow', 'c', [
            'reason' => 'Teszt Elek teszt.elek@example.com +36 30 111 2233 from 203.0.113.55',
            'message' => 'private chat text', 'password' => 'hunter2', 'field' => 'profile',
        ]);
        $all = json_encode($db->query('SELECT * FROM stv_audit')->fetchAll());
        foreach (['example.com', '111 2233', '203.0.113.55', 'private chat', 'hunter2'] as $needle) {
            self::assertStringNotContainsString($needle, (string) $all);
        }
        self::assertStringContainsString('profile', (string) $all);
    }

    public function testRedactor(): void
    {
        $s = Redactor::text('mail a@b.hu tel +36301234567 ip 192.0.2.10 Bearer abcdefghijklmnop token ' . str_repeat('Z', 40));
        self::assertStringNotContainsString('a@b.hu', $s);
        self::assertStringNotContainsString('301234567', $s);
        self::assertStringNotContainsString('192.0.2.10', $s);
        self::assertStringNotContainsString('abcdefghijklmnop', $s);
        self::assertStringNotContainsString(str_repeat('Z', 40), $s);
        self::assertSame('192.0.2.x', Redactor::ip('192.0.2.10'));
    }

    public function testP1IsNotifiedImmediatelyOnAllChannels(): void
    {
        $alarm = $this->alarm($db, $ch);
        $id = $alarm->raise('BULK_SENSITIVE_READ', 'vault', 'Szokatlan lekérés');
        self::assertMatchesRegularExpression('/^ST-INC-\d{8}-[0-9A-F]{6}$/', $id);
        self::assertCount(1, $ch->sent);
        $m = $ch->sent[0];
        self::assertStringStartsWith('[SORSTALI ALARM][P1]', $m['subject']);
        self::assertStringContainsString('Környezet: STAGING', $m['body']);
        self::assertStringContainsString('nem igazolt adatlopás', $m['body']);
        self::assertStringContainsString('Europe/Budapest', $m['body']);
        self::assertSame(2, (int) $db->query("SELECT COUNT(*) FROM stv_outbox WHERE status = 'sent'")->fetchColumn());
    }

    public function testDedupAndCooldown(): void
    {
        $alarm = $this->alarm($db, $ch);
        $a = $alarm->raise('POLICY_VIOLATION', 'vault', 'x', [], '', 'same');
        $this->now += 60;
        $b = $alarm->raise('POLICY_VIOLATION', 'vault', 'x', [], '', 'same');
        self::assertSame($a, $b);
        self::assertCount(1, $ch->sent);
        self::assertSame(2, (int) $alarm->incidentByPublicId($a)['count']);
        $this->now += 2000; // P2 cooldown is 900 s
        $c = $alarm->raise('POLICY_VIOLATION', 'vault', 'x', [], '', 'same');
        self::assertNotSame($a, $c);
        self::assertCount(2, $ch->sent);
    }

    public function testFirstP1NeverSuppressedByOpenP2(): void
    {
        $alarm = $this->alarm($db, $ch);
        $alarm->raise('POLICY_VIOLATION', 'vault', 'x', [], '', 'k');
        $alarm->raise('POLICY_VIOLATION', 'vault', 'x', [], '', 'k', 'P1');
        self::assertCount(2, $ch->sent);
        self::assertStringContainsString('[P1]', $ch->sent[1]['subject']);
    }

    public function testP3IsDigestedAndP4IsAuditOnly(): void
    {
        $alarm = $this->alarm($db, $ch);
        $alarm->raise('RATE_LIMITED', 'rest', 'a', [], '', 'a');
        $alarm->raise('LOGIN_FAILURES', 'login', 'b', [], '', 'b');
        self::assertSame('', $alarm->raise('CONFIG_CHANGED', 'wp', 'c'));
        self::assertCount(0, $ch->sent);
        $alarm->tick();
        self::assertCount(1, $ch->sent);
        self::assertStringContainsString('RATE_LIMITED', $ch->sent[0]['body']);
        self::assertStringContainsString('LOGIN_FAILURES', $ch->sent[0]['body']);
    }

    public function testEscalationWithoutAck(): void
    {
        $alarm = $this->alarm($db, $ch, $esc);
        $alarm->raise('AUDIT_TAMPER', 'audit', 't');
        self::assertCount(0, $esc->sent);
        $this->now += 301;
        $alarm->tick();
        self::assertCount(1, $esc->sent);
        self::assertStringContainsString('eszkaláció 1. szint', $esc->sent[0]['body']);
        $this->now += 601;
        $alarm->tick();
        self::assertCount(2, $esc->sent);
        $this->now += 5000;
        $alarm->tick();
        self::assertCount(2, $esc->sent, 'stops after level 2');
    }

    public function testAckStopsEscalation(): void
    {
        $alarm = $this->alarm($db, $ch, $esc);
        $id = $alarm->raise('AUDIT_TAMPER', 'audit', 't');
        self::assertTrue($alarm->transition($id, Alarm::STATUS_ACK, 'wp:1', 'vizsgálom'));
        $this->now += 400;
        $alarm->tick();
        self::assertCount(0, $esc->sent);
        self::assertTrue($alarm->transition($id, Alarm::STATUS_FALSE_POSITIVE, 'wp:1', 'teszt'));
        self::assertFalse($alarm->transition($id, Alarm::STATUS_ACK, 'wp:1'), 'closed incident cannot be reopened silently');
    }

    public function testDeliveryFailureRetriesWithBackoffAndUsesOtherChannel(): void
    {
        $alarm = $this->alarm($db, $ch);
        $ch->failNext = 2;
        $alarm->raise('PRIVILEGE_ESCALATION', 'wp', 'x');
        self::assertCount(0, $ch->sent);
        $row = $db->query("SELECT * FROM stv_outbox WHERE channel = 'webhook' AND incident_id > 0 ORDER BY id LIMIT 1")->fetch();
        self::assertSame('pending', $row['status']);
        self::assertSame(1, (int) $row['attempts']);
        self::assertSame($this->now + 30, (int) $row['next_attempt_at']);
        // the email channel got a "delivery failed" notice
        self::assertSame(1, (int) $db->query("SELECT COUNT(*) FROM stv_outbox WHERE channel = 'email' AND payload LIKE '%ALERT_DELIVERY_FAILED%'")->fetchColumn());
        $alarm->tick(); // not yet due
        self::assertCount(0, $ch->sent);
        $this->now += 31;
        $alarm->tick(); // fails again
        $this->now += 121;
        $alarm->tick();
        self::assertCount(1, $ch->sent);
    }

    public function testNotificationsContainNoPersonalData(): void
    {
        $alarm = $this->alarm($db, $ch);
        $alarm->raise('VAULT_UNAUTHORIZED_ACCESS', 'vault', 'User teszt.elek@example.com +36301112233 at 198.51.100.7',
            ['reason' => 'Teszt Elek', 'cookie' => 'wordpress_logged_in_x=abc', 'field' => 'profile']);
        $blob = json_encode($ch->sent) . json_encode($db->query('SELECT * FROM stv_incidents')->fetchAll());
        foreach (['example.com', '301112233', '198.51.100.7', 'wordpress_logged_in'] as $needle) {
            self::assertStringNotContainsString($needle, (string) $blob);
        }
    }

    public function testTestAlertIsMarked(): void
    {
        $alarm = $this->alarm($db, $ch);
        $id = $alarm->raise('TEST_ALERT', 'alarm', 'Próbariasztás', [], '', null, 'P1', true);
        self::assertStringEndsWith('-TEST', $id);
        self::assertStringContainsString('[TESZT]', $ch->sent[0]['subject']);
        self::assertSame(0, $alarm->health()['open_p1'], 'test incidents do not count as real P1');
    }

    public function testHeartbeatCarriesAuditHead(): void
    {
        $alarm = $this->alarm($db);
        $alarm->raise('PRIVILEGE_ESCALATION', 'wp', 'x');
        $hb = json_decode($alarm->heartbeatPayload('1.0.0'), true);
        self::assertSame((new AuditLog($db))->head(), $hb['audit_head']);
        self::assertSame(1, $hb['alarm']['open_p1']);
    }

    public function testWebhookSignatureAndHttpsOnly(): void
    {
        $captured = [];
        $wh = new WebhookChannel('webhook', 'https://alerts.example.invalid/hook', str_repeat('s', 32),
            static function ($url, $headers, $body) use (&$captured) { $captured = compact('url', 'headers', 'body'); return 202; });
        self::assertTrue($wh->send(['json' => '{"a":1}', 'subject' => '', 'body' => '']));
        $expected = 'sha256=' . hash_hmac('sha256', $captured['headers']['X-SorsTali-Timestamp'] . '.{"a":1}', str_repeat('s', 32));
        self::assertSame($expected, $captured['headers']['X-SorsTali-Signature']);
        $this->expectException(\InvalidArgumentException::class);
        new WebhookChannel('x', 'http://alerts.example.invalid/hook', str_repeat('s', 32), 'strlen');
    }

    public function testMailChannelNeedsRecipients(): void
    {
        $m = new MailChannel(['not-an-email'], static function () { return true; });
        self::assertSame('no_recipients', $m->send(['subject' => 's', 'body' => 'b', 'json' => '{}']));
    }

    public function testVaultDenialRaisesAlarmWithCorrelationId(): void
    {
        $f = Fixture::vault();
        $f['vault']->put(new AccessContext('wp:5', 5, ['subscriber'], AccessContext::SELF), 5, 'profile', 'x');
        $ctx = new AccessContext('wp:6', 6, ['subscriber'], AccessContext::SELF, 'corr-123');
        try {
            $f['vault']->get($ctx, 5, 'profile');
        } catch (\Throwable $e) {
        }
        $inc = $f['alarm']->listIncidents()[0];
        self::assertSame('corr-123', $inc['correlation_id']);
        self::assertSame('1', (string) $f['db']->query("SELECT COUNT(*) FROM stv_audit WHERE correlation_id = 'corr-123' AND decision = 'deny'")->fetchColumn());
    }
}
