<?php
declare(strict_types=1);

namespace SorsTali\Security\Tests\Unit;

use PHPUnit\Framework\TestCase;
use SorsTali\Security\Crypto\FileKeyProvider;
use SorsTali\Security\Tests\Support\Fixture;
use SorsTali\Security\Vault\AccessContext;
use SorsTali\Security\Vault\Vault;
use SorsTali\Security\Vault\VaultException;

/** Per-conversation chat encryption (pair chat, support chat). Synthetic data only. */
final class ChannelTest extends TestCase
{
    private static function chat(int $id, array $roles = ['subscriber']): AccessContext
    {
        return new AccessContext('wp:' . $id, $id, $roles, AccessContext::CHAT);
    }

    private static function denied(callable $fn, string $reason): void
    {
        try {
            $fn();
            self::fail('expected denial: ' . $reason);
        } catch (VaultException $e) {
            self::assertSame($reason, $e->getMessage());
        }
    }

    public function testParticipantsRoundTripAndCiphertextAtRest(): void
    {
        $f = Fixture::vault();
        $sealed = $f['vault']->channelSeal(self::chat(1), 'pair:10', [1, 2], 'pair|10|1', 'Szia, teszt üzenet');
        self::assertTrue(Vault::isSealedMessage($sealed));
        self::assertStringNotContainsString('teszt', $sealed);
        self::assertSame('Szia, teszt üzenet', $f['vault']->channelOpen(self::chat(2), 'pair:10', [1, 2], 'pair|10|1', $sealed));
        self::assertSame('Szia, teszt üzenet', $f['vault']->channelOpen(self::chat(1), 'pair:10', [1, 2], 'pair|10|1', $sealed));
    }

    public function testEachConversationHasItsOwnKey(): void
    {
        $f = Fixture::vault();
        $f['vault']->channelSeal(self::chat(1), 'pair:10', [1, 2], 'b', 'x');
        $f['vault']->channelSeal(self::chat(1), 'pair:11', [1, 3], 'b', 'x');
        $rows = $f['db']->query('SELECT c.channel_uuid, d.wrapped FROM stv_channels c JOIN stv_deks d ON d.subject_uuid = c.channel_uuid')
            ->fetchAll(\PDO::FETCH_ASSOC);
        self::assertCount(2, $rows);
        $keys = new FileKeyProvider($f['keyring']);
        $k1 = $keys->unwrap('k1', $rows[0]['wrapped'], Vault::dekAad($rows[0]['channel_uuid'], 1));
        $k2 = $keys->unwrap('k1', $rows[1]['wrapped'], Vault::dekAad($rows[1]['channel_uuid'], 1));
        self::assertNotSame($k1, $k2);
    }

    public function testNonParticipantIsAlwaysDeniedEvenInMonitorMode(): void
    {
        $f = Fixture::vault(Vault::MODE_MONITOR);
        $sealed = $f['vault']->channelSeal(self::chat(1), 'pair:10', [1, 2], 'pair|10|1', 'titok');
        self::denied(function () use ($f, $sealed) {
            $f['vault']->channelOpen(self::chat(3), 'pair:10', [1, 2], 'pair|10|1', $sealed);
        }, 'not_participant');
        self::denied(function () use ($f) {
            $f['vault']->channelSeal(self::chat(3), 'pair:10', [1, 2], 'pair|10|3', 'beírás');
        }, 'not_participant');
        // staff are not participants of pair chats either
        self::denied(function () use ($f, $sealed) {
            $f['vault']->channelOpen(self::chat(9, ['administrator']), 'pair:10', [1, 2], 'pair|10|1', $sealed);
        }, 'not_participant');
        $types = array_column($f['alarm']->listIncidents(20), 'type');
        self::assertContains('POLICY_VIOLATION', $types);
    }

    public function testOtherPurposesCannotOpenChats(): void
    {
        $f = Fixture::vault();
        $sealed = $f['vault']->channelSeal(self::chat(1), 'pair:10', [1, 2], 'b', 'titok');
        foreach ([AccessContext::SELF, AccessContext::MODERATION, AccessContext::MATCHING, AccessContext::PAIR_VIEW] as $purpose) {
            self::denied(function () use ($f, $sealed, $purpose) {
                $f['vault']->channelOpen(new AccessContext('wp:1', 1, ['administrator'], $purpose), 'pair:10', [1, 2], 'b', $sealed);
            }, 'chat_purpose_required');
        }
        self::denied(function () use ($f, $sealed) {
            $f['vault']->channelOpen(AccessContext::system('cron'), 'pair:10', [1, 2], 'b', $sealed);
        }, 'chat_purpose_required');
    }

    public function testSingleParticipantListIsRejected(): void
    {
        $f = Fixture::vault();
        self::denied(function () use ($f) {
            $f['vault']->channelSeal(self::chat(1), 'pair:10', [1], 'b', 'x');
        }, 'not_participant');
    }

    public function testMessageMovedToAnotherConversationFails(): void
    {
        $f = Fixture::vault();
        $sealed = $f['vault']->channelSeal(self::chat(1), 'pair:10', [1, 2], 'pair|10|1', 'titok');
        $f['vault']->channelSeal(self::chat(1), 'pair:11', [1, 3], 'pair|11|1', 'másik');
        self::denied(function () use ($f, $sealed) {
            $f['vault']->channelOpen(self::chat(1), 'pair:11', [1, 3], 'pair|11|1', $sealed);
        }, 'message_rejected');
    }

    public function testReattributedAuthorFails(): void
    {
        $f = Fixture::vault();
        $sealed = $f['vault']->channelSeal(self::chat(1), 'pair:10', [1, 2], 'pair|10|1', 'én írtam');
        self::denied(function () use ($f, $sealed) {
            $f['vault']->channelOpen(self::chat(2), 'pair:10', [1, 2], 'pair|10|2', $sealed);
        }, 'message_rejected');
    }

    public function testTamperedCiphertextAndFormatAreRejected(): void
    {
        $f = Fixture::vault();
        $sealed = $f['vault']->channelSeal(self::chat(1), 'pair:10', [1, 2], 'b', 'titok');
        [$p, $v, $b64] = explode(':', $sealed, 3);
        $raw = base64_decode($b64);
        $raw[strlen($raw) - 1] = $raw[strlen($raw) - 1] ^ "\x01";
        self::denied(function () use ($f, $p, $v, $raw) {
            $f['vault']->channelOpen(self::chat(1), 'pair:10', [1, 2], 'b', $p . ':' . $v . ':' . base64_encode($raw));
        }, 'message_rejected');
        self::denied(function () use ($f) {
            $f['vault']->channelOpen(self::chat(1), 'pair:10', [1, 2], 'b', 'stc1:1:%%%');
        }, 'channel_format');
        self::denied(function () use ($f) {
            $f['vault']->channelSeal(self::chat(1), 'pair:abc', [1, 2], 'b', 'x');
        }, 'bad_channel');
    }

    public function testRotationKeepsOldMessagesReadable(): void
    {
        $f = Fixture::vault();
        $old = $f['vault']->channelSeal(self::chat(1), 'support:5', [5, 1], 'b', 'régi');
        self::assertSame(2, $f['vault']->channelRotate('support:5', 'system:test'));
        $new = $f['vault']->channelSeal(self::chat(1), 'support:5', [5, 1], 'b', 'új');
        self::assertStringStartsWith('stc1:2:', $new);
        self::assertSame('régi', $f['vault']->channelOpen(self::chat(5), 'support:5', [5, 1], 'b', $old));
        self::assertSame('új', $f['vault']->channelOpen(self::chat(5), 'support:5', [5, 1], 'b', $new));
    }

    public function testKekRotationRewrapsConversationKeys(): void
    {
        $f = Fixture::vault();
        $sealed = $f['vault']->channelSeal(self::chat(1), 'pair:10', [1, 2], 'b', 'titok');
        FileKeyProvider::addKek($f['keyring'], 'k2');
        $vault = new Vault($f['db'], new FileKeyProvider($f['keyring']), new \SorsTali\Security\Vault\Policy(static function () {
            return false;
        }), $f['audit']);
        $vault->rewrapAll('system:test');
        self::assertSame(0, (int) $f['db']->query("SELECT COUNT(*) FROM stv_deks WHERE kek_id <> 'k2'")->fetchColumn());
        self::assertSame('titok', $vault->channelOpen(self::chat(2), 'pair:10', [1, 2], 'b', $sealed));
    }

    public function testShredMakesConversationUnreadable(): void
    {
        $f = Fixture::vault();
        $sealed = $f['vault']->channelSeal(self::chat(1), 'pair:10', [1, 2], 'b', 'titok');
        self::assertTrue($f['vault']->channelShred('pair:10', 'system:test'));
        self::assertSame(0, (int) $f['db']->query("SELECT COUNT(*) FROM stv_deks WHERE wrapped IS NOT NULL")->fetchColumn());
        self::denied(function () use ($f, $sealed) {
            $f['vault']->channelOpen(self::chat(1), 'pair:10', [1, 2], 'b', $sealed);
        }, 'channel_shredded');
        self::denied(function () use ($f) {
            $f['vault']->channelSeal(self::chat(1), 'pair:10', [1, 2], 'b', 'új');
        }, 'channel_shredded');
    }

    public function testLockdownBlocksChatButMigrationContinues(): void
    {
        $f = Fixture::vault();
        $sealed = $f['vault']->channelSeal(self::chat(1), 'pair:10', [1, 2], 'b', 'titok');
        $f['vault']->setLockdown(true);
        self::denied(function () use ($f, $sealed) {
            $f['vault']->channelOpen(self::chat(1), 'pair:10', [1, 2], 'b', $sealed);
        }, 'lockdown');
        self::assertSame('titok', $f['vault']->channelOpen(AccessContext::system('cli', AccessContext::MIGRATION), 'pair:10', [], 'b', $sealed));
    }

    public function testBulkConversationReadsAreLimited(): void
    {
        $f = Fixture::vault(Vault::MODE_ENFORCE, [AccessContext::CHAT => 3]);
        $sealed = [];
        for ($i = 1; $i <= 4; $i++) {
            $sealed[$i] = $f['vault']->channelSeal(self::chat(1), 'support:' . (100 + $i), [100 + $i, 1], 'b', 'x');
        }
        for ($i = 1; $i <= 3; $i++) {
            $f['vault']->channelOpen(self::chat(1), 'support:' . (100 + $i), [100 + $i, 1], 'b', $sealed[$i]);
        }
        self::denied(function () use ($f, $sealed) {
            $f['vault']->channelOpen(self::chat(1), 'support:104', [104, 1], 'b', $sealed[4]);
        }, 'quota_exceeded');
        self::assertContains('BULK_SENSITIVE_READ', array_column($f['alarm']->listIncidents(20), 'type'));
    }

    public function testAuditIsPerConversationNotPerMessageAndHasNoText(): void
    {
        $f = Fixture::vault();
        $s = [];
        for ($i = 0; $i < 5; $i++) {
            $s[] = $f['vault']->channelSeal(self::chat(1), 'pair:10', [1, 2], 'b', 'üzenet ' . $i);
        }
        foreach ($s as $x) {
            $f['vault']->channelOpen(self::chat(1), 'pair:10', [1, 2], 'b', $x);
        }
        $rows = $f['db']->query("SELECT action, detail FROM stv_audit WHERE action LIKE 'chat:%'")->fetchAll(\PDO::FETCH_ASSOC);
        self::assertCount(2, $rows);
        self::assertStringNotContainsString('üzenet', json_encode($rows, JSON_UNESCAPED_UNICODE));
        self::assertTrue($f['audit']->verify()['ok']);
    }
}
