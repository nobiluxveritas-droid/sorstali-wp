<?php
declare(strict_types=1);

namespace SorsTali\Security\Tests\Unit;

use PHPUnit\Framework\TestCase;
use SorsTali\Security\Crypto\FileKeyProvider;
use SorsTali\Security\Tests\Support\Fixture;
use SorsTali\Security\Vault\AccessContext;
use SorsTali\Security\Vault\Vault;
use SorsTali\Security\Vault\VaultException;

final class VaultTest extends TestCase
{
    private static function self(int $id): AccessContext
    {
        return new AccessContext('wp:' . $id, $id, ['subscriber'], AccessContext::SELF);
    }

    public function testProvisionCreatesIndependentIdentity(): void
    {
        $f = Fixture::vault();
        $a = $f['vault']->provision(101);
        $b = $f['vault']->provision(102);
        self::assertTrue($a['created']);
        self::assertMatchesRegularExpression('/^[A-Za-z0-9]{20}$/D', $a['internal_code']);
        self::assertNotSame($a['subject_uuid'], $b['subject_uuid']);
        self::assertNotSame($a['internal_code'], $b['internal_code']);
        // idempotent
        self::assertSame($a['subject_uuid'], $f['vault']->provision(101)['subject_uuid']);
    }

    public function testEachMemberHasADifferentDek(): void
    {
        $f = Fixture::vault();
        $f['vault']->provision(1);
        $f['vault']->provision(2);
        $rows = $f['db']->query('SELECT wrapped FROM stv_deks')->fetchAll(\PDO::FETCH_COLUMN);
        self::assertCount(2, $rows);
        self::assertNotSame($rows[0], $rows[1]);
        $keys = new FileKeyProvider($f['keyring']);
        $ids = $f['db']->query('SELECT subject_uuid FROM stv_subjects ORDER BY id')->fetchAll(\PDO::FETCH_COLUMN);
        $d1 = $keys->unwrap('k1', $rows[0], Vault::dekAad($ids[0], 1));
        $d2 = $keys->unwrap('k1', $rows[1], Vault::dekAad($ids[1], 1));
        self::assertSame(32, strlen($d1));
        self::assertNotSame($d1, $d2);
    }

    public function testOwnerRoundTripAndCiphertextAtRest(): void
    {
        $f = Fixture::vault();
        $f['vault']->put(self::self(5), 5, 'profile', '{"full_name":"Teszt Elek","phone":"+36301112233"}');
        self::assertSame('{"full_name":"Teszt Elek","phone":"+36301112233"}', $f['vault']->get(self::self(5), 5, 'profile'));
        $raw = implode('', $f['db']->query('SELECT ciphertext FROM stv_records')->fetchAll(\PDO::FETCH_COLUMN));
        self::assertStringNotContainsString('Teszt', $raw);
        self::assertStringNotContainsString('+3630', $raw);
    }

    public function testOtherMemberCannotRead(): void
    {
        $f = Fixture::vault();
        $f['vault']->put(self::self(5), 5, 'profile', 'secret');
        $this->expectException(VaultException::class);
        $f['vault']->get(new AccessContext('wp:6', 6, ['subscriber'], AccessContext::SELF), 5, 'profile');
    }

    public function testOtherMemberCannotWrite(): void
    {
        $f = Fixture::vault();
        $f['vault']->put(self::self(5), 5, 'profile', 'original');
        try {
            $f['vault']->put(new AccessContext('wp:6', 6, ['subscriber'], AccessContext::SELF), 5, 'profile', 'evil');
            self::fail('write accepted');
        } catch (VaultException $e) {
            self::assertSame('denied', $e->reason());
        }
        self::assertSame('original', $f['vault']->get(self::self(5), 5, 'profile'));
    }

    public function testPairViewNeedsApprovedPairAndNeverSeesProof(): void
    {
        $f = Fixture::vault();
        $f['vault']->put(self::self(5), 5, 'introduction', 'hello');
        $f['vault']->putBlob(self::self(5), 5, 'photo:proof', 'jpegbytes');
        $peer = new AccessContext('wp:6', 6, ['subscriber'], AccessContext::PAIR_VIEW);
        try {
            $f['vault']->get($peer, 5, 'introduction');
            self::fail('no pair yet');
        } catch (VaultException $e) {
            self::assertSame('denied', $e->reason());
        }
        $f['pairs']['5-6'] = true;
        self::assertSame('hello', $f['vault']->get($peer, 5, 'introduction'));
        $this->expectException(VaultException::class);
        $f['vault']->getBlob($peer, 5, 'photo:proof');
    }

    public function testMissingOrInvalidPurposeIsDenied(): void
    {
        $f = Fixture::vault();
        $f['vault']->put(self::self(5), 5, 'profile', 'x');
        foreach ([
            new AccessContext('wp:9', 9, ['subscriber'], AccessContext::MODERATION),
            new AccessContext('wp:9', 9, ['administrator'], AccessContext::BREAK_GLASS, '', 'short'),
            new AccessContext('wp:9', 9, ['administrator'], 'bogus'),
            new AccessContext('wp:5', 5, ['subscriber'], AccessContext::DSAR_EXPORT), // no recent auth
            new AccessContext('wp:9', 9, ['administrator'], AccessContext::MIGRATION),
        ] as $ctx) {
            try {
                $f['vault']->get($ctx, 5, 'profile');
                self::fail('allowed: ' . $ctx->purpose);
            } catch (VaultException $e) {
                self::assertSame('denied', $e->reason());
            }
        }
        self::assertGreaterThan(0, (int) $f['db']->query("SELECT COUNT(*) FROM stv_audit WHERE decision = 'deny'")->fetchColumn());
    }

    public function testUnknownFieldIsDenied(): void
    {
        $f = Fixture::vault();
        $this->expectException(VaultException::class);
        $f['vault']->put(self::self(5), 5, '../../etc/passwd', 'x');
    }

    public function testModeratorReadsAreAllowedButVolumeLimited(): void
    {
        $f = Fixture::vault(Vault::MODE_ENFORCE, ['moderation' => 3]);
        for ($i = 1; $i <= 5; $i++) {
            $f['vault']->put(self::self($i), $i, 'profile', 'p' . $i);
        }
        $mod = new AccessContext('wp:99', 99, ['sorstali_moderator'], AccessContext::MODERATION);
        for ($i = 1; $i <= 3; $i++) {
            self::assertSame('p' . $i, $f['vault']->get($mod, $i, 'profile'));
        }
        self::assertSame('p1', $f['vault']->get($mod, 1, 'profile'), 'repeat read of same member is not bulk');
        try {
            $f['vault']->get($mod, 4, 'profile');
            self::fail('quota not enforced');
        } catch (VaultException $e) {
            self::assertSame('locked', $e->reason() === 'denied' ? 'locked' : $e->reason());
        }
        $types = array_column($f['alarm']->listIncidents(), 'type');
        self::assertContains('BULK_SENSITIVE_READ', $types);
        self::assertNotEmpty($f['channel']->sent, 'P1 notified immediately');
        self::assertStringContainsString('[SORSTALI ALARM][P1]', $f['channel']->sent[0]['subject']);
    }

    public function testMonitorModeAllowsButAlerts(): void
    {
        $f = Fixture::vault(Vault::MODE_MONITOR);
        $f['vault']->put(self::self(5), 5, 'profile', 'x');
        self::assertSame('x', $f['vault']->get(new AccessContext('wp:6', 6, ['subscriber'], AccessContext::SELF), 5, 'profile'));
        self::assertSame(1, (int) $f['db']->query("SELECT COUNT(*) FROM stv_audit WHERE decision = 'monitor'")->fetchColumn());
        self::assertContains('FORBIDDEN_OBJECT_ACCESS', array_column($f['alarm']->listIncidents(), 'type'));
    }

    public function testRecordMovedToAnotherMemberIsRejected(): void
    {
        $f = Fixture::vault();
        $f['vault']->put(self::self(5), 5, 'profile', 'five');
        $f['vault']->put(self::self(6), 6, 'profile', 'six');
        $u = $f['db']->query('SELECT subject_uuid FROM stv_subjects ORDER BY id')->fetchAll(\PDO::FETCH_COLUMN);
        // Attacker with DB write access copies member 5's ciphertext into member 6's row.
        $ct5 = $f['db']->query("SELECT ciphertext FROM stv_records WHERE subject_uuid = '{$u[0]}'")->fetchColumn();
        $st = $f['db']->prepare('UPDATE stv_records SET ciphertext = ? WHERE subject_uuid = ?');
        $st->execute([$ct5, $u[1]]);
        try {
            $f['vault']->get(self::self(6), 6, 'profile');
            self::fail('swapped record accepted');
        } catch (VaultException $e) {
            self::assertSame('integrity', $e->reason());
        }
        self::assertContains('DECRYPT_FAILURE_SERIES', array_column($f['alarm']->listIncidents(), 'type'));
    }

    public function testRecordMovedToAnotherFieldIsRejected(): void
    {
        $f = Fixture::vault();
        $f['vault']->put(self::self(5), 5, 'profile', 'p');
        $f['vault']->put(self::self(5), 5, 'introduction', 'i');
        $ct = $f['db']->query("SELECT ciphertext FROM stv_records WHERE field = 'profile'")->fetchColumn();
        $st = $f['db']->prepare("UPDATE stv_records SET ciphertext = ? WHERE field = 'introduction'");
        $st->execute([$ct]);
        $this->expectException(VaultException::class);
        $f['vault']->get(self::self(5), 5, 'introduction');
    }

    public function testWrongKeyringIsRejectedAndNeverReturnsPlaintext(): void
    {
        $f = Fixture::vault();
        $f['vault']->put(self::self(5), 5, 'profile', 'p');
        $other = Fixture::keyring(); // different random KEK with the same id "k1"
        $v2 = new Vault($f['db'], new FileKeyProvider($other), new \SorsTali\Security\Vault\Policy(static function () { return false; }),
            $f['audit'], $f['alarm']);
        try {
            $v2->get(self::self(5), 5, 'profile');
            self::fail('decrypted with wrong KEK');
        } catch (VaultException $e) {
            self::assertSame('integrity', $e->reason());
        }
        self::assertContains('KEY_ACCESS_ANOMALY', array_column($f['alarm']->listIncidents(), 'type'));
    }

    public function testDekRotationReencryptsAndDestroysOldKey(): void
    {
        $f = Fixture::vault();
        $f['vault']->put(self::self(5), 5, 'profile', 'p');
        $f['vault']->putBlob(self::self(5), 5, 'photo:profile', 'JPEGDATA');
        $before = $f['db']->query("SELECT ciphertext FROM stv_records WHERE field = 'profile'")->fetchColumn();
        self::assertSame(2, $f['vault']->rotateDek(5, 'test'));
        $after = $f['db']->query("SELECT ciphertext FROM stv_records WHERE field = 'profile'")->fetchColumn();
        self::assertNotSame($before, $after);
        self::assertSame('p', $f['vault']->get(self::self(5), 5, 'profile'));
        self::assertSame('JPEGDATA', $f['vault']->getBlob(self::self(5), 5, 'photo:profile'));
        self::assertSame([null], $f['db']->query('SELECT wrapped FROM stv_deks WHERE dek_version = 1')->fetchAll(\PDO::FETCH_COLUMN));
        self::assertSame('destroyed', $f['db']->query('SELECT status FROM stv_deks WHERE dek_version = 1')->fetchColumn());
    }

    public function testKekRotationRewrapsAllDeks(): void
    {
        $f = Fixture::vault();
        for ($i = 1; $i <= 4; $i++) {
            $f['vault']->put(self::self($i), $i, 'profile', 'p' . $i);
        }
        FileKeyProvider::addKek($f['keyring'], 'k2');
        $v2 = new Vault($f['db'], new FileKeyProvider($f['keyring']), new \SorsTali\Security\Vault\Policy(static function () { return false; }),
            $f['audit'], $f['alarm']);
        self::assertSame(['rewrapped' => 4, 'failed' => 0], $v2->rewrapAll('test'));
        FileKeyProvider::retireKek($f['keyring'], 'k1');
        $v3 = new Vault($f['db'], new FileKeyProvider($f['keyring']), new \SorsTali\Security\Vault\Policy(static function () { return false; }),
            $f['audit'], $f['alarm']);
        for ($i = 1; $i <= 4; $i++) {
            self::assertSame('p' . $i, $v3->get(self::self($i), $i, 'profile'));
        }
        self::assertSame(['k2'], array_values(array_unique($f['db']->query('SELECT kek_id FROM stv_deks')->fetchAll(\PDO::FETCH_COLUMN))));
    }

    public function testShredMakesDataUnrecoverable(): void
    {
        $f = Fixture::vault();
        $f['vault']->put(self::self(5), 5, 'profile', 'p');
        $f['vault']->putBlob(self::self(5), 5, 'photo:profile', 'JPEG');
        self::assertNotEmpty(glob($f['blobs'] . '/*/*.bin'));
        self::assertTrue($f['vault']->shred(5, 'test'));
        self::assertSame(0, (int) $f['db']->query('SELECT COUNT(*) FROM stv_deks WHERE wrapped IS NOT NULL')->fetchColumn());
        self::assertSame(0, (int) $f['db']->query('SELECT COUNT(*) FROM stv_records WHERE ciphertext IS NOT NULL')->fetchColumn());
        self::assertEmpty(glob($f['blobs'] . '/*/*.bin'));
        self::assertNull($f['vault']->subjectByWpId(5));
        // a new account that reuses the WP id gets a fresh identity
        self::assertTrue($f['vault']->provision(5)['created']);
    }

    public function testLockedSubjectAndLockdown(): void
    {
        $f = Fixture::vault();
        $f['vault']->put(self::self(5), 5, 'profile', 'p');
        $f['vault']->setSubjectStatus(5, 'locked', 'test');
        try {
            $f['vault']->get(self::self(5), 5, 'profile');
            self::fail('locked subject readable');
        } catch (VaultException $e) {
            self::assertSame('locked', $e->reason());
        }
        $f['vault']->setSubjectStatus(5, 'active', 'test');
        $f['vault']->setLockdown(true);
        self::assertSame('p', $f['vault']->get(self::self(5), 5, 'profile'), 'owner can still read own data');
        $f['pairs']['5-6'] = true;
        $this->expectException(VaultException::class);
        $f['vault']->get(new AccessContext('wp:6', 6, ['subscriber'], AccessContext::PAIR_VIEW), 5, 'profile');
    }

    public function testBlobSwapAndRollbackDetected(): void
    {
        $f = Fixture::vault();
        $f['vault']->putBlob(self::self(5), 5, 'photo:profile', 'OLD');
        $file = glob($f['blobs'] . '/*/*.bin')[0];
        $old = file_get_contents($file);
        $f['vault']->putBlob(self::self(5), 5, 'photo:profile', 'NEW');
        file_put_contents($file, $old); // attacker restores the older file
        $this->expectException(VaultException::class);
        $f['vault']->getBlob(self::self(5), 5, 'photo:profile');
    }

    public function testDsarExportNeedsRecentAuth(): void
    {
        $f = Fixture::vault();
        $f['vault']->put(self::self(5), 5, 'profile', 'p');
        $f['vault']->put(self::self(5), 5, 'introduction', 'i');
        $ctx = new AccessContext('wp:5', 5, ['subscriber'], AccessContext::DSAR_EXPORT, '', '', true);
        self::assertSame(['introduction' => 'i', 'profile' => 'p'], $f['vault']->export($ctx, 5));
    }

    public function testBlindIndexSearchStaffOnly(): void
    {
        $f = Fixture::vault();
        $f['vault']->provision(5);
        $f['vault']->setBlindIndex(5, 'phone', ['+36301112233']);
        $mod = new AccessContext('wp:99', 99, ['sorstali_moderator'], AccessContext::MODERATION);
        self::assertSame([5], $f['vault']->searchBlindIndex($mod, 'phone', '+36301112233'));
        self::assertSame([], $f['vault']->searchBlindIndex($mod, 'phone', '+36309999999'));
        $raw = implode('', $f['db']->query('SELECT token FROM stv_blind_index')->fetchAll(\PDO::FETCH_COLUMN));
        self::assertStringNotContainsString('3630', $raw);
        $this->expectException(VaultException::class);
        $f['vault']->searchBlindIndex(self::self(7), 'phone', '+36301112233');
    }

    public function testHealth(): void
    {
        $f = Fixture::vault();
        self::assertTrue($f['vault']->health()['ok']);
    }
}
