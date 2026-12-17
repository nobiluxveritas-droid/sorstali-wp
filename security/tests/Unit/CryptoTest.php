<?php
declare(strict_types=1);

namespace SorsTali\Security\Tests\Unit;

use PHPUnit\Framework\TestCase;
use SorsTali\Security\Crypto\Aead;
use SorsTali\Security\Crypto\CryptoException;
use SorsTali\Security\Crypto\FileKeyProvider;
use SorsTali\Security\Tests\Support\Fixture;

final class CryptoTest extends TestCase
{
    public function testRoundTrip(): void
    {
        $k = Aead::keygen();
        $ct = Aead::encrypt('szintetikus adat', 'aad', $k);
        self::assertSame('szintetikus adat', Aead::decrypt($ct, 'aad', $k));
        self::assertStringNotContainsString('szintetikus', $ct);
    }

    public function testNonceIsRandomPerEncryption(): void
    {
        $k = Aead::keygen();
        self::assertNotSame(Aead::encrypt('x', 'a', $k), Aead::encrypt('x', 'a', $k));
    }

    /** @return array<string,array{0:callable}> */
    public function tamperCases(): array
    {
        return [
            'flip ciphertext byte' => [static function (string $c) { $c[40] = chr(ord($c[40]) ^ 1); return $c; }],
            'flip nonce byte' => [static function (string $c) { $c[5] = chr(ord($c[5]) ^ 1); return $c; }],
            'flip version byte' => [static function (string $c) { $c[2] = chr(2); return $c; }],
            'truncate' => [static function (string $c) { return substr($c, 0, -1); }],
            'empty' => [static function (string $c) { return ''; }],
            'append' => [static function (string $c) { return $c . 'x'; }],
        ];
    }

    /** @dataProvider tamperCases */
    public function testManipulatedCiphertextIsRejected(callable $mutate): void
    {
        $k = Aead::keygen();
        $ct = $mutate(Aead::encrypt(str_repeat('A', 64), 'aad', $k));
        $this->expectException(CryptoException::class);
        Aead::decrypt($ct, 'aad', $k);
    }

    public function testWrongKeyIsRejected(): void
    {
        $ct = Aead::encrypt('x', 'aad', Aead::keygen());
        $this->expectException(CryptoException::class);
        Aead::decrypt($ct, 'aad', Aead::keygen());
    }

    public function testWrongContextIsRejected(): void
    {
        $k = Aead::keygen();
        $ct = Aead::encrypt('x', Aead::aad('user-a', 'profile'), $k);
        $this->expectException(CryptoException::class);
        Aead::decrypt($ct, Aead::aad('user-b', 'profile'), $k);
    }

    public function testAadIsUnambiguous(): void
    {
        self::assertNotSame(Aead::aad('a|b', 'c'), Aead::aad('a', 'b|c'));
        self::assertNotSame(Aead::aad('ab', 'c'), Aead::aad('a', 'bc'));
    }

    public function testInvalidKeyLengthRejected(): void
    {
        $this->expectException(CryptoException::class);
        Aead::encrypt('x', '', 'short');
    }

    public function testKeyringRequiresStrictPermissions(): void
    {
        $path = Fixture::keyring();
        chmod($path, 0644);
        $this->expectException(CryptoException::class);
        $this->expectExceptionMessage('keyring_permissions');
        new FileKeyProvider($path);
    }

    public function testKeyringRejectedInsideWebRoot(): void
    {
        $root = Fixture::tempDir('webroot');
        $path = $root . '/keyring.json';
        FileKeyProvider::create($path);
        $this->expectExceptionMessage('keyring_inside_webroot');
        new FileKeyProvider($path, $root);
    }

    public function testKeyringRejectsSymlink(): void
    {
        $path = Fixture::keyring();
        $link = dirname($path) . '/link.json';
        symlink($path, $link);
        $this->expectExceptionMessage('keyring_missing');
        new FileKeyProvider($link);
    }

    public function testKekRotationKeepsOldKeyUntilRetired(): void
    {
        $path = Fixture::keyring();
        $p1 = new FileKeyProvider($path);
        $wrapped = $p1->wrap('k1', str_repeat("\x01", 32), 'ctx');
        FileKeyProvider::addKek($path, 'k2');
        $p2 = new FileKeyProvider($path);
        self::assertSame('k2', $p2->activeKekId());
        self::assertSame(str_repeat("\x01", 32), $p2->unwrap('k1', $wrapped, 'ctx'));
        FileKeyProvider::retireKek($path, 'k1');
        $p3 = new FileKeyProvider($path);
        $this->expectException(CryptoException::class);
        $p3->unwrap('k1', $wrapped, 'ctx');
    }

    public function testActiveKekCannotBeRetired(): void
    {
        $path = Fixture::keyring();
        $this->expectException(CryptoException::class);
        FileKeyProvider::retireKek($path, 'k1');
    }

    public function testBlindIndexIsDeterministicAndDomainSeparated(): void
    {
        $p = new FileKeyProvider(Fixture::keyring());
        self::assertSame($p->blindIndex('phone', '+36301234567'), $p->blindIndex('phone', '+36301234567'));
        self::assertNotSame($p->blindIndex('phone', '+36301234567'), $p->blindIndex('name', '+36301234567'));
        self::assertSame(16, strlen($p->blindIndex('phone', 'x')));
    }
}
