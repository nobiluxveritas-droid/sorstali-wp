<?php
declare(strict_types=1);

namespace SorsTali\Security\Crypto;

/**
 * Authenticated encryption with associated data.
 *
 * XChaCha20-Poly1305 (IETF) from libsodium. The 192-bit random nonce makes
 * random nonces safe for the message counts this application will ever see.
 * No home-made primitives: this class only frames libsodium calls.
 *
 * Wire format (binary):  "ST" | version(1 byte) | nonce(24) | ciphertext+tag
 */
final class Aead
{
    public const VERSION = 1;
    private const MAGIC = 'ST';

    public static function available(): bool
    {
        return function_exists('sodium_crypto_aead_xchacha20poly1305_ietf_encrypt');
    }

    public static function keygen(): string
    {
        self::assertAvailable();
        return sodium_crypto_aead_xchacha20poly1305_ietf_keygen();
    }

    public static function encrypt(string $plaintext, string $aad, string $key): string
    {
        self::assertAvailable();
        self::assertKey($key);
        $nonce = random_bytes(SODIUM_CRYPTO_AEAD_XCHACHA20POLY1305_IETF_NPUBBYTES);
        $header = self::MAGIC . chr(self::VERSION);
        // The header is authenticated too, so a version downgrade is detected.
        $ct = sodium_crypto_aead_xchacha20poly1305_ietf_encrypt($plaintext, $header . $aad, $nonce, $key);
        return $header . $nonce . $ct;
    }

    /**
     * @throws CryptoException on any malformed, manipulated or wrong-key input.
     *         Never returns partial data and never falls back to plaintext.
     */
    public static function decrypt(string $blob, string $aad, string $key): string
    {
        self::assertAvailable();
        self::assertKey($key);
        $n = SODIUM_CRYPTO_AEAD_XCHACHA20POLY1305_IETF_NPUBBYTES;
        $min = 3 + $n + SODIUM_CRYPTO_AEAD_XCHACHA20POLY1305_IETF_ABYTES;
        if (strlen($blob) < $min || substr($blob, 0, 2) !== self::MAGIC) {
            throw new CryptoException('malformed_ciphertext');
        }
        $header = substr($blob, 0, 3);
        if (ord($header[2]) !== self::VERSION) {
            throw new CryptoException('unsupported_version');
        }
        $nonce = substr($blob, 3, $n);
        $pt = sodium_crypto_aead_xchacha20poly1305_ietf_decrypt(substr($blob, 3 + $n), $header . $aad, $nonce, $key);
        if ($pt === false) {
            throw new CryptoException('authentication_failed');
        }
        return $pt;
    }

    /** Canonical, unambiguous AAD: length-prefixed parts, so "a|b"+"c" != "a"+"b|c". */
    public static function aad(string ...$parts): string
    {
        $out = '';
        foreach ($parts as $part) {
            $out .= pack('N', strlen($part)) . $part;
        }
        return $out;
    }

    private static function assertAvailable(): void
    {
        if (!self::available()) {
            throw new CryptoException('sodium_unavailable');
        }
    }

    private static function assertKey(string $key): void
    {
        if (strlen($key) !== SODIUM_CRYPTO_AEAD_XCHACHA20POLY1305_IETF_KEYBYTES) {
            throw new CryptoException('invalid_key_length');
        }
    }
}
