<?php
declare(strict_types=1);

namespace SorsTali\Security\Crypto;

/**
 * Source of Key Encryption Keys (KEK) and the blind-index key.
 *
 * Variant A: FileKeyProvider (keyring file outside the web root, same OS user
 * as WordPress - NOT independent key management).
 * Variant B: an implementation that calls an external KMS / vault service, so
 * raw KEKs never enter the WordPress PHP process.
 */
interface KeyProvider
{
    /** Identifier of the KEK used for new wraps. */
    public function activeKekId(): string;

    /** Wrap (encrypt) a DEK under the given KEK. */
    public function wrap(string $kekId, string $dek, string $aad): string;

    /** Unwrap a DEK. Throws CryptoException on failure. */
    public function unwrap(string $kekId, string $wrapped, string $aad): string;

    /** @return string[] KEK ids that can still unwrap (active + retired-but-kept). */
    public function kekIds(): array;

    /** Keyed hash for blind indexes; the key never leaves the provider in variant B. */
    public function blindIndex(string $domain, string $value): string;
}
