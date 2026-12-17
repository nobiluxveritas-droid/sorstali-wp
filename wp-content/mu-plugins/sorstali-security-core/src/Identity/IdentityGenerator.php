<?php
declare(strict_types=1);

namespace SorsTali\Security\Identity;

/**
 * Internal identifiers created for every member.
 *
 *  - subject id: random 128-bit UUIDv4. Not sequential, not derived from the WP user id.
 *  - internal code: exactly 20 characters from [A-Za-z0-9], CSPRNG, unbiased
 *    (rejection sampling), ~119 bits. It is a reference label only: it is not a
 *    key, not a password and never proof of identity or authorization.
 */
final class IdentityGenerator
{
    public const CODE_LENGTH = 20;
    public const ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789';

    public static function subjectId(): string
    {
        $b = random_bytes(16);
        $b[6] = chr((ord($b[6]) & 0x0f) | 0x40);
        $b[8] = chr((ord($b[8]) & 0x3f) | 0x80);
        $h = bin2hex($b);
        return substr($h, 0, 8) . '-' . substr($h, 8, 4) . '-' . substr($h, 12, 4) . '-' . substr($h, 16, 4) . '-' . substr($h, 20);
    }

    public static function internalCode(): string
    {
        $alphabet = self::ALPHABET;
        $n = strlen($alphabet);            // 62
        $limit = 256 - (256 % $n);         // 248: bytes >= 248 are rejected, so no modulo bias
        $out = '';
        while (strlen($out) < self::CODE_LENGTH) {
            foreach (str_split(random_bytes(32)) as $byte) {
                $v = ord($byte);
                if ($v < $limit) {
                    $out .= $alphabet[$v % $n];
                    if (strlen($out) === self::CODE_LENGTH) {
                        break;
                    }
                }
            }
        }
        return $out;
    }

    public static function isInternalCode(string $code): bool
    {
        return preg_match('/^[A-Za-z0-9]{20}$/D', $code) === 1;
    }

    public static function isSubjectId(string $id): bool
    {
        return preg_match('/^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/D', $id) === 1;
    }
}
