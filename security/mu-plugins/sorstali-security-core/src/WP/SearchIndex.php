<?php
declare(strict_types=1);

namespace SorsTali\Security\WP;

use SorsTali\Security\Vault\AccessContext;

/**
 * Exact-match admin search over encrypted profiles, via keyed blind indexes
 * (HMAC). Replaces the 0.9.38 SQL LIKE over the serialized profile, which
 * cannot work once the profile is encrypted.
 *
 * Leakage accepted and documented: equal tokens are linkable inside the index
 * (two members with the same surname share a token). Only exact tokens are
 * indexed: no substrings, no birth dates, no orientation or questionnaire data.
 */
final class SearchIndex
{
    public static function normalize(string $s): string
    {
        $s = mb_strtolower(trim($s), 'UTF-8');
        return function_exists('remove_accents') ? remove_accents($s) : $s;
    }

    /** @param array<string,mixed> $profile */
    public static function update(int $userId, array $profile): void
    {
        $names = [];
        foreach (['full_name', 'display_name'] as $k) {
            foreach (preg_split('/[\s,.-]+/u', (string) ($profile[$k] ?? ''), -1, PREG_SPLIT_NO_EMPTY) ?: [] as $t) {
                if (mb_strlen($t) >= 2) {
                    $names[] = self::normalize($t);
                }
            }
        }
        $phone = preg_replace('/[^0-9+]/', '', (string) ($profile['phone'] ?? ''));
        $vault = Services::vault();
        $vault->setBlindIndex($userId, 'name', $names);
        $vault->setBlindIndex($userId, 'phone', $phone !== '' ? [$phone] : []);
    }

    /** @return int[] */
    public static function search(string $term): array
    {
        $term = trim($term);
        if ($term === '' || !Services::configured()) {
            return [];
        }
        $ctx = new AccessContext('wp:' . get_current_user_id(), get_current_user_id(), (array) wp_get_current_user()->roles,
            AccessContext::MODERATION, Context::correlationId());
        $vault = Services::vault();
        $phone = preg_replace('/[^0-9+]/', '', $term);
        $ids = [];
        if (strlen((string) $phone) >= 8 && $phone[0] === '+') {
            $ids = $vault->searchBlindIndex($ctx, 'phone', (string) $phone);
        }
        $tokens = preg_split('/\s+/u', $term, -1, PREG_SPLIT_NO_EMPTY) ?: [];
        $sets = [];
        foreach (array_slice($tokens, 0, 4) as $t) {
            $sets[] = $vault->searchBlindIndex($ctx, 'name', self::normalize($t));
        }
        if ($sets) {
            $ids = array_merge($ids, count($sets) > 1 ? array_values(array_intersect(...$sets)) : $sets[0]);
        }
        return array_values(array_unique(array_map('intval', $ids)));
    }
}
