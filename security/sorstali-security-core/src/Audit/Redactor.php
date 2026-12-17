<?php
declare(strict_types=1);

namespace SorsTali\Security\Audit;

/**
 * Removes personal data and secrets from text that goes to logs or alerts.
 * Defense in depth only: callers must not put personal data in log fields in
 * the first place (audit details are also restricted to an allowlist).
 */
final class Redactor
{
    public static function text(string $s, int $max = 200): string
    {
        $patterns = [
            '/[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}/i' => '[email]',
            '/\+?\d[\d\s().-]{7,}\d/' => '[phone]',
            '/\b(?:\d{1,3}\.){3}\d{1,3}\b/' => '[ip]',
            '/\b(?:[A-F0-9]{1,4}:){2,7}[A-F0-9]{1,4}\b/i' => '[ip]',
            '/\b(?:wordpress_(?:logged_in|sec)?_[a-f0-9]{32})=[^;\s]+/i' => '[cookie]',
            '/\b(?:bearer|basic)\s+[A-Za-z0-9._~+\/=-]{8,}/i' => '[credential]',
            '/[A-Za-z0-9+\/_-]{32,}={0,2}/' => '[token]',
        ];
        $s = preg_replace(array_keys($patterns), array_values($patterns), $s) ?? '';
        $s = preg_replace('/[\x00-\x1F\x7F]/u', ' ', $s) ?? '';
        return mb_substr($s, 0, $max);
    }

    /** Truncated IP for display: 203.0.113.x / 2001:db8:abcd::/48. */
    public static function ip(string $ip): string
    {
        if (filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4)) {
            return preg_replace('/\.\d+$/', '.x', $ip) ?? '';
        }
        if (filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV6)) {
            $parts = explode(':', inet_ntop(inet_pton($ip)) ?: '');
            return implode(':', array_slice($parts, 0, 3)) . '::/48';
        }
        return '';
    }

    /**
     * Audit/alert detail: only allowlisted keys with short scalar values.
     *
     * @param array<string,mixed> $detail
     * @return array<string,string|int|bool>
     */
    public static function detail(array $detail): array
    {
        $allowed = ['field', 'fields', 'route', 'method', 'status', 'reason', 'count', 'limit', 'window',
            'kek_id', 'dek_version', 'mode', 'component', 'file', 'plugin', 'role', 'old_role', 'host',
            'slot', 'purpose', 'code', 'option', 'channel', 'attempt', 'ip_prefix', 'pair', 'subjects'];
        $out = [];
        foreach ($detail as $k => $v) {
            if (!in_array($k, $allowed, true)) {
                continue;
            }
            if (is_bool($v) || is_int($v)) {
                $out[$k] = $v;
            } elseif (is_string($v)) {
                $out[$k] = self::text($v, 120);
            } elseif (is_array($v)) {
                $out[$k] = self::text(implode(',', array_map('strval', array_filter($v, 'is_scalar'))), 120);
            }
        }
        return $out;
    }
}
