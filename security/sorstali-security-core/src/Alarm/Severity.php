<?php
declare(strict_types=1);

namespace SorsTali\Security\Alarm;

/** Event catalogue with default severities (see INCIDENT_RESPONSE.md for thresholds). */
final class Severity
{
    public const P1 = 'P1';
    public const P2 = 'P2';
    public const P3 = 'P3';
    public const P4 = 'P4';

    /** @var array<string,string> */
    public const DEFAULTS = [
        // P1 - critical
        'VAULT_UNAUTHORIZED_ACCESS' => self::P1,
        'KEY_ACCESS_ANOMALY' => self::P1,
        'BULK_SENSITIVE_READ' => self::P1,
        'DECRYPT_FAILURE_SERIES' => self::P1,
        'AUDIT_TAMPER' => self::P1,
        'PRIVILEGE_ESCALATION' => self::P1,
        'CRITICAL_FILE_CHANGED' => self::P1,
        'PROTECTION_DISABLED' => self::P1,
        'LOCKDOWN_ENGAGED' => self::P1,
        // P2 - high
        'ADMIN_LOGIN_UNUSUAL' => self::P2,
        'TWO_FACTOR_BYPASS_ATTEMPT' => self::P2,
        'PRIVILEGED_ACCOUNT_CHANGED' => self::P2,
        'APP_PASSWORD_CREATED' => self::P2,
        'PLUGIN_CHANGED' => self::P2,
        'BACKUP_FAILED' => self::P2,
        'VULNERABLE_COMPONENT' => self::P2,
        'ALERT_DELIVERY_FAILED' => self::P2,
        'HEARTBEAT_FAILED' => self::P2,
        'BREAK_GLASS_ACCESS' => self::P2,
        'POLICY_VIOLATION' => self::P2,
        'FILE_CHANGED' => self::P2,
        // P3 - medium
        'RATE_LIMITED' => self::P3,
        'LOGIN_FAILURES' => self::P3,
        'FORBIDDEN_OBJECT_ACCESS' => self::P3,
        'UPLOAD_REJECTED' => self::P3,
        'OUTBOUND_UNKNOWN_HOST' => self::P3,
        'CSP_VIOLATION' => self::P4,
        // P4 - info
        'CONFIG_CHANGED' => self::P4,
        'KEY_ROTATED' => self::P4,
        'BACKUP_OK' => self::P4,
        'TEST_ALERT' => self::P4,
    ];

    public static function for(string $type, ?string $override = null): string
    {
        if ($override !== null && in_array($override, [self::P1, self::P2, self::P3, self::P4], true)) {
            return $override;
        }
        return self::DEFAULTS[$type] ?? self::P3;
    }

    /** Seconds during which a repeated event only bumps the counter of the open incident. */
    public static function cooldown(string $severity): int
    {
        return ['P1' => 300, 'P2' => 900, 'P3' => 3600, 'P4' => 86400][$severity] ?? 3600;
    }
}
