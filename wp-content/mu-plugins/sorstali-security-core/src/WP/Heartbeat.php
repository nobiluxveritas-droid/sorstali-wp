<?php
declare(strict_types=1);

namespace SorsTali\Security\WP;

/**
 * Push heartbeat to an external dead-man's-switch monitor. If WordPress, the
 * vault, cron or the alarm outbox stops, the heartbeats stop and the
 * EXTERNAL service raises the alarm - the only way to be alerted when the
 * site itself is down. The payload carries the audit-log chain head, so the
 * monitor can also notice a rewritten audit history.
 */
final class Heartbeat
{
    public static function send(): bool
    {
        $url = (string) Config::get('HEARTBEAT_URL', '');
        $secret = (string) Config::get('HEARTBEAT_SECRET', '');
        if ($url === '' || strlen($secret) < 32 || strpos($url, 'https://') !== 0) {
            return false;
        }
        try {
            $vaultOk = !empty(Services::vault()->health()['ok']);
            $body = json_decode(Services::alarm()->heartbeatPayload(Services::VERSION), true) ?: [];
        } catch (\Throwable $e) {
            $vaultOk = false;
            $body = ['env' => Config::environment(), 'ts' => time()];
        }
        $body['vault_ok'] = $vaultOk;
        $json = (string) wp_json_encode($body);
        $ts = (string) time();
        $r = wp_remote_post($url, ['timeout' => 5, 'redirection' => 0, 'body' => $json, 'headers' => [
            'Content-Type' => 'application/json',
            'X-SorsTali-Timestamp' => $ts,
            'X-SorsTali-Signature' => 'sha256=' . hash_hmac('sha256', $ts . '.' . $json, $secret),
        ]]);
        $ok = !is_wp_error($r) && wp_remote_retrieve_response_code($r) >= 200 && wp_remote_retrieve_response_code($r) < 300;
        if (!$ok) {
            Services::raise('HEARTBEAT_FAILED', 'alarm', 'A külső heartbeat nem ment ki', [], 'heartbeat');
        }
        return $ok;
    }

    /** Cron/CLI job: alarm escalations and retries, quick integrity scan, heartbeat. */
    public static function tick(): array
    {
        $out = ['alarm' => [], 'integrity' => null, 'heartbeat' => false];
        if (!Services::configured()) {
            return $out;
        }
        try {
            $out['alarm'] = Services::alarm()->tick();
            $chain = Services::audit()->verify();
            if (!$chain['ok']) {
                Services::raise('AUDIT_TAMPER', 'audit', 'Az auditnapló hashlánca megszakadt', ['count' => (int) $chain['broken_at']], 'audit-chain');
            }
            $r = Integrity::scan(false);
            $out['integrity'] = array_map('count', $r);
        } catch (\Throwable $e) {
            error_log('[sorstali-security] tick_error');
        }
        $out['heartbeat'] = self::send();
        return $out;
    }
}
