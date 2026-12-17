<?php
/**
 * TEST FIXTURE: local alarm webhook receiver. Verifies the HMAC signature and
 * appends one JSON line per request to $ST_WEBHOOK_LOG. Returns 500 while the
 * file $ST_WEBHOOK_LOG.fail exists (delivery-failure tests).
 */
$log = getenv('ST_WEBHOOK_LOG') ?: '/tmp/st-webhook.log';
$secret = 'test-only-webhook-secret-0123456789abcdef';
$body = (string) file_get_contents('php://input');
$ts = $_SERVER['HTTP_X_SORSTALI_TIMESTAMP'] ?? '';
$sig = $_SERVER['HTTP_X_SORSTALI_SIGNATURE'] ?? '';
$valid = hash_equals('sha256=' . hash_hmac('sha256', $ts . '.' . $body, $secret), $sig) && abs(time() - (int) $ts) < 300;
if (is_file($log . '.fail')) {
    http_response_code(500);
    exit;
}
file_put_contents($log, json_encode(['signature_valid' => $valid, 'body' => json_decode($body, true)]) . "\n", FILE_APPEND | LOCK_EX);
http_response_code($valid ? 202 : 401);
