<?php
declare(strict_types=1);

namespace SorsTali\Security\Alarm;

/**
 * Generic HTTPS webhook (e.g. an external alerting/push/SMS gateway or an
 * independent collector). The body is JSON, signed with HMAC-SHA256 over
 * "timestamp.body" so the receiver can reject forged or replayed alerts.
 * The URL and secret come from server configuration, never from the database.
 */
final class WebhookChannel implements Channel
{
    /** @var string */
    private $name;
    /** @var string */
    private $url;
    /** @var string */
    private $secret;
    /** @var callable(string,array<string,string>,string,int):int */
    private $http;

    public function __construct(string $name, string $url, string $secret, callable $http)
    {
        $scheme = parse_url($url, PHP_URL_SCHEME);
        $host = (string) parse_url($url, PHP_URL_HOST);
        $local = in_array($host, ['127.0.0.1', 'localhost', '::1'], true);
        if (!($scheme === 'https' || ($scheme === 'http' && $local)) || strlen($secret) < 32) {
            throw new \InvalidArgumentException('webhook_config_invalid');
        }
        $this->name = $name;
        $this->url = $url;
        $this->secret = $secret;
        $this->http = $http;
    }

    public function name(): string
    {
        return $this->name;
    }

    public function send(array $message)
    {
        $body = $message['json'];
        $ts = (string) time();
        $sig = hash_hmac('sha256', $ts . '.' . $body, $this->secret);
        try {
            $status = ($this->http)($this->url, [
                'Content-Type' => 'application/json',
                'X-SorsTali-Timestamp' => $ts,
                'X-SorsTali-Signature' => 'sha256=' . $sig,
            ], $body, 5);
        } catch (\Throwable $e) {
            return 'transport_error';
        }
        return $status >= 200 && $status < 300 ? true : 'http_' . $status;
    }
}
