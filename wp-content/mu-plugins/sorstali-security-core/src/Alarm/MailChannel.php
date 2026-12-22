<?php
declare(strict_types=1);

namespace SorsTali\Security\Alarm;

/**
 * E-mail channel. In WordPress the mailer is wp_mail (FluentSMTP). It must not
 * be the only channel: if WordPress is down or compromised, it is down too.
 */
final class MailChannel implements Channel
{
    /** @var string[] */
    private $recipients;
    /** @var callable(string[],string,string):bool */
    private $mailer;

    /** @param string[] $recipients */
    public function __construct(array $recipients, callable $mailer)
    {
        $this->recipients = array_values(array_filter($recipients, static function ($r) {
            return is_string($r) && filter_var($r, FILTER_VALIDATE_EMAIL);
        }));
        $this->mailer = $mailer;
    }

    public function name(): string
    {
        return 'email';
    }

    public function send(array $message)
    {
        if (!$this->recipients) {
            return 'no_recipients';
        }
        try {
            return ($this->mailer)($this->recipients, $message['subject'], $message['body']) ? true : 'mail_failed';
        } catch (\Throwable $e) {
            return 'mail_exception';
        }
    }
}
