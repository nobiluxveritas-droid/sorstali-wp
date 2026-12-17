<?php
declare(strict_types=1);

namespace SorsTali\Security\Alarm;

interface Channel
{
    public function name(): string;

    /**
     * @param array<string,string> $message Already redacted: subject, body, json.
     * @return true|string true on accepted delivery, otherwise a short error code.
     */
    public function send(array $message);
}
