<?php
declare(strict_types=1);

namespace SorsTali\Security\Vault;

/**
 * code() values:
 *   denied        - policy refused the operation (caller is not allowed)
 *   unavailable   - keyring/DB/crypto not usable; callers must fail closed
 *   integrity     - stored data failed authentication (manipulated or wrong key)
 *   locked        - subject locked/revoked/shredded or global lockdown
 */
final class VaultException extends \RuntimeException
{
    /** @var string */
    private $reason;

    public function __construct(string $reason, string $message = '', ?\Throwable $previous = null)
    {
        parent::__construct($message !== '' ? $message : $reason, 0, $previous);
        $this->reason = $reason;
    }

    public function reason(): string
    {
        return $this->reason;
    }
}
