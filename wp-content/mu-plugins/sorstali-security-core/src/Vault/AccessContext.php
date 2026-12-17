<?php
declare(strict_types=1);

namespace SorsTali\Security\Vault;

/**
 * Who is asking, and why. Built by the Security Core from the *server-side*
 * session (never from request parameters).
 */
final class AccessContext
{
    public const SELF = 'self';
    public const PAIR_VIEW = 'pair_view';
    public const MODERATION = 'moderation';
    public const MATCHING = 'matching';
    public const SYSTEM = 'system';
    public const DSAR_EXPORT = 'dsar_export';
    public const BREAK_GLASS = 'break_glass';
    public const MIGRATION = 'migration';
    public const REGISTRATION = 'registration';
    /** Reading/writing a conversation the actor takes part in (pair chat, support chat). */
    public const CHAT = 'chat';

    /** @var string */
    public $actor;
    /** @var int */
    public $actorWpId;
    /** @var string[] */
    public $roles;
    /** @var string */
    public $purpose;
    /** @var string */
    public $correlationId;
    /** @var string */
    public $reason;
    /** @var bool */
    public $recentAuth;

    /** @param string[] $roles */
    public function __construct(string $actor, int $actorWpId, array $roles, string $purpose, string $correlationId = '',
                                string $reason = '', bool $recentAuth = false)
    {
        $this->actor = $actor;
        $this->actorWpId = $actorWpId;
        $this->roles = $roles;
        $this->purpose = $purpose;
        $this->correlationId = $correlationId !== '' ? $correlationId : bin2hex(random_bytes(8));
        $this->reason = $reason;
        $this->recentAuth = $recentAuth;
    }

    public static function system(string $task, string $purpose = self::SYSTEM): self
    {
        return new self('system:' . preg_replace('/[^a-z0-9_-]/', '', $task), 0, ['system'], $purpose);
    }

    public function isStaff(): bool
    {
        return (bool) array_intersect($this->roles, ['administrator', 'sorstali_moderator']);
    }

    public function isAdmin(): bool
    {
        return in_array('administrator', $this->roles, true);
    }
}
