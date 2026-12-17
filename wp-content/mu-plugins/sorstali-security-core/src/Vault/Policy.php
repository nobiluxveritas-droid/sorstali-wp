<?php
declare(strict_types=1);

namespace SorsTali\Security\Vault;

/**
 * Operation-level authorization for vault data. Purpose + actor + field +
 * relationship decide; there is no "admin sees everything" default.
 *
 * Relationship facts (e.g. "these two members share an approved pair") come
 * from a resolver callback that reads server-side state, never from input.
 */
final class Policy
{
    public const READ = 'read';
    public const WRITE = 'write';
    public const DELETE = 'delete';

    /** Field catalogue: field => sensitivity class. */
    public const FIELDS = [
        'profile' => 'personal',          // name, phone, birth date, location, preferences
        'questionnaire' => 'special',     // A-F answers, orientation (consent-based), values
        'introduction' => 'personal',
        'registration_location' => 'personal',
        'photo:profile' => 'photo',
        'photo:proof' => 'identity_proof',
    ];

    /** @var callable(int,int):bool */
    private $pairResolver;
    /** @var array<string,int> */
    private $quotas;

    /**
     * @param callable(int,int):bool $pairResolver  (actorWpId, subjectWpId) => share an approved, current pair
     * @param array<string,int> $quotas distinct subjects per hour by purpose
     */
    public function __construct(callable $pairResolver, array $quotas = [])
    {
        $this->pairResolver = $pairResolver;
        $this->quotas = $quotas + [
            AccessContext::MODERATION => 120,
            AccessContext::PAIR_VIEW => 40,
            AccessContext::MATCHING => 5000,
            AccessContext::SYSTEM => 5000,
            AccessContext::BREAK_GLASS => 5,
            AccessContext::DSAR_EXPORT => 1,
            AccessContext::SELF => 1,
            AccessContext::MIGRATION => 100000,
            AccessContext::REGISTRATION => 1,
            AccessContext::CHAT => 60,       // distinct conversations opened per hour
        ];
    }

    public static function knownField(string $field): bool
    {
        return isset(self::FIELDS[$field]) || preg_match('/^photo:gallery_(?:[1-9]|10)$/D', $field) === 1;
    }

    public function quota(string $purpose): int
    {
        return $this->quotas[$purpose] ?? 0;
    }

    /** @return true|string true when allowed, otherwise a reason code */
    public function decide(AccessContext $ctx, int $subjectWpId, string $field, string $op)
    {
        if (!self::knownField($field)) {
            return 'unknown_field';
        }
        $isSelf = $ctx->actorWpId > 0 && $ctx->actorWpId === $subjectWpId;
        $photo = strpos($field, 'photo:') === 0;
        switch ($ctx->purpose) {
            case AccessContext::SELF:
                return $isSelf ? true : 'not_owner';
            case AccessContext::DSAR_EXPORT:
                return $isSelf && $op === self::READ && $ctx->recentAuth ? true : 'reauth_required';
            case AccessContext::PAIR_VIEW:
                if ($op !== self::READ || $isSelf) {
                    return 'pair_read_only';
                }
                if ($field === 'photo:proof' || $field === 'registration_location') {
                    return 'field_not_shared';
                }
                return ($this->pairResolver)($ctx->actorWpId, $subjectWpId) ? true : 'no_pair';
            case AccessContext::MODERATION:
                if (!$ctx->isStaff()) {
                    return 'not_staff';
                }
                return $op === self::READ || ($op === self::DELETE && $photo) ? true : 'moderation_read_only';
            case AccessContext::MATCHING:
                if (!$ctx->isStaff() && $ctx->actorWpId !== 0) {
                    return 'not_staff';
                }
                return $op === self::READ && in_array($field, ['profile', 'questionnaire'], true) ? true : 'field_not_for_matching';
            case AccessContext::SYSTEM:
                if ($ctx->actorWpId !== 0) {
                    return 'system_only';
                }
                // Background jobs check completeness and enforce retention; they never need photo bytes.
                if ($op === self::READ && !$photo) {
                    return true;
                }
                return $op === self::DELETE ? true : 'system_field_denied';
            case AccessContext::BREAK_GLASS:
                return $ctx->isAdmin() && $ctx->recentAuth && strlen(trim($ctx->reason)) >= 10 && $op === self::READ
                    ? true : 'break_glass_requirements';
            case AccessContext::REGISTRATION:
                // Only during the user_register hook of the account being created (set by the Security Core).
                return $op === self::WRITE && in_array($field, ['registration_location', 'profile'], true) ? true : 'registration_scope';
            case AccessContext::MIGRATION:
                return $ctx->actorWpId === 0 && strpos($ctx->actor, 'system:') === 0 ? true : 'migration_cli_only';
        }
        return 'unknown_purpose';
    }
}
