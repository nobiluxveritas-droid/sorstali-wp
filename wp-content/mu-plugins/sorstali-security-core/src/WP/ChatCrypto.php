<?php
declare(strict_types=1);

namespace SorsTali\Security\WP;

use SorsTali\Security\Vault\AccessContext;
use SorsTali\Security\Vault\Vault;
use SorsTali\Security\Vault\VaultException;

/**
 * Per-conversation encryption for the pair chat (sorstali_message) and the
 * support chat (sorstali_support_msg).
 *
 * The participants of a conversation are read here from server-side state
 * (pair post meta, the configured support moderator), never from the caller,
 * so a bug in the calling plugin cannot widen access. The ciphertext still
 * lives in post_content ("stc1:<version>:<base64>"); the key lives in the
 * vault, wrapped by the KEK. Without the vault the message cannot be read.
 */
final class ChatCrypto
{
    public static function enabled(): bool
    {
        return Config::vaultMode() === 'vault' && Services::configured();
    }

    public static function isSealed(string $content): bool
    {
        return Vault::isSealedMessage($content);
    }

    public static function pairChannel(int $pairId): string
    {
        return 'pair:' . $pairId;
    }

    public static function supportChannel(int $memberId): string
    {
        return 'support:' . $memberId;
    }

    /** Binding for a pair message: conversation + author. */
    public static function pairBind(int $pairId, int $authorId): string
    {
        return 'pair|' . $pairId . '|' . $authorId;
    }

    /** Binding for a support message: member + moderator at the time + author (same fields 0.9.38 bound in its payload). */
    public static function supportBind(int $memberId, int $moderatorId, int $authorId): string
    {
        return 'support|' . $memberId . '|' . $moderatorId . '|' . $authorId;
    }

    /** @return int[] */
    public static function participants(string $channel): array
    {
        if (preg_match('/^pair:([1-9][0-9]*)$/D', $channel, $m)) {
            $id = (int) $m[1];
            $post = get_post($id);
            if (!$post || $post->post_type !== 'sorstali_pair') {
                return [];
            }
            return array_values(array_filter([(int) get_post_meta($id, '_sorstali_a', true), (int) get_post_meta($id, '_sorstali_b', true)]));
        }
        if (preg_match('/^support:([1-9][0-9]*)$/D', $channel, $m)) {
            $member = (int) $m[1];
            $moderator = (int) get_option('sorstali_support_moderator', 0);
            return $moderator > 0 && $moderator !== $member ? [$member, $moderator] : [];
        }
        return [];
    }

    public static function context(): AccessContext
    {
        $cid = Context::correlationId();
        if (Context::isCli()) {
            return AccessContext::system('cli', AccessContext::MIGRATION);
        }
        $user = wp_get_current_user();
        $id = (int) $user->ID;
        $roles = array_values((array) $user->roles);
        if ($id > 0 && Restrictions::isRestricted($id)) {
            return new AccessContext('wp:' . $id, $id, ['restricted'], 'restricted', $cid);
        }
        // No staff purpose here: administrators and moderators cannot read a pair
        // conversation they are not part of (0.9.38 never showed pair chats to staff).
        return new AccessContext($id > 0 ? 'wp:' . $id : 'anon', $id, $roles, AccessContext::CHAT, $cid);
    }

    /**
     * @return string sealed value for post_content
     * @throws VaultException
     */
    public static function seal(string $channel, string $bind, string $plaintext, ?AccessContext $ctx = null): string
    {
        return Services::vault()->channelSeal($ctx ?? self::context(), $channel, self::participants($channel), $bind, $plaintext);
    }

    /** @throws VaultException */
    public static function open(string $channel, string $bind, string $sealed, ?AccessContext $ctx = null): string
    {
        return Services::vault()->channelOpen($ctx ?? self::context(), $channel, self::participants($channel), $bind, $sealed);
    }

    /** Crypto-shred conversations when their pair post or member account is deleted. */
    public static function register(): void
    {
        add_action('before_delete_post', static function ($postId): void {
            $post = get_post((int) $postId);
            if ($post && $post->post_type === 'sorstali_pair') {
                self::shred(self::pairChannel((int) $postId));
            }
        });
        add_action('delete_user', static function ($userId): void {
            self::shred(self::supportChannel((int) $userId));
        });
    }

    private static function shred(string $channel): void
    {
        try {
            Services::vault()->channelShred($channel, Context::actor());
        } catch (\Throwable $e) {
            Services::raise('KEY_ACCESS_ANOMALY', 'vault', 'Beszélgetés kriptográfiai törlése sikertelen', ['code' => 'channel_shred_failed']);
        }
    }
}
