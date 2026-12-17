<?php
declare(strict_types=1);

namespace SorsTali\Security\WP;

use SorsTali\Security\Vault\AccessContext;

/**
 * Moves stored chat messages from the 0.9.38 shared-key format to
 * per-conversation keys, and back (rollback). CLI only.
 *
 * - The legacy keys (SORSTALI_CHAT_KEY / support key file) must stay in place
 *   until the migration is verified and approved; they are needed to read old
 *   messages and for rollback.
 * - Messages are re-encrypted in place (post_content). Plaintext exists only
 *   in PHP memory; nothing is logged.
 * - The step is idempotent: already migrated messages are skipped, so an
 *   interrupted run can simply be started again.
 */
final class ChatMigration
{
    /** @return array<string,int> */
    public static function migrate(bool $dryRun = false): array
    {
        $out = ['pair_done' => 0, 'support_done' => 0, 'already' => 0, 'unreadable' => 0];
        foreach (self::rows() as $row) {
            if (ChatCrypto::isSealed((string) $row->post_content)) {
                $out['already']++;
                continue;
            }
            $plain = self::legacyOpen($row);
            if ($plain === null) {
                $out['unreadable']++;
                continue;
            }
            [$channel, $bind, $text] = $plain;
            if (!$dryRun) {
                self::write((int) $row->ID, ChatCrypto::seal($channel, $bind, $text, self::ctx()));
            }
            $out[$row->post_type === 'sorstali_message' ? 'pair_done' : 'support_done']++;
            if (function_exists('sodium_memzero')) {
                sodium_memzero($text);
            }
        }
        if (!$dryRun) {
            Services::audit_event('chat:migrate', '', 'allow', $out);
        }
        return $out;
    }

    /** @return array<string,int> every sealed message must open; legacy ones must still be readable */
    public static function verify(): array
    {
        $out = ['sealed_ok' => 0, 'sealed_failed' => 0, 'legacy' => 0, 'legacy_unreadable' => 0];
        foreach (self::rows() as $row) {
            if (ChatCrypto::isSealed((string) $row->post_content)) {
                [$channel, $bind] = self::channelOf($row);
                try {
                    ChatCrypto::open($channel, $bind, (string) $row->post_content, self::ctx());
                    $out['sealed_ok']++;
                } catch (\Throwable $e) {
                    $out['sealed_failed']++;
                }
                continue;
            }
            $out[self::legacyOpen($row) === null ? 'legacy_unreadable' : 'legacy']++;
        }
        return $out;
    }

    /**
     * Per-conversation overview for the admin status page. Counts only and a
     * short excerpt of the *stored* (encrypted) value; never message text.
     *
     * @return array<string,array{channel:string,messages:int,sealed:int,sealed_ok:int,legacy:int,sample:string,last:int}>
     */
    public static function report(): array
    {
        $out = [];
        foreach (self::rows() as $row) {
            [$channel, $bind] = self::channelOf($row);
            if (!isset($out[$channel])) {
                $out[$channel] = ['channel' => $channel, 'messages' => 0, 'sealed' => 0, 'sealed_ok' => 0, 'legacy' => 0, 'sample' => '', 'last' => 0];
            }
            $r = &$out[$channel];
            $r['messages']++;
            $content = (string) $row->post_content;
            if (ChatCrypto::isSealed($content)) {
                $r['sealed']++;
                try {
                    ChatCrypto::open($channel, $bind, $content, self::ctx());
                    $r['sealed_ok']++;
                } catch (\Throwable $e) {
                }
            } else {
                $r['legacy']++;
            }
            $r['sample'] = substr($content, 0, 48);
            $r['last'] = max($r['last'], (int) strtotime((string) $row->post_date_gmt . ' UTC'));
            unset($r);
        }
        return $out;
    }

    /** @return array<string,int> sealed messages back to the shared legacy key */
    public static function rollback(bool $dryRun = true): array
    {
        $out = ['restored' => 0, 'failed' => 0, 'skipped' => 0];
        $pairKey = function_exists('sorstali_pair_message_key') ? sorstali_pair_message_key() : false;
        $supportKey = function_exists('sorstali_support_key') ? sorstali_support_key() : false;
        foreach (self::rows() as $row) {
            if (!ChatCrypto::isSealed((string) $row->post_content)) {
                $out['skipped']++;
                continue;
            }
            [$channel, $bind, $member, $moderator] = self::channelOf($row);
            $pair = $row->post_type === 'sorstali_message';
            $key = $pair ? $pairKey : $supportKey;
            try {
                $text = ChatCrypto::open($channel, $bind, (string) $row->post_content, self::ctx());
            } catch (\Throwable $e) {
                $out['failed']++;
                continue;
            }
            if (!$key) {
                $out['failed']++;
                continue;
            }
            $payload = $pair ? $text : $member . ':' . $moderator . ':' . (int) $row->post_author . ':' . $text;
            $nonce = random_bytes(SODIUM_CRYPTO_SECRETBOX_NONCEBYTES);
            if (!$dryRun) {
                self::write((int) $row->ID, base64_encode($nonce . sodium_crypto_secretbox($payload, $nonce, $key)));
            }
            $out['restored']++;
        }
        if (!$dryRun) {
            Services::audit_event('chat:rollback', '', 'allow', $out);
        }
        return $out;
    }

    /** Migration identity: never a member or staff session. */
    private static function ctx(): AccessContext
    {
        return AccessContext::system('chat-migration', AccessContext::MIGRATION);
    }

    /** @return iterable<\WP_Post> */
    private static function rows(): iterable
    {
        global $wpdb;
        $last = 0;
        do {
            $ids = $wpdb->get_col($wpdb->prepare(
                "SELECT ID FROM {$wpdb->posts} WHERE post_type IN ('sorstali_message', 'sorstali_support_msg') AND ID > %d ORDER BY ID ASC LIMIT 500",
                $last
            ));
            foreach ($ids as $id) {
                $last = (int) $id;
                clean_post_cache($last);
                $post = get_post($last);
                if ($post) {
                    yield $post;
                }
            }
        } while ($ids);
    }

    /** @return array{0:string,1:string,2:int,3:int} channel, bind, member, moderator */
    private static function channelOf(\WP_Post $row): array
    {
        $author = (int) $row->post_author;
        if ($row->post_type === 'sorstali_message') {
            $pair = (int) $row->post_parent;
            return [ChatCrypto::pairChannel($pair), ChatCrypto::pairBind($pair, $author), 0, 0];
        }
        $member = (int) get_post_meta($row->ID, '_sorstali_support_member', true);
        $moderator = (int) get_post_meta($row->ID, '_sorstali_support_moderator', true);
        return [ChatCrypto::supportChannel($member), ChatCrypto::supportBind($member, $moderator, $author), $member, $moderator];
    }

    /** @return array{0:string,1:string,2:string}|null channel, bind, plaintext */
    private static function legacyOpen(\WP_Post $row): ?array
    {
        $raw = base64_decode((string) $row->post_content, true);
        $n = SODIUM_CRYPTO_SECRETBOX_NONCEBYTES;
        if (!is_string($raw) || strlen($raw) < $n + SODIUM_CRYPTO_SECRETBOX_MACBYTES) {
            return null;
        }
        [$channel, $bind, $member, $moderator] = self::channelOf($row);
        if ($row->post_type === 'sorstali_message') {
            $key = function_exists('sorstali_pair_message_key') ? sorstali_pair_message_key() : false;
            $text = $key ? sodium_crypto_secretbox_open(substr($raw, $n), substr($raw, 0, $n), $key) : false;
            return is_string($text) && (int) $row->post_parent > 0 ? [$channel, $bind, $text] : null;
        }
        $key = function_exists('sorstali_support_key') ? sorstali_support_key() : false;
        $payload = $key ? sodium_crypto_secretbox_open(substr($raw, $n), substr($raw, 0, $n), $key) : false;
        // 0.9.38 bound member:moderator:author inside the payload; keep that check.
        $prefix = $member . ':' . $moderator . ':' . (int) $row->post_author . ':';
        if (!is_string($payload) || $member <= 0 || strpos($payload, $prefix) !== 0) {
            return null;
        }
        return [$channel, $bind, substr($payload, strlen($prefix))];
    }

    private static function write(int $postId, string $content): void
    {
        global $wpdb;
        // Direct update: no revisions, no content filters, no hooks that could log the value.
        $wpdb->update($wpdb->posts, ['post_content' => $content], ['ID' => $postId], ['%s'], ['%d']);
        clean_post_cache($postId);
    }
}
