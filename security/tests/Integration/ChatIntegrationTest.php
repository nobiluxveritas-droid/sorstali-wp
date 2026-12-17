<?php
declare(strict_types=1);

namespace SorsTali\Security\Tests\Integration;

use SorsTali\Security\WP\ChatCrypto;
use SorsTali\Security\WP\ChatMigration;
use SorsTali\Security\WP\Photos;

/**
 * Pair chat and support chat through the real 0.10 plugin code on WordPress,
 * with per-conversation keys in the vault. Synthetic data only.
 */
final class ChatIntegrationTest extends WpTestCase
{
    /** Member who passes sorstali_support_member_ready() and onboarding. */
    private function readyMember(): int
    {
        $id = $this->member();
        wp_set_current_user($id);
        update_user_meta($id, '_sorstali_member_profile', $this->profile());
        update_user_meta($id, '_sorstali_introduction', 'Teszt bemutatkozás');
        $r = $this->rest('POST', '/sorstali/v1/questionnaire', $this->questionnaireInput(0));
        self::assertLessThan(300, $r->get_status(), (string) wp_json_encode($r->get_data()));
        self::assertTrue(Photos::store($id, 'profile', ['tmp_name' => $this->jpeg(), 'error' => UPLOAD_ERR_OK], false));
        self::assertTrue(Photos::store($id, 'proof', ['tmp_name' => $this->jpeg(), 'error' => UPLOAD_ERR_OK], false));
        update_user_meta($id, '_sorstali_proof_verified_at', (string) time());
        update_user_meta($id, '_sorstali_onboarding_approved', '1');
        wp_set_current_user(0);
        return $id;
    }

    private function openPair(int $a, int $b): int
    {
        $id = wp_insert_post(['post_type' => 'sorstali_pair', 'post_status' => 'private', 'post_title' => 'pair']);
        update_post_meta($id, '_sorstali_a', min($a, $b));
        update_post_meta($id, '_sorstali_b', max($a, $b));
        update_post_meta($id, '_sorstali_chat_released', '1');
        update_post_meta($id, '_sorstali_accept_a', 'yes');
        update_post_meta($id, '_sorstali_accept_b', 'yes');
        return (int) $id;
    }

    private function rawContent(int $postId): string
    {
        global $wpdb;
        return (string) $wpdb->get_var($wpdb->prepare("SELECT post_content FROM {$wpdb->posts} WHERE ID = %d", $postId));
    }

    /** Everything WordPress stores for posts (where chat messages live). */
    private function postsDump(): string
    {
        global $wpdb;
        return (string) wp_json_encode([$wpdb->get_col("SELECT post_content FROM {$wpdb->posts}"), $wpdb->get_col("SELECT meta_value FROM {$wpdb->postmeta}")]);
    }

    /** @return \WP_Post[] */
    private function pairMessages(int $pair): array
    {
        return get_posts(['post_type' => 'sorstali_message', 'post_status' => 'private', 'post_parent' => $pair, 'posts_per_page' => -1,
            'orderby' => 'ID', 'order' => 'ASC']);
    }

    public function testPairChatIsEncryptedPerConversation(): void
    {
        $a = $this->readyMember();
        $b = $this->readyMember();
        $pair = $this->openPair($a, $b);
        wp_set_current_user($a);
        if (!function_exists('sorstali_proof_complete') || !sorstali_support_member_ready($a)) {
            self::fail('test member not ready');
        }
        $r = $this->rest('POST', '/sorstali/v1/chat/' . $pair, ['message' => 'Szia, ez egy titkos tesztüzenet']);
        self::assertSame(200, $r->get_status(), (string) wp_json_encode($r->get_data()));
        $msgs = $this->pairMessages($pair);
        self::assertCount(1, $msgs);
        $raw = $this->rawContent($msgs[0]->ID);
        self::assertStringStartsWith('stc1:1:', $raw);
        self::assertStringNotContainsString('titkos', $this->postsDump());

        wp_set_current_user($b);
        $r = $this->rest('GET', '/sorstali/v1/chat/' . $pair);
        self::assertSame(200, $r->get_status());
        $data = $r->get_data();
        self::assertSame('Szia, ez egy titkos tesztüzenet', $data['messages'][0]['text'] ?? null);
        self::assertFalse($data['messages'][0]['mine']);

        // A third member gets nothing: the plugin says 404 and the vault refuses directly too.
        $c = $this->readyMember();
        wp_set_current_user($c);
        self::assertSame(404, $this->rest('GET', '/sorstali/v1/chat/' . $pair)->get_status());
        self::assertNull(sorstali_security_chat_open('pair:' . $pair, sorstali_security_chat_bind_pair($pair, $a), $raw));

        // An administrator cannot read the conversation either.
        $admin = (int) get_user_by('login', 'st-admin')->ID;
        wp_set_current_user($admin);
        self::assertNull(sorstali_security_chat_open('pair:' . $pair, sorstali_security_chat_bind_pair($pair, $a), $raw));
        wp_set_current_user(0);
    }

    public function testMovedMessageIsDropped(): void
    {
        $a = $this->readyMember();
        $b = $this->readyMember();
        $c = $this->readyMember();
        $p1 = $this->openPair($a, $b);
        $p2 = $this->openPair($a, $c);
        wp_set_current_user($a);
        self::assertSame(200, $this->rest('POST', '/sorstali/v1/chat/' . $p1, ['message' => 'csak B-nek'])->get_status());
        self::assertSame(200, $this->rest('POST', '/sorstali/v1/chat/' . $p2, ['message' => 'C-nek'])->get_status());
        $msg = $this->pairMessages($p1)[0];
        // Attacker with DB write access moves the message into another conversation.
        global $wpdb;
        $wpdb->update($wpdb->posts, ['post_parent' => $p2], ['ID' => $msg->ID]);
        clean_post_cache($msg->ID);
        wp_set_current_user($c);
        $r = $this->rest('GET', '/sorstali/v1/chat/' . $p2);
        self::assertSame(200, $r->get_status());
        self::assertSame(['C-nek'], array_column($r->get_data()['messages'], 'text'), 'the moved message is not shown');
        self::assertContains('DECRYPT_FAILURE_SERIES', $this->incidents());
        wp_set_current_user(0);
    }

    public function testSupportChatIsEncryptedAndOnlyMemberAndModeratorRead(): void
    {
        $mod = $this->member('sorstali_moderator');
        update_option('sorstali_support_moderator', $mod);
        $m = $this->readyMember();
        wp_set_current_user($m);
        $id = sorstali_support_save($m, $m, 'Segítséget kérek, teszt');
        self::assertIsInt($id);
        self::assertStringStartsWith('stc1:', $this->rawContent($id));
        self::assertStringNotContainsString('Segítséget', $this->postsDump());
        wp_set_current_user($mod);
        self::assertIsInt(sorstali_support_save($m, $mod, 'Itt vagyok, teszt válasz'));
        $msgs = sorstali_support_messages($m, $mod);
        self::assertSame(['Segítséget kérek, teszt', 'Itt vagyok, teszt válasz'], array_column($msgs, 'text'));
        wp_set_current_user($m);
        self::assertCount(2, sorstali_support_messages($m, $m));
        // Another member, and an admin who is not the support moderator, cannot open it.
        $other = $this->member();
        wp_set_current_user($other);
        self::assertNull(sorstali_security_chat_open('support:' . $m, sorstali_security_chat_bind_support($m, $mod, $m), $this->rawContent($id)));
        wp_set_current_user((int) get_user_by('login', 'st-admin')->ID);
        self::assertNull(sorstali_security_chat_open('support:' . $m, sorstali_security_chat_bind_support($m, $mod, $m), $this->rawContent($id)));
        wp_set_current_user(0);
    }

    public function testLegacyMessagesMigrateAndRollBack(): void
    {
        $a = $this->readyMember();
        $b = $this->readyMember();
        $pair = $this->openPair($a, $b);
        $key = sorstali_pair_message_key();
        self::assertIsString($key, 'legacy chat key (test value) must be available');
        $nonce = random_bytes(SODIUM_CRYPTO_SECRETBOX_NONCEBYTES);
        $legacy = wp_insert_post(['post_type' => 'sorstali_message', 'post_status' => 'private', 'post_parent' => $pair, 'post_author' => $a,
            'post_content' => base64_encode($nonce . sodium_crypto_secretbox('régi 0.9.38 üzenet', $nonce, $key))]);
        // Legacy messages stay readable before migration.
        wp_set_current_user($b);
        self::assertSame(['régi 0.9.38 üzenet'], array_column($this->rest('GET', '/sorstali/v1/chat/' . $pair)->get_data()['messages'], 'text'));
        wp_set_current_user(0);

        $before = $this->rawContent((int) $legacy);
        self::assertGreaterThanOrEqual(1, ChatMigration::migrate(true)['pair_done']);
        self::assertSame($before, $this->rawContent((int) $legacy), 'dry run changes nothing');
        $r = ChatMigration::migrate(false);
        self::assertGreaterThanOrEqual(1, $r['pair_done']);
        self::assertStringStartsWith('stc1:', $this->rawContent((int) $legacy));
        self::assertGreaterThanOrEqual(1, ChatMigration::verify()['sealed_ok']);

        wp_set_current_user($b);
        self::assertSame(['régi 0.9.38 üzenet'], array_column($this->rest('GET', '/sorstali/v1/chat/' . $pair)->get_data()['messages'], 'text'));
        wp_set_current_user(0);

        $back = ChatMigration::rollback(false);
        // Messages that cannot be opened (e.g. the one moved between pairs in another test) stay as they are.
        self::assertGreaterThanOrEqual(1, $back['restored']);
        self::assertFalse(ChatCrypto::isSealed($this->rawContent((int) $legacy)));
        wp_set_current_user($b);
        self::assertSame(['régi 0.9.38 üzenet'], array_column($this->rest('GET', '/sorstali/v1/chat/' . $pair)->get_data()['messages'], 'text'));
        wp_set_current_user(0);
    }

    public function testDeletingThePairShredsTheConversation(): void
    {
        $a = $this->readyMember();
        $b = $this->readyMember();
        $pair = $this->openPair($a, $b);
        wp_set_current_user($a);
        self::assertSame(200, $this->rest('POST', '/sorstali/v1/chat/' . $pair, ['message' => 'törlendő'])->get_status());
        $raw = $this->rawContent($this->pairMessages($pair)[0]->ID);
        wp_set_current_user(0);
        wp_delete_post($pair, true);
        wp_set_current_user($a);
        self::assertNull(sorstali_security_chat_open('pair:' . $pair, sorstali_security_chat_bind_pair($pair, $a), $raw));
        wp_set_current_user(0);
    }

    public function testOnlyHungarianPhoneNumbersAreAccepted(): void
    {
        $id = $this->member();
        wp_set_current_user($id);
        foreach (['+36301234567' => '+36301234567', '06 30 123 4567' => '+36301234567', '+36 1 234 5678' => '+3612345678',
                     '0036-20-123-4567' => '+36201234567'] as $in => $out) {
            $p = sorstali_validate_member_profile(['phone' => $in] + $this->profile());
            self::assertIsArray($p, $in);
            self::assertSame($out, $p['phone']);
        }
        foreach (['+447911123456', '+4915123456789', '+3630123', '+36 30 123 45678', 'abc'] as $bad) {
            $p = sorstali_validate_member_profile(['phone' => $bad] + $this->profile());
            self::assertInstanceOf(\WP_Error::class, $p, $bad);
            self::assertSame('invalid_phone', $p->get_error_code());
        }
        wp_set_current_user(0);
    }
}
