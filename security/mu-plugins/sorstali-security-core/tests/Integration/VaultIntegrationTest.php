<?php
declare(strict_types=1);

namespace SorsTali\Security\Tests\Integration;

use SorsTali\Security\Vault\AccessContext;
use SorsTali\Security\WP\Context;
use SorsTali\Security\WP\Integrity;
use SorsTali\Security\WP\MetaBridge;
use SorsTali\Security\WP\Migration;
use SorsTali\Security\WP\Photos;
use SorsTali\Security\WP\Restrictions;
use SorsTali\Security\WP\SearchIndex;
use SorsTali\Security\WP\Services;

/**
 * Real WordPress 7.2 + SorsTali public plugin + Security Core, MariaDB with a
 * separate vault database and a narrowly granted vault DB account.
 * Synthetic data only.
 */
final class VaultIntegrationTest extends WpTestCase
{
    public function testRegistrationProvisionsIndependentIdentity(): void
    {
        $id = $this->member();
        $s = Services::vault()->subjectByWpId($id);
        self::assertNotNull($s);
        self::assertMatchesRegularExpression('/^[A-Za-z0-9]{20}$/D', $s['internal_code']);
        self::assertNotSame((string) $id, $s['subject_uuid']);
        $deks = Services::db()->query("SELECT COUNT(*) FROM stv_deks WHERE subject_uuid = '" . $s['subject_uuid'] . "'")->fetchColumn();
        self::assertSame(1, (int) $deks);
    }

    public function testProfileRestRoundTripIsEncryptedAtRest(): void
    {
        $id = $this->member();
        wp_set_current_user($id);
        $r = $this->rest('POST', '/sorstali/v1/profile', $this->profile('Titkos Teszt Aladár'));
        self::assertSame(200, $r->get_status(), wp_json_encode($r->get_data()));
        self::assertStringContainsString('no-store', $r->get_headers()['Cache-Control'] ?? '');
        $r = $this->rest('GET', '/sorstali/v1/profile');
        self::assertSame('Titkos Teszt Aladár', $r->get_data()['profile']['full_name']);
        // WordPress database holds only the marker
        self::assertSame(MetaBridge::MARKER, $this->rawMeta($id, '_sorstali_member_profile'));
        self::assertStringNotContainsString('Aladár', $this->wpDbDump());
        self::assertStringNotContainsString('+36301112233', $this->wpDbDump());
        // Vault database holds only ciphertext
        $vault = (string) wp_json_encode(Services::db()->query('SELECT * FROM stv_records')->fetchAll());
        self::assertStringNotContainsString('Aladár', $vault);
    }

    public function testQuestionnaireCompleteSaveAndReadBack(): void
    {
        $id = $this->member();
        wp_set_current_user($id);
        $this->rest('POST', '/sorstali/v1/profile', $this->profile());
        $r = $this->rest('POST', '/sorstali/v1/questionnaire', $this->questionnaireInput(1));
        self::assertLessThan(300, $r->get_status(), wp_json_encode($r->get_data()));
        $record = get_user_meta($id, '_sorstali_ananke_v3', true);
        self::assertSame('completed', $record['status']);
        self::assertSame([1], (array) $record['answers']['A01']);
        self::assertSame(MetaBridge::MARKER, $this->rawMeta($id, '_sorstali_ananke_v3'));
        $get = $this->rest('GET', '/sorstali/v1/questionnaire')->get_data();
        self::assertSame('completed', $get['rows'][0]['status']);
        self::assertSame('/fiok/bemutatkozas', sorstali_member_next($id));
    }

    public function testOtherMemberCannotReadOrWriteAnothersData(): void
    {
        $a = $this->member();
        $b = $this->member();
        wp_set_current_user($a);
        update_user_meta($a, '_sorstali_introduction', 'A titkos bemutatkozása');
        wp_set_current_user($b);
        self::assertSame('', get_user_meta($a, '_sorstali_introduction', true), 'B must not see A');
        self::assertContains('FORBIDDEN_OBJECT_ACCESS', $this->incidents());
        try {
            update_user_meta($a, '_sorstali_introduction', 'felülírva');
            self::fail('B wrote A');
        } catch (\RuntimeException $e) {
            self::assertStringContainsString('denied', $e->getMessage());
        }
        wp_set_current_user($a);
        self::assertSame('A titkos bemutatkozása', get_user_meta($a, '_sorstali_introduction', true));
        // the profile REST route is self-only: B gets B's (empty) profile, never A's
        wp_set_current_user($b);
        self::assertNull($this->rest('GET', '/sorstali/v1/profile')->get_data()['profile']);
    }

    public function testAnonymousIsRejectedOnMemberRoutes(): void
    {
        foreach (['/sorstali/v1/profile', '/sorstali/v1/questionnaire', '/sorstali/v1/chat', '/sorstali/v1/support-chat'] as $route) {
            self::assertContains($this->rest('GET', $route)->get_status(), [401, 403], $route);
        }
        self::assertSame(200, $this->rest('GET', '/sorstali/v1/community')->get_status());
    }

    private function pair(int $a, int $b, bool $approved = true): int
    {
        $id = wp_insert_post(['post_type' => 'sorstali_pair', 'post_status' => 'private', 'post_title' => 'pair']);
        update_post_meta($id, '_sorstali_a', min($a, $b));
        update_post_meta($id, '_sorstali_b', max($a, $b));
        if ($approved) {
            // Same meta the plugin writes on Ananke approval (sorstali_pair_moderator_approved()).
            update_post_meta($id, '_sorstali_chat_released', '1');
        }
        return $id;
    }

    public function testPairMembersSeeEachOtherButNeverTheProofSelfie(): void
    {
        $a = $this->member();
        $b = $this->member();
        wp_set_current_user($a);
        update_user_meta($a, '_sorstali_introduction', 'Szia, A vagyok');
        self::assertTrue(Photos::store($a, 'profile', ['tmp_name' => $this->jpeg(), 'error' => UPLOAD_ERR_OK], false));
        self::assertTrue(Photos::store($a, 'proof', ['tmp_name' => $this->jpeg(), 'error' => UPLOAD_ERR_OK], false));
        $pair = $this->pair($a, $b);
        update_user_meta($a, '_sorstali_onboarding_approved', '1');
        update_user_meta($b, '_sorstali_onboarding_approved', '1');
        wp_set_current_user($b);
        self::assertTrue(sorstali_pair_moderator_approved($pair));
        self::assertSame('Szia, A vagyok', get_user_meta($a, '_sorstali_introduction', true));
        self::assertNotNull(Photos::read($a, 'profile'));
        self::assertNull(Photos::read($a, 'proof'), 'proof selfie is never shared with members');
        // A third member is not in the pair
        $c = $this->member();
        wp_set_current_user($c);
        self::assertNull(Photos::read($a, 'profile'));
    }

    public function testPhotosAreEncryptedOutsideWebRootAndStripped(): void
    {
        $id = $this->member();
        wp_set_current_user($id);
        self::assertTrue(Photos::store($id, 'profile', ['tmp_name' => $this->jpeg(2400, 1800), 'error' => UPLOAD_ERR_OK], false));
        self::assertSame(Photos::MARKER, $this->rawMeta($id, '_sorstali_photo_profile'));
        $files = glob(SORSTALI_PRIVATE_DIR . '/*/*.bin');
        self::assertNotEmpty($files);
        foreach ($files as $f) {
            self::assertSame(0600, fileperms($f) & 0777);
            self::assertNotSame("\xFF\xD8", substr((string) file_get_contents($f), 0, 2), 'no plaintext JPEG on disk');
        }
        $jpeg = Photos::read($id, 'profile');
        self::assertSame("\xFF\xD8", substr((string) $jpeg, 0, 2));
        self::assertSame(1600, getimagesizefromstring((string) $jpeg)[0]);
        self::assertStringStartsNotWith(realpath(ABSPATH), realpath(SORSTALI_PRIVATE_DIR));
        // gallery removal through the plugin's delete_user_meta path
        self::assertTrue(Photos::store($id, 'gallery_1', ['tmp_name' => $this->jpeg(), 'error' => UPLOAD_ERR_OK], false));
        delete_user_meta($id, '_sorstali_photo_gallery_1');
        self::assertSame('', $this->rawMeta($id, '_sorstali_photo_gallery_1') ?? '');
        self::assertNull(Photos::read($id, 'gallery_1'));
    }

    public function testRejectsMaliciousUpload(): void
    {
        $id = $this->member();
        wp_set_current_user($id);
        $path = wp_tempnam('shell.jpg');
        file_put_contents($path, '<?php system($_GET["c"]);');
        $r = Photos::store($id, 'profile', ['tmp_name' => $path, 'error' => UPLOAD_ERR_OK], false);
        self::assertInstanceOf(\WP_Error::class, $r);
        $r = Photos::store($id, 'profile', ['tmp_name' => $this->jpeg(), 'error' => UPLOAD_ERR_OK], true);
        self::assertInstanceOf(\WP_Error::class, $r, 'non-uploaded file path refused');
    }

    public function testModeratorReviewAndQuota(): void
    {
        $mod = $this->member('sorstali_moderator');
        $m = $this->member();
        wp_set_current_user($m);
        update_user_meta($m, '_sorstali_member_profile', $this->profile('Moderált Mária'));
        wp_set_current_user($mod);
        $_SERVER['REQUEST_URI'] = '/fiok/kepek';
        self::assertSame('Moderált Mária', Context::with(AccessContext::MODERATION, static function () use ($m) {
            return get_user_meta($m, '_sorstali_member_profile', true)['full_name'];
        }));
        $last = Services::db()->query("SELECT purpose, decision FROM stv_audit WHERE actor = 'wp:$mod' ORDER BY seq DESC LIMIT 1")->fetch();
        self::assertSame(['purpose' => 'moderation', 'decision' => 'allow'], ['purpose' => $last['purpose'], 'decision' => $last['decision']]);
    }

    public function testAdminSearchUsesBlindIndex(): void
    {
        $m = $this->member();
        wp_set_current_user($m);
        update_user_meta($m, '_sorstali_member_profile', $this->profile('Keresett Kornélia'));
        $mod = $this->member('sorstali_moderator');
        wp_set_current_user($mod);
        self::assertContains($m, SearchIndex::search('Kornélia'));
        self::assertContains($m, SearchIndex::search('keresett kornelia'), 'accent and case insensitive');
        self::assertContains($m, SearchIndex::search('+36301112233'));
        self::assertNotContains($m, SearchIndex::search('Korn'), 'no substring search');
        $q = sorstali_member_search('Kornélia', 1);
        self::assertContains($m, array_map('intval', wp_list_pluck($q->get_results(), 'ID')));
    }

    public function testMatchingStillWorksThroughVault(): void
    {
        $ids = [];
        foreach ([0, 1] as $direction) {
            $id = $this->member();
            wp_set_current_user($id);
            update_user_meta($id, '_sorstali_member_profile', $this->profile());
            $r = $this->rest('POST', '/sorstali/v1/questionnaire', $this->questionnaireInput($direction));
            self::assertLessThan(300, $r->get_status());
            update_user_meta($id, '_sorstali_introduction', 'Bemutatkozás');
            Photos::store($id, 'profile', ['tmp_name' => $this->jpeg(), 'error' => UPLOAD_ERR_OK], false);
            Photos::store($id, 'proof', ['tmp_name' => $this->jpeg(), 'error' => UPLOAD_ERR_OK], false);
            update_user_meta($id, '_sorstali_onboarding_approved', '1');
            $ids[] = $id;
        }
        $admin = get_user_by('login', 'st-admin');
        wp_set_current_user($admin->ID);
        $suggestions = Context::with(AccessContext::MATCHING, 'sorstali_algorithm_suggestions');
        $pairs = array_map(static function ($s) { return [$s['a'], $s['b']]; }, $suggestions);
        self::assertContains([min($ids), max($ids)], $pairs, 'the two synthetic members are suggested');
    }

    public function testVaultOutageNeverDeletesMembers(): void
    {
        $id = $this->member();
        wp_set_current_user($id);
        update_user_meta($id, '_sorstali_member_profile', $this->profile());
        add_user_meta($id, '_sorstali_registration_documents', ['terms_version' => 'x'], true);
        update_user_meta($id, '_sorstali_last_application_activity', time() - 200 * DAY_IN_SECONDS);
        update_user_meta($id, '_sorstali_retention_started', time() - 200 * DAY_IN_SECONDS);
        update_option('sorstali_retention_cursor', 0);
        wp_set_current_user(0);
        // Break the vault: wrong keyring path
        $orig = SORSTALI_KEYRING_PATH;
        rename($orig, $orig . '.moved');
        Services::reset();
        try {
            add_filter('wp_doing_cron', '__return_true');
            do_action('sorstali_retention_cleanup');
            self::fail('retention ran on unreadable data');
        } catch (\Throwable $e) {
            self::assertSame('sorstali_vault_unavailable', $e->getMessage());
        } finally {
            remove_filter('wp_doing_cron', '__return_true');
            rename($orig . '.moved', $orig);
            Services::reset();
        }
        self::assertNotFalse(get_userdata($id), 'member still exists');
    }

    public function testAccountDeletionShredsVaultData(): void
    {
        $id = $this->member();
        wp_set_current_user($id);
        update_user_meta($id, '_sorstali_member_profile', $this->profile());
        Photos::store($id, 'profile', ['tmp_name' => $this->jpeg(), 'error' => UPLOAD_ERR_OK], false);
        $uuid = Services::vault()->subjectByWpId($id)['subject_uuid'];
        wp_set_current_user(get_user_by('login', 'st-admin')->ID);
        self::assertTrue(wp_delete_user($id));
        Services::reset();
        $row = Services::db()->query("SELECT status FROM stv_subjects WHERE subject_uuid = '$uuid'")->fetchColumn();
        self::assertSame('shredded', $row);
        self::assertSame(0, (int) Services::db()->query("SELECT COUNT(*) FROM stv_deks WHERE subject_uuid = '$uuid' AND wrapped IS NOT NULL")->fetchColumn());
        self::assertEmpty(glob(SORSTALI_PRIVATE_DIR . '/' . $uuid . '/*'));
    }

    public function testRuntimeDbAccountCannotRewriteAuditOrDropTables(): void
    {
        Services::audit_event('test:probe');
        $db = Services::db(); // runtime account (st_vault)
        foreach (['UPDATE stv_audit SET decision = \'x\'', 'DELETE FROM stv_audit', 'DROP TABLE stv_records', 'DELETE FROM stv_records',
                  'CREATE TABLE stv_evil (a int)', 'SELECT * FROM st_wp.wp_users'] as $sql) {
            try {
                $db->exec($sql);
                self::fail('allowed: ' . $sql);
            } catch (\PDOException $e) {
                self::assertStringContainsString('denied', strtolower($e->getMessage()), $sql);
            }
        }
        self::assertTrue(Services::audit()->verify()['ok']);
    }

    public function testWordPressDbAccountCannotReachVault(): void
    {
        global $wpdb;
        $wpdb->suppress_errors(true);
        $r = $wpdb->get_results('SELECT * FROM st_vault.stv_deks LIMIT 1');
        $wpdb->suppress_errors(false);
        self::assertEmpty($r);
        self::assertStringContainsString('denied', strtolower((string) $wpdb->last_error));
    }

    public function testSessionRevocationAndRestriction(): void
    {
        $id = $this->member();
        $manager = \WP_Session_Tokens::get_instance($id);
        $manager->create(time() + 3600);
        self::assertNotEmpty($manager->get_all());
        Restrictions::revokeSessions($id, 'test');
        self::assertEmpty($manager->get_all());
        Restrictions::restrict($id, 600, 'test');
        wp_set_current_user($id);
        self::assertSame(403, $this->rest('GET', '/sorstali/v1/profile')->get_status());
        Restrictions::lift($id);
        self::assertSame(200, $this->rest('GET', '/sorstali/v1/profile')->get_status());
    }

    public function testLockdownLimitsAccessToOwnData(): void
    {
        $a = $this->member();
        wp_set_current_user($a);
        update_user_meta($a, '_sorstali_introduction', 'saját');
        touch((string) SORSTALI_LOCKDOWN_FILE);
        Services::reset();
        self::assertSame('saját', get_user_meta($a, '_sorstali_introduction', true));
        self::assertSame(503, $this->rest('GET', '/sorstali/v1/profile')->get_status());
        self::assertSame(200, $this->rest('GET', '/sorstali/v1/community')->get_status());
        $mod = $this->member('sorstali_moderator');
        wp_set_current_user($mod);
        self::assertSame('', Context::with(AccessContext::MODERATION, static function () use ($a) {
            return get_user_meta($a, '_sorstali_introduction', true);
        }));
        unlink((string) SORSTALI_LOCKDOWN_FILE);
    }

    public function testPrivilegeEscalationRaisesP1AndNotifiesWebhook(): void
    {
        $log = getenv('ST_WEBHOOK_LOG') ?: '';
        $before = $log !== '' && is_file($log) ? count(file($log)) : 0;
        $id = $this->member();
        (new \WP_User($id))->set_role('administrator');
        $rows = Services::alarm()->listIncidents(50);
        $p1 = array_values(array_filter($rows, static function ($r) { return $r['type'] === 'PRIVILEGE_ESCALATION'; }));
        self::assertNotEmpty($p1);
        self::assertSame('P1', $p1[0]['severity']);
        if ($log !== '') {
            clearstatcache();
            $lines = file($log);
            self::assertGreaterThan($before, count($lines), 'webhook received the P1 immediately');
            $last = json_decode((string) end($lines), true);
            self::assertTrue($last['signature_valid']);
            self::assertSame('P1', $last['body']['severity']);
        }
        (new \WP_User($id))->set_role('subscriber');
    }

    public function testIntegrityMonitoringDetectsChangesAndUploadsPhp(): void
    {
        $file = WPMU_PLUGIN_DIR . '/zz-test-hellopack.php';
        Integrity::baseline();
        self::assertSame([], Integrity::scan(true)['changed']);
        $orig = (string) file_get_contents($file);
        file_put_contents($file, $orig . "\n// tampered\n");
        $uploads = wp_upload_dir()['basedir'];
        wp_mkdir_p($uploads);
        file_put_contents($uploads . '/evil.php', '<?php // test');
        try {
            $r = Integrity::scan(false);
            self::assertContains($file, $r['changed']);
            self::assertNotEmpty($r['uploads_php']);
            self::assertContains('CRITICAL_FILE_CHANGED', $this->incidents());
        } finally {
            file_put_contents($file, $orig);
            unlink($uploads . '/evil.php');
            Integrity::baseline();
        }
    }

    public function testOutboundUnknownHostIsReported(): void
    {
        add_filter('pre_http_request', static function ($pre) { return $pre === false ? ['response' => ['code' => 200], 'body' => ''] : $pre; }, 99);
        wp_remote_get('https://exfil.example.invalid/collect');
        self::assertContains('OUTBOUND_UNKNOWN_HOST', $this->incidents());
    }

    public function testLogsAndAlertsContainNoPersonalData(): void
    {
        $id = $this->member();
        wp_set_current_user($id);
        update_user_meta($id, '_sorstali_member_profile', $this->profile('Naplómentes Nándor'));
        $other = $this->member();
        wp_set_current_user($other);
        get_user_meta($id, '_sorstali_member_profile', true); // denied -> alarm
        $dump = (string) wp_json_encode([
            Services::db()->query('SELECT * FROM stv_audit')->fetchAll(),
            Services::db()->query('SELECT * FROM stv_incidents')->fetchAll(),
            Services::db()->query('SELECT * FROM stv_outbox')->fetchAll(),
        ]);
        $debug = is_file(WP_DEBUG_LOG) ? (string) file_get_contents(WP_DEBUG_LOG) : '';
        foreach (['Nándor', '+36301112233', '@example.invalid', 'Tesztelő'] as $needle) {
            self::assertStringNotContainsString($needle, $dump);
            self::assertStringNotContainsString($needle, $debug);
        }
    }

    public function testMigrationCopyVerifyCutoverRollback(): void
    {
        // Legacy 0.9.38 state: plaintext usermeta + legacy shared-key photo
        $id = $this->member();
        $legacyProfile = $this->profile('Örökölt Olga');
        MetaBridge::withBypass(static function () use ($id, $legacyProfile) {
            update_metadata('user', $id, '_sorstali_member_profile', $legacyProfile);
            update_metadata('user', $id, '_sorstali_introduction', 'régi bemutatkozás');
        });
        $jpeg = (string) file_get_contents($this->jpeg());
        $key = sorstali_photo_key();
        self::assertIsString($key);
        $nonce = random_bytes(SODIUM_CRYPTO_SECRETBOX_NONCEBYTES);
        MetaBridge::withBypass(static function () use ($id, $nonce, $jpeg, $key) {
            update_metadata('user', $id, '_sorstali_photo_profile', base64_encode($nonce . sodium_crypto_secretbox($jpeg, $nonce, $key)));
        });
        // Not yet migrated: legacy value is still served
        wp_set_current_user($id);
        self::assertSame('Örökölt Olga', get_user_meta($id, '_sorstali_member_profile', true)['full_name']);
        wp_set_current_user(0);

        $copy = Context::with('migration', static function () { return Migration::copy(false); });
        self::assertGreaterThanOrEqual(2, $copy['fields']);
        self::assertSame(0, $copy['photo_errors']);
        $v = Migration::verify();
        self::assertSame(0, $v['mismatch']);
        self::assertSame(0, $v['missing']);
        self::assertSame(0, $v['photo_missing']);
        self::assertSame(0, Migration::rollback(true)['errors']);

        Migration::cutover('TEST-BACKUP-2026-12-17');
        self::assertSame(MetaBridge::MARKER, $this->rawMeta($id, '_sorstali_member_profile'));
        self::assertSame(Photos::MARKER, $this->rawMeta($id, '_sorstali_photo_profile'));
        self::assertStringNotContainsString('Olga', $this->wpDbDump());
        wp_set_current_user($id);
        self::assertSame('Örökölt Olga', get_user_meta($id, '_sorstali_member_profile', true)['full_name']);
        self::assertNotNull(Photos::read($id, 'profile'));
        wp_set_current_user(0);

        $rb = Migration::rollback(false);
        self::assertSame(0, $rb['errors']);
        $raw = MetaBridge::withBypass(static function () use ($id) { return get_user_meta($id, '_sorstali_member_profile', true); });
        self::assertSame($legacyProfile, $raw, 'rollback restores the exact 0.9.38 value');
        $photo = (string) $this->rawMeta($id, '_sorstali_photo_profile');
        $payload = base64_decode($photo, true);
        $n = SODIUM_CRYPTO_SECRETBOX_NONCEBYTES;
        self::assertNotFalse(sodium_crypto_secretbox_open(substr($payload, $n), substr($payload, 0, $n), $key), 'legacy photo readable again');
    }

    public function testKekRotationThroughLiveVault(): void
    {
        $id = $this->member();
        wp_set_current_user($id);
        update_user_meta($id, '_sorstali_introduction', 'rotáció előtt');
        $path = (string) SORSTALI_KEYRING_PATH;
        $backup = (string) file_get_contents($path);
        try {
            \SorsTali\Security\Crypto\FileKeyProvider::addKek($path, 'k-rot-' . bin2hex(random_bytes(2)));
            Services::reset();
            $r = Services::vault()->rewrapAll('test');
            self::assertSame(0, $r['failed']);
            Services::reset();
            self::assertSame('rotáció előtt', get_user_meta($id, '_sorstali_introduction', true));
        } finally {
            // keep the old key too, the next tests reuse the environment
            Services::reset();
        }
        self::assertNotSame($backup, file_get_contents($path));
    }
}
