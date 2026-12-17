<?php
declare(strict_types=1);

namespace SorsTali\Security\Tests\Integration;

/**
 * Community safety features of the sorstali-public plugin:
 * contact routing per topic, member reports + automatic suspension,
 * and the live task for the proof selfie. Synthetic data only.
 */
final class CommunitySafetyTest extends WpTestCase
{
    /** @var array<int, array{to:mixed, subject:string}> */
    private $mails = [];

    protected function setUp(): void
    {
        parent::setUp();
        $this->mails = [];
        add_filter('pre_wp_mail', [$this, 'captureMail'], 10, 2);
        delete_option('sorstali_contact_recipients');
        update_option('sorstali_report_threshold', 3);
        update_option('sorstali_report_window_days', 7);
    }

    protected function tearDown(): void
    {
        remove_filter('pre_wp_mail', [$this, 'captureMail'], 10);
    }

    public function captureMail($pre, array $atts)
    {
        $this->mails[] = ['to' => $atts['to'], 'subject' => (string) $atts['subject']];
        return true;
    }

    private function approved(): int
    {
        $id = $this->member();
        update_user_meta($id, '_sorstali_onboarding_approved', '1');
        return $id;
    }

    private function pair(int $a, int $b): int
    {
        $id = wp_insert_post(['post_type' => 'sorstali_pair', 'post_status' => 'private', 'post_title' => 'pair']);
        update_post_meta($id, '_sorstali_a', min($a, $b));
        update_post_meta($id, '_sorstali_b', max($a, $b));
        return (int) $id;
    }

    private function contact(string $subject): \WP_REST_Response
    {
        $_SERVER['REMOTE_ADDR'] = '198.51.100.' . random_int(1, 250);
        return $this->rest('POST', '/sorstali/v1/forms/contact', [
            'name' => 'Teszt Elek', 'email' => 'teszt@example.invalid', 'subject' => $subject,
            'message' => 'Ez egy tesztüzenet, elég hosszú.', 'consent' => true, 'website' => '',
        ]);
    }

    public function testContactTopicsGoToTheirOwnMailbox(): void
    {
        update_option('sorstali_contact_recipients', ['adatvedelem' => 'adatvedelem@example.invalid']);
        self::assertSame(200, $this->contact('Adatvédelem')->get_status());
        self::assertSame('adatvedelem@example.invalid', end($this->mails)['to']);
        self::assertStringContainsString('Adatvédelem', end($this->mails)['subject']);

        // No address set for this topic yet: falls back to the general mailbox.
        self::assertSame(200, $this->contact('Sajtó és média')->get_status());
        self::assertSame('info@sorstali.hu', end($this->mails)['to']);

        // Unknown label (tampered request) is treated as a general question.
        self::assertSame(200, $this->contact('<script>x</script>')->get_status());
        self::assertSame('info@sorstali.hu', end($this->mails)['to']);
        self::assertStringContainsString('Általános kérdés', end($this->mails)['subject']);
    }

    public function testEveryTopicIsOfferedInTheFrontEndForm(): void
    {
        $js = (string) file_get_contents(WP_PLUGIN_DIR . '/sorstali-public/site/assets/index-BpDd_Hzg-t8.js');
        foreach (sorstali_contact_topics() as [$label]) {
            self::assertStringContainsString('{children:`' . $label . '`}', $js, $label);
        }
    }

    public function testOnlyIntroducedMembersCanReport(): void
    {
        $target = $this->approved();
        $stranger = $this->approved();
        $pairWithOther = $this->pair($target, $this->approved());
        self::assertInstanceOf(\WP_Error::class, sorstali_submit_report($stranger, $pairWithOther, 'zaklatas', ''));
        self::assertSame([], sorstali_member_reports($target));
    }

    public function testDistinctReportsSuspendAndAdminCanRestore(): void
    {
        $target = $this->approved();
        $reporters = [$this->approved(), $this->approved(), $this->approved()];
        $pairs = array_map(function ($r) use ($target) { return $this->pair($r, $target); }, $reporters);

        self::assertTrue(sorstali_submit_report($reporters[0], $pairs[0], 'veszelyes', 'Titkos megjegyzés 123'));
        // Same person reporting twice only counts once.
        self::assertInstanceOf(\WP_Error::class, sorstali_submit_report($reporters[0], $pairs[0], 'egyeb', ''));
        self::assertTrue(sorstali_submit_report($reporters[1], $pairs[1], 'hamis', ''));
        self::assertFalse(sorstali_member_suspended($target));
        self::assertTrue(sorstali_submit_report($reporters[2], $pairs[2], 'penz', ''));
        self::assertTrue(sorstali_member_suspended($target));

        // The free-text note is encrypted at rest but readable for the admin.
        self::assertStringNotContainsString('Titkos megjegyzés', $this->wpDbDump());
        $notes = array_map(function ($r) { return sorstali_report_decrypt((string) $r['note']); }, sorstali_member_reports($target));
        self::assertContains('Titkos megjegyzés 123', $notes);

        // Suspended: cannot log in, introductions pause, member was told.
        $login = apply_filters('authenticate', get_userdata($target), '', '');
        self::assertInstanceOf(\WP_Error::class, $login);
        self::assertFalse(sorstali_pair_members_allowed($pairs[0], $reporters[0]));
        self::assertContains(get_userdata($target)->user_email, array_column($this->mails, 'to'));

        sorstali_restore_member($target);
        self::assertFalse(sorstali_member_suspended($target));
        self::assertSame(0, sorstali_active_reporter_count($target));
        self::assertInstanceOf(\WP_User::class, apply_filters('authenticate', get_userdata($target), '', ''));
    }

    public function testAdminsAreNeverAutoSuspended(): void
    {
        $admin = $this->member('administrator');
        self::assertFalse(sorstali_suspend_member($admin, 0));
        self::assertFalse(sorstali_member_suspended($admin));
    }

    public function testProofTaskIsLiveAndForgottenAfterApproval(): void
    {
        self::assertSame('RŐYG', sorstali_proof_reverse('Győr'));
        $id = $this->approved();

        // No task yet: the upload is refused and a fresh task is issued.
        self::assertInstanceOf(\WP_Error::class, sorstali_proof_check_before_upload($id));
        self::assertNull(sorstali_proof_check_before_upload($id));

        // An expired task is refused too.
        $task = get_user_meta($id, '_sorstali_proof_challenge', true);
        $task['issued'] = time() - 31 * MINUTE_IN_SECONDS;
        update_user_meta($id, '_sorstali_proof_challenge', $task);
        self::assertInstanceOf(\WP_Error::class, sorstali_proof_check_before_upload($id));

        $task = get_user_meta($id, '_sorstali_proof_challenge', true);
        sorstali_proof_after_upload($id);
        self::assertStringContainsString(sorstali_proof_reverse($task['city']) . ' ' . $task['number'], sorstali_proof_admin_hint($id));

        update_user_meta($id, '_sorstali_photo_proof', 'x');
        sorstali_mark_proof_verified($id);
        self::assertSame('', sorstali_proof_admin_hint($id));
        self::assertSame('', get_user_meta($id, '_sorstali_proof_challenge_used', true));
    }
}
