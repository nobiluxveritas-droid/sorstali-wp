<?php
declare(strict_types=1);

namespace SorsTali\Security\Tests\Integration;

use SorsTali\Security\WP\SetupAdmin;

/** The owner-facing setup/status page (Eszközök > SorsTali Biztonság). Synthetic data only. */
final class SetupAdminTest extends WpTestCase
{
    private function step(string $op): array
    {
        $m = new \ReflectionMethod(SetupAdmin::class, 'run');
        $m->setAccessible(true);
        return $m->invoke(null, $op);
    }

    public function testChecksPassInConfiguredEnvironment(): void
    {
        $failed = array_filter(SetupAdmin::checks(), static function ($c) {
            return !$c[1];
        });
        // 2FA is "report" in the default test instance; everything else must be green.
        self::assertSame(['Kétlépcsős belépés kényszerítése'], array_values(array_column($failed, 0)));
    }

    public function testStepsAreIdempotentAndReportCounts(): void
    {
        [$ok, $title] = $this->step('keyring');
        self::assertFalse($ok, 'an existing keyring is never overwritten');
        self::assertTrue($this->step('schema')[0]);
        self::assertTrue($this->step('provision')[0]);
        $copy = $this->step('copy');
        self::assertTrue($copy[0], $copy[2]);
        $verify = $this->step('verify');
        self::assertTrue($verify[0], $verify[2]);
        $this->step('chat_migrate');
        self::assertStringContainsString('saját kulccsal rendben', $this->step('chat_verify')[2]);
    }

    public function testStatusPageShowsOnlyCiphertextAndIsAdminOnly(): void
    {
        $a = $this->member();
        $b = $this->member();
        $pair = wp_insert_post(['post_type' => 'sorstali_pair', 'post_status' => 'private', 'post_title' => 'pair']);
        update_post_meta($pair, '_sorstali_a', min($a, $b));
        update_post_meta($pair, '_sorstali_b', max($a, $b));
        wp_set_current_user($a);
        $sealed = sorstali_security_chat_seal('pair:' . $pair, sorstali_security_chat_bind_pair($pair, $a), 'Nagyon titkos státusz-teszt');
        self::assertIsString($sealed);
        wp_insert_post(['post_type' => 'sorstali_message', 'post_status' => 'private', 'post_parent' => $pair, 'post_author' => $a, 'post_content' => $sealed]);

        wp_set_current_user((int) get_user_by('login', 'st-admin')->ID);
        ob_start();
        SetupAdmin::render();
        $html = (string) ob_get_clean();
        self::assertStringContainsString('Páros chat #' . $pair, $html);
        self::assertStringContainsString('stc1:', $html);
        self::assertStringNotContainsString('Nagyon titkos', $html);
        self::assertStringNotContainsString('Teszt Elek', $html);

        wp_set_current_user($a);
        try {
            SetupAdmin::render();
            self::fail('members must not see the page');
        } catch (\RuntimeException $e) {
            self::assertStringContainsString('jogosultság', $e->getMessage());
        }
        wp_set_current_user(0);
    }
}
