<?php
declare(strict_types=1);

namespace SorsTali\Security\Tests\Integration;

use SorsTali\Security\WP\Photos;

/**
 * Black-box HTTP tests against the real WordPress front controller
 * (php -S on ST_HTTP_BASE), so early hooks such as the 0.9.38 maintenance
 * gate and the HelloPack exception run exactly as on the server.
 */
final class HttpRegressionTest extends WpTestCase
{
    /** @var string */
    private $base = '';

    protected function setUp(): void
    {
        parent::setUp();
        $this->base = rtrim((string) getenv('ST_HTTP_BASE'), '/');
        if ($this->base === '') {
            self::markTestSkipped('ST_HTTP_BASE not set');
        }
        $this->maintenance('1');
    }

    protected function tearDown(): void
    {
        $this->maintenance('1');
    }

    /** @return array{cookie:string,nonce:string} */
    private function session(int $userId): array
    {
        $manager = \WP_Session_Tokens::get_instance($userId);
        $token = $manager->create(time() + 3600);
        $cookie = wp_generate_auth_cookie($userId, time() + 3600, 'logged_in', $token);
        $_COOKIE[LOGGED_IN_COOKIE] = $cookie;
        wp_set_current_user($userId);
        $nonce = wp_create_nonce('wp_rest');
        unset($_COOKIE[LOGGED_IN_COOKIE]);
        wp_set_current_user(0);
        return ['cookie' => LOGGED_IN_COOKIE . '=' . rawurlencode($cookie), 'nonce' => $nonce];
    }

    /** @return array{status:int,headers:array<string,string>,body:string} */
    private function http(string $method, string $path, ?array $session = null, array $headers = [], string $body = '', string $base = ''): array
    {
        $ch = curl_init(($base ?: $this->base) . $path);
        $h = $headers;
        if ($session) {
            $h[] = 'Cookie: ' . $session['cookie'];
        }
        curl_setopt_array($ch, [CURLOPT_CUSTOMREQUEST => $method, CURLOPT_RETURNTRANSFER => true, CURLOPT_HEADER => true,
            CURLOPT_FOLLOWLOCATION => false, CURLOPT_HTTPHEADER => $h, CURLOPT_TIMEOUT => 30]);
        if ($body !== '' || $method === 'POST') {
            curl_setopt($ch, CURLOPT_POSTFIELDS, $body);
        }
        $raw = (string) curl_exec($ch);
        $status = (int) curl_getinfo($ch, CURLINFO_HTTP_CODE);
        $size = (int) curl_getinfo($ch, CURLINFO_HEADER_SIZE);
        curl_close($ch);
        $out = [];
        foreach (explode("\r\n", substr($raw, 0, $size)) as $line) {
            if (strpos($line, ':') !== false) {
                [$k, $v] = explode(':', $line, 2);
                $out[strtolower(trim($k))] = trim($v);
            }
        }
        return ['status' => $status, 'headers' => $out, 'body' => substr($raw, $size)];
    }

    /**
     * The in-process suite pins this option to '0' via pre_option (see
     * bootstrap-wp.php), so update_option() would see "no change" and skip
     * the write. Write the row directly for the HTTP server process.
     */
    private function maintenance(string $value): void
    {
        global $wpdb;
        $wpdb->query($wpdb->prepare(
            "INSERT INTO {$wpdb->options} (option_name, option_value, autoload) VALUES ('sorstali_maintenance_home', %s, 'on')
             ON DUPLICATE KEY UPDATE option_value = VALUES(option_value)",
            $value
        ));
    }

    private function admin(): int
    {
        return (int) get_user_by('login', 'st-admin')->ID;
    }

    // --- 0.9.38 regression: public site closure + HelloPack exception --------------

    public function testPublicSiteStaysClosedInMaintenance(): void
    {
        $r = $this->http('GET', '/');
        self::assertSame(503, $r['status']);
        self::assertSame('3600', $r['headers']['retry-after'] ?? '');
        $r = $this->http('GET', '/blog/ananke');
        self::assertSame(302, $r['status']);
        self::assertSame('SorsTali', $r['headers']['x-redirect-by'] ?? '');
        $r = $this->http('GET', '/wp-json/sorstali/v1/community');
        self::assertContains($r['status'], [302, 303]);
    }

    public function testAdminSignInStaysReachable(): void
    {
        self::assertSame(200, $this->http('GET', '/wp-login.php')['status']);
    }

    public function testHelloPackHealthWorksForAdminWithNonce(): void
    {
        $s = $this->session($this->admin());
        $r = $this->http('POST', '/wp-json/hellopack/v1/health', $s, ['X-WP-Nonce: ' . $s['nonce']]);
        self::assertSame(200, $r['status'], $r['body']);
        self::assertArrayNotHasKey('x-redirect-by', $r['headers']);
        self::assertSame('ok', json_decode($r['body'], true)['status'] ?? null);
    }

    /** @return array<string,array{0:string,1:string,2:bool,3:bool}> */
    public function helloPackNegative(): array
    {
        // [path, who, with nonce, expect]
        return [
            'anonymous' => ['/wp-json/hellopack/v1/health', 'anon', false, false],
            'admin without nonce' => ['/wp-json/hellopack/v1/health', 'admin', false, false],
            'subscriber with nonce' => ['/wp-json/hellopack/v1/health', 'member', true, false],
            'admin, rest_route smuggling' => ['/wp-json/hellopack/v1/health?rest_route=/wp/v2/users', 'admin', true, false],
            'admin, other namespace' => ['/wp-json/wp/v2/users', 'admin', true, false],
            'admin, path traversal' => ['/wp-json/hellopack/v1/../../wp/v2/users', 'admin', true, false],
            'admin, sorstali namespace' => ['/wp-json/sorstali/v1/profile', 'admin', true, false],
        ];
    }

    /** @dataProvider helloPackNegative */
    public function testHelloPackExceptionIsNarrow(string $path, string $who, bool $nonce, bool $expect): void
    {
        $s = $who === 'admin' ? $this->session($this->admin()) : ($who === 'member' ? $this->session($this->member()) : null);
        $h = $nonce && $s ? ['X-WP-Nonce: ' . $s['nonce']] : [];
        $r = $this->http('POST', $path, $s, $h);
        self::assertSame(303, $r['status'], $path . ' ' . $r['body']);
        self::assertSame('SorsTali', $r['headers']['x-redirect-by'] ?? '');
    }

    // --- With the public site open: member area, photos, headers --------------------

    public function testOpenSiteHeadersAndMemberRoutes(): void
    {
        $this->maintenance('0');
        $r = $this->http('GET', '/');
        self::assertSame(200, $r['status']);
        self::assertStringContainsString("object-src 'none'", $r['headers']['content-security-policy-report-only'] ?? '');
        self::assertSame('nosniff', $r['headers']['x-content-type-options'] ?? '');
        self::assertSame(401, $this->http('GET', '/wp-json/sorstali/v1/profile')['status']);
        $m = $this->member();
        $s = $this->session($m);
        $r = $this->http('GET', '/wp-json/sorstali/v1/profile', $s, ['X-WP-Nonce: ' . $s['nonce']]);
        self::assertSame(200, $r['status'], $r['body']);
        self::assertStringContainsString('no-store', $r['headers']['cache-control'] ?? '');
        // cookie without nonce = not authenticated for REST (CSRF protection)
        self::assertSame(401, $this->http('GET', '/wp-json/sorstali/v1/profile', $s)['status']);
    }

    public function testPhotoUrlsAreObjectLevelProtected(): void
    {
        $this->maintenance('0');
        $owner = $this->member();
        wp_set_current_user($owner);
        update_user_meta($owner, '_sorstali_member_profile', $this->profile());
        update_user_meta($owner, '_sorstali_introduction', 'x');
        $r = $this->rest('POST', '/sorstali/v1/questionnaire', $this->questionnaireInput(0));
        self::assertLessThan(300, $r->get_status());
        self::assertTrue(Photos::store($owner, 'profile', ['tmp_name' => $this->jpeg(), 'error' => UPLOAD_ERR_OK], false));
        self::assertTrue(Photos::store($owner, 'proof', ['tmp_name' => $this->jpeg(), 'error' => UPLOAD_ERR_OK], false));
        wp_set_current_user(0);
        $url = '/fiok/kepek?view=profile&member=' . $owner;
        $r = $this->http('GET', $url, $this->session($owner));
        self::assertSame(200, $r['status']);
        self::assertSame('image/jpeg', $r['headers']['content-type'] ?? '');
        self::assertStringContainsString('no-store', $r['headers']['cache-control'] ?? '');
        self::assertSame("\xFF\xD8", substr($r['body'], 0, 2));
        $stranger = $this->member();
        foreach (['profile', 'proof', 'gallery_1'] as $slot) {
            $r = $this->http('GET', '/fiok/kepek?view=' . $slot . '&member=' . $owner, $this->session($stranger));
            self::assertNotSame(200, $r['status'], $slot);
            self::assertStringNotContainsString("\xFF\xD8\xFF", $r['body']);
        }
        // anonymous visitor is sent to sign-in
        self::assertContains($this->http('GET', $url)['status'], [302, 303]);
    }

    public function testTwoFactorEnforcementOnMemberRoutes(): void
    {
        $base = (string) getenv('ST_HTTP_BASE_2FA');
        if ($base === '') {
            self::markTestSkipped('ST_HTTP_BASE_2FA not set');
        }
        $this->maintenance('0');
        $m = $this->member();
        $s = $this->session($m);
        $r = $this->http('GET', '/wp-json/sorstali/v1/profile', $s, ['X-WP-Nonce: ' . $s['nonce']], '', $base);
        self::assertSame(403, $r['status']);
        self::assertSame('sorstali_two_factor_required', json_decode($r['body'], true)['code'] ?? '');
        update_user_meta($m, 'wp_2fa_enabled_methods', 'totp'); // simulated WP 2FA state
        $r = $this->http('GET', '/wp-json/sorstali/v1/profile', $s, ['X-WP-Nonce: ' . $s['nonce']], '', $base);
        self::assertSame(200, $r['status']);
    }

    public function testRestRateLimit(): void
    {
        $this->maintenance('0');
        $m = $this->member();
        $s = $this->session($m);
        $codes = [];
        for ($i = 0; $i < 125; $i++) {
            $codes[] = $this->http('GET', '/wp-json/sorstali/v1/profile', $s, ['X-WP-Nonce: ' . $s['nonce']])['status'];
        }
        self::assertContains(429, $codes);
        self::assertSame(200, $codes[0], implode(",", array_slice($codes, 0, 8)));
    }

    // --- Showcase mode: pages browsable, everything that writes or shows members closed --

    public function testShowcaseServesPublicPagesWithBanner(): void
    {
        $this->maintenance('showcase');
        foreach (['/', '/blog/ananke', '/mukodes', '/altalanos-szerzodesi-feltetelek'] as $path) {
            $r = $this->http('GET', $path);
            self::assertSame(200, $r['status'], $path);
            self::assertStringContainsString('Bemutató változat', $r['body'], $path);
        }
        self::assertSame(200, $this->http('GET', '/wp-login.php')['status']);
    }

    public function testShowcaseClosesRegistrationMemberAreaAndForms(): void
    {
        $this->maintenance('showcase');
        $member = $this->session($this->member());
        foreach (['/register', '/fiok', '/fiok/chat', '/fiok/kerdoiv', '/forgot-password', '/wp-login.php?action=register',
            '/wp-login.php?action=lostpassword'] as $path) {
            $r = $this->http('GET', $path);
            self::assertSame(200, $r['status'], $path);
            self::assertStringContainsString('Ez a rész most szünetel', $r['body'], $path);
            $r = $this->http('GET', $path, $member);
            self::assertStringContainsString('Ez a rész most szünetel', $r['body'], 'member ' . $path);
        }
        $json = ['Content-Type: application/json'];
        $form = '{"name":"Teszt Elek","email":"teszt@example.invalid","subject":"x","message":"Ez egy hosszabb tesztuzenet.","consent":true}';
        foreach (['/wp-json/sorstali/v1/forms/contact', '/?rest_route=/sorstali/v1/forms/newsletter'] as $path) {
            $r = $this->http('POST', $path, null, $json, $form);
            self::assertSame(503, $r['status'], $path . ' ' . $r['body']);
            self::assertSame('sorstali_showcase', json_decode($r['body'], true)['code'] ?? null);
        }
        $r = $this->http('POST', '/wp-json/sorstali/v1/community', $member, array_merge($json, ['X-WP-Nonce: ' . $member['nonce']]), '{"body":"teszt"}');
        self::assertSame(503, $r['status']);
        self::assertSame(503, $this->http('GET', '/wp-json/wp/v2/users')['status']);
        self::assertSame(503, $this->http('GET', '/wp-json/sorstali/v1/profile', $member, ['X-WP-Nonce: ' . $member['nonce']])['status']);
        $r = $this->http('POST', '/wp-comments-post.php', null, [], 'comment=x');
        self::assertSame(303, $r['status']);
        self::assertSame(403, $this->http('POST', '/wp-admin/admin-ajax.php', null, [], 'action=heartbeat')['status']);
    }

    public function testShowcaseHidesCommunityWall(): void
    {
        $id = wp_insert_post(['post_type' => 'sorstali_community', 'post_status' => 'publish',
            'post_title' => 'Szintetikus Tag', 'post_content' => 'Szintetikus tesztuzenet a falon.']);
        $this->maintenance('showcase');
        $r = $this->http('GET', '/wp-json/sorstali/v1/community');
        self::assertSame(200, $r['status'], $r['body']);
        self::assertSame([], json_decode($r['body'], true)['items'] ?? null);
        self::assertStringNotContainsString('Szintetikus', $r['body']);
        $this->maintenance('0');
        $r = $this->http('GET', '/wp-json/sorstali/v1/community');
        self::assertStringContainsString('Szintetikus', $r['body']);
        wp_delete_post((int) $id, true);
    }

    public function testShowcaseLeavesAdministratorsUnrestricted(): void
    {
        $this->maintenance('showcase');
        $admin = $this->session($this->admin());
        $r = $this->http('GET', '/fiok', $admin);
        self::assertStringNotContainsString('Ez a rész most szünetel', $r['body']);
        $r = $this->http('GET', '/', $admin);
        self::assertStringNotContainsString('Bemutató változat', $r['body']);
        $r = $this->http('GET', '/wp-json/sorstali/v1/profile', $admin, ['X-WP-Nonce: ' . $admin['nonce']]);
        self::assertNotSame(503, $r['status']);
        // An administrator cookie without the REST nonce counts as anonymous.
        $r = $this->http('POST', '/wp-json/sorstali/v1/forms/contact', $admin, ['Content-Type: application/json'], '{}');
        self::assertSame(503, $r['status']);
    }

    public function testUnknownModeFailsClosedToMaintenance(): void
    {
        $this->maintenance('bogus');
        self::assertSame(503, $this->http('GET', '/')['status']);
    }
}
