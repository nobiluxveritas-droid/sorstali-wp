<?php
declare(strict_types=1);

namespace SorsTali\Security\Tests\Integration;

use PHPUnit\Framework\TestCase;
use SorsTali\Security\WP\Services;

abstract class WpTestCase extends TestCase
{
    /** @var bool|null */
    protected static $wp;

    public static function setUpBeforeClass(): void
    {
        if (self::$wp === null) {
            self::$wp = (bool) (require __DIR__ . '/bootstrap-wp.php');
        }
    }

    protected function setUp(): void
    {
        if (!self::$wp) {
            self::markTestSkipped('ST_WP_DIR not set: integration environment missing (see security/tests/integration/setup-env.sh).');
        }
        wp_set_current_user(0);
        $_GET = [];
        $_SERVER['REQUEST_URI'] = '/';
        \SorsTali\Security\WP\Relations::flush();
        Services::reset();
        @unlink((string) SORSTALI_LOCKDOWN_FILE);
        delete_option('sorstali_security_lockdown');
    }

    protected function member(string $role = 'subscriber'): int
    {
        $id = wp_insert_user([
            'user_login' => 'teszt_' . bin2hex(random_bytes(4)),
            'user_email' => 'teszt.' . bin2hex(random_bytes(4)) . '@example.invalid',
            'user_pass' => wp_generate_password(32),
            'role' => $role,
        ]);
        self::assertIsInt($id);
        return $id;
    }

    /** Synthetic profile, valid for the 0.9.38 validator. */
    protected function profile(string $name = 'Teszt Elek'): array
    {
        $hu = sorstali_location_data('HU');
        $county = (string) array_key_first($hu);
        return [
            'display_name' => 'Tesztelő', 'full_name' => $name, 'phone' => '+36301112233',
            'relationship_goal' => 'tartos_kapcsolat', 'birth_date' => '1990-05-05',
            'country' => 'HU', 'county' => $county, 'city' => $hu[$county][0],
            'accepted_counties' => [], 'country_wide' => true,
        ];
    }

    /** Complete synthetic questionnaire generated from the plugin's own manifest. */
    protected function questionnaireInput(int $direction = 0): array
    {
        $hu = sorstali_location_data('HU');
        $county = (string) array_key_first($hu);
        $answers = [];
        foreach (sorstali_questionnaire_manifest() as $q) {
            if ($q['type'] === 'integer') {
                $answers[$q['id']] = ['A02' => 34, 'A03' => 25, 'A04' => 50][$q['id']] ?? $q['min'];
            } elseif ($q['type'] === 'location') {
                $answers[$q['id']] = ['country' => 'HU', 'county' => $county, 'city' => $hu[$county][0]];
            } elseif ($q['type'] === 'single') {
                $answers[$q['id']] = $q['id'] === 'A01' ? $direction : 0;
            } else {
                $answers[$q['id']] = [0];
            }
        }
        $codes = ['emotional_safety', 'honesty', 'fidelity', 'commitment', 'mutual_attention'];
        return ['answers' => $answers, 'sensitive_consents' => ['direction', 'worldview'], 'priority_five' => $codes,
            'relationship_values' => array_slice($codes, 0, 3), 'complete' => true];
    }

    protected function rest(string $method, string $route, ?array $json = null): \WP_REST_Response
    {
        $req = new \WP_REST_Request($method, $route);
        if ($json !== null) {
            $req->set_header('content-type', 'application/json');
            $req->set_body((string) wp_json_encode($json));
        }
        return rest_do_request($req);
    }

    protected function jpeg(int $w = 300, int $h = 300): string
    {
        $im = imagecreatetruecolor($w, $h);
        imagefill($im, 0, 0, imagecolorallocate($im, random_int(0, 255), 80, 120));
        $path = wp_tempnam('st-test.jpg');
        imagejpeg($im, $path);
        return $path;
    }

    protected function incidents(): array
    {
        return array_column(Services::alarm()->listIncidents(500), 'type');
    }

    /** Value exactly as stored in wp_usermeta (no filters). */
    protected function rawMeta(int $userId, string $key): string
    {
        global $wpdb;
        return (string) $wpdb->get_var($wpdb->prepare("SELECT meta_value FROM {$wpdb->usermeta} WHERE user_id = %d AND meta_key = %s LIMIT 1",
            $userId, $key));
    }

    /** Raw rows of the WordPress DB that could hold personal data. */
    protected function wpDbDump(): string
    {
        global $wpdb;
        return (string) wp_json_encode([
            $wpdb->get_col("SELECT meta_value FROM {$wpdb->usermeta}"),
            $wpdb->get_col("SELECT meta_value FROM {$wpdb->postmeta}"),
            $wpdb->get_col("SELECT post_content FROM {$wpdb->posts}"),
            $wpdb->get_col("SELECT option_value FROM {$wpdb->options}"),
        ]);
    }
}
