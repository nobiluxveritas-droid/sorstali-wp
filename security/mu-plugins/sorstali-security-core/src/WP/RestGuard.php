<?php
declare(strict_types=1);

namespace SorsTali\Security\WP;

/**
 * Security Core gate in front of every sorstali/v1 REST route, in addition
 * to each route's own permission_callback (defense in depth):
 *
 *  - only the listed public routes work without a session
 *  - member routes accept only cookie sessions with a valid REST nonce
 *    (no application passwords / Basic auth for member data)
 *  - two-factor requirement for members (report or enforce)
 *  - restricted accounts and emergency lockdown
 *  - per-user / per-IP rate limits with alarm on abuse
 *  - no caching of any response
 *
 * The HelloPack maintenance exception (maintenance.php, priority -1000) is
 * untouched: this gate only looks at /sorstali/v1/ routes.
 */
final class RestGuard
{
    private const PUBLIC_ROUTES = [
        'GET /sorstali/v1/community',
        'POST /sorstali/v1/forms/contact',
        'POST /sorstali/v1/forms/newsletter',
    ];

    /** requests per 5 minutes */
    private const LIMITS = ['read' => 120, 'write' => 30, 'public' => 20];

    public static function register(): void
    {
        add_filter('rest_pre_dispatch', [self::class, 'gate'], 5, 3);
        add_filter('rest_post_dispatch', [self::class, 'noStore'], 10, 3);
    }

    /** @return mixed */
    public static function gate($result, $server, $request)
    {
        if ($result !== null || !$request instanceof \WP_REST_Request) {
            return $result;
        }
        $route = $request->get_route();
        if (strpos($route, '/sorstali/v1/') !== 0 && $route !== '/sorstali/v1') {
            return $result;
        }
        $method = $request->get_method();
        $isPublic = self::isPublic($method, $route);
        $kind = $isPublic ? 'public' : (in_array($method, ['GET', 'HEAD'], true) ? 'read' : 'write');

        if (Lockdown::active() && !($isPublic && $method === 'GET')) {
            return new \WP_Error('sorstali_lockdown', 'A szolgáltatás átmenetileg nem elérhető.', ['status' => 503]);
        }
        $userId = get_current_user_id();
        $limited = self::rateLimit($kind, $userId > 0 ? 'u' . $userId : 'ip' . self::ipKey(), $route);
        if ($limited) {
            return $limited;
        }
        if ($isPublic) {
            return $result;
        }
        if ($userId <= 0) {
            return new \WP_Error('rest_not_logged_in', 'Bejelentkezés szükséges.', ['status' => 401]);
        }
        if (did_action('application_password_did_authenticate')) {
            Services::raise('POLICY_VIOLATION', 'rest', 'Alkalmazásjelszó tagi végponton', ['route' => $route], 'apppw|' . $userId);
            return new \WP_Error('sorstali_session_required', 'Ehhez a művelethez böngészős bejelentkezés szükséges.', ['status' => 403]);
        }
        if (Restrictions::isRestricted($userId)) {
            return new \WP_Error('sorstali_restricted', 'A fiók átmenetileg korlátozva van.', ['status' => 403]);
        }
        $twoFactor = Config::mode('REQUIRE_2FA', 'report');
        if ($twoFactor !== 'off' && !TwoFactor::satisfied($userId)) {
            Services::audit_event('rest:2fa_missing', 'wp:' . $userId, $twoFactor === 'enforce' ? 'deny' : 'monitor', ['route' => $route]);
            if ($twoFactor === 'enforce') {
                return new \WP_Error('sorstali_two_factor_required', 'A folytatáshoz kapcsold be a kétlépcsős azonosítást.', [
                    'status' => 403, 'setup_url' => admin_url('profile.php?show=wp-2fa-setup'),
                ]);
            }
        }
        return $result;
    }

    /** @return mixed */
    public static function noStore($response, $server, $request)
    {
        if ($request instanceof \WP_REST_Request && strpos($request->get_route(), '/sorstali/v1/') === 0
            && $response instanceof \WP_HTTP_Response) {
            $response->header('Cache-Control', 'private, no-store, max-age=0');
            $response->header('X-Content-Type-Options', 'nosniff');
        }
        return $response;
    }

    public static function isPublic(string $method, string $route): bool
    {
        return in_array($method . ' ' . rtrim($route, '/'), self::PUBLIC_ROUTES, true);
    }

    /** @return \WP_Error|null */
    private static function rateLimit(string $kind, string $who, string $route)
    {
        $limit = (int) Config::get('RATE_' . strtoupper($kind), self::LIMITS[$kind]);
        $window = 300;
        $bucket = (int) floor(time() / $window);
        $key = 'st_rl_' . md5($kind . '|' . $who . '|' . $bucket);
        $n = (int) get_transient($key) + 1;
        set_transient($key, $n, $window);
        if ($n <= $limit) {
            return null;
        }
        if ($n === $limit + 1 || $n % 50 === 0) {
            Services::raise('RATE_LIMITED', 'rest', 'REST sebességkorlát túllépve', ['route' => $route, 'limit' => $limit, 'count' => $n],
                'rl|' . $kind . '|' . $who);
        }
        return new \WP_Error('sorstali_rate_limited', 'Túl sok kérés. Próbáld újra néhány perc múlva.', ['status' => 429]);
    }

    private static function ipKey(): string
    {
        $ip = (string) ($_SERVER['REMOTE_ADDR'] ?? '');
        return substr(hash_hmac('sha256', $ip, wp_salt('nonce')), 0, 16);
    }
}
