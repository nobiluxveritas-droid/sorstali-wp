<?php
declare(strict_types=1);

namespace SorsTali\Security\WP;

/**
 * SorsTali Guardian (in-WordPress part): watches privileged changes, login
 * anomalies, outbound HTTP, file integrity, and sends protective headers.
 *
 * Network-level WAF/DDoS/bot protection is NOT implemented here on purpose:
 * that belongs in front of PHP (hosting ModSecurity / a CDN WAF); see
 * HOSTING_REQUIREMENTS.md. Login lockout stays with Loginizer; Guardian only
 * correlates and alerts, so the two never fight over the same request.
 */
final class Guardian
{
    /** Plugins whose deactivation weakens protection. */
    private const PROTECTIVE_PLUGINS = ['wp-2fa', 'loginizer', 'loginizer-security', 'kadence-security-pro', 'backuply', 'backuply-pro'];

    public static function register(): void
    {
        // Privileged account changes
        add_action('set_user_role', [self::class, 'onRoleSet'], 10, 3);
        add_action('add_user_role', [self::class, 'onRoleAdded'], 10, 2);
        add_action('user_register', [self::class, 'onUserRegistered'], 99, 1);
        add_action('profile_update', [self::class, 'onProfileUpdate'], 10, 3);
        add_action('wp_create_application_password', [self::class, 'onAppPassword'], 10, 2);
        add_action('granted_super_admin', static function ($id) {
            Services::raise('PRIVILEGE_ESCALATION', 'wp', 'Super admin jogosultság', ['role' => 'super_admin'], 'superadmin|' . $id);
        });
        // Plugins and options
        add_action('activated_plugin', [self::class, 'onPluginChange'], 10, 1);
        add_action('deactivated_plugin', [self::class, 'onPluginDeactivated'], 10, 1);
        add_action('upgrader_process_complete', static function ($upgrader, $data) {
            Services::raise('PLUGIN_CHANGED', 'wp', 'Bővítmény/téma frissítés', ['plugin' => is_array($data) ? (string) ($data['type'] ?? '') : '']);
        }, 10, 2);
        add_action('updated_option', [self::class, 'onOptionUpdated'], 10, 3);
        add_action('deleted_option', static function ($option) {
            if ($option === 'sorstali_security_lockdown' && !Context::isCli()) {
                Services::raise('PROTECTION_DISABLED', 'guardian', 'Vészleállítás opció törölve nem CLI-ből', ['option' => $option]);
            }
        });
        // Logins
        add_action('wp_login', [self::class, 'onLogin'], 10, 2);
        add_action('wp_login_failed', [self::class, 'onLoginFailed'], 10, 1);
        // Outbound HTTP
        add_filter('pre_http_request', [self::class, 'onOutbound'], 1, 3);
        // Headers
        add_action('send_headers', [self::class, 'headers'], 20);
        add_action('rest_api_init', [self::class, 'routes']);
        // Lockdown side effects
        if (Lockdown::active()) {
            add_filter('wp_is_application_passwords_available', '__return_false', 99);
            add_filter('pre_option_users_can_register', static function () { return '0'; }, 999);
        }
        // Webshell indicator: PHP files must never appear in uploads.
        add_filter('wp_handle_upload_prefilter', static function ($file) {
            $name = strtolower((string) ($file['name'] ?? ''));
            if (preg_match('/\.(php\d?|phtml|phar|pht|shtml|htaccess|cgi|pl|py)$/', $name)) {
                $file['error'] = 'Ez a fájltípus nem tölthető fel.';
                Services::raise('UPLOAD_REJECTED', 'guardian', 'Futtatható fájl feltöltési kísérlet', ['code' => 'executable'],
                    'upload-exec|' . get_current_user_id(), 'P2');
            }
            return $file;
        });
    }

    public static function onRoleSet($userId, $role, $oldRoles): void
    {
        $old = is_array($oldRoles) ? $oldRoles : [];
        if ($role === 'administrator' && !in_array('administrator', $old, true)) {
            Services::raise('PRIVILEGE_ESCALATION', 'wp', 'Új adminisztrátori jogosultság', ['role' => (string) $role,
                'old_role' => implode(',', $old)], 'role|' . $userId);
        } elseif ($role === 'sorstali_moderator' || in_array('administrator', $old, true) || in_array('sorstali_moderator', $old, true)) {
            Services::raise('PRIVILEGED_ACCOUNT_CHANGED', 'wp', 'Kiemelt szerepkör változott', ['role' => (string) $role,
                'old_role' => implode(',', $old)], 'role|' . $userId);
        }
    }

    public static function onRoleAdded($userId, $role): void
    {
        if (in_array($role, ['administrator', 'sorstali_moderator'], true)) {
            Services::raise($role === 'administrator' ? 'PRIVILEGE_ESCALATION' : 'PRIVILEGED_ACCOUNT_CHANGED', 'wp',
                'Kiemelt szerepkör hozzáadva', ['role' => (string) $role], 'roleadd|' . $userId);
        }
    }

    public static function onUserRegistered($userId): void
    {
        $user = get_userdata((int) $userId);
        if ($user && array_intersect((array) $user->roles, ['administrator', 'sorstali_moderator', 'editor', 'shop_manager'])) {
            Services::raise('PRIVILEGE_ESCALATION', 'wp', 'Kiemelt jogú fiók létrehozva', ['role' => implode(',', $user->roles)],
                'newpriv|' . $userId);
        }
    }

    public static function onProfileUpdate($userId, $oldUser, $newData = []): void
    {
        $user = get_userdata((int) $userId);
        if (!$user || !array_intersect((array) $user->roles, ['administrator', 'sorstali_moderator'])) {
            return;
        }
        if ($oldUser instanceof \WP_User && ($oldUser->user_email !== $user->user_email || $oldUser->user_pass !== $user->user_pass)) {
            Services::raise('PRIVILEGED_ACCOUNT_CHANGED', 'wp', 'Kiemelt fiók e-mail vagy jelszó változott',
                ['field' => $oldUser->user_email !== $user->user_email ? 'email' : 'password'], 'privupd|' . $userId);
        }
    }

    public static function onAppPassword($userId, $item): void
    {
        Services::raise('APP_PASSWORD_CREATED', 'wp', 'Alkalmazásjelszó létrehozva', ['role' => implode(',', (array) (get_userdata((int) $userId)->roles ?? []))],
            'apppw-new|' . $userId);
    }

    public static function onPluginChange($plugin): void
    {
        Services::raise('PLUGIN_CHANGED', 'wp', 'Bővítmény aktiválva', ['plugin' => (string) $plugin], 'plugin|' . $plugin);
    }

    public static function onPluginDeactivated($plugin): void
    {
        $slug = strtok((string) $plugin, '/');
        $protective = in_array($slug, self::PROTECTIVE_PLUGINS, true);
        Services::raise($protective ? 'PROTECTION_DISABLED' : 'PLUGIN_CHANGED', 'wp', 'Bővítmény kikapcsolva', ['plugin' => (string) $plugin],
            'plugin|' . $plugin);
    }

    public static function onOptionUpdated($option, $old, $new): void
    {
        $watch = ['users_can_register', 'default_role', 'siteurl', 'home', 'admin_email', 'active_plugins', 'template', 'stylesheet',
            'sorstali_support_moderator', 'sorstali_maintenance_home', 'sorstali_security_lockdown'];
        if (!in_array($option, $watch, true)) {
            return;
        }
        if ($option === 'default_role' && in_array($new, ['administrator', 'editor', 'sorstali_moderator'], true)) {
            Services::raise('PRIVILEGE_ESCALATION', 'wp', 'Alapértelmezett szerepkör kiemelt jogúra állítva', ['option' => $option, 'role' => (string) $new]);
            return;
        }
        if ($option === 'users_can_register' && (string) $new === '1') {
            Services::raise('POLICY_VIOLATION', 'wp', 'Nyilvános WordPress-regisztráció bekapcsolva', ['option' => $option]);
            return;
        }
        if ($option === 'sorstali_security_lockdown' && (int) $new === 0 && (int) $old > 0) {
            Services::raise('PROTECTION_DISABLED', 'guardian', 'Vészleállítás kikapcsolva', ['option' => $option]);
            return;
        }
        if ($option === 'sorstali_support_moderator') {
            Services::raise('PRIVILEGED_ACCOUNT_CHANGED', 'wp', 'Ananké-moderátor fiók módosítva', ['option' => $option]);
            return;
        }
        Services::raise('CONFIG_CHANGED', 'wp', 'Kritikus beállítás változott', ['option' => $option]);
    }

    public static function onLogin($login, $user): void
    {
        if (!$user instanceof \WP_User || !array_intersect((array) $user->roles, ['administrator', 'sorstali_moderator'])) {
            return;
        }
        $prefix = \SorsTali\Security\Audit\Redactor::ip((string) ($_SERVER['REMOTE_ADDR'] ?? ''));
        $seen = (array) get_user_meta($user->ID, '_sorstali_security_known_networks', true);
        $hash = substr(hash_hmac('sha256', $prefix, wp_salt('auth')), 0, 16);
        Services::audit_event('login:privileged', 'wp:' . $user->ID, 'allow');
        if (!in_array($hash, $seen, true)) {
            if ($seen) {
                Services::raise('ADMIN_LOGIN_UNUSUAL', 'login', 'Kiemelt fiók belépése új hálózatból', ['ip_prefix' => $prefix], 'newnet|' . $user->ID);
            }
            $seen[] = $hash;
            update_user_meta($user->ID, '_sorstali_security_known_networks', array_slice($seen, -10));
        }
    }

    public static function onLoginFailed($login): void
    {
        $ipKey = substr(hash_hmac('sha256', (string) ($_SERVER['REMOTE_ADDR'] ?? ''), wp_salt('nonce')), 0, 16);
        $key = 'st_lf_' . $ipKey;
        $n = (int) get_transient($key) + 1;
        set_transient($key, $n, 15 * MINUTE_IN_SECONDS);
        $threshold = (int) Config::get('LOGIN_FAIL_ALERT', 10);
        if ($n === $threshold) {
            Services::raise('LOGIN_FAILURES', 'login', 'Ismételt sikertelen belépés', ['count' => $n, 'window' => 900], 'lf|' . $ipKey);
        }
        $user = is_string($login) ? get_user_by('login', $login) : false;
        if ($user && array_intersect((array) $user->roles, ['administrator', 'sorstali_moderator']) && $n >= 5) {
            Services::raise('ADMIN_LOGIN_UNUSUAL', 'login', 'Kiemelt fiók ismételt sikertelen belépése', ['count' => $n], 'adminlf|' . $user->ID);
        }
    }

    /**
     * Outbound HTTP allowlist (WordPress HTTP API only; plugins that use raw
     * curl/sockets bypass it - documented residual risk).
     *
     * @return mixed
     */
    public static function onOutbound($pre, $args, $url)
    {
        $mode = Config::mode('OUTBOUND_MODE', 'report');
        if ($mode === 'off' || $pre !== false) {
            return $pre;
        }
        $host = strtolower((string) wp_parse_url((string) $url, PHP_URL_HOST));
        if ($host === '' || self::hostAllowed($host)) {
            return $pre;
        }
        $key = 'st_ob_' . md5($host);
        if (!get_transient($key)) {
            set_transient($key, 1, DAY_IN_SECONDS);
            Services::raise('OUTBOUND_UNKNOWN_HOST', 'guardian', 'Ismeretlen kimenő kapcsolat', ['host' => $host, 'mode' => $mode], 'ob|' . $host);
        }
        return $mode === 'enforce' ? new \WP_Error('sorstali_outbound_blocked', 'Outbound host not allowed') : $pre;
    }

    public static function hostAllowed(string $host): bool
    {
        // Minimal defaults. The vendor hosts of the licensed plugins (HelloPack, Fluent, Elementor, Yoast,
        // Kadence, Loginizer, Backuply, CookieAdmin, Site Kit) are added in SORSTALI_OUTBOUND_ALLOW after
        // observing them in report mode on staging - they are deliberately not guessed here.
        $defaults = ['api.wordpress.org', 'downloads.wordpress.org', 'wordpress.org', 's.w.org', 'chat.googleapis.com'];
        $extra = Config::list('OUTBOUND_ALLOW');
        foreach (['ALARM_WEBHOOK_URL', 'ALARM_ESCALATION_WEBHOOK_URL', 'HEARTBEAT_URL'] as $c) {
            $h = (string) wp_parse_url((string) Config::get($c, ''), PHP_URL_HOST);
            if ($h !== '') {
                $extra[] = $h;
            }
        }
        $home = (string) wp_parse_url(home_url(), PHP_URL_HOST);
        foreach (array_merge($defaults, $extra, [$home]) as $allowed) {
            $allowed = strtolower($allowed);
            if ($host === $allowed || (strpos($allowed, '*.') === 0 && substr($host, -strlen($allowed) + 1) === substr($allowed, 1))) {
                return true;
            }
        }
        return false;
    }

    /**
     * Content-Security-Policy in Report-Only mode first, so Elementor, React
     * and the chat UI are not broken; violations are counted, not trusted.
     */
    public static function headers(): void
    {
        if (headers_sent()) {
            return;
        }
        header('X-Content-Type-Options: nosniff');
        header('Referrer-Policy: strict-origin-when-cross-origin');
        if (is_user_logged_in()) {
            header('Cache-Control: private, no-store, max-age=0');
        }
        $csp = Config::mode('CSP_MODE', 'report');
        if ($csp === 'off') {
            return;
        }
        $policy = "default-src 'self'; script-src 'self' 'unsafe-inline' 'unsafe-eval'; style-src 'self' 'unsafe-inline'; "
            . "img-src 'self' data: blob: https://images.unsplash.com https://static.wixstatic.com https://media.base44.com https://secure.gravatar.com; "
            . "media-src 'self'; font-src 'self' data:; connect-src 'self'; frame-ancestors 'self'; base-uri 'self'; form-action 'self'; "
            . "object-src 'none'; report-uri " . esc_url_raw(rest_url('sorstali-guardian/v1/csp'));
        header(($csp === 'enforce' ? 'Content-Security-Policy: ' : 'Content-Security-Policy-Report-Only: ') . $policy);
    }

    public static function routes(): void
    {
        register_rest_route('sorstali-guardian/v1', '/csp', [
            'methods' => 'POST',
            'permission_callback' => '__return_true',
            'callback' => static function (\WP_REST_Request $r) {
                if (strlen($r->get_body()) > 8192) {
                    return new \WP_REST_Response(null, 413);
                }
                $data = json_decode($r->get_body(), true);
                $report = is_array($data['csp-report'] ?? null) ? $data['csp-report'] : [];
                $directive = preg_replace('/[^a-z-]/', '', (string) ($report['effective-directive'] ?? $report['violated-directive'] ?? ''));
                $blocked = (string) wp_parse_url((string) ($report['blocked-uri'] ?? ''), PHP_URL_HOST);
                $key = 'st_csp_' . md5($directive . $blocked);
                if (!get_transient($key)) {
                    set_transient($key, 1, HOUR_IN_SECONDS);
                    Services::raise('CSP_VIOLATION', 'guardian', 'CSP jelentés', ['code' => $directive, 'host' => $blocked], 'csp|' . $directive . '|' . $blocked);
                }
                return new \WP_REST_Response(null, 204);
            },
        ]);
    }
}
