<?php
declare(strict_types=1);

namespace SorsTali\Security\WP;

use SorsTali\Security\Alarm\Alarm;

/**
 * Incident panel (Eszközök > SorsTali Alarm). Administrators only; every
 * state change needs a nonce, and lockdown/break-glass need a recent login.
 */
final class AlarmAdmin
{
    public const CAP = 'manage_options';

    public static function register(): void
    {
        add_action('admin_menu', static function () {
            $hook = add_management_page('SorsTali Alarm', 'SorsTali Alarm', self::CAP, 'sorstali-alarm', [self::class, 'render']);
            add_action('load-' . $hook, 'nocache_headers');
        });
        add_action('admin_post_sorstali_alarm', [self::class, 'handle']);
        add_action('admin_notices', static function () {
            if (!current_user_can(self::CAP) || !Services::configured()) {
                return;
            }
            try {
                $h = Services::alarm()->health();
            } catch (\Throwable $e) {
                echo '<div class="notice notice-error"><p><strong>SorsTali Alarm:</strong> a biztonsági adatbázis nem érhető el.</p></div>';
                return;
            }
            if ($h['open_p1'] > 0 || $h['open_p2'] > 0) {
                printf('<div class="notice notice-error"><p><strong>SorsTali Alarm:</strong> %d kritikus (P1) és %d magas (P2) nyitott incidens. <a href="%s">Incidenspanel</a></p></div>',
                    (int) $h['open_p1'], (int) $h['open_p2'], esc_url(admin_url('tools.php?page=sorstali-alarm')));
            }
            if (Lockdown::active()) {
                echo '<div class="notice notice-warning"><p><strong>Vészleállítás aktív.</strong> A tagi adatok csak a saját tulajdonosuknak érhetők el.</p></div>';
            }
        });
    }

    public static function render(): void
    {
        if (!current_user_can(self::CAP)) {
            wp_die('Ehhez nincs jogosultságod.', 403);
        }
        echo '<div class="wrap"><h1>SorsTali Alarm – incidensek</h1>';
        if (!Services::configured()) {
            echo '<p>A Secure Vault nincs beállítva (SORSTALI_VAULT_DSN). Lásd: DEPLOYMENT_GUIDE.md.</p></div>';
            return;
        }
        try {
            $alarm = Services::alarm();
            $health = $alarm->health();
            $vault = Services::vault()->health();
            $chain = Services::audit()->verify();
            $rows = $alarm->listIncidents(100);
        } catch (\Throwable $e) {
            echo '<div class="notice notice-error"><p>A biztonsági adatbázis nem érhető el.</p></div></div>';
            return;
        }
        printf('<p>Vault: <strong>%s</strong> (mód: %s, házirend: %s) · Naplólánc: <strong>%s</strong> (%d sor) · Csatornák: %d · Kézbesítésre vár: %d · Sikertelen: %d · Vészleállítás: %s</p>',
            !empty($vault['ok']) ? 'rendben' : 'HIBA', esc_html(Config::vaultMode()), esc_html(Config::policyMode()),
            $chain['ok'] ? 'ép' : 'SÉRÜLT', (int) $chain['rows'], (int) $health['channels'], (int) $health['outbox_pending'],
            (int) $health['outbox_dead'], Lockdown::active() ? 'AKTÍV' : 'ki');
        if ((int) $health['channels'] === 0) {
            echo '<div class="notice notice-warning inline"><p>Nincs beállított riasztási csatorna: az incidensek csak itt látszanak.</p></div>';
        }
        echo '<table class="widefat striped"><thead><tr><th>Azonosító</th><th>Súly</th><th>Típus</th><th>Komponens</th><th>Leírás</th><th>Db</th><th>Első / utolsó (Europe/Budapest)</th><th>Állapot</th><th>Kezelő</th><th>Művelet</th></tr></thead><tbody>';
        $tz = new \DateTimeZone('Europe/Budapest');
        foreach ($rows as $r) {
            $t = static function ($ts) use ($tz) { return (new \DateTimeImmutable('@' . (int) $ts))->setTimezone($tz)->format('Y-m-d H:i'); };
            echo '<tr><td>' . esc_html($r['public_id']) . '</td><td><strong>' . esc_html($r['severity']) . '</strong></td><td>' . esc_html($r['type'])
                . '</td><td>' . esc_html($r['component']) . '</td><td>' . esc_html($r['summary']) . '</td><td>' . (int) $r['count']
                . '</td><td>' . esc_html($t($r['first_seen']) . ' / ' . $t($r['last_seen'])) . '</td><td>' . esc_html($r['status'])
                . '</td><td>' . esc_html((string) $r['handled_by']) . '</td><td>';
            if (in_array($r['status'], [Alarm::STATUS_OPEN, Alarm::STATUS_ACK], true)) {
                foreach ([Alarm::STATUS_ACK => 'Nyugtáz', Alarm::STATUS_RESOLVED => 'Lezár', Alarm::STATUS_FALSE_POSITIVE => 'Téves'] as $s => $label) {
                    if ($s === Alarm::STATUS_ACK && $r['status'] === Alarm::STATUS_ACK) {
                        continue;
                    }
                    self::button('transition', $label, ['incident' => $r['public_id'], 'status' => $s]);
                }
            }
            echo '</td></tr>';
        }
        echo '</tbody></table>';
        echo '<h2>Vészleállítás</h2><p>Bekapcsolás után a tagi adatokhoz csak a tulajdonos fér hozzá, a tagi REST-végpontok szünetelnek. Kikapcsolni csak a szerverről (WP-CLI) lehet.</p>';
        if (!Lockdown::active()) {
            self::button('lockdown', 'Vészleállítás bekapcsolása', [], 'button-primary');
        }
        echo '</div>';
    }

    /** @param array<string,string> $fields */
    private static function button(string $action, string $label, array $fields, string $class = 'button-secondary'): void
    {
        echo '<form method="post" action="' . esc_url(admin_url('admin-post.php')) . '" style="display:inline">';
        wp_nonce_field('sorstali_alarm_' . $action);
        echo '<input type="hidden" name="action" value="sorstali_alarm"><input type="hidden" name="op" value="' . esc_attr($action) . '">';
        foreach ($fields as $k => $v) {
            echo '<input type="hidden" name="' . esc_attr($k) . '" value="' . esc_attr($v) . '">';
        }
        echo '<button class="button ' . esc_attr($class) . '">' . esc_html($label) . '</button></form> ';
    }

    public static function handle(): void
    {
        $op = isset($_POST['op']) && is_string($_POST['op']) ? $_POST['op'] : '';
        if (!current_user_can(self::CAP) || !in_array($op, ['transition', 'lockdown'], true)) {
            wp_die('Ehhez nincs jogosultságod.', 403);
        }
        check_admin_referer('sorstali_alarm_' . $op);
        $back = admin_url('tools.php?page=sorstali-alarm');
        if ($op === 'lockdown') {
            if (!RecentAuth::ok()) {
                wp_safe_redirect(RecentAuth::url($back));
                exit;
            }
            Lockdown::engage('admin_panel');
        } else {
            $id = isset($_POST['incident']) && is_string($_POST['incident']) ? sanitize_text_field(wp_unslash($_POST['incident'])) : '';
            $status = isset($_POST['status']) && is_string($_POST['status']) ? $_POST['status'] : '';
            Services::alarm()->transition($id, $status, Context::actor());
        }
        wp_safe_redirect($back);
        exit;
    }
}
