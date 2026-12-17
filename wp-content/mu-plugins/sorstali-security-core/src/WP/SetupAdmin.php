<?php
declare(strict_types=1);

namespace SorsTali\Security\WP;

use SorsTali\Security\Crypto\FileKeyProvider;
use SorsTali\Security\Vault\Schema;

/**
 * Eszközök > SorsTali Biztonság: one-time setup and status page, so the site
 * owner can switch the protection on without SSH or WP-CLI.
 *
 * - Administrators only (manage_options), every action has its own nonce and
 *   needs a login from the last 15 minutes.
 * - Nothing here shows member data or message text: only counts and the
 *   stored (encrypted) form.
 * - The keyring is never offered for download: it is backed up with the
 *   hosting file manager, outside the web root.
 * - Irreversible steps (cutover, deleting the legacy keys) are not here.
 */
final class SetupAdmin
{
    public const CAP = 'manage_options';
    private const ACTIONS = ['keyring', 'schema', 'provision', 'copy', 'verify', 'chat_migrate', 'chat_verify', 'baseline', 'alarm_test'];

    public static function register(): void
    {
        add_action('admin_menu', static function () {
            $hook = add_management_page('SorsTali Biztonság', 'SorsTali Biztonság', self::CAP, 'sorstali-security', [self::class, 'render']);
            add_action('load-' . $hook, 'nocache_headers');
        });
        add_action('admin_post_sorstali_security_setup', [self::class, 'handle']);
    }

    /** @return array<int,array{0:string,1:bool,2:string}> label, ok, detail */
    public static function checks(): array
    {
        $c = [];
        $c[] = ['PHP ' . PHP_VERSION, version_compare(PHP_VERSION, '7.4', '>='), ''];
        foreach (['sodium' => 'titkosítás', 'gd' => 'képek újrakódolása', 'fileinfo' => 'képtípus ellenőrzés', 'pdo_mysql' => 'Vault adatbázis'] as $ext => $why) {
            $c[] = ['PHP ' . $ext . ' (' . $why . ')', extension_loaded($ext), ''];
        }
        $c[] = ['Vault adatbázis beállítva a wp-config.php-ban', Services::configured(), 'SORSTALI_VAULT_DSN / _DB_USER / _DB_PASSWORD'];
        $db = false;
        $schema = 0;
        if (Services::configured()) {
            try {
                $pdo = Services::db();
                $db = true;
                $schema = Schema::installedVersion($pdo, Services::prefix());
            } catch (\Throwable $e) {
                $db = false;
            }
        }
        $c[] = ['Kapcsolat a Vault adatbázissal', $db, ''];
        $base = Config::privateBase();
        $root = (string) realpath((string) Config::webRoot());
        $outside = $base !== '' && ($root === '' || strpos($base . '/', rtrim($root, '/') . '/') !== 0);
        $c[] = ['Privát mappa a webgyökéren kívül', $outside, $base];
        $c[] = ['Kulcsgyűrű', is_file(Config::keyringPath()), is_file(Config::keyringPath()) ? 'megvan – mentsd le a wePanel fájlkezelőjével!' : 'még nincs'];
        $c[] = ['Adatbázis-séma', $schema >= Schema::VERSION, $schema ? 'v' . $schema : 'még nincs'];
        $c[] = ['Üzemmód', Config::vaultMode() !== 'off', Config::vaultMode() . ' / ' . Config::policyMode()];
        $c[] = ['Kétlépcsős belépés kényszerítése', Config::mode('REQUIRE_2FA') === 'enforce', Config::mode('REQUIRE_2FA')];
        $c[] = ['Riasztási címzett', Config::list('ALARM_EMAILS') !== [] || (string) Config::get('ALARM_WEBHOOK_URL', '') !== '', implode(', ', Config::list('ALARM_EMAILS'))];
        return $c;
    }

    public static function render(): void
    {
        if (!current_user_can(self::CAP)) {
            wp_die('Ehhez nincs jogosultságod.', 403);
        }
        echo '<div class="wrap"><h1>SorsTali Biztonság</h1>';
        $result = get_transient('sorstali_setup_result_' . get_current_user_id());
        if (is_array($result)) {
            delete_transient('sorstali_setup_result_' . get_current_user_id());
            printf('<div class="notice notice-%s"><p><strong>%s</strong> %s</p></div>', $result['ok'] ? 'success' : 'error',
                esc_html($result['title']), esc_html($result['detail']));
        }

        echo '<h2>1. Ellenőrzés</h2><table class="widefat striped" style="max-width:900px"><tbody>';
        foreach (self::checks() as [$label, $ok, $detail]) {
            printf('<tr><td>%s</td><td><strong style="color:%s">%s</strong></td><td>%s</td></tr>', esc_html($label),
                $ok ? '#1a7f37' : '#b32d2e', $ok ? 'rendben' : 'hiányzik', esc_html($detail));
        }
        echo '</tbody></table>';

        $mode = Config::vaultMode();
        echo '<h2>2. Bekapcsolás lépései</h2><p>Sorban, egyszer kell végigmenni. Minden lépés újra futtatható, adatot nem töröl.</p><ol>';
        self::step('keyring', 'Kulcsgyűrű létrehozása', 'Utána mentsd le a wePanel fájlkezelőjével: ' . Config::keyringPath(), !is_file(Config::keyringPath()));
        self::step('schema', 'Vault adatbázis-táblák létrehozása / frissítése', '', true);
        self::step('provision', 'Tagok független azonosítóinak létrehozása', '', true);
        self::step('copy', 'Meglévő adatok és fotók titkosított átmásolása', 'A régi adat érintetlen marad (visszaléphető).', $mode !== 'off');
        self::step('verify', 'Átmásolt adatok ellenőrzése', 'Minden értéket visszafejt és összehasonlít.', $mode !== 'off');
        echo '<li><strong>wp-config.php:</strong> ha az ellenőrzés hibátlan, írd át a <code>SORSTALI_VAULT_MODE</code> értékét <code>shadow</code>-ról <code>vault</code>-ra.</li>';
        self::step('chat_migrate', 'Meglévő chatüzenetek átalakítása beszélgetésenkénti kulcsra', 'Csak „vault” módban.', $mode === 'vault');
        self::step('chat_verify', 'Chatüzenetek ellenőrzése', '', $mode === 'vault');
        self::step('baseline', 'Fájlintegritás alapállapot rögzítése', 'Minden jóváhagyott frissítés után is.', Services::configured());
        self::step('alarm_test', 'Próbariasztás küldése', 'Egy jelölt tesztlevél megy ide: ' . (implode(', ', Config::list('ALARM_EMAILS')) ?: 'nincs címzett'),
            Services::configured() && Config::list('ALARM_EMAILS') !== []);
        echo '</ol>';

        if (Services::configured() && is_file(Config::keyringPath())) {
            self::status();
        }
        echo '</div>';
    }

    private static function step(string $op, string $label, string $note, bool $enabled): void
    {
        echo '<li style="margin-bottom:8px"><form method="post" action="' . esc_url(admin_url('admin-post.php')) . '" style="display:inline">';
        wp_nonce_field('sorstali_setup_' . $op);
        echo '<input type="hidden" name="action" value="sorstali_security_setup"><input type="hidden" name="op" value="' . esc_attr($op) . '">';
        printf('<button class="button button-secondary" %s>%s</button></form> <span class="description">%s</span></li>',
            $enabled ? '' : 'disabled', esc_html($label), esc_html($note));
    }

    private static function status(): void
    {
        try {
            $db = Services::db();
            $p = Services::prefix();
            $subjects = (int) $db->query("SELECT COUNT(*) FROM {$p}subjects WHERE status = 'active'")->fetchColumn();
            $records = $db->query("SELECT field, COUNT(*) c FROM {$p}records WHERE ciphertext IS NOT NULL GROUP BY field")->fetchAll(\PDO::FETCH_KEY_PAIR);
            $chain = Services::audit()->verify();
            $report = ChatMigration::report();
        } catch (\Throwable $e) {
            echo '<div class="notice notice-error inline"><p>Az állapot nem olvasható: a Vault nem érhető el.</p></div>';
            return;
        }
        $users = count_users();
        echo '<h2>3. Titkosítás állapota</h2>';
        printf('<p>Tagok: <strong>%d</strong> WordPress-fiók, ebből <strong>%d</strong> független Vault-azonosítóval. Napló: <strong>%s</strong> (%d bejegyzés).</p>',
            (int) $users['total_users'], $subjects, $chain['ok'] ? 'ép' : 'SÉRÜLT', (int) $chain['rows']);
        echo '<table class="widefat striped" style="max-width:600px"><thead><tr><th>Titkosított adat</th><th>Tagok száma</th></tr></thead><tbody>';
        $labels = ['profile' => 'Adatlap (név, telefon, születés, hely)', 'questionnaire' => 'Ananké-kérdőív', 'introduction' => 'Bemutatkozás',
            'registration_location' => 'Regisztrációs hely', 'photo:profile' => 'Profilkép', 'photo:proof' => 'Igazoló szelfi'];
        foreach ($records as $field => $count) {
            $label = $labels[$field] ?? (strpos((string) $field, 'photo:gallery_') === 0 ? 'Galériakép ' . substr((string) $field, 14) : $field);
            printf('<tr><td>%s</td><td>%d</td></tr>', esc_html($label), (int) $count);
        }
        echo '</tbody></table>';

        echo '<h3>Chat-szálak</h3><p>Az utolsó oszlop azt mutatja, ami ténylegesen az adatbázisban áll: ennyit látna egy támadó. Szöveget ez az oldal soha nem mutat.</p>';
        if (!$report) {
            echo '<p>Még nincs chatüzenet.</p>';
            return;
        }
        echo '<table class="widefat striped"><thead><tr><th>Szál</th><th>Üzenetek</th><th>Saját kulccsal titkosítva</th><th>Ellenőrizve (visszafejthető)</th><th>Régi közös kulccsal</th><th>Utolsó üzenet</th><th>Így áll az adatbázisban</th></tr></thead><tbody>';
        $tz = new \DateTimeZone('Europe/Budapest');
        foreach ($report as $r) {
            [$type, $id] = explode(':', $r['channel'], 2);
            $name = $type === 'pair' ? 'Páros chat #' . $id : 'Support chat, tag #' . $id;
            $ok = $r['legacy'] === 0 && $r['sealed_ok'] === $r['sealed'];
            printf('<tr><td>%s</td><td>%d</td><td><strong style="color:%s">%d</strong></td><td>%d</td><td>%d</td><td>%s</td><td><code>%s…</code></td></tr>',
                esc_html($name), $r['messages'], $ok ? '#1a7f37' : '#b32d2e', $r['sealed'], $r['sealed_ok'], $r['legacy'],
                esc_html($r['last'] ? (new \DateTimeImmutable('@' . $r['last']))->setTimezone($tz)->format('Y-m-d H:i') : ''),
                esc_html($r['sample']));
        }
        echo '</tbody></table>';
    }

    public static function handle(): void
    {
        $op = isset($_POST['op']) && is_string($_POST['op']) ? $_POST['op'] : '';
        if (!current_user_can(self::CAP) || !in_array($op, self::ACTIONS, true)) {
            wp_die('Ehhez nincs jogosultságod.', 403);
        }
        check_admin_referer('sorstali_setup_' . $op);
        $back = admin_url('tools.php?page=sorstali-security');
        if (!RecentAuth::ok()) {
            wp_safe_redirect(RecentAuth::url($back));
            exit;
        }
        if (function_exists('set_time_limit')) {
            @set_time_limit(300);
        }
        try {
            [$ok, $title, $detail] = self::run($op);
        } catch (\Throwable $e) {
            $ok = false;
            $title = 'Hiba';
            $detail = $e instanceof \SorsTali\Security\Vault\VaultException ? $e->reason() . ' / ' . $e->getMessage() : get_class($e);
        }
        Services::audit_event('setup:' . $op, '', $ok ? 'allow' : 'error');
        set_transient('sorstali_setup_result_' . get_current_user_id(), ['ok' => $ok, 'title' => $title, 'detail' => $detail], 300);
        wp_safe_redirect($back);
        exit;
    }

    /** @return array{0:bool,1:string,2:string} */
    private static function run(string $op): array
    {
        switch ($op) {
            case 'keyring':
                $path = Config::keyringPath();
                if (is_file($path)) {
                    return [false, 'A kulcsgyűrű már létezik.', 'Felülírni nem lehet innen.'];
                }
                $dir = dirname($path);
                foreach ([$dir, Config::privateDir()] as $d) {
                    if (!is_dir($d) && !mkdir($d, 0700, true)) {
                        return [false, 'A privát mappa nem hozható létre.', $d];
                    }
                    @chmod($d, 0700);
                }
                $root = (string) realpath((string) Config::webRoot());
                if ($root !== '' && strpos((string) realpath($dir) . '/', rtrim($root, '/') . '/') === 0) {
                    return [false, 'A kulcsgyűrű nem lehet a webgyökérben.', $dir];
                }
                FileKeyProvider::create($path);
                Services::reset();
                return [true, 'Kulcsgyűrű létrehozva.', 'MOST mentsd le a wePanel fájlkezelőjével, és tárold az adatbázis-mentésektől külön: ' . $path];
            case 'schema':
                $db = Services::db();
                if (Schema::installedVersion($db, Services::prefix()) >= Schema::VERSION) {
                    return [true, 'Az adatbázis-séma már naprakész.', 'Verzió: ' . Schema::VERSION];
                }
                try {
                    Schema::install($db, Services::prefix());
                } catch (\PDOException $e) {
                    return [false, 'A Vault adatbázis-felhasználójának nincs joga táblát létrehozni.',
                        'Szűkített jogú felhasználónál a sémát az admin felhasználóval kell létrehozni (wp sorstali-security install).'];
                }
                return [true, 'Adatbázis-séma kész.', 'Verzió: ' . Schema::VERSION];
            case 'provision':
                $n = 0;
                foreach (get_users(['fields' => 'ID']) as $id) {
                    $n += Services::vault()->provision((int) $id, 'system:setup')['created'] ? 1 : 0;
                }
                return [true, 'Azonosítók kész.', $n . ' új azonosító.'];
            case 'copy':
                $r = Migration::copy(false);
                return [$r['photo_errors'] === 0, 'Átmásolás kész.', sprintf('%d tag, %d adatmező, %d fotó, %d fotóhiba.',
                    $r['users'], $r['fields'], $r['photos'], $r['photo_errors'])];
            case 'verify':
                $r = Migration::verify();
                $ok = !$r['mismatch'] && !$r['missing'] && !$r['photo_missing'];
                return [$ok, $ok ? 'Ellenőrzés hibátlan.' : 'Eltérés van – NE kapcsold „vault” módba!', sprintf('%d mező, %d eltérés, %d hiányzik, %d fotó ellenőrizve, %d fotó hiányzik.',
                    $r['checked'], $r['mismatch'], $r['missing'], $r['photos_checked'], $r['photo_missing'])];
            case 'chat_migrate':
                if (!ChatCrypto::enabled()) {
                    return [false, 'Előbb kapcsold „vault” módba.', ''];
                }
                $r = ChatMigration::migrate(false);
                return [$r['unreadable'] === 0, 'Chat-átalakítás kész.', sprintf('%d páros és %d support üzenet átalakítva, %d már kész volt, %d nem olvasható.',
                    $r['pair_done'], $r['support_done'], $r['already'], $r['unreadable'])];
            case 'chat_verify':
                $r = ChatMigration::verify();
                $ok = !$r['sealed_failed'] && !$r['legacy_unreadable'];
                return [$ok, $ok ? 'Minden chatüzenet rendben.' : 'Van nem olvasható üzenet.', sprintf('%d saját kulccsal rendben, %d hibás, %d még régi kulccsal, %d régi nem olvasható.',
                    $r['sealed_ok'], $r['sealed_failed'], $r['legacy'], $r['legacy_unreadable'])];
            case 'alarm_test':
                // The owner presses this button himself: that is the approval for one test mail to the configured recipients.
                $id = Services::alarm()->raise('TEST_ALERT', 'alarm', 'Próbariasztás (szintetikus, a tulajdonos indította)', [], '', null, 'P2', true);
                return [true, 'Próbariasztás elküldve.', 'Azonosító: ' . $id . '. Nézd meg a postafiókot (a spam mappát is).'];
            case 'baseline':
                $n = Integrity::baseline();
                return [true, 'Fájlintegritás alapállapot rögzítve.', $n . ' fájl.'];
        }
        return [false, 'Ismeretlen művelet.', ''];
    }
}
