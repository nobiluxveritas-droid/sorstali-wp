<?php
/**
 * Tagok bejelentése és automatikus felfüggesztés.
 *
 * Működés röviden:
 *  - Egy jóváhagyott tag bejelentheti azt, akivel a rendszer valaha bemutatta
 *    (közös "sorstali_pair" bejegyzés). Idegent nem lehet bejelenteni, így
 *    nem lehet tömegesen, ismeretlenül lejáratni valakit.
 *  - Minden bejelentés egy külön user meta sor (_sorstali_report) a bejelentett
 *    tagnál. A szabad szöveges megjegyzés titkosítva kerül az adatbázisba.
 *  - Ha az utolsó N napban legalább K különböző tag jelentette ugyanazt a
 *    személyt (alapból 10 tag / 7 nap), a fiók automatikusan felfüggesztődik:
 *    kijelentkeztetjük, nem tud belépni, kikerül a párosításból.
 *  - Az admin a "SorsTali közösségvédelem" oldalon visszaengedheti vagy
 *    véglegesen törölheti. Visszaengedéskor a korábbi bejelentések lezárulnak,
 *    így nem tiltódik vissza azonnal.
 *  - Adminisztrátort és moderátort sosem függeszt fel automatikusan.
 */

defined('ABSPATH') || exit;

/* -------------------------------------------------------------------------
 * Beállítások
 * ---------------------------------------------------------------------- */

/** Bejelentési okok: kulcs => felirat. */
function sorstali_report_reasons(): array {
    return [
        'veszelyes'   => 'Fenyegető vagy veszélyes viselkedés',
        'zaklatas'    => 'Zaklatás, sértő vagy szexuális üzenetek',
        'hamis'       => 'Hamis profil, nem az, akinek mondja magát',
        'penz'        => 'Pénzt kér, csalásra gyanús',
        'nem_idevalo' => 'Nem idevaló (pl. reklám, kiskorú, házas)',
        'egyeb'       => 'Egyéb',
    ];
}

/** Hány különböző bejelentő kell a felfüggesztéshez (3–50, alap 10). */
function sorstali_report_threshold(): int {
    return max(3, min(50, (int) get_option('sorstali_report_threshold', 10)));
}

/** Hány napot nézünk visszafelé (1–30, alap 7). */
function sorstali_report_window_days(): int {
    return max(1, min(30, (int) get_option('sorstali_report_window_days', 7)));
}

/* -------------------------------------------------------------------------
 * Felfüggesztés állapota
 * ---------------------------------------------------------------------- */

function sorstali_member_suspended(int $id): bool {
    return $id > 0 && is_array(get_user_meta($id, '_sorstali_suspended', true));
}

/** Akit sosem függesztünk fel automatikusan (admin, szerkesztő, moderátor). */
function sorstali_report_protected(int $id): bool {
    return user_can($id, 'edit_posts') || user_can($id, 'sorstali_moderate_members')
        || $id === (function_exists('sorstali_support_moderator') ? sorstali_support_moderator() : 0);
}

/**
 * Felfüggesztés. $by: 0 = automatikus, különben az admin azonosítója.
 * Visszatérés: true, ha most került felfüggesztésre.
 */
function sorstali_suspend_member(int $id, int $by, string $note = ''): bool {
    if (!get_userdata($id) || sorstali_member_suspended($id) || sorstali_report_protected($id)) {
        return false;
    }
    update_user_meta($id, '_sorstali_suspended', [
        'at' => time(), 'by' => $by, 'note' => sanitize_text_field($note),
    ]);
    // Minden nyitott munkamenetét lezárjuk.
    WP_Session_Tokens::get_instance($id)->destroy_all();

    $user = get_userdata($id);
    wp_mail($user->user_email, 'SorsTali: a fiókod felfüggesztésre került',
        "Kedves Tagunk!\n\nTöbb tagtársad bejelentése alapján a fiókodat ideiglenesen felfüggesztettük, "
        . "amíg egy munkatársunk átnézi az esetet. Ez nem végleges döntés.\n\n"
        . "Ha szerinted tévedés történt, írj nekünk a Kapcsolat oldalon a "
        . "„Fiókfelfüggesztés – fellebbezés” témát választva:\n" . home_url('/kapcsolat') . "\n\n"
        . "Üdv,\nA SorsTali csapata");
    wp_mail(sorstali_contact_recipient('biztonsag'), 'SorsTali: fiók felfüggesztve (#' . $id . ')',
        ($by ? 'Kézi felfüggesztés.' : 'Automatikus felfüggesztés bejelentések alapján.')
        . "\n\nRészletek és visszaengedés:\n" . admin_url('admin.php?page=sorstali-safety'));
    return true;
}

/** Visszaengedés: felfüggesztés törlése, az eddigi bejelentések lezárása. */
function sorstali_restore_member(int $id): void {
    delete_user_meta($id, '_sorstali_suspended');
    update_user_meta($id, '_sorstali_reports_cleared_at', time());
}

/* Belépés tiltása felfüggesztett fióknak. */
add_filter('authenticate', static function ($user) {
    if ($user instanceof WP_User && sorstali_member_suspended($user->ID)) {
        return new WP_Error('sorstali_suspended',
            'A fiókod felfüggesztés alatt áll. Ha szerinted tévedés, írj nekünk a Kapcsolat oldalon.');
    }
    return $user;
}, 100);

/* Ha mégis van élő munkamenete (pl. süti), azonnal kijelentkeztetjük. */
add_action('init', static function () {
    $id = get_current_user_id();
    if ($id && sorstali_member_suspended($id)) {
        wp_destroy_current_session();
        wp_clear_auth_cookie();
        wp_set_current_user(0);
    }
}, 1);

/* -------------------------------------------------------------------------
 * Bejelentések tárolása és számlálása
 * ---------------------------------------------------------------------- */

/** Kulcs a megjegyzések titkosításához (a meglévő chat-kulcsból származtatva). */
function sorstali_report_key() {
    $key = function_exists('sorstali_support_key') ? sorstali_support_key() : false;
    return $key ? hash_hmac('sha256', 'sorstali-member-reports-v1', $key, true) : false;
}

function sorstali_report_encrypt(string $text): string {
    $key = sorstali_report_key();
    if ($text === '' || !$key) {
        return ''; // Kulcs nélkül inkább nem tároljuk a szabad szöveget.
    }
    $nonce = random_bytes(SODIUM_CRYPTO_SECRETBOX_NONCEBYTES);
    return base64_encode($nonce . sodium_crypto_secretbox($text, $nonce, $key));
}

function sorstali_report_decrypt(string $value): string {
    $key = sorstali_report_key();
    $raw = $value !== '' ? base64_decode($value, true) : false;
    $n = SODIUM_CRYPTO_SECRETBOX_NONCEBYTES;
    if (!$key || !$raw || strlen($raw) <= $n + SODIUM_CRYPTO_SECRETBOX_MACBYTES) {
        return '';
    }
    $plain = sodium_crypto_secretbox_open(substr($raw, $n), substr($raw, 0, $n), $key);
    return $plain === false ? '' : $plain;
}

/** Az összes bejelentés egy tagról (legújabb elöl). */
function sorstali_member_reports(int $id): array {
    $rows = array_filter((array) get_user_meta($id, '_sorstali_report'), 'is_array');
    usort($rows, static function ($a, $b) { return ($b['at'] ?? 0) <=> ($a['at'] ?? 0); });
    return $rows;
}

/** Az időablakban, az utolsó lezárás óta érkezett bejelentések. */
function sorstali_active_reports(int $id): array {
    $since = max(time() - sorstali_report_window_days() * DAY_IN_SECONDS,
        (int) get_user_meta($id, '_sorstali_reports_cleared_at', true));
    return array_values(array_filter(sorstali_member_reports($id), static function ($r) use ($since) {
        return (int) ($r['at'] ?? 0) > $since;
    }));
}

/** Különböző bejelentők száma az aktív bejelentésekben. */
function sorstali_active_reporter_count(int $id): int {
    return count(array_unique(array_map(static function ($r) { return (int) $r['by']; },
        sorstali_active_reports($id))));
}

/**
 * A bemutatás (pár) másik tagja, ha $reporter benne volt; különben 0.
 * Lezárt vagy elutasított bemutatás után is lehet jelenteni.
 */
function sorstali_report_target_for_pair(int $pair_id, int $reporter): int {
    if (get_post_type($pair_id) !== 'sorstali_pair') {
        return 0;
    }
    $a = (int) get_post_meta($pair_id, '_sorstali_a', true);
    $b = (int) get_post_meta($pair_id, '_sorstali_b', true);
    if ($a <= 0 || $b <= 0 || $a === $b || !in_array($reporter, [$a, $b], true)) {
        return 0;
    }
    return $reporter === $a ? $b : $a;
}

/**
 * Bejelentés rögzítése. Visszatérés: true vagy WP_Error (magyar üzenettel).
 */
function sorstali_submit_report(int $reporter, int $pair_id, string $reason, string $note) {
    $target = sorstali_report_target_for_pair($pair_id, $reporter);
    if (!$target || get_user_meta($reporter, '_sorstali_onboarding_approved', true) !== '1'
        || sorstali_member_suspended($reporter)) {
        return new WP_Error('not_allowed', 'Csak olyan tagot jelenthetsz, akivel bemutattunk.');
    }
    if (!isset(sorstali_report_reasons()[$reason])) {
        return new WP_Error('reason', 'Válaszd ki, mi történt.');
    }
    $note = sanitize_textarea_field($note);
    if (preg_match_all('/./us', $note) > 1000) {
        return new WP_Error('note', 'A leírás legfeljebb 1000 karakter lehet.');
    }
    foreach (sorstali_active_reports($target) as $row) {
        if ((int) $row['by'] === $reporter) {
            return new WP_Error('duplicate', 'Ezt a tagot nemrég már jelentetted. Köszönjük, a bejelentésed nálunk van.');
        }
    }
    // Visszaélés ellen: egy tag naponta legfeljebb 5 bejelentést tehet.
    $day_key = 'sorstali_reports_by_' . $reporter;
    $today = (int) get_transient($day_key);
    if ($today >= 5) {
        return new WP_Error('rate_limited', 'Ma már sok bejelentést küldtél. Kérjük, írj nekünk a Kapcsolat oldalon.');
    }
    set_transient($day_key, $today + 1, DAY_IN_SECONDS);

    add_user_meta($target, '_sorstali_report', [
        'by' => $reporter, 'at' => time(), 'pair' => $pair_id,
        'reason' => $reason, 'note' => sorstali_report_encrypt($note),
    ]);

    // Rövid értesítés a biztonsági címre (személyes adat nélkül).
    wp_mail(sorstali_contact_recipient('biztonsag'), 'SorsTali: új bejelentés (#' . $target . ')',
        'Ok: ' . sorstali_report_reasons()[$reason] . "\nMegnézheted itt:\n" . admin_url('admin.php?page=sorstali-safety'));

    if (sorstali_active_reporter_count($target) >= sorstali_report_threshold()) {
        sorstali_suspend_member($target, 0, 'Automatikus: ' . sorstali_report_threshold() . ' bejelentés');
    }
    return true;
}

/* -------------------------------------------------------------------------
 * Tagi felület: /fiok/jelentes?par=123
 * ---------------------------------------------------------------------- */

/** "Bejelentés" link a párosítás kártyáin (member.php hívja). */
function sorstali_report_link(int $pair_id): void {
    echo ' <a class="st-report-link" style="font-size:.9rem;color:#8a3b3b" href="'
        . esc_url(add_query_arg('par', $pair_id, home_url('/fiok/jelentes'))) . '">Bejelentés</a>';
}

// A fő útválasztó (sorstali-public.php, prioritás 0) előtt kell futnia.
add_action('template_redirect', static function () {
    $path = trim((string) wp_parse_url($_SERVER['REQUEST_URI'] ?? '', PHP_URL_PATH), '/');
    if ($path === 'fiok/jelentes') {
        sorstali_report_page();
    }
}, -1);

function sorstali_report_page(): void {
    nocache_headers();
    header('X-Robots-Tag: noindex, nofollow');
    if (!is_user_logged_in()) {
        wp_safe_redirect(sorstali_account_url(home_url('/fiok/jelentes')));
        exit;
    }
    $id = get_current_user_id();
    $pair = absint($_REQUEST['par'] ?? 0);
    $target = sorstali_report_target_for_pair($pair, $id);
    $error = '';
    $done = false;
    if ($target && ($_SERVER['REQUEST_METHOD'] ?? '') === 'POST') {
        check_admin_referer('sorstali_report_' . $pair);
        $result = sorstali_submit_report($id, $pair,
            sanitize_key($_POST['reason'] ?? ''), (string) wp_unslash($_POST['note'] ?? ''));
        if (is_wp_error($result)) {
            $error = $result->get_error_message();
        } else {
            $done = true;
        }
    }
    $profile = $target ? get_user_meta($target, '_sorstali_member_profile', true) : null;
    $name = is_array($profile) ? (string) ($profile['display_name'] ?? '') : '';
    status_header(200);
    header('Content-Type: text/html; charset=UTF-8');
    ?>
<!doctype html><html lang="hu"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Bejelentés · SorsTali</title>
<style>
body{margin:0;background:linear-gradient(130deg,#f6dfe5,#f5efe6 65%);color:#17263f;font:17px/1.5 system-ui,sans-serif;min-height:100vh}
main{width:min(720px,calc(100% - 2rem));margin:2rem auto 5rem}a{color:#78375b}
section{background:#fffdfa;border:1px solid #e5d3da;border-radius:24px;padding:clamp(1rem,4vw,2rem);margin:1rem 0}
label{display:block;margin:.45rem 0}textarea{box-sizing:border-box;width:100%;padding:.8rem;border:1px solid #ba95aa;border-radius:14px;font:inherit}
button{background:#78375b;color:#fff;border:0;border-radius:100px;padding:.65rem 1.2rem;cursor:pointer;font:inherit}
.alert{color:#8a1f1f;font-weight:600}
</style>
<main>
<p><a href="<?php echo esc_url(home_url('/fiok/parositas')); ?>">← Vissza a párosításaimhoz</a></p>
<h1>Bejelentés</h1>
<?php if (!$target) : ?>
<section><p>Ez a bejelentés nem érhető el. Csak olyan tagot jelenthetsz, akivel bemutattunk. Más ügyben írj nekünk a <a href="<?php echo esc_url(home_url('/kapcsolat')); ?>">Kapcsolat</a> oldalon.</p></section>
<?php elseif ($done) : ?>
<section><p role="status"><strong>Köszönjük, megkaptuk.</strong> A bejelentő nevét a bejelentett tag nem látja. Ha közvetlen veszélyben vagy, hívd a 112-t.</p></section>
<?php else : ?>
<section>
<p>Kit jelentesz: <strong><?php echo esc_html($name !== '' ? $name : 'bemutatott tag'); ?></strong></p>
<p>A bejelentésed bizalmas, a másik tag nem tudja meg, ki jelentette. Ha közvetlen veszélyben vagy, hívd a <strong>112</strong>-t.</p>
<?php if ($error) : ?><p class="alert" role="alert"><?php echo esc_html($error); ?></p><?php endif; ?>
<form method="post">
<?php wp_nonce_field('sorstali_report_' . $pair); ?>
<input type="hidden" name="par" value="<?php echo esc_attr($pair); ?>">
<fieldset style="border:0;padding:0"><legend><strong>Mi történt?</strong></legend>
<?php foreach (sorstali_report_reasons() as $key => $label) : ?>
<label><input type="radio" name="reason" value="<?php echo esc_attr($key); ?>" required> <?php echo esc_html($label); ?></label>
<?php endforeach; ?>
</fieldset>
<label for="st-report-note"><strong>Röviden leírod?</strong> (nem kötelező, legfeljebb 1000 karakter)</label>
<textarea id="st-report-note" name="note" rows="5" maxlength="1000"></textarea>
<p><button>Bejelentés elküldése</button></p>
</form>
</section>
<?php endif; ?>
</main></html>
    <?php
    exit;
}

/* -------------------------------------------------------------------------
 * Admin: "SorsTali közösségvédelem"
 * ---------------------------------------------------------------------- */

add_action('admin_menu', static function () {
    $page = add_menu_page('SorsTali közösségvédelem', 'Közösségvédelem', 'manage_options',
        'sorstali-safety', 'sorstali_safety_admin', 'dashicons-shield');
    add_action('load-' . $page, 'nocache_headers');
    add_action('load-' . $page, 'sorstali_safety_admin_actions');
});

function sorstali_safety_admin_actions(): void {
    if (($_SERVER['REQUEST_METHOD'] ?? '') !== 'POST' || !current_user_can('manage_options')) {
        return;
    }
    check_admin_referer('sorstali_safety');
    $action = sanitize_key($_POST['st_action'] ?? '');
    $member = absint($_POST['member_id'] ?? 0);
    $notice = 'saved';
    if ($action === 'settings') {
        update_option('sorstali_report_threshold', max(3, min(50, absint($_POST['threshold'] ?? 10))), false);
        update_option('sorstali_report_window_days', max(1, min(30, absint($_POST['window'] ?? 7))), false);
        sorstali_contact_save_recipients((array) ($_POST['recipients'] ?? []));
    } elseif ($action === 'restore' && $member) {
        sorstali_restore_member($member);
    } elseif ($action === 'suspend' && $member) {
        $notice = sorstali_suspend_member($member, get_current_user_id(), 'Kézi felfüggesztés') ? 'saved' : 'protected';
    } elseif ($action === 'clear' && $member) {
        update_user_meta($member, '_sorstali_reports_cleared_at', time());
    } elseif ($action === 'delete' && $member && current_user_can('delete_users')
        && ($_POST['confirm_delete'] ?? '') === '1' && sorstali_member_suspended($member)) {
        require_once ABSPATH . 'wp-admin/includes/user.php';
        wp_delete_user($member);
    } else {
        $notice = 'invalid';
    }
    wp_safe_redirect(add_query_arg('st_notice', $notice, admin_url('admin.php?page=sorstali-safety')));
    exit;
}

/** Kis segéd: egy gomb saját nonce-szal. */
function sorstali_safety_button(string $action, int $member, string $label, string $extra = ''): void {
    echo '<form method="post" style="display:inline-block;margin:0 .3rem .3rem 0">';
    wp_nonce_field('sorstali_safety');
    echo '<input type="hidden" name="st_action" value="' . esc_attr($action) . '">'
        . '<input type="hidden" name="member_id" value="' . esc_attr($member) . '">' . $extra
        . '<button class="button">' . esc_html($label) . '</button></form>';
}

function sorstali_safety_member_name(int $id): string {
    $user = get_userdata($id);
    if (!$user) {
        return '#' . $id . ' (törölt)';
    }
    $profile = get_user_meta($id, '_sorstali_member_profile', true);
    $name = is_array($profile) && !empty($profile['display_name']) ? $profile['display_name'] : $user->display_name;
    return $name . ' · #' . $id . ' · ' . $user->user_email;
}

function sorstali_safety_admin(): void {
    if (!current_user_can('manage_options')) {
        wp_die('Ehhez nincs jogosultságod.');
    }
    global $wpdb;
    $notices = ['saved' => 'Mentve.', 'protected' => 'Ezt a fiókot nem lehet felfüggeszteni (admin vagy moderátor).',
        'invalid' => 'A művelet nem hajtható végre.'];
    $suspended = array_map('intval', $wpdb->get_col($wpdb->prepare(
        "SELECT DISTINCT user_id FROM {$wpdb->usermeta} WHERE meta_key = %s", '_sorstali_suspended')));
    $reported = array_map('intval', $wpdb->get_col($wpdb->prepare(
        "SELECT DISTINCT user_id FROM {$wpdb->usermeta} WHERE meta_key = %s", '_sorstali_report')));
    $reasons = sorstali_report_reasons();
    $recipients = get_option('sorstali_contact_recipients', []);
    ?>
    <div class="wrap">
    <h1>SorsTali közösségvédelem</h1>
    <?php $n = sanitize_key($_GET['st_notice'] ?? ''); if (isset($notices[$n])) : ?>
        <div class="notice notice-info"><p><?php echo esc_html($notices[$n]); ?></p></div>
    <?php endif; ?>

    <h2>Felfüggesztett fiókok</h2>
    <?php if (!$suspended) : ?><p>Nincs felfüggesztett fiók.</p><?php else : ?>
    <table class="widefat striped"><thead><tr><th>Tag</th><th>Mikor, hogyan</th><th>Teendő</th></tr></thead><tbody>
    <?php foreach ($suspended as $id) : $s = get_user_meta($id, '_sorstali_suspended', true); ?>
        <tr><td><?php echo esc_html(sorstali_safety_member_name($id)); ?></td>
        <td><?php echo esc_html(wp_date('Y.m.d. H:i', (int) ($s['at'] ?? 0)) . ' · ' . ($s['note'] ?? '')); ?></td>
        <td><?php sorstali_safety_button('restore', $id, 'Visszaengedés');
            if (current_user_can('delete_users')) {
                sorstali_safety_button('delete', $id, 'Végleges törlés',
                    '<label style="margin-right:.4rem"><input type="checkbox" name="confirm_delete" value="1" required> biztos</label>');
            } ?></td></tr>
    <?php endforeach; ?>
    </tbody></table><?php endif; ?>

    <h2>Bejelentett tagok</h2>
    <p>Automatikus felfüggesztés: <strong><?php echo (int) sorstali_report_threshold(); ?> különböző tag</strong> bejelentése <strong><?php echo (int) sorstali_report_window_days(); ?> napon</strong> belül.</p>
    <?php if (!$reported) : ?><p>Még nem érkezett bejelentés.</p><?php else : ?>
    <table class="widefat striped"><thead><tr><th>Tag</th><th>Aktív bejelentők</th><th>Bejelentések</th><th>Teendő</th></tr></thead><tbody>
    <?php foreach ($reported as $id) : $rows = sorstali_member_reports($id); ?>
        <tr><td><?php echo esc_html(sorstali_safety_member_name($id)); ?><?php echo sorstali_member_suspended($id) ? '<br><strong>Felfüggesztve</strong>' : ''; ?></td>
        <td><?php echo (int) sorstali_active_reporter_count($id); ?> / <?php echo (int) sorstali_report_threshold(); ?></td>
        <td><details><summary><?php echo count($rows); ?> bejelentés</summary><ul>
        <?php foreach ($rows as $r) : $note = sorstali_report_decrypt((string) ($r['note'] ?? '')); ?>
            <li><?php echo esc_html(wp_date('Y.m.d. H:i', (int) $r['at']) . ' · ' . ($reasons[$r['reason']] ?? $r['reason'])
                . ' · bejelentő #' . (int) $r['by']); ?>
            <?php if ($note !== '') : ?><br><em><?php echo nl2br(esc_html($note)); ?></em><?php endif; ?></li>
        <?php endforeach; ?></ul></details></td>
        <td><?php if (!sorstali_member_suspended($id)) {
                sorstali_safety_button('suspend', $id, 'Felfüggesztés');
            }
            sorstali_safety_button('clear', $id, 'Bejelentések lezárása'); ?></td></tr>
    <?php endforeach; ?>
    </tbody></table><?php endif; ?>

    <h2>Beállítások</h2>
    <form method="post">
        <?php wp_nonce_field('sorstali_safety'); ?>
        <input type="hidden" name="st_action" value="settings">
        <table class="form-table" role="presentation">
        <tr><th><label for="st-threshold">Ennyi különböző bejelentő után</label></th>
            <td><input id="st-threshold" type="number" min="3" max="50" name="threshold" value="<?php echo (int) sorstali_report_threshold(); ?>"> tag</td></tr>
        <tr><th><label for="st-window">Ennyi napon belül</label></th>
            <td><input id="st-window" type="number" min="1" max="30" name="window" value="<?php echo (int) sorstali_report_window_days(); ?>"> nap</td></tr>
        </table>
        <h3>Kapcsolati űrlap címzettjei</h3>
        <p>Minden téma más címre mehet. Üresen hagyva az üzenet ide megy: <?php echo esc_html(SORSTALI_CONTACT_FALLBACK); ?>. A címeket előbb hozd létre a tárhelyen (wePanel → E-mail).</p>
        <table class="form-table" role="presentation">
        <?php foreach (sorstali_contact_topics() as $key => [$label, $suggested]) : ?>
            <tr><th><label for="st-rcpt-<?php echo esc_attr($key); ?>"><?php echo esc_html($label); ?></label></th>
            <td><input class="regular-text" type="email" id="st-rcpt-<?php echo esc_attr($key); ?>" name="recipients[<?php echo esc_attr($key); ?>]"
                value="<?php echo esc_attr(is_array($recipients) ? ($recipients[$key] ?? '') : ''); ?>" placeholder="<?php echo esc_attr($suggested); ?>"></td></tr>
        <?php endforeach; ?>
        </table>
        <?php submit_button('Mentés'); ?>
    </form>
    </div>
    <?php
}
