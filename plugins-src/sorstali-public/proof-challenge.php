<?php
/**
 * "Élő feladat" a biztonsági szelfihez.
 *
 * A régi szelfi (arc + becenév + dátum egy papíron) előre elkészíthető vagy
 * AI-val legenerálható. Helyette minden jelentkező egy véletlen, 30 percig
 * érvényes feladatot kap:
 *   1. írjon egy papírra egy magyar város nevét VISSZAFELÉ, mellé egy számot
 *      (pl. Szeged 47 → "DEGEZS 47"),
 *   2. közben mutasson egy megadott kézjelet (pl. V-jel, fogja meg a fülét).
 *
 * Miért jó ez?
 *   - Embernek 1 perc, egy kis fejtörővel ("visszafelé"), de intuitív.
 *   - Képgenerátorok rosszul írnak tetszőleges, értelmetlen szöveget kézírással,
 *     és a kézjel + szöveg + az arc egyezése a profilképpel együtt nehéz.
 *   - A 30 perces határidő miatt nem lehet előre gyártani.
 *   - Az adminnak csak ránéznie kell: a jóváhagyó oldalon kiírjuk, mit kell
 *     látnia a képen (pl. "DEGEZS 47 · V-jel ✌️").
 * A feladat adatait jóváhagyás után töröljük, ahogy a szelfit is.
 */

defined('ABSPATH') || exit;

const SORSTALI_PROOF_CHALLENGE_TTL = 30 * MINUTE_IN_SECONDS;

/** Rövid, ismert magyar városnevek (visszafelé is leírhatók). */
function sorstali_proof_cities(): array {
    return ['Debrecen', 'Szeged', 'Miskolc', 'Pécs', 'Győr', 'Eger', 'Sopron', 'Kaposvár', 'Veszprém',
        'Baja', 'Vác', 'Gödöllő', 'Szolnok', 'Érd', 'Tata', 'Gyula', 'Makó', 'Siófok', 'Pápa', 'Paks',
        'Hatvan', 'Ózd', 'Szentes', 'Kalocsa', 'Cegléd', 'Esztergom', 'Mohács', 'Jászberény'];
}

/** Kézjelek: kulcs => [ikon, utasítás]. */
function sorstali_proof_gestures(): array {
    return [
        'v'      => ['✌️', 'Mutass V-jelet két ujjaddal'],
        'thumb'  => ['👍', 'Mutasd felfelé a hüvelykujjadat'],
        'three'  => ['3️⃣', 'Mutass fel pontosan három ujjat'],
        'ear'    => ['👂', 'Fogd meg az egyik füledet'],
        'eye'    => ['🙈', 'Takard el az egyik szemedet a tenyereddel'],
        'nose'   => ['☝️', 'Érintsd meg az orrod hegyét a mutatóujjaddal'],
        'ok'     => ['👌', 'Mutass OK-jelet'],
        'head'   => ['🙆', 'Tedd a tenyeredet a fejed tetejére'],
        'chin'   => ['🤔', 'Támaszd az álladat az öklödre'],
    ];
}

/** Szöveg visszafelé, nagybetűvel, ékezetek megtartásával ("Győr" → "RŐYG"). */
function sorstali_proof_reverse(string $text): string {
    $chars = preg_split('//u', $text, -1, PREG_SPLIT_NO_EMPTY);
    return mb_strtoupper(implode('', array_reverse($chars)), 'UTF-8');
}

/** Új feladat sorsolása és mentése. */
function sorstali_proof_new_challenge(int $id): array {
    $cities = sorstali_proof_cities();
    $gestures = array_keys(sorstali_proof_gestures());
    $challenge = [
        'city' => $cities[random_int(0, count($cities) - 1)],
        'number' => random_int(10, 99),
        'gesture' => $gestures[random_int(0, count($gestures) - 1)],
        'issued' => time(),
    ];
    update_user_meta($id, '_sorstali_proof_challenge', $challenge);
    return $challenge;
}

function sorstali_proof_challenge_valid($challenge): bool {
    return is_array($challenge) && isset($challenge['city'], $challenge['number'], $challenge['gesture'], $challenge['issued'])
        && (int) $challenge['issued'] > time() - SORSTALI_PROOF_CHALLENGE_TTL;
}

/** Az érvényes feladat; ha nincs vagy lejárt, újat sorsol. */
function sorstali_proof_challenge(int $id): array {
    $current = get_user_meta($id, '_sorstali_proof_challenge', true);
    return sorstali_proof_challenge_valid($current) ? $current : sorstali_proof_new_challenge($id);
}

/** Mit kell látni a képen, egy sorban (adminnak). */
function sorstali_proof_expected(array $challenge): string {
    $gesture = sorstali_proof_gestures()[$challenge['gesture']] ?? ['', ''];
    return sorstali_proof_reverse($challenge['city']) . ' ' . (int) $challenge['number']
        . ' · ' . $gesture[1] . ' ' . $gesture[0];
}

/**
 * Feltöltés előtti ellenőrzés (member.php hívja a "proof" képnél).
 * Lejárt feladatnál újat ad és hibát jelez.
 */
function sorstali_proof_check_before_upload(int $id): ?WP_Error {
    if (sorstali_proof_challenge_valid(get_user_meta($id, '_sorstali_proof_challenge', true))) {
        return null;
    }
    sorstali_proof_new_challenge($id);
    return new WP_Error('challenge_expired',
        'A feladat 30 perc után lejárt, ezért kaptál egy újat. Kérjük, készíts új fotót az alábbi feladattal.');
}

/** Sikeres feltöltés után: a feladatot elmentjük az adminnak, és újat már nem használunk. */
function sorstali_proof_after_upload(int $id): void {
    $challenge = get_user_meta($id, '_sorstali_proof_challenge', true);
    if (is_array($challenge)) {
        update_user_meta($id, '_sorstali_proof_challenge_used', $challenge);
    }
    delete_user_meta($id, '_sorstali_proof_challenge');
}

/** Jóváhagyás / szelfi törlése után a feladat adatait is töröljük. */
function sorstali_proof_forget(int $id): void {
    delete_user_meta($id, '_sorstali_proof_challenge');
    delete_user_meta($id, '_sorstali_proof_challenge_used');
}

/** Adminnak: mit kell látnia a feltöltött szelfin. */
function sorstali_proof_admin_hint(int $id): string {
    $used = get_user_meta($id, '_sorstali_proof_challenge_used', true);
    return is_array($used) && isset($used['city']) ? 'A képen ezt kell látnod: ' . sorstali_proof_expected($used) : '';
}

/** "Másik feladatot kérek" (pl. ha a kézjel nehéz): naponta legfeljebb 5-ször. */
function sorstali_proof_maybe_renew(int $id): void {
    if (empty($_GET['uj_feladat']) || !wp_verify_nonce((string) ($_GET['_wpnonce'] ?? ''), 'sorstali_proof_renew')) {
        return;
    }
    $key = 'sorstali_proof_renew_' . $id;
    $count = (int) get_transient($key);
    if ($count < 5) {
        set_transient($key, $count + 1, DAY_IN_SECONDS);
        sorstali_proof_new_challenge($id);
    }
}

/** A feladat megjelenítése a /fiok/kepek?lepes=szelfi oldalon. */
function sorstali_render_proof_challenge(int $id): void {
    sorstali_proof_maybe_renew($id);
    $c = sorstali_proof_challenge($id);
    [$icon, $gesture] = sorstali_proof_gestures()[$c['gesture']];
    $left = max(1, (int) ceil(((int) $c['issued'] + SORSTALI_PROOF_CHALLENGE_TTL - time()) / MINUTE_IN_SECONDS));
    $renew = wp_nonce_url(add_query_arg(['lepes' => 'szelfi', 'uj_feladat' => 1], home_url('/fiok/kepek')), 'sorstali_proof_renew');
    ?>
    <div class="proof-task" style="border:2px dashed #b98aa3;border-radius:18px;padding:1rem;margin:.8rem 0;background:#fff8fb">
        <p><strong>A te egyedi feladatod</strong> (még <?php echo (int) $left; ?> percig érvényes):</p>
        <ol>
            <li>Írd fel egy papírra nagy betűkkel ennek a városnak a nevét <strong>visszafelé</strong>, mellé ezt a számot:
                <strong style="font-size:1.15em"><?php echo esc_html($c['city']); ?></strong> és <strong style="font-size:1.15em"><?php echo (int) $c['number']; ?></strong>
                <br><small>Például „Tata 12” visszafelé: ATAT 12</small></li>
            <li>Közben: <span style="font-size:1.5em" aria-hidden="true"><?php echo esc_html($icon); ?></span> <strong><?php echo esc_html($gesture); ?></strong></li>
            <li>Fotózd le magad úgy, hogy az arcod, a papír és a kezed is jól látszódjon.</li>
        </ol>
        <p><small>Ezt a képet csak a SorsTali ellenőrzője látja, jóváhagyás után töröljük. Ha a kézjel neked nehéz, <a href="<?php echo esc_url($renew); ?>">kérj másik feladatot</a>.</small></p>
    </div>
    <?php
}
