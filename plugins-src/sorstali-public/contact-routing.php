<?php
/**
 * Kapcsolati űrlap: témánként külön címzett.
 *
 * A nyilvános "Kapcsolat" űrlap "Miről írnál?" listájának minden témája saját
 * e-mail-címre mehet, így egy-egy segítő csak a saját területét kapja meg
 * (pl. adatvédelem, biztonsági bejelentés, fellebbezés).
 *
 * A címeket az admin a "SorsTali közösségvédelem" oldalon állítja be
 * (lásd member-reports.php). Ha egy témához nincs cím megadva, az üzenet az
 * általános címre (info@sorstali.hu) megy, így semmi nem vész el.
 */

defined('ABSPATH') || exit;

/** Fallback cím, ha egy témához még nincs külön cím. */
const SORSTALI_CONTACT_FALLBACK = 'info@sorstali.hu';

/**
 * A témák listája: belső kulcs => [a React-űrlapon látható felirat, javasolt cím].
 * A feliratnak betűre egyeznie kell a site/assets JS-ben lévő <option> szövegével.
 */
function sorstali_contact_topics(): array {
    return [
        'altalanos'    => ['Általános kérdés', 'info@sorstali.hu'],
        'tagsag'       => ['Jelentkezés és tagság', 'tagsag@sorstali.hu'],
        'adatvedelem'  => ['Adatvédelem', 'adatvedelem@sorstali.hu'],
        'technika'     => ['Technikai segítség', 'tamogatas@sorstali.hu'],
        'egyuttmukodes' => ['Együttműködés', 'partner@sorstali.hu'],
        'biztonsag'    => ['Visszaélés vagy biztonsági bejelentés', 'biztonsag@sorstali.hu'],
        'fellebbezes'  => ['Fiókfelfüggesztés – fellebbezés', 'fellebbezes@sorstali.hu'],
        'sajto'        => ['Sajtó és média', 'sajto@sorstali.hu'],
    ];
}

/** A beküldött felirat alapján a téma kulcsa; ismeretlen felirat = általános. */
function sorstali_contact_topic_key(string $label): string {
    foreach (sorstali_contact_topics() as $key => [$topic_label]) {
        if ($topic_label === $label) {
            return $key;
        }
    }
    return 'altalanos';
}

/** Az adott témához beállított cím, vagy az általános cím. */
function sorstali_contact_recipient(string $key): string {
    $saved = get_option('sorstali_contact_recipients', []);
    $email = is_array($saved) ? (string) ($saved[$key] ?? '') : '';
    return is_email($email) ? $email : SORSTALI_CONTACT_FALLBACK;
}

/** Admin mentés: csak érvényes címeket tartunk meg, az üres mező = általános cím. */
function sorstali_contact_save_recipients(array $input): void {
    $clean = [];
    foreach (array_keys(sorstali_contact_topics()) as $key) {
        $email = sanitize_email(wp_unslash((string) ($input[$key] ?? '')));
        if ($email !== '' && is_email($email)) {
            $clean[$key] = $email;
        }
    }
    update_option('sorstali_contact_recipients', $clean, false);
}
