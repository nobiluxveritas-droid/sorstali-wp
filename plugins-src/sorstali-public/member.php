<?php
defined('ABSPATH') || exit;

function sorstali_photo_slots(): array {
    $slots = ['profile' => 'Profilkép', 'proof' => 'Ellenőrző szelfi'];
    for ($i = 1; $i <= 10; $i++) {
        $slots['gallery_' . $i] = 'Galériakép ' . $i;
    }
    return $slots;
}

function sorstali_photos_complete(int $id): bool {
    return (bool) get_user_meta($id, '_sorstali_photo_profile', true)
        && sorstali_proof_complete($id);
}

function sorstali_member_introduction(int $id): string {
    return (string) get_user_meta($id, '_sorstali_introduction', true);
}

function sorstali_introduction_complete(int $id): bool {
    return sorstali_member_introduction($id) !== ''
        || (bool) get_user_meta($id, '_sorstali_application_submitted_at', true)
        || get_user_meta($id, '_sorstali_onboarding_approved', true) === '1';
}

function sorstali_validate_introduction($value): ?string {
    $text = is_string($value) && strlen($value) <= 4000
        ? sanitize_textarea_field(str_replace(["\r
", "\r"], "
", wp_unslash($value)))
        : '';
    return preg_match('/\A.{1,500}\z/us', $text) === 1 ? $text : null;
}

function sorstali_member_next(int $id): string {
    if (!is_array(get_user_meta($id, '_sorstali_member_profile', true))) {
        return '/fiok';
    }
    $record = get_user_meta($id, '_sorstali_ananke_v3', true);
    if (($record['status'] ?? '') !== 'completed') {
        return '/fiok/kerdoiv';
    }
    if (!sorstali_introduction_complete($id)) {
        return '/fiok/bemutatkozas';
    }
    return sorstali_photos_complete($id) ? '/fiok' : '/fiok/kepek';
}

function sorstali_photo_key() {
    $key = sorstali_support_key();
    return $key ? hash_hmac('sha256', 'sorstali-member-photos-v1', $key, true) : false;
}

function sorstali_encode_photo(array $file) {
    $path = $file['tmp_name'] ?? '';
    if (($file['error'] ?? null) !== UPLOAD_ERR_OK || !is_uploaded_file($path)
        || empty($file['size']) || $file['size'] > 25 * MB_IN_BYTES) {
        return new WP_Error('upload', 'A fájl nem érkezett meg. Legfeljebb 25 MB-os képet válassz.');
    }
    $info = @getimagesize($path);
    if (!$info || !in_array($info[2], [IMAGETYPE_JPEG, IMAGETYPE_PNG, IMAGETYPE_WEBP], true)
        || min($info[0], $info[1]) < 64 || $info[0] * $info[1] > 16000000) {
        return new WP_Error('format', 'Legalább 64 × 64 képpontos JPG, PNG vagy WebP képet válassz.');
    }
    $image = wp_get_image_editor($path);
    if (is_wp_error($image)) {
        return new WP_Error('editor', 'A szerver ezt a képfájlt nem tudta megnyitni.');
    }
    $image->maybe_exif_rotate();
    // Leave room for WordPress's 1px resize tolerance, even on small images.
    $size = $image->get_size();
    $limit = min(1600, max($size['width'], $size['height']) - 4);
    $resized = $image->resize($limit, $limit, false);
    if (is_wp_error($resized)) {
        return new WP_Error('resize', 'A képet nem sikerült átméretezni.');
    }
    $image->set_quality(85);
    require_once ABSPATH . 'wp-admin/includes/file.php';
    $temp = wp_tempnam('sorstali-photo.jpg');
    if (!$temp) {
        return new WP_Error('temp', 'A szerver nem tudott ideiglenes fájlt létrehozni.');
    }
    try {
        $saved = $image->save($temp . '.jpg', 'image/jpeg');
        $data = is_wp_error($saved) ? false : file_get_contents($saved['path'], false, null, 0, 2 * MB_IN_BYTES + 1);
        return $data && strlen($data) <= 2 * MB_IN_BYTES
            ? $data : new WP_Error('encode', 'A képet nem sikerült JPEG formátumban menteni.');
    } finally {
        @unlink($temp);
        @unlink($temp . '.jpg');
        if (is_array($saved ?? null) && $saved['path'] !== $temp . '.jpg') {
            @unlink($saved['path']);
        }
    }
}

function sorstali_store_photo(int $id, string $slot, array $file) {
    if (function_exists('sorstali_security_photos_enabled') && sorstali_security_photos_enabled()) {
        // Per-member encrypted private store (SorsTali Security Core).
        $stored = sorstali_security_store_photo($id, $slot, $file);
        if (is_wp_error($stored)) {
            return $stored;
        }
        if ($slot === 'proof') {
            update_user_meta($id, '_sorstali_proof_uploaded_at', time());
            delete_user_meta($id, '_sorstali_proof_verified_at');
        }
        delete_user_meta($id, '_sorstali_onboarding_approved');
        if (sorstali_support_member_ready($id)) {
            add_user_meta($id, '_sorstali_application_submitted_at', time(), true);
        }
        return true;
    }
    $key = sorstali_photo_key();
    if (!$key) {
        return new WP_Error('key', 'A fényképek biztonságos tárolása átmenetileg nem elérhető.');
    }
    $data = sorstali_encode_photo($file);
    if (is_wp_error($data)) {
        return $data;
    }
    $nonce = random_bytes(SODIUM_CRYPTO_SECRETBOX_NONCEBYTES);
    $value = base64_encode($nonce . sodium_crypto_secretbox($data, $nonce, $key));
    if (!update_user_meta($id, '_sorstali_photo_' . $slot, $value)) {
        return new WP_Error('storage', 'A fényképet nem sikerült menteni. Próbáld újra.');
    }
    if ($slot === 'proof') {
        update_user_meta($id, '_sorstali_proof_uploaded_at', time());
        delete_user_meta($id, '_sorstali_proof_verified_at');
    }
    delete_user_meta($id, '_sorstali_onboarding_approved');
    if (sorstali_support_member_ready($id)) {
        add_user_meta($id, '_sorstali_application_submitted_at', time(), true);
    }
    return true;
}

function sorstali_photo_url(int $id, string $slot): string {
    return add_query_arg(['view' => $slot, 'member' => $id], home_url('/fiok/kepek'));
}

function sorstali_serve_photo(int $actor): void {
    $slot = sanitize_key($_GET['view']);
    $id = absint($_GET['member'] ?? 0);
    if (!isset(sorstali_photo_slots()[$slot])
        || ($actor !== $id && !sorstali_can_moderate_members() && $actor !== sorstali_support_moderator()
            && ($slot === 'proof' || !sorstali_pair_photo_allowed(absint($_GET['pair'] ?? 0), $actor, $id, $slot)))) {
        status_header(404);
        exit;
    }
    if (function_exists('sorstali_security_photos_enabled') && sorstali_security_photos_enabled()) {
        // The vault re-checks the relationship independently (pair, proof selfie never shared).
        $data = sorstali_security_read_photo($id, $slot);
        if ($data === null) {
            status_header(404);
            exit;
        }
        status_header(200);
        sorstali_security_send_photo_headers();
        if (($_SERVER['REQUEST_METHOD'] ?? '') !== 'HEAD') {
            echo $data;
        }
        exit;
    }
    $key = sorstali_photo_key();
    $payload = base64_decode(get_user_meta($id, '_sorstali_photo_' . $slot, true), true);
    $nonce_length = defined('SODIUM_CRYPTO_SECRETBOX_NONCEBYTES') ? SODIUM_CRYPTO_SECRETBOX_NONCEBYTES : 24;
    $data = $key && strlen((string) $payload) > $nonce_length + SODIUM_CRYPTO_SECRETBOX_MACBYTES
        ? sodium_crypto_secretbox_open(substr($payload, $nonce_length), substr($payload, 0, $nonce_length), $key)
        : false;
    if ($data === false) {
        status_header(404);
        exit;
    }
    status_header(200);
    header('Content-Type: image/jpeg');
    header('X-Content-Type-Options: nosniff');
    header('Cache-Control: private, no-store, max-age=0');
    if (($_SERVER['REQUEST_METHOD'] ?? '') !== 'HEAD') {
        echo $data;
    }
    exit;
}

function sorstali_matching_revision(int $id): string {
    $record = get_user_meta($id, '_sorstali_ananke_v3', true);
    return (string) ($record['matching_revision'] ?? '');
}

function sorstali_member_tools(string $path): void {
    nocache_headers();
    header('X-Robots-Tag: noindex, nofollow');
    if (!is_user_logged_in()) {
        wp_safe_redirect(sorstali_account_url(home_url('/' . $path)));
        exit;
    }
    $id = get_current_user_id();
    $photos = $path === 'fiok/kepek';
    $introduction_page = $path === 'fiok/bemutatkozas';
    $introduction = sorstali_member_introduction($id);
    if ($photos && is_string($_GET['view'] ?? null)) {
        sorstali_serve_photo($id);
    }
    $next = sorstali_member_next($id);
    if ($next === '/fiok/kerdoiv' || !is_array(get_user_meta($id, '_sorstali_member_profile', true))
        || (!$introduction_page && $next === '/fiok/bemutatkozas')
        || (!$photos && !$introduction_page && $next === '/fiok/kepek')) {
        wp_safe_redirect(home_url($next));
        exit;
    }
    $proof_stage = $photos && ($_GET['lepes'] ?? '') === 'szelfi' && get_user_meta($id, '_sorstali_photo_profile', true);
    $error = '';
    $slots = sorstali_photo_slots();
    if (($photos || $introduction_page) && ($_SERVER['REQUEST_METHOD'] ?? '') === 'POST') {
        if ($photos && empty($_POST) && empty($_FILES)) {
            wp_die('A szerver nem fogadta a fájlt. Térj vissza a fényképekhez, és próbáld újra bekapcsolt JavaScripttel.', 'Feltöltési hiba', ['response' => 413, 'back_link' => true]);
        }
        check_admin_referer('sorstali_member_tools');
        if ($introduction_page) {
            $value = sorstali_validate_introduction($_POST['introduction'] ?? null);
            if ($value === null) {
                $error = 'Írj egy rövid bemutatkozást legfeljebb 500 karakterben.';
            } elseif (!update_user_meta($id, '_sorstali_introduction', wp_slash($value))
                && sorstali_member_introduction($id) !== $value) {
                $error = 'A bemutatkozást nem sikerült menteni. Próbáld újra.';
            } else {
                $destination = $next === '/fiok' ? '/fiok/bemutatkozas' : '/fiok/kepek';
                wp_safe_redirect(add_query_arg('mentve', '1', home_url($destination)), 303);
                exit;
            }
            if (is_string($_POST['introduction'] ?? null) && strlen($_POST['introduction']) <= 4000) {
                $introduction = wp_unslash($_POST['introduction']);
            }
        } elseif ($photos) {
            $slot = sanitize_key($_POST['slot'] ?? '');
            if (sorstali_profile_locked($id) || !isset($slots[$slot])
                || ($slot !== 'profile' && !get_user_meta($id, '_sorstali_photo_profile', true))
                || ($slot === 'proof' && !$proof_stage && !sorstali_photos_complete($id))) {
                $error = 'Ez a kép most nem módosítható.';
            } elseif (isset($_POST['remove']) && strpos($slot, 'gallery_') === 0) {
                delete_user_meta($id, '_sorstali_photo_' . $slot);
            } else {
                // The proof selfie needs a fresh live task (proof-challenge.php).
                $result = $slot === 'proof' ? sorstali_proof_check_before_upload($id) : null;
                $result = $result ?? sorstali_store_photo($id, $slot, $_FILES['photo'] ?? []);
                if (is_wp_error($result)) {
                    $error = $result->get_error_message();
                } elseif ($slot === 'proof') {
                    sorstali_proof_after_upload($id);
                }
            }
        }
        if ($error === '') {
            $args = ['mentve' => '1'];
            if ($proof_stage && !sorstali_photos_complete($id)) {
                $args['lepes'] = 'szelfi';
            }
            wp_safe_redirect(add_query_arg($args, home_url('/' . $path)), 303);
            exit;
        }
    }

    status_header(200);
    header('Content-Type: text/html; charset=UTF-8');
    $title = $photos ? ($proof_stage ? 'Biztonsági ellenőrzés' : 'Képeim') : ($introduction_page ? 'Bemutatkozásom' : 'Párosításaim');
    $locked = sorstali_profile_locked($id);
    $profile = get_user_meta($id, '_sorstali_member_profile', true);
    ?>
<!doctype html><html lang="hu"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title><?php echo esc_html($title); ?> · SorsTali</title>
<link rel="stylesheet" href="<?php echo esc_url(plugins_url('member-card.css', __FILE__)); ?>?ver=0.9.31">
<style>
body{margin:0;background:linear-gradient(130deg,#f6dfe5,#f5efe6 65%);color:#17263f;font:17px/1.5 system-ui,sans-serif;min-height:100vh}main{width:min(960px,calc(100% - 2rem));margin:2rem auto 5rem}nav{display:flex;flex-wrap:wrap;gap:.8rem 1.2rem;margin:1.8rem 0}a{color:#78375b}section{background:#fffdfa;border:1px solid #e5d3da;border-radius:24px;padding:clamp(1rem,4vw,2rem);margin:1rem 0}form{margin:.8rem 0}button{background:#78375b;color:#fff;border:0;border-radius:100px;padding:.65rem 1rem;cursor:pointer;font:inherit}input{display:block;max-width:100%;margin:.8rem 0}img.photo{display:block;width:min(240px,100%);aspect-ratio:4/3;object-fit:cover;border-radius:18px}.gallery{display:grid;gap:1rem;grid-template-columns:repeat(auto-fit,minmax(min(100%,260px),1fr));margin-top:1rem}.gallery section{margin:0}.gallery summary{grid-column:1/-1}.photo-count{font-weight:700;color:#78375b}nav a{border:1px solid #dabdcc;border-radius:30px;padding:.4rem .85rem;text-decoration:none;background:#fffdfa}nav a[href$='/chat']{background:#78375b;color:white}h2{margin-top:0}details{margin-top:1rem}

.introduction-form textarea{box-sizing:border-box;width:100%;margin:.6rem 0 1rem;padding:.85rem;border:1px solid #ba95aa;border-radius:14px;color:inherit;background:white;font:inherit}
.step{font-size:.9rem;font-weight:650;color:#78375b}
</style>
<main>
<a href="<?php echo esc_url(home_url('/')); ?>"><img width="180" alt="SorsTali" src="<?php echo esc_url(plugins_url('site/3925ad937_FateDate_Logo.png', __FILE__)); ?>"></a>
<nav aria-label="Fiókmenü">
<?php foreach (['/fiok' => 'Adatlapom', '/fiok/kerdoiv' => 'Kérdőívem', '/fiok/bemutatkozas' => 'Bemutatkozásom', '/fiok/kepek' => 'Képeim', '/fiok/parositas' => 'Párosításaim', '/fiok/chat' => 'Ananké - Chat'] as $url => $label) : ?>
<a href="<?php echo esc_url(home_url($url)); ?>"<?php echo '/' . $path === $url ? ' aria-current="page"' : ''; ?>><?php echo esc_html($label); ?></a>
<?php endforeach; ?>
<a href="<?php echo esc_url(wp_logout_url(home_url('/'))); ?>">Kijelentkezés</a>
</nav>
<?php if ($introduction_page || $photos) : ?><p class="step"><?php echo $introduction_page ? '3 / 4. lépés' : '4 / 4. lépés'; ?></p><?php endif; ?>
<h1><?php echo esc_html($title); ?></h1>
<?php if ($error) : ?><p role="alert"><?php echo esc_html($error); ?></p>
<?php elseif (isset($_GET['mentve'])) : ?><p role="status">Mentve.</p><?php endif; ?>
<?php if ($introduction_page) : ?>
<section>
    <form method="post" class="introduction-form">
        <?php wp_nonce_field('sorstali_member_tools'); ?>
        <label for="sorstali-introduction">Mutatkozz be néhány szóban!</label>
        <p id="sorstali-introduction-help">Legfeljebb 500 karakter. A szöveget a közvetítő és a kölcsönösen elfogadott párosításaid láthatják a profilkártyádon. Elérhetőséget és érzékeny adatot ne írj bele.</p>
        <textarea id="sorstali-introduction" name="introduction" rows="5" aria-describedby="sorstali-introduction-help sorstali-introduction-count" required><?php echo esc_textarea($introduction); ?></textarea>
        <p id="sorstali-introduction-count"></p>
        <script>
        (() => {
            const field = document.getElementById('sorstali-introduction');
            const count = document.getElementById('sorstali-introduction-count');
            const showCount = () => {
                const length = Array.from(field.value).length;
                count.textContent = length + ' / 500 karakter';
                field.setCustomValidity(length > 500 ? 'A bemutatkozás legfeljebb 500 karakter lehet.' : '');
            };
            field.addEventListener('input', showCount);
            showCount();
        })();
        </script>
        <button><?php echo $next === '/fiok' ? 'Bemutatkozás mentése' : 'Mentés és tovább a képekhez'; ?></button>
    </form>
</section>
<?php elseif ($photos) : ?>
<p>A profilkép és a galériaképek a párosított tag számára láthatók. Az ellenőrző szelfi a közvetítői ellenőrzéshez készül.</p>
<?php if ($locked) : ?><p>A közvetítő zárolta a fényképek szerkesztését.</p><?php endif; ?>
<?php foreach ($slots as $slot => $label) :
    $gallery = strpos($slot, 'gallery_') === 0;
    $has_profile = (bool) get_user_meta($id, '_sorstali_photo_profile', true);
    $all_photos = sorstali_photos_complete($id);
    if (($proof_stage && $slot !== 'proof') || (!$proof_stage && $slot === 'proof' && !$all_photos)
        || ($gallery && !$has_profile)) {
        continue;
    }
    $has = (bool) get_user_meta($id, '_sorstali_photo_' . $slot, true);
    if ($slot === 'gallery_1') {
        $used = 0;
        for ($i = 1; $i <= 10; $i++) {
            $used += (int) (bool) get_user_meta($id, '_sorstali_photo_gallery_' . $i, true);
        }
        echo '<div class="gallery"><p class="photo-count" style="grid-column:1/-1">Galéria · ' . (int) $used . ' / 10 kép · ' . (10 - $used) . ' szabad hely</p>';
    }
?>
<section><h2><?php echo esc_html($label); ?></h2>
<?php if ($slot === 'proof') { sorstali_render_proof_challenge($id); } // proof-challenge.php ?>
<?php if ($has) : ?><a target="_blank" rel="noopener" aria-label="Kép nagyítása" href="<?php echo esc_url(sorstali_photo_url($id, $slot)); ?>"><img class="photo" alt="<?php echo esc_attr($label); ?>" src="<?php echo esc_url(sorstali_photo_url($id, $slot)); ?>"></a><?php endif; ?>
<?php if (!$locked) : ?>
<form method="post" enctype="multipart/form-data" data-photo-upload>
<?php wp_nonce_field('sorstali_member_tools'); ?>
<input type="hidden" name="slot" value="<?php echo esc_attr($slot); ?>">
<label>JPG, PNG vagy WebP, legfeljebb 25 MB <input type="file" name="photo" accept="image/jpeg,image/png,image/webp"<?php echo $slot === 'proof' ? ' capture="user"' : ''; ?> required></label>
<p role="status" data-photo-status></p>
<button><?php echo $has ? 'Kép cseréje' : 'Kép feltöltése'; ?></button>
<?php if ($has && $gallery) : ?><button name="remove" value="1" formnovalidate>Kép eltávolítása</button><?php endif; ?>
</form>
<?php endif; ?></section>
<?php if ($slot === 'gallery_10') { echo '</div>'; } ?>
<?php endforeach; ?>
<?php if ($proof_stage) : ?>
<p><a href="<?php echo esc_url(home_url('/fiok/kepek')); ?>">Vissza a fényképekhez</a></p>
<?php elseif (get_user_meta($id, '_sorstali_photo_profile', true) && !sorstali_photos_complete($id)) : ?>
<p><a href="<?php echo esc_url(add_query_arg('lepes', 'szelfi', home_url('/fiok/kepek'))); ?>">Tovább a biztonsági szelfihez →</a></p>
<?php endif; ?>
<?php if (sorstali_photos_complete($id)) : ?>
<p><a href="<?php echo esc_url(home_url('/fiok/parositas')); ?>">Párosításaim</a> · <a href="<?php echo esc_url(home_url('/fiok/chat')); ?>">Ananké chat megnyitása</a></p>
<?php endif; ?>
<?php else : ?>
<?php sorstali_matching_cards($id); ?>
<section>
<?php if (sorstali_matching_direction($id) === null) : ?>
<p>Bemutatási javaslat akkor készülhet, ha megadtad a párkeresési irányt és hozzájárultál a kezeléséhez. A kérdőívben bármikor dönthetsz erről.</p>
<p><a href="<?php echo esc_url(home_url('/fiok/kerdoiv')); ?>">Megnyitom a kérdőívemet</a></p>
<?php else : ?>
<p>Az algoritmus a beküldött kérdőívek alapján keres egyezéseket. A közvetítő által jóváhagyott bemutatás itt jelenik meg.</p>
<?php endif; ?>
<p><a href="<?php echo esc_url(home_url('/fiok/chat')); ?>">Bemutatások az Ananké chat felületén</a></p>
</section>
<?php endif; ?>
</main>
<?php if ($photos) : ?><script defer src="<?php echo esc_url(plugins_url('photo-upload.js', __FILE__)); ?>?ver=0.9.10"></script><?php endif; ?>
</html>
    <?php
    exit;
}

add_action('admin_menu', static function () {
    add_management_page('SorsTali feltöltési próba', 'SorsTali feltöltési próba', 'manage_options', 'sorstali-photo-test', 'sorstali_photo_test');
});

function sorstali_photo_test(): void {
    if (!current_user_can('manage_options')) {
        wp_die('Ehhez nincs jogosultságod.');
    }
    echo '<div class="wrap"><h1>SorsTali feltöltési próba</h1>';
    if (($_SERVER['REQUEST_METHOD'] ?? '') === 'POST') {
        check_admin_referer('sorstali_photo_test');
        $data = sorstali_encode_photo($_FILES['photo'] ?? []);
        $key = sorstali_photo_key();
        if (is_wp_error($data)) {
            echo '<p role="alert">' . esc_html($data->get_error_message()) . '</p>';
        } elseif (!$key) {
            echo '<p role="alert">A fényképtárolás kulcsa nem érhető el.</p>';
        } else {
            $nonce = random_bytes(SODIUM_CRYPTO_SECRETBOX_NONCEBYTES);
            $encoded = sodium_crypto_secretbox($data, $nonce, $key);
            $option = 'sorstali_photo_test_' . wp_generate_uuid4();
            try {
                $written = add_option($option, base64_encode($encoded), '', false);
                $stored = $written ? base64_decode((string) get_option($option), true) : false;
                $ok = $stored && sodium_crypto_secretbox_open($stored, $nonce, $key) === $data;
                echo $ok ? '<p role="status">Sikeres feltöltés, JPEG-átalakítás és titkosított mentés.</p>'
                    : '<p role="alert">A titkosított mentés ellenőrzése sikertelen.</p>';
            } finally {
                delete_option($option);
            }
        }
    }
    echo '<form method="post" enctype="multipart/form-data" data-photo-upload>';
    wp_nonce_field('sorstali_photo_test');
    echo '<label>Próbakép <input type="file" name="photo" accept="image/jpeg,image/png,image/webp" required></label>'
        . '<p role="status" data-photo-status></p><button class="button button-primary">Feltöltés tesztelése</button></form></div>'
        . '<script src="' . esc_url(plugins_url('photo-upload.js', __FILE__)) . '?ver=0.9.11"></script>';
}

function sorstali_member_card_data(int $id, int $pair_id = 0): ?array {
    $profile = get_user_meta($id, '_sorstali_member_profile', true);
    if (!is_array($profile)) {
        return null;
    }
    $birth = DateTimeImmutable::createFromFormat('!Y-m-d', $profile['birth_date'] ?? '', wp_timezone());
    $today = new DateTimeImmutable('today', wp_timezone());
    $photos = [];
    $avatar = '';
    foreach (sorstali_photo_slots() as $slot => $label) {
        if ($slot === 'proof' || !get_user_meta($id, '_sorstali_photo_' . $slot, true)) {
            continue;
        }
        $url = sorstali_photo_url($id, $slot);
        if ($pair_id) {
            $url = add_query_arg('pair', $pair_id, $url);
        }
        if ($slot === 'profile') {
            $avatar = $url;
        }
        $photos[] = ['label' => $label, 'url' => $url];
    }
    return [
        'name' => $profile['display_name'],
        'age' => $birth && $birth <= $today ? $birth->diff($today)->y : null,
        'location' => $profile['city'] ?? '',
        'goal' => sorstali_profile_goals()[$profile['relationship_goal'] ?? ''] ?? '',
        'introduction' => sorstali_member_introduction($id),
        'avatar' => $avatar,
        'photos' => $photos,
    ];
}

function sorstali_match_card_header(array $profile): void {
    ?>
    <div class="member-card-cover">
        <?php if ($profile['avatar']) : ?><img loading="lazy" src="<?php echo esc_url($profile['avatar']); ?>" alt="Profilkép"><?php endif; ?>
    </div>
    <div class="member-card-body">
        <h2><?php echo esc_html($profile['name'] . ($profile['age'] !== null ? ', ' . $profile['age'] . ' éves' : '')); ?></h2>
        <p class="member-card-meta"><?php echo esc_html(implode(' · ', array_filter([$profile['location'], $profile['goal']]))); ?></p>
        <?php if ($profile['introduction'] !== '') : ?><p class="member-card-introduction"><?php echo esc_html($profile['introduction']); ?></p><?php endif; ?>
    <?php
}

function sorstali_render_member_card_gallery(array $photos): void {
    if (!$photos) {
        return;
    }
    ?>
    <div class="member-card-gallery">
        <?php foreach ($photos as $photo) : ?>
            <a href="<?php echo esc_url($photo['url']); ?>" target="_blank" rel="noopener noreferrer" aria-label="<?php echo esc_attr($photo['label'] . ' nagyítása'); ?>">
                <img loading="lazy" alt="<?php echo esc_attr($photo['label']); ?>" src="<?php echo esc_url($photo['url']); ?>">
            </a>
        <?php endforeach; ?>
    </div>
    <?php
}

function sorstali_matching_cards(int $id): void {
    $selected = absint($_GET['profil'] ?? 0);
    if ($selected) {
        $profile = sorstali_matched_profile($selected, $id);
        if (!$profile) {
            echo '<p>Ez az adatlap jelenleg nem elérhető.</p>';
            return;
        }
        ?>
        <section class="member-card">
            <?php sorstali_match_card_header($profile); ?>
            <?php sorstali_render_member_card_gallery($profile['photos']); ?>
            <p><?php sorstali_match_chat_button($selected, $id); ?> <?php sorstali_match_review_link($selected, $id); ?> <?php sorstali_report_link($selected); ?></p>
            <a href="<?php echo esc_url(home_url('/fiok/parositas')); ?>">Vissza a párosításaimhoz</a>
            </div>
        </section>
        <?php
        return;
    }
    $result = sorstali_chat_threads()->get_data();
    if (empty($result['pairs'])) {
        echo '<section><h2>Bemutatások</h2><p>Jelenleg nincs bemutatási javaslatod.</p></section>';
        return;
    }
    foreach ($result['pairs'] as $pair) {
        if ($pair['closed']) {
            continue;
        }
        $profile = sorstali_matched_profile($pair['id'], $id);
        ?>
        <section<?php echo $profile ? ' class="member-card"' : ''; ?>>
        <?php if ($profile) : ?>
            <?php sorstali_match_card_header($profile); ?>
            <p><a href="<?php echo esc_url(add_query_arg('profil', $pair['id'], home_url('/fiok/parositas'))); ?>">Adatlap megnyitása</a></p>
            <?php sorstali_match_chat_button($pair['id'], $id); ?>
            <?php sorstali_match_review_link($pair['id'], $id); ?>
            <?php sorstali_report_link($pair['id']); ?>
            </div>
        <?php else : ?>
            <h2><?php echo esc_html($pair['name']); ?></h2>
            <p>Az előnézet jelenleg nem érhető el.</p>
            <?php sorstali_match_chat_button($pair['id'], $id); ?>
        <?php endif; ?>
        </section><?php
    }
}

function sorstali_match_chat_button(int $pair, int $id): void {
    if (sorstali_pair_chat_allowed($pair, $id) && sorstali_pair_message_key()) {
        echo '<a style="display:inline-block;border-radius:28px;background:#78375b;color:white;padding:.45rem 1rem" href="'
            . esc_url(add_query_arg('beszelgetes', $pair, home_url('/fiok/chat'))) . '">Chat</a>';
    } else {
        echo '<button type="button" disabled style="opacity:.45;cursor:default">Chat</button>';
    }
}

function sorstali_match_review_link(int $pair, int $viewer): void {
    if (!sorstali_pair_chat_allowed($pair, $viewer) && sorstali_pair_members_allowed($pair, $viewer)) {
        echo ' <a href="' . esc_url(add_query_arg('beszelgetes', $pair, home_url('/fiok/chat')))
            . '">Bemutatás megtekintése és döntés</a>';
    }
}
