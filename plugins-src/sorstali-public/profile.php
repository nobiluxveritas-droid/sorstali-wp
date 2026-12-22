<?php
defined('ABSPATH') || exit;

add_action('init', static function () {
    if (!get_role('sorstali_moderator')) {
        add_role('sorstali_moderator', 'SorsTali közvetítő', ['read' => true, 'sorstali_moderate_members' => true]);
    }
});

function sorstali_can_moderate_members(): bool {
    return current_user_can('sorstali_moderate_members') || current_user_can('manage_options');
}

function sorstali_profile_counties(): array {
    return ['Budapest', 'Baranya', 'Bács-Kiskun', 'Békés', 'Borsod-Abaúj-Zemplén', 'Csongrád-Csanád', 'Fejér', 'Győr-Moson-Sopron', 'Hajdú-Bihar', 'Heves', 'Jász-Nagykun-Szolnok', 'Komárom-Esztergom', 'Nógrád', 'Pest', 'Somogy', 'Szabolcs-Szatmár-Bereg', 'Tolna', 'Vas', 'Veszprém', 'Zala'];
}

function sorstali_profile_goals(): array {
    return ['tartos_kapcsolat' => 'Tartós kapcsolat', 'hazassag' => 'Házasság', 'nyitott' => 'Nyitott vagyok mindkettőre'];
}

function sorstali_profile_locked(int $user_id): bool {
    return get_user_meta($user_id, '_sorstali_profile_locked', true) === '1';
}

add_action('rest_api_init', static function () {
    register_rest_route('sorstali/v1', '/profile', [
        'methods' => ['GET', 'POST'],
        'permission_callback' => static function () { return is_user_logged_in(); },
        'callback' => 'sorstali_profile_request',
    ]);
});

function sorstali_profile_request(WP_REST_Request $request) {
    $user_id = get_current_user_id();
    $locked = sorstali_profile_locked($user_id);
    $key = '_sorstali_member_profile';
    $profile = get_user_meta($user_id, $key, true);
    if ($request->get_method() === 'GET') {
        return sorstali_questionnaire_response([
            'profile' => is_array($profile) ? $profile : null,
            'registration_location' => get_user_meta($user_id, '_sorstali_registration_location', true) ?: null,
            'locked' => $locked,
            'counties' => sorstali_profile_counties(),
            'goals' => sorstali_profile_goals(),
        ]);
    }
    if ($locked) {
        return new WP_Error('profile_locked', 'A közvetítő zárolta az adatlap szerkesztését.', ['status' => 403]);
    }
    $input = $request->get_json_params();
    if (strlen($request->get_body()) > 8192 || !is_array($input)) {
        return new WP_Error('invalid_profile', 'Érvénytelen adatlap.', ['status' => 400]);
    }

    $next = sorstali_validate_member_profile($input);
    if (is_wp_error($next)) {
        return $next;
    }
    if ($next !== $profile && update_user_meta($user_id, $key, wp_slash($next)) === false
        && get_user_meta($user_id, $key, true) !== $next) {
        return new WP_Error('profile_not_saved', 'Az adatlap mentése nem sikerült.', ['status' => 500]);
    }
    return sorstali_questionnaire_response(['profile' => $next, 'locked' => false]);
}

function sorstali_validate_member_profile(array $input) {
    $profile = [];
    foreach (['display_name', 'full_name', 'phone', 'relationship_goal', 'birth_date'] as $field) {
        $value = $input[$field] ?? null;
        if (!is_string($value) || strlen($value) > 240 || ($profile[$field] = sanitize_text_field($value)) === '') {
            return new WP_Error('invalid_profile', 'Töltsd ki az adatlap összes kötelező mezőjét.', ['status' => 400, 'field' => $field]);
        }
    }
    // 0.10: Hungarian numbers only (+36), project decision 2026-12-17.
    // Spaces, dashes, brackets and the domestic 06 prefix are normalised to +36.
    $phone = preg_replace('/[\s\-\/().]+/', '', $profile['phone']);
    if (strpos($phone, '0036') === 0) {
        $phone = '+36' . substr($phone, 4);
    } elseif (strpos($phone, '06') === 0) {
        $phone = '+36' . substr($phone, 2);
    }
    if (!preg_match('/^\+36(?:1[0-9]{7}|[2-9][0-9]{7,8})$/D', $phone)) {
        return new WP_Error('invalid_phone', 'Csak magyar (+36) telefonszám adható meg, például +36301234567.', ['status' => 400]);
    }
    $profile['phone'] = $phone;

    $tz = new DateTimeZone('Europe/Budapest');
    $birth = DateTimeImmutable::createFromFormat('!Y-m-d', $profile['birth_date'], $tz);
    $today = new DateTimeImmutable('today', $tz);
    if (!$birth || $birth->format('Y-m-d') !== $profile['birth_date'] || $birth > $today->modify('-18 years')) {
        return new WP_Error('invalid_birth_date', 'A regisztrációhoz érvényes születési dátum és betöltött 18. életév szükséges.', ['status' => 400]);
    }

    $counties = sorstali_profile_counties();
    $accepted = $input['accepted_counties'] ?? [];
    $country_wide = ($input['country_wide'] ?? null) === true;
    $location = sorstali_normalize_location($input);
    if ($location === null) {
        return new WP_Error('invalid_location', 'Ellenőrizd az országot és a települést.', ['status' => 400]);
    }
    $profile += $location;
    if (!array_key_exists($profile['relationship_goal'], sorstali_profile_goals())
        || !is_array($accepted) || count($accepted) > count($counties)) {
        return new WP_Error('invalid_preferences', 'Ellenőrizd a vármegyét és a kapcsolati célt.', ['status' => 400]);
    }
    foreach ($accepted as $county) {
        if (!in_array($county, $counties, true)) {
            return new WP_Error('invalid_county', 'Érvénytelen keresési körzet.', ['status' => 400]);
        }
    }
    if (!$country_wide && !$accepted) {
        return new WP_Error('missing_counties', 'Válassz legalább egy keresési vármegyét, vagy jelöld be az országos keresést.', ['status' => 400]);
    }
    $profile['accepted_counties'] = array_values(array_intersect($counties, $accepted));
    $profile['country_wide'] = $country_wide;
    return $profile;
}

add_action('admin_menu', static function () {
    $capability = current_user_can('manage_options') ? 'manage_options' : 'sorstali_moderate_members';
    $page = add_menu_page('SorsTali tagok', 'SorsTali tagok', $capability, 'sorstali-members', 'sorstali_members_admin', 'dashicons-groups');
    add_action('load-' . $page, 'sorstali_member_lock_action');
    add_action('load-' . $page, 'nocache_headers');
    add_action('admin_enqueue_scripts', static function ($screen) use ($page) {
        if ($screen === $page) {
            sorstali_enqueue_members_admin_styles();
        }
    });
});

function sorstali_member_lock_action(): void {
    if (!sorstali_can_moderate_members()) {
        wp_die('Ehhez nincs jogosultságod.');
    }
    if (($_SERVER['REQUEST_METHOD'] ?? '') === 'POST') {
        check_admin_referer('sorstali_member_lock');
        $id = absint($_POST['member_id'] ?? 0);
        $state = $_POST['lock_state'] ?? '';
        if (!is_array(get_user_meta($id, '_sorstali_member_profile', true)) || !in_array($state, ['0', '1'], true)) {
            wp_die('Érvénytelen tag vagy zárolási állapot.');
        }
        if (update_user_meta($id, '_sorstali_profile_locked', $state) === false
            && get_user_meta($id, '_sorstali_profile_locked', true) !== $state) {
            wp_die('A zárolási állapot mentése nem sikerült.');
        }
        wp_safe_redirect(admin_url('admin.php?page=sorstali-members'));
        exit;
    }
}

add_action('admin_post_sorstali_review_registration', static function () {
    if (!sorstali_can_moderate_members()) {
        wp_die('Ehhez nincs jogosultságod.');
    }
    $id = absint($_POST['member_id'] ?? 0);
    check_admin_referer('sorstali_review_' . $id);
    if (($_POST['review'] ?? '') === 'approve' && sorstali_support_member_ready($id)) {
        update_user_meta($id, '_sorstali_onboarding_approved', '1');
        if (get_user_meta($id, '_sorstali_onboarding_approved', true) === '1') {
            sorstali_mark_proof_verified($id);
        }
    } elseif (($_POST['review'] ?? '') === 'revoke') {
        delete_user_meta($id, '_sorstali_onboarding_approved');
        delete_user_meta($id, '_sorstali_proof_verified_at');
    }
    wp_safe_redirect(admin_url('admin.php?page=sorstali-members'));
    exit;
});

function sorstali_members_admin(): void {
    if (!sorstali_can_moderate_members()) {
        wp_die('Ehhez nincs jogosultságod.');
    }
    $base = admin_url('admin.php?page=sorstali-members');
    $view = $_GET['view'] ?? '';
    if (in_array($view, ['profile', 'questionnaire'], true)) {
        sorstali_render_member_view(absint($_GET['member'] ?? 0), $view);
        return;
    }
    $page = max(1, absint($_GET['paged'] ?? 1));
    $search = isset($_GET['member_search']) && is_string($_GET['member_search'])
        ? wp_html_excerpt(sanitize_text_field(wp_unslash($_GET['member_search'])), 150) : '';
    $query = sorstali_member_search($search, $page);
    ?>
    <div class="wrap st-members">
        <header class="st-members-hero"><h1>SorsTali tagok</h1><p>Tagi adatlapok, kérdőívek, fényképek és jóváhagyás.</p></header>
        <form class="st-members-controls" method="get" action="<?php echo esc_url(admin_url('admin.php')); ?>">
            <input type="hidden" name="page" value="sorstali-members">
            <label for="st-member-search">Keresés</label>
            <input type="search" name="member_search" id="st-member-search" value="<?php echo esc_attr($search); ?>" placeholder="Név, becenév, e-mail, telefon vagy település">
            <button class="button button-primary">Keresés</button>
            <?php if ($search !== '') : ?><a href="<?php echo esc_url($base); ?>">Keresés törlése</a><?php endif; ?>
        </form>
        <?php if (!$query->get_results()) : ?><p><?php echo $search === '' ? 'Ezen az oldalon nincs kitöltött adatlap.' : 'Nincs találat erre a keresésre.'; ?></p><?php endif; ?>
        <div class="st-members-scroll"><table class="widefat striped">
            <thead><tr><th>Becenév</th><th>Név és elérhetőség</th><th>Kérdőív és párosítás</th><th>Fényképek és jóváhagyás</th><th>Adatlap szerkesztése</th></tr></thead>
            <tbody>
                <?php foreach ($query->get_results() as $member) :
                    $profile = get_user_meta($member->ID, '_sorstali_member_profile', true);
                    $questionnaire = get_user_meta($member->ID, '_sorstali_ananke_v3', true);
                    $locked = sorstali_profile_locked($member->ID);
                    ?>
                    <?php $direction = sorstali_admin_member_direction($member->ID); ?>
                    <tr>
                        <td class="<?php echo esc_attr($direction['class']); ?>"><?php echo esc_html($profile['display_name']); ?><br>#<?php echo esc_html($member->ID); ?>
                            <?php if ($direction['label'] !== '') : ?><br><strong><?php echo esc_html($direction['label']); ?></strong><?php endif; ?>
                            <?php if (sorstali_member_introduction($member->ID) !== '') : ?>
                                <details><summary>Bemutatkozás</summary><p><?php echo nl2br(esc_html(sorstali_member_introduction($member->ID))); ?></p></details>
                            <?php endif; ?>
                        </td>
                        <td><?php echo esc_html($profile['full_name']); ?><br>
                            <?php echo esc_html($member->user_email); ?><br>
                            <?php echo esc_html($profile['phone']); ?></td>
                        <td><?php echo ($questionnaire['status'] ?? '') === 'completed' ? 'Beküldve' : 'Nincs beküldve'; ?>
                            <?php if (sorstali_can_review_member_details()) : ?>
                            <div class="st-members-actions">
                                <?php foreach (['profile' => 'Adatlap', 'questionnaire' => 'Kérdőív'] as $view => $label) : ?>
                                    <a class="button" target="_blank" rel="noopener noreferrer" href="<?php echo esc_url(add_query_arg(['view' => $view, 'member' => $member->ID], $base)); ?>"><?php echo esc_html($label); ?></a>
                                <?php endforeach; ?>
                            </div>
                            <?php endif; ?>
                            
                        </td>
                        <td><?php foreach (sorstali_photo_slots() as $slot => $label) :
                            if (get_user_meta($member->ID, '_sorstali_photo_' . $slot, true)) : ?>
                                <a target="_blank" rel="noopener noreferrer" href="<?php echo esc_url(sorstali_photo_url($member->ID, $slot)); ?>"><?php echo esc_html($label); ?></a><br>
                                <?php if ($slot === 'proof' && sorstali_proof_admin_hint($member->ID) !== '') : ?><small><?php echo esc_html(sorstali_proof_admin_hint($member->ID)); ?></small><br><?php endif; ?>
                            <?php endif;
                        endforeach; ?>
                        <?php if (sorstali_support_member_ready($member->ID)) :
                            $approved = get_user_meta($member->ID, '_sorstali_onboarding_approved', true) === '1'; ?>
                        <form method="post" action="<?php echo esc_url(admin_url('admin-post.php')); ?>">
                            <?php wp_nonce_field('sorstali_review_' . $member->ID); ?>
                            <input type="hidden" name="action" value="sorstali_review_registration">
                            <input type="hidden" name="member_id" value="<?php echo esc_attr($member->ID); ?>">
                            <button class="button" name="review" value="<?php echo $approved ? 'revoke' : 'approve'; ?>"><?php echo $approved ? 'Jóváhagyás visszavonása' : 'Regisztráció jóváhagyása'; ?></button>
                        </form>
                        <?php endif; ?></td>
                        <td><form method="post">
                            <?php wp_nonce_field('sorstali_member_lock'); ?>
                            <input type="hidden" name="member_id" value="<?php echo esc_attr($member->ID); ?>">
                            <button class="button" name="lock_state" value="<?php echo $locked ? '0' : '1'; ?>">
                                <?php echo $locked ? 'Feloldás' : 'Zárolás'; ?>
                            </button>
                        </form></td>
                    </tr>
                <?php endforeach; ?>
            </tbody>
        </table></div>
        <?php echo wp_kses_post(paginate_links(['total' => (int) ceil($query->get_total() / 25), 'current' => $page, 'add_args' => ['member_search' => $search]])); ?>
    </div>
    <?php
}

