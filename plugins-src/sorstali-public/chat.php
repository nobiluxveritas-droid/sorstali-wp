<?php
defined('ABSPATH') || exit;

function sorstali_chat_key() {
    $value = getenv('SORSTALI_CHAT_KEY');
    $key = is_string($value) ? base64_decode($value, true) : false;
    return function_exists('sodium_crypto_secretbox') && is_string($key)
        && strlen($key) === SODIUM_CRYPTO_SECRETBOX_KEYBYTES ? $key : false;
}

add_action('init', static function () {
    foreach (['sorstali_pair', 'sorstali_message'] as $type) {
        register_post_type($type, ['public' => false, 'show_ui' => false, 'show_in_rest' => false]);
    }
});

add_action('rest_api_init', static function () {
    $permission = static function () { return is_user_logged_in(); };
    register_rest_route('sorstali/v1', '/chat', [
        'methods' => 'GET', 'permission_callback' => $permission, 'callback' => 'sorstali_chat_threads',
    ]);
    register_rest_route('sorstali/v1', '/chat/(?P<id>\d+)', [
        'methods' => ['GET', 'POST'], 'permission_callback' => $permission, 'callback' => 'sorstali_chat_thread',
    ]);
});

function sorstali_pair_is_current(int $id): bool {
    $mutual = get_post_meta($id, '_sorstali_accept_a', true) === 'yes'
        && get_post_meta($id, '_sorstali_accept_b', true) === 'yes';
    $members = [];
    foreach (['a', 'b'] as $side) {
        $member = (int) get_post_meta($id, '_sorstali_' . $side, true);
        if (!$member) {
            return false;
        }
        $members[] = $member;
        $record = get_user_meta($member, '_sorstali_ananke_v3', true);
        $revision = (string) get_post_meta($id, '_sorstali_revision_' . $side, true);
        if ($revision !== (string) ($record['matching_revision'] ?? '')
            && !in_array($id, $record['retained_pair_ids'] ?? [], true)) {
            return false;
        }
    }
    return $mutual || !sorstali_pair_moderator_approved($id)
        || sorstali_directions_match($members[0], $members[1]);
}

function sorstali_accepted_current_pairs(int $member): array {
    $ids = get_posts([
        'post_type' => 'sorstali_pair', 'post_status' => 'private', 'numberposts' => -1,
        'fields' => 'ids', 'update_post_meta_cache' => false,
        'meta_query' => [
            ['key' => '_sorstali_accept_a', 'value' => 'yes'],
            ['key' => '_sorstali_accept_b', 'value' => 'yes'],
            ['relation' => 'OR',
                ['key' => '_sorstali_a', 'value' => $member],
                ['key' => '_sorstali_b', 'value' => $member],
            ],
        ],
    ]);
    if ($ids) {
        update_meta_cache('post', $ids);
    }
    return array_values(array_filter(array_map('intval', $ids), 'sorstali_pair_is_current'));
}

function sorstali_pair_message_key() {
    $key = sorstali_chat_key();
    if ($key) {
        return $key;
    }
    $key = sorstali_support_key();
    return $key ? hash_hmac('sha256', 'sorstali-pair-chat-v1', $key, true) : false;
}

function sorstali_pair_members_allowed(int $pair_id, int $viewer): bool {
    $pair = get_post($pair_id);
    if (!$pair || $pair->post_type !== 'sorstali_pair' || $pair->post_status !== 'private'
        || !sorstali_pair_moderator_approved($pair_id) || get_post_meta($pair_id, '_sorstali_closed', true)
        || get_post_meta($pair_id, '_sorstali_accept_a', true) === 'no'
        || get_post_meta($pair_id, '_sorstali_accept_b', true) === 'no') {
        return false;
    }
    $a = (int) get_post_meta($pair_id, '_sorstali_a', true);
    $b = (int) get_post_meta($pair_id, '_sorstali_b', true);
    return $a > 0 && $b > 0 && $a !== $b && in_array($viewer, [$a, $b], true)
        // A felfüggesztett tag párosításai szünetelnek (member-reports.php).
        && !sorstali_member_suspended($a) && !sorstali_member_suspended($b)
        && sorstali_support_member_ready($a) && sorstali_support_member_ready($b)
        && get_user_meta($a, '_sorstali_onboarding_approved', true) === '1'
        && get_user_meta($b, '_sorstali_onboarding_approved', true) === '1'
        && sorstali_pair_is_current($pair_id);
}

function sorstali_pair_photo_allowed(int $pair_id, int $viewer, int $owner, string $slot = ''): bool {
    $a = (int) get_post_meta($pair_id, '_sorstali_a', true);
    $b = (int) get_post_meta($pair_id, '_sorstali_b', true);
    return $slot !== 'proof' && $owner !== $viewer && in_array($owner, [$a, $b], true)
        && sorstali_pair_members_allowed($pair_id, $viewer)
        && ($slot === 'profile' || sorstali_pair_chat_allowed($pair_id, $viewer));
}

function sorstali_matched_profile(int $pair_id, int $viewer): ?array {
    $a = (int) get_post_meta($pair_id, '_sorstali_a', true);
    $b = (int) get_post_meta($pair_id, '_sorstali_b', true);
    $peer = $viewer === $a ? $b : $a;
    if (!sorstali_pair_members_allowed($pair_id, $viewer)) {
        return null;
    }
    $profile = sorstali_member_card_data($peer, $pair_id);
    if ($profile && !sorstali_pair_chat_allowed($pair_id, $viewer)) {
        $profile['photos'] = [];
    }
    return $profile;
}

function sorstali_chat_checklist(int $id): array {
    $questionnaire = get_user_meta($id, '_sorstali_ananke_v3', true);
    return [
        ['label' => 'Adatlap kitöltése', 'href' => '/fiok', 'done' => is_array(get_user_meta($id, '_sorstali_member_profile', true))],
        ['label' => 'Kérdőív beküldése', 'href' => '/fiok/kerdoiv', 'done' => ($questionnaire['status'] ?? '') === 'completed'],
        ['label' => 'Bemutatkozás megadása', 'href' => '/fiok/bemutatkozas', 'done' => sorstali_introduction_complete($id)],
        ['label' => 'Profilkép feltöltése', 'href' => '/fiok/kepek', 'done' => (bool) get_user_meta($id, '_sorstali_photo_profile', true)],
        ['label' => 'Biztonsági szelfi feltöltése', 'href' => '/fiok/kepek?lepes=szelfi', 'done' => sorstali_proof_complete($id)],
        ['label' => 'Ananké jóváhagyása', 'done' => get_user_meta($id, '_sorstali_onboarding_approved', true) === '1'],
    ];
}

function sorstali_chat_threads() {
    $user_id = get_current_user_id();
    $checklist = sorstali_chat_checklist($user_id);
    if (!sorstali_support_member_ready($user_id) || get_user_meta($user_id, '_sorstali_onboarding_approved', true) !== '1') {
        return sorstali_questionnaire_response(['pairs' => [], 'checklist' => $checklist]);
    }
    $query = [
        'post_type' => 'sorstali_pair', 'post_status' => 'private', 'numberposts' => -1,
        'meta_query' => ['relation' => 'OR',
            ['key' => '_sorstali_a', 'value' => $user_id],
            ['key' => '_sorstali_b', 'value' => $user_id],
        ],
    ];
    $pairs = array_map(static function ($post) use ($user_id) {
        return sorstali_chat_pair_view($post->ID, $user_id);
    }, array_values(array_filter(get_posts($query), static function ($post) {
        return sorstali_pair_moderator_approved($post->ID) && sorstali_pair_is_current($post->ID);
    })));
    $response = new WP_REST_Response(['pairs' => $pairs, 'checklist' => $checklist, 'available' => (bool) sorstali_pair_message_key()]);
    $response->header('Cache-Control', 'private, no-store');
    return $response;
}

/**
 * Authorization check for a messaging plugin. Call this for each read or write
 * using its authenticated WordPress user ID and its mapped SorsTali pair ID.
 */
function sorstali_pair_chat_allowed(int $pair_id, int $user_id): bool {
    return sorstali_pair_members_allowed($pair_id, $user_id)
        && get_post_meta($pair_id, '_sorstali_accept_a', true) === 'yes'
        && get_post_meta($pair_id, '_sorstali_accept_b', true) === 'yes';
}

function sorstali_pair_moderator_approved(int $id): bool {
    // External-chat records were also created by a moderator through the old admin form.
    return get_post_meta($id, '_sorstali_chat_released', true) === '1'
        || get_post_meta($id, '_sorstali_external_chat', true) === '1';
}

function sorstali_chat_pair_view(int $id, int $user_id): array {
    $a = (int) get_post_meta($id, '_sorstali_a', true);
    $b = (int) get_post_meta($id, '_sorstali_b', true);
    $mine = $user_id === $a ? 'a' : 'b';
    $peer_id = $user_id === $a ? $b : $a;
    $peer = get_userdata($peer_id);
    $profile = get_user_meta($peer_id, '_sorstali_member_profile', true);
    $my_decision = get_post_meta($id, '_sorstali_accept_' . $mine, true);
    $alt_decision = get_post_meta($id, '_sorstali_accept_' . ($mine === 'a' ? 'b' : 'a'), true);
    $closed = (bool) get_post_meta($id, '_sorstali_closed', true);
    $deferred = get_post_meta($id, '_sorstali_external_chat', true) === '1';
    return [
        'id' => $id,
        'name' => $profile['display_name'] ?? (!$deferred && $peer ? $peer->display_name : 'SorsTali-tag'),
        'decision' => $my_decision,
        'open' => sorstali_pair_chat_allowed($id, $user_id),
        'peer_accepted' => $alt_decision === 'yes',
        'released' => sorstali_pair_moderator_approved($id),
        'closed' => $closed || $my_decision === 'no' || $alt_decision === 'no',
    ];
}

function sorstali_chat_thread(WP_REST_Request $request) {
    $id = (int) $request->get_url_params()['id'];
    $user = get_current_user_id();
    if (!sorstali_support_member_ready($user) || get_user_meta($user, '_sorstali_onboarding_approved', true) !== '1') {
        return new WP_Error('onboarding_required', 'A tagi bemutatásokhoz fejezd be a regisztrációt.', ['status' => 403]);
    }
    $post = get_post($id);
    $a = (int) get_post_meta($id, '_sorstali_a', true);
    $b = (int) get_post_meta($id, '_sorstali_b', true);
    if (!$post || $post->post_type !== 'sorstali_pair' || $post->post_status !== 'private'
        || !in_array($user, [$a, $b], true) || !sorstali_pair_moderator_approved($id) || !sorstali_pair_is_current($id)) {
        return new WP_Error('not_found', 'A beszélgetés nem elérhető.', ['status' => 404]);
    }
    $view = sorstali_chat_pair_view($id, $user);
    // 0.10: per-conversation keys in the Security Core vault; the shared legacy key
    // is only used to read messages written before the chat migration.
    $sealed_chat = function_exists('sorstali_security_chat_enabled') && sorstali_security_chat_enabled();
    $chat_key = sorstali_pair_message_key();
    if (!$sealed_chat && !$chat_key) {
        return new WP_Error('unavailable', 'A privát chat még nem elérhető.', ['status' => 503]);
    }

    if ($request->get_method() === 'POST') {
        if ($view['closed']) {
            return new WP_Error('closed', 'A bemutatás lezárult.', ['status' => 409]);
        }
        $input = $request->get_json_params();
        if (strlen($request->get_body()) > 12000 || !is_array($input)) {
            return new WP_Error('invalid_input', 'Érvénytelen kérés.', ['status' => 400]);
        }
        if (isset($input['decision'])) {
            if (!sorstali_pair_members_allowed($id, $user) || $view['decision'] !== 'pending' || !in_array($input['decision'], ['yes', 'no'], true)
                || !update_post_meta($id, '_sorstali_accept_' . ($user === $a ? 'a' : 'b'), $input['decision'], 'pending')) {
                return new WP_Error('invalid_decision', 'A döntés már rögzítve van vagy érvénytelen.', ['status' => 409]);
            }
            if ($input['decision'] === 'yes') {
                wp_cache_delete($id, 'post_meta');
                if (sorstali_pair_chat_allowed($id, $user)) {
                    if (!sorstali_schedule_pair_open_mail($id)) {
                        sorstali_send_pair_open_mail($id, 1);
                    }
                }
            }
        } else {
            if (!sorstali_pair_chat_allowed($id, $user)) {
                return new WP_Error('chat_locked', 'Ehhez a bemutatáshoz a chat jelenleg nem elérhető.', ['status' => 403]);
            }
            $message = is_string($input['message'] ?? null) ? trim($input['message']) : '';
            if ($message === '' || strlen($message) > 8000) {
                return new WP_Error('invalid_message', 'Az üzenet üres vagy túl hosszú.', ['status' => 400]);
            }
            if ($sealed_chat) {
                $encrypted = sorstali_security_chat_seal('pair:' . $id, sorstali_security_chat_bind_pair($id, $user), $message);
                if (is_wp_error($encrypted)) {
                    return $encrypted;
                }
            } else {
                $nonce = random_bytes(SODIUM_CRYPTO_SECRETBOX_NONCEBYTES);
                $encrypted = base64_encode($nonce . sodium_crypto_secretbox($message, $nonce, $chat_key));
            }
            $saved = wp_insert_post([
                'post_type' => 'sorstali_message', 'post_status' => 'private',
                'post_parent' => $id, 'post_author' => $user, 'post_content' => $encrypted,
            ], true);
            if (is_wp_error($saved) || !$saved) {
                return new WP_Error('not_saved', 'Az üzenet nem menthető.', ['status' => 500]);
            }
        }
        $view = sorstali_chat_pair_view($id, $user);
    }

    $view['profile'] = sorstali_matched_profile($id, $user);
    $messages = [];
    if ($view['open']) {
        $rows = get_posts([
            'post_type' => 'sorstali_message', 'post_status' => 'private', 'post_parent' => $id,
            'posts_per_page' => 100, 'orderby' => 'ID', 'order' => 'DESC',
        ]);
        foreach (array_reverse($rows) as $row) {
            if (function_exists('sorstali_security_chat_is_sealed') && sorstali_security_chat_is_sealed($row->post_content)) {
                $text = sorstali_security_chat_open('pair:' . $id, sorstali_security_chat_bind_pair($id, (int) $row->post_author), $row->post_content);
                if ($text !== null) {
                    $messages[] = ['id' => $row->ID, 'mine' => (int) $row->post_author === $user, 'text' => $text];
                }
                continue;
            }
            if (!$chat_key) {
                continue;
            }
            $raw = base64_decode($row->post_content, true);
            if (!is_string($raw) || strlen($raw) < SODIUM_CRYPTO_SECRETBOX_NONCEBYTES + SODIUM_CRYPTO_SECRETBOX_MACBYTES) {
                continue;
            }
            $nonce = substr($raw, 0, SODIUM_CRYPTO_SECRETBOX_NONCEBYTES);
            $text = sodium_crypto_secretbox_open(substr($raw, SODIUM_CRYPTO_SECRETBOX_NONCEBYTES), $nonce, $chat_key);
            if ($text !== false) {
                $messages[] = ['id' => $row->ID, 'mine' => (int) $row->post_author === $user, 'text' => $text];
            }
        }
    }
    $response = new WP_REST_Response(['pair' => $view, 'messages' => $messages]);
    $response->header('Cache-Control', 'private, no-store');
    return $response;
}

add_action('admin_menu', static function () {
    $cap = current_user_can('edit_users') ? 'edit_users' : 'sorstali_moderate_members';
    $page = add_menu_page('SorsTali Párosítás', 'SorsTali Párosítás', $cap, 'sorstali-pairs',
        'sorstali_pairs_admin', 'dashicons-heart');
    add_action('load-' . $page, 'nocache_headers');
    add_action('admin_enqueue_scripts', static function ($screen) use ($page) {
        if ($screen === $page) {
            sorstali_enqueue_members_admin_styles();
        }
    });
}, 20);

function sorstali_pairs_admin() {
    if (!current_user_can('edit_users') && !sorstali_can_moderate_members()) {
        wp_die('Ehhez nincs jogosultságod.');
    }
    $notice = '';
    if (($_SERVER['REQUEST_METHOD'] ?? '') === 'POST') {
        check_admin_referer('sorstali_pairs');
        $close_id = absint($_POST['close_id'] ?? 0);
        $a = absint($_POST['a'] ?? 0);
        $b = absint($_POST['b'] ?? 0);
        if ($close_id && get_post_type($close_id) === 'sorstali_pair') {
            update_post_meta($close_id, '_sorstali_closed', '1');
            $notice = 'A beszélgetés lezárva.';
        } elseif (in_array($_POST['review'] ?? '', ['approve', 'decline'], true)) {
            $notice = sorstali_review_suggestion($a, $b, $_POST['review'] === 'approve');
        }
    }
    $suggestions = sorstali_algorithm_suggestions();
    $chat_available = (bool) sorstali_pair_message_key();
    $pairs = get_posts(['post_type' => 'sorstali_pair', 'post_status' => 'private', 'posts_per_page' => 50]);
    ?>
    <div class="wrap st-members st-pairs">
        <header class="st-members-hero"><h1>SorsTali Párosítás</h1>
            <p>Az algoritmus párokat javasol. A jóváhagyás után mindkét tag láthatja a másik előnézetét. Két igen után megnyílik a chat, és mindketten e-mailt kapnak.</p>
        </header>
        <?php if ($notice !== '') : ?><div class="notice notice-info inline"><p><?php echo esc_html($notice); ?></p></div><?php endif; ?>
        <section class="st-pair-setup">
            <h2>Az algoritmus javaslatai</h2>
            <?php if (!$chat_available) : ?><p>A privát chat jelenleg nem érhető el.</p><?php endif; ?>
            <?php if (!$suggestions) : ?>
                <p class="st-members-card">Jelenleg nincs jóváhagyható bemutatási javaslat.</p>
            <?php endif; ?>
            <div class="st-pair-list">
            <?php foreach ($suggestions as $suggestion) : ?>
                <article class="st-members-card st-pair-entry">
                    <h3>Összeillési pontszám: <?php echo esc_html($suggestion['score']); ?> / 100</h3>
                    <div class="st-pair-people">
                        <?php sorstali_render_pair_person($suggestion['a']); ?>
                        <?php sorstali_render_pair_person($suggestion['b']); ?>
                    </div>
                    <form method="post" class="st-members-actions">
                        <?php wp_nonce_field('sorstali_pairs'); ?>
                        <input type="hidden" name="a" value="<?php echo esc_attr($suggestion['a']); ?>">
                        <input type="hidden" name="b" value="<?php echo esc_attr($suggestion['b']); ?>">
                        <button class="button button-primary" name="review" value="approve" <?php disabled(!$chat_available); ?>>Bemutatás jóváhagyása</button>
                        <button class="button" name="review" value="decline">Javaslat elutasítása</button>
                    </form>
                </article>
            <?php endforeach; ?>
            </div>
        </section>
        <h2>Legutóbbi bemutatások</h2>
        <?php if (!$pairs) : ?><p class="st-members-card">Még nincs rögzített bemutatás.</p><?php endif; ?>
        <div class="st-pair-list">
        <?php foreach ($pairs as $pair) : ?>
            <article class="st-members-card st-pair-entry">
                <h3>Bemutatás #<?php echo esc_html($pair->ID); ?></h3>
                <div class="st-pair-people">
                <?php foreach (['a', 'b'] as $side) :
                    $id = (int) get_post_meta($pair->ID, '_sorstali_' . $side, true);
                    $vote = get_post_meta($pair->ID, '_sorstali_accept_' . $side, true);
                    $votes = ['yes' => 'Elfogadta', 'no' => 'Elutasította'];
                    sorstali_render_pair_person($id, $votes[$vote] ?? 'Válaszra vár');
                endforeach; ?>
                </div>
                <form method="post" class="st-members-actions">
                <?php wp_nonce_field('sorstali_pairs'); ?>
                <?php if (get_post_meta($pair->ID, '_sorstali_closed', true) || !sorstali_pair_is_current($pair->ID)) : ?>
                    <span><?php echo get_post_meta($pair->ID, '_sorstali_moderator_declined', true) ? 'A közvetítő elutasította' : 'Lezárva'; ?></span>
                <?php else : ?>
                    <?php
                    $first = (int) get_post_meta($pair->ID, '_sorstali_a', true);
                    $declined = get_post_meta($pair->ID, '_sorstali_accept_a', true) === 'no'
                        || get_post_meta($pair->ID, '_sorstali_accept_b', true) === 'no';
                    ?>
                    <span><?php echo $declined ? 'Elutasítva' : (sorstali_pair_chat_allowed($pair->ID, $first) ? 'Privát chat megnyílt' : 'A privát chat még zárva van'); ?></span>
                    <button class="button" name="close_id" value="<?php echo esc_attr($pair->ID); ?>">Lezárás</button>
                <?php endif; ?>
            </form></article>
        <?php endforeach; ?>
        </div>
    </div>
    <?php
}


function sorstali_render_pair_person(int $id, string $status = ''): void {
    $profile = sorstali_member_card_data($id);
    $direction = sorstali_admin_member_direction($id);
    ?>
    <div class="st-pair-person <?php echo esc_attr($direction['class']); ?>">
        <?php if (!empty($profile['avatar']) && sorstali_can_moderate_members()) : ?>
            <a href="<?php echo esc_url($profile['avatar']); ?>" target="_blank" rel="noopener noreferrer" aria-label="Profilkép nagyítása"><img src="<?php echo esc_url($profile['avatar']); ?>" alt="" loading="lazy"></a>
        <?php endif; ?>
        <div>
            <strong><?php echo esc_html($profile['name'] ?? ('Tag #' . $id)); ?></strong>
            <?php if ($direction['label'] !== '') : ?><p><?php echo esc_html($direction['label']); ?></p><?php endif; ?>
            <?php if ($status !== '') : ?><p><?php echo esc_html($status); ?></p><?php endif; ?>
            <?php if ($profile && sorstali_can_review_member_details()) : ?>
                <a target="_blank" rel="noopener noreferrer" href="<?php echo esc_url(admin_url('admin.php?page=sorstali-members&view=profile&member=' . $id)); ?>">Adatlap</a>
                · <a target="_blank" rel="noopener noreferrer" href="<?php echo esc_url(admin_url('admin.php?page=sorstali-members&view=questionnaire&member=' . $id)); ?>">Kérdőív</a>
            <?php endif; ?>
        </div>
    </div>
    <?php
}

add_action('admin_init', static function () {
    if (($GLOBALS['pagenow'] ?? '') === 'users.php' && ($_GET['page'] ?? '') === 'sorstali-pairs' && (current_user_can('edit_users') || sorstali_can_moderate_members())) {
        wp_safe_redirect(admin_url('admin.php?page=sorstali-pairs'));
        exit;
    }
});
