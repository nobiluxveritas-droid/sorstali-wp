<?php
defined('ABSPATH') || exit;

add_action('init', static function () {
    register_post_type('sorstali_support_msg', ['public' => false, 'show_ui' => false, 'show_in_rest' => false]);
});

function sorstali_support_moderator(): int {
    $id = (int) get_option('sorstali_support_moderator', 0);
    return $id > 0 && get_userdata($id) && user_can($id, 'read') ? $id : 0;
}

function sorstali_support_active(int $moderator): bool {
    return $moderator > 0 && (bool) get_transient('sorstali_support_active_' . $moderator)
        && (bool) WP_Session_Tokens::get_instance($moderator)->get_all();
}

function sorstali_support_member_ready(int $id): bool {
    $profile = get_user_meta($id, '_sorstali_member_profile', true);
    $questionnaire = get_user_meta($id, '_sorstali_ananke_v3', true);
    return $id > 0 && is_array($profile) && ($questionnaire['status'] ?? '') === 'completed' && sorstali_introduction_complete($id) && sorstali_photos_complete($id);
}

function sorstali_support_key_path(): string {
    $root = realpath(ABSPATH);
    $docroot = !empty($_SERVER['DOCUMENT_ROOT']) ? realpath($_SERVER['DOCUMENT_ROOT']) : false;
    if (!$root || !$docroot) {
        return '';
    }
    $parent = dirname($root);
    $public = rtrim($docroot, DIRECTORY_SEPARATOR);
    if ($parent === $public || strpos($parent . DIRECTORY_SEPARATOR, $public . DIRECTORY_SEPARATOR) === 0) {
        return '';
    }
    return $parent . '/.sorstali-support-key-' . substr(hash('sha256', $root), 0, 16);
}

function sorstali_support_key() {
    if (!function_exists('sodium_crypto_secretbox')) {
        return false;
    }
    $path = sorstali_support_key_path();
    if ($path && (file_exists($path) || is_link($path))) {
        $permissions = @fileperms($path);
        if (is_link($path) || !is_file($path) || $permissions === false || ($permissions & 0077) !== 0) {
            return false;
        }
        $encoded = @file_get_contents($path, false, null, 0, 64);
        $key = is_string($encoded) ? base64_decode($encoded, true) : false;
        return is_string($key) && strlen($key) === 32 ? $key : false;
    }

    $key = sorstali_chat_key();
    return $key === false ? false : hash_hmac('sha256', 'sorstali-support-v1', $key, true);
}

add_action('admin_post_sorstali_provision_support_key', static function () {
    if (!current_user_can('manage_options')) {
        wp_die('Ehhez nincs jogosultságod.');
    }
    check_admin_referer('sorstali_provision_support_key');
    $path = sorstali_support_key_path();
    if (!$path || !function_exists('sodium_crypto_secretbox') || !is_writable(dirname($path))) {
        wp_die('A szerveren nem hozható létre a privát kulcsfájl.');
    }

    if (!sorstali_support_key() && !file_exists($path) && !is_link($path)) {
        $temp = tempnam(dirname($path), '.sorstali-key-');
        if ($temp === false) {
            wp_die('A privát kulcsfájl nem hozható létre.');
        }
        try {
            $key = base64_encode(random_bytes(32));
            if (dirname($temp) === dirname($path) && chmod($temp, 0600)
                && file_put_contents($temp, $key, LOCK_EX) === strlen($key)) {
                @link($temp, $path);
            }
        } finally {
            unlink($temp);
        }
    }
    if (!sorstali_support_key()) {
        wp_die('A privát kulcs mentése nem sikerült.');
    }
    wp_safe_redirect(admin_url('options-general.php?page=sorstali-chat-settings'));
    exit;
});

function sorstali_support_permission(int $member, int $actor): bool {
    $moderator = sorstali_support_moderator();
    return $moderator > 0 && $member !== $moderator && $actor > 0
        && ($actor === $member || $actor === $moderator)
        && user_can($member, 'read');
}

function sorstali_support_save(int $member, int $actor, $text) {
    if (!sorstali_support_permission($member, $actor)) {
        return new WP_Error('chat_unavailable', 'Ez a beszélgetés nem elérhető.', ['status' => 403]);
    }
    $sealed_chat = function_exists('sorstali_security_chat_enabled') && sorstali_security_chat_enabled();
    $key = sorstali_support_key();
    if (!$sealed_chat && !$key) {
        return new WP_Error('chat_unavailable', 'A közvetítői chat jelenleg nem elérhető.', ['status' => 503]);
    }
    $text = is_string($text) ? trim($text) : '';
    if ($text === '' || strlen($text) > 8000 || !preg_match('//u', $text)) {
        return new WP_Error('invalid_message', 'Írj üzenetet, legfeljebb 2000 karakterben.', ['status' => 400]);
    }
    $moderator = sorstali_support_moderator();
    if ($sealed_chat) {
        $content = sorstali_security_chat_seal('support:' . $member, sorstali_security_chat_bind_support($member, $moderator, $actor), $text);
        if (is_wp_error($content)) {
            return $content;
        }
    } else {
        $nonce = random_bytes(SODIUM_CRYPTO_SECRETBOX_NONCEBYTES);
        $payload = $member . ':' . $moderator . ':' . $actor . ':' . $text;
        $content = base64_encode($nonce . sodium_crypto_secretbox($payload, $nonce, $key));
    }
    $id = wp_insert_post([
        'post_type' => 'sorstali_support_msg', 'post_status' => 'private',
        'post_author' => $actor, 'post_content' => $content,
        'meta_input' => ['_sorstali_support_member' => $member, '_sorstali_support_moderator' => $moderator],
    ], true);
    if (!$id || is_wp_error($id)) {
        return new WP_Error('not_saved', 'Az üzenet mentése nem sikerült.', ['status' => 500]);
    }
    if ($actor === $member) {
        update_user_meta($member, '_sorstali_support_started', '1');
        sorstali_support_notify_moderator($moderator, $member);
        sorstali_support_notify_google_chat($moderator, $member);
    }
    return $id;
}

function sorstali_support_notify_moderator(int $moderator, int $member): void {
    $recipient = get_userdata($moderator);
    if (!$recipient || !is_email($recipient->user_email)) {
        return;
    }

    $cooldown = 'sorstali_chat_mail_' . $moderator . '_' . $member;
    if (get_transient($cooldown)) {
        return;
    }
    set_transient($cooldown, '1', 2 * MINUTE_IN_SECONDS);

    $url = add_query_arg('member', $member, admin_url('admin.php?page=sorstali-support'));
    try {
        $sent = wp_mail(
            $recipient->user_email,
            'Új üzenet az Ananké chatben',
            "Új tagi üzenet érkezett az Ananké chatben. A beszélgetést bejelentkezés után nyithatod meg:\n\n" . $url
        );
    } catch (Throwable $error) {
        // The message is already stored. A mail transport failure must not trigger a resend from the chat UI.
        $sent = false;
    }
    update_option('sorstali_support_last_mail', ['sent' => (bool) $sent, 'time' => time()], false);
    if (!$sent) {
        delete_transient($cooldown);
    }
}

function sorstali_support_notify_google_chat(int $moderator, int $member): void {
    $url = defined('SORSTALI_GOOGLE_CHAT_WEBHOOK') ? SORSTALI_GOOGLE_CHAT_WEBHOOK : getenv('SORSTALI_GOOGLE_CHAT_WEBHOOK');
    if (!is_string($url) || !preg_match('~^https://chat\.googleapis\.com/v1/spaces/[A-Za-z0-9_-]+/messages\?[^#\s]+$~D', $url)) {
        return;
    }
    $cooldown = 'sorstali_chat_google_' . $moderator . '_' . $member;
    if (get_transient($cooldown)) {
        return;
    }
    set_transient($cooldown, '1', 2 * MINUTE_IN_SECONDS);

    try {
        $response = wp_safe_remote_post($url, [
            'timeout' => 2,
            'redirection' => 0,
            'headers' => ['Content-Type' => 'application/json; charset=UTF-8'],
            'body' => wp_json_encode(['text' => 'Új tagi üzenet érkezett az Ananké chatben. ' . admin_url('admin.php?page=sorstali-support')]),
        ]);
        $status = wp_remote_retrieve_response_code($response);
    } catch (Throwable $error) {
        $status = 0;
    }
    if ($status < 200 || $status >= 300) {
        delete_transient($cooldown);
    }
}

function sorstali_support_messages(int $member, int $actor) {
    if (!sorstali_support_permission($member, $actor)) {
        return new WP_Error('chat_unavailable', 'Ez a beszélgetés nem elérhető.', ['status' => 403]);
    }
    $sealed_chat = function_exists('sorstali_security_chat_enabled') && sorstali_security_chat_enabled();
    $key = sorstali_support_key();
    if (!$sealed_chat && !$key) {
        return new WP_Error('chat_unavailable', 'A közvetítői chat jelenleg nem elérhető.', ['status' => 503]);
    }
    $moderator = sorstali_support_moderator();
    $posts = get_posts([
        'post_type' => 'sorstali_support_msg', 'post_status' => 'private',
        'meta_query' => [
            ['key' => '_sorstali_support_member', 'value' => $member],
            ['key' => '_sorstali_support_moderator', 'value' => $moderator],
        ],
        'posts_per_page' => 100, 'orderby' => 'ID', 'order' => 'DESC',
    ]);
    $messages = [];
    foreach (array_reverse($posts) as $post) {
        if (function_exists('sorstali_security_chat_is_sealed') && sorstali_security_chat_is_sealed($post->post_content)) {
            $text = sorstali_security_chat_open('support:' . $member,
                sorstali_security_chat_bind_support($member, $moderator, (int) $post->post_author), $post->post_content);
            if ($text !== null) {
                $messages[] = ['id' => $post->ID, 'mine' => (int) $post->post_author === $actor, 'text' => $text,
                    'time' => get_post_time('c', true, $post)];
            }
            continue;
        }
        if (!$key) {
            continue;
        }
        $raw = base64_decode($post->post_content, true);
        $n = SODIUM_CRYPTO_SECRETBOX_NONCEBYTES;
        if (!is_string($raw) || strlen($raw) < $n + SODIUM_CRYPTO_SECRETBOX_MACBYTES) {
            continue;
        }
        $payload = sodium_crypto_secretbox_open(substr($raw, $n), substr($raw, 0, $n), $key);
        $prefix = $member . ':' . $moderator . ':' . (int) $post->post_author . ':';
        if (is_string($payload) && strpos($payload, $prefix) === 0) {
            $messages[] = ['id' => $post->ID, 'mine' => (int) $post->post_author === $actor, 'text' => substr($payload, strlen($prefix)),
                'time' => get_post_time('c', true, $post)];
        }
    }
    return $messages;
}

add_action('rest_api_init', static function () {
    register_rest_route('sorstali/v1', '/support-chat', [
        'methods' => ['GET', 'POST'],
        'permission_callback' => static function () { return is_user_logged_in(); },
        'callback' => 'sorstali_support_request',
    ]);
    register_rest_route('sorstali/v1', '/support-chat/presence', [
        'methods' => 'POST',
        'permission_callback' => static function () {
            $actor = get_current_user_id();
            return $actor > 0 && $actor === sorstali_support_moderator();
        },
        'callback' => static function () {
            set_transient('sorstali_support_active_' . get_current_user_id(), 1, 50);
            return sorstali_questionnaire_response(['active' => true]);
        },
    ]);
    register_rest_route('sorstali/v1', '/support-chat/moderator/(?P<member>\d+)', [
        'methods' => ['GET', 'POST'],
        'permission_callback' => static function () {
            $actor = get_current_user_id();
            return $actor > 0 && $actor === sorstali_support_moderator();
        },
        'callback' => static function (WP_REST_Request $request) {
            return sorstali_support_exchange($request, (int) $request->get_url_params()['member'], get_current_user_id());
        },
    ]);
});

function sorstali_support_request(WP_REST_Request $request) {
    $member = get_current_user_id();
    if (!sorstali_support_moderator()) {
        return new WP_Error('chat_unavailable', 'A közvetítői chat jelenleg nem elérhető.', ['status' => 503]);
    }
    return sorstali_support_exchange($request, $member, $member);
}

function sorstali_support_exchange(WP_REST_Request $request, int $member, int $actor) {
    if ($request->get_method() === 'POST') {
        $input = $request->get_json_params();
        if (!is_array($input) || strlen($request->get_body()) > 12000) {
            return new WP_Error('invalid_message', 'Érvénytelen üzenet.', ['status' => 400]);
        }
        $saved = sorstali_support_save($member, $actor, $input['message'] ?? null);
        return is_wp_error($saved) ? $saved : sorstali_questionnaire_response(['sent' => true]);
    }
    $messages = sorstali_support_messages($member, $actor);
    return is_wp_error($messages) ? $messages : sorstali_questionnaire_response(['messages' => $messages, 'moderator_active' => sorstali_support_active(sorstali_support_moderator())]);
}

add_action('admin_menu', static function () {
    add_options_page('Ananké chat beállításai', 'Ananké chat beállításai', 'manage_options', 'sorstali-chat-settings', 'sorstali_support_settings');
    if (get_current_user_id() === sorstali_support_moderator()) {
        $page = add_menu_page('Ananké chat', 'Ananké chat', 'read',
            'sorstali-support', 'sorstali_support_inbox', 'dashicons-format-chat');
        add_action('load-' . $page, 'nocache_headers');
        add_action('admin_enqueue_scripts', static function ($hook) use ($page) {
            if ($hook === $page) {
                wp_enqueue_style('sorstali-support-chat', plugins_url('support-chat-ui.css', __FILE__), [], '0.9.29');
                wp_enqueue_script_module('sorstali-support-chat', plugins_url('support-chat-ui.js', __FILE__), [], '0.9.29');
                wp_enqueue_script('sorstali-validation', plugins_url('validation.js', __FILE__), [], '0.9.20', false);
            }
        });
    }
});

add_action('admin_init', static function () {
    register_setting('sorstali_chat_settings', 'sorstali_support_moderator', [
        'type' => 'integer', 'sanitize_callback' => static function ($input) {
            $id = absint($input);
            if (!$id || get_userdata($id) && user_can($id, 'read')) {
                return $id;
            }
            add_settings_error('sorstali_support_moderator', 'invalid_user', 'A kiválasztott WordPress-fiók nem érhető el.');
            return (int) get_option('sorstali_support_moderator', 0);
        },
    ]);
});

function sorstali_support_settings(): void {
    if (!current_user_can('manage_options')) {
        wp_die('Ehhez nincs jogosultságod.');
    }
    ?>
    <div class="wrap">
        <h1>Ananké chat beállításai</h1>
        <?php $moderator = get_userdata(sorstali_support_moderator());
        $last_mail = get_option('sorstali_support_last_mail', []); ?>
        <?php if ($moderator) : ?>
            <p>Az új tagi üzenetek értesítési címe: <strong><?php echo esc_html($moderator->user_email); ?></strong>.</p>
            <?php if (!empty($last_mail['time'])) : ?>
                <p><?php echo esc_html(wp_date('Y. m. d. H:i', $last_mail['time'])); ?> ·
                    <?php echo $last_mail['sent'] ? 'A levelezőrendszer átvette az értesítést.' : 'Az értesítés elküldése nem sikerült.'; ?></p>
            <?php endif; ?>
        <?php endif; ?>
        <p><?php echo sorstali_support_key() ? 'A titkosítási kulcs elérhető.' : 'A chat titkosítási kulcsa még nincs beállítva.'; ?></p>
        <?php if (!sorstali_support_key()) : ?>
            <form method="post" action="<?php echo esc_url(admin_url('admin-post.php')); ?>">
                <input type="hidden" name="action" value="sorstali_provision_support_key">
                <?php wp_nonce_field('sorstali_provision_support_key'); ?>
                <?php submit_button('Privát chatkulcs létrehozása', 'secondary'); ?>
            </form>
        <?php endif; ?>
        <form method="post" action="options.php">
            <?php settings_fields('sorstali_chat_settings'); ?>
            <label for="sorstali_support_moderator">A közvetítő WordPress-fiókjának azonosítója</label>
            <input class="small-text" type="number" min="0" id="sorstali_support_moderator"
                name="sorstali_support_moderator" value="<?php echo esc_attr(sorstali_support_moderator()); ?>">
            <p>Csak a megadott fiók olvashatja a tagok közvetítői üzeneteit. A 0 kikapcsolja a chatet.</p>
            <?php submit_button(); ?>
        </form>
    </div>
    <?php
}

function sorstali_support_inbox(): void {
    $actor = get_current_user_id();
    if (!$actor || $actor !== sorstali_support_moderator()) {
        wp_die('Ehhez nincs jogosultságod.');
    }
    $member = absint($_GET['member'] ?? 0);
    $base = admin_url('admin.php?page=sorstali-support');
    $page = max(1, absint($_GET['paged'] ?? 1));
    $search = isset($_GET['member_search']) && is_string($_GET['member_search'])
        ? sanitize_text_field(wp_unslash($_GET['member_search'])) : '';
    $query_args = ['meta_query' => ['relation' => 'OR',
        ['key' => '_sorstali_member_profile', 'compare' => 'EXISTS'],
        ['key' => '_sorstali_support_started', 'compare' => 'EXISTS'],
    ], 'number' => 25, 'paged' => $page, 'orderby' => 'display_name', 'order' => 'ASC'];
    if ($search !== '') {
        $query_args['search'] = '*' . substr($search, 0, 150) . '*';
        $query_args['search_columns'] = ['display_name', 'user_login', 'user_email'];
    }
    $query = new WP_User_Query($query_args);
    $ready = array_filter($query->get_results(), static function ($user) use ($actor) {
        return sorstali_support_permission((int) $user->ID, $actor);
    });
    ?>
    <div class="wrap st-moderator"
        data-sorstali-presence="<?php echo esc_url(rest_url('sorstali/v1/support-chat/presence')); ?>"
        data-nonce="<?php echo esc_attr(wp_create_nonce('wp_rest')); ?>">
        <header class="st-moderator-hero">
            <p class="st-moderator-kicker">SorsTali · Közvetítői felület</p>
            <h1>Ananké chat</h1>
            <p>A tagok üzenetei és a közvetítéshez tartozó teendők.</p>
            <p class="st-chat-presence" data-chat-presence>Jelenlét ellenőrzése…</p>
        </header>
        <?php if (sorstali_can_moderate_members() || current_user_can('edit_users')) : ?>
            <nav class="st-moderator-actions" aria-label="Közvetítői műveletek">
                <?php if (sorstali_can_moderate_members()) : ?>
                    <a href="<?php echo esc_url(admin_url('admin.php?page=sorstali-members')); ?>"><strong>Tagok és jelentkezések</strong><span>Adatlapok, fényképek és jóváhagyás</span></a>
                <?php endif; ?>
                <a href="<?php echo esc_url(admin_url('admin.php?page=sorstali-pairs')); ?>"><strong>SorsTali Párosítás</strong><span>Algoritmusjavaslatok és tagi döntések</span></a>
            </nav>
        <?php endif; ?>
        <div class="st-chat-inbox">
            <nav class="st-chat-list" aria-label="Beszélgetések">
                <h2>Beszélgetések</h2>
                <form class="st-chat-search" method="get" action="<?php echo esc_url(admin_url('admin.php')); ?>">
                    <input type="hidden" name="page" value="sorstali-support">
                    <label class="screen-reader-text" for="st-member-search">Keresés a beszélgetésekben</label>
                    <input type="search" id="st-member-search" name="member_search" value="<?php echo esc_attr($search); ?>" placeholder="Név vagy e-mail-cím">
                    <button class="button">Keresés</button>
                    <?php if ($search !== '') : ?><a href="<?php echo esc_url($base); ?>">Szűrés törlése</a><?php endif; ?>
                </form>
                <?php if (!$ready) : ?><p><?php echo $search !== '' ? 'Nincs találat erre a keresésre.' : 'Itt jelennek meg a tagok és a regisztráció közben indított beszélgetések.'; ?></p><?php endif; ?>
                <ul>
                    <?php foreach ($ready as $user) :
                        $profile = get_user_meta($user->ID, '_sorstali_member_profile', true);
                        $url = add_query_arg(['member' => $user->ID, 'paged' => $page, 'member_search' => $search !== '' ? $search : false], $base);
                        ?>
                        <li><a href="<?php echo esc_url($url); ?>" <?php if ((int) $user->ID === $member) : ?>aria-current="page"<?php endif; ?>><?php echo esc_html($profile['display_name'] ?? $user->display_name); ?></a></li>
                    <?php endforeach; ?>
                </ul>
                <?php echo wp_kses_post(paginate_links(['total' => (int) ceil($query->get_total() / 25), 'current' => $page])); ?>
            </nav>
            <?php if (sorstali_support_permission($member, $actor)) :
                $profile = get_user_meta($member, '_sorstali_member_profile', true);
                sorstali_support_panel($member, $profile['display_name'] ?? get_userdata($member)->display_name);
            else : ?>
                <section class="st-chat-empty">
                    <h2><?php echo $member ? 'A beszélgetés nem elérhető' : 'Válassz ki egy beszélgetést'; ?></h2>
                    <p><?php echo $member ? 'A listából megnyithatsz egy másik beszélgetést.' : 'Nyiss meg egy nevet a listából az üzenetek megtekintéséhez és a válaszadáshoz.'; ?></p>
                </section>
            <?php endif; ?>
        </div>
    </div>
    <?php
}

function sorstali_support_panel(int $member, string $name): void {
    ?>
    <section class="st-chat" data-sorstali-admin-chat data-person="<?php echo esc_attr($name); ?>"
        data-endpoint="<?php echo esc_url(rest_url('sorstali/v1/support-chat/moderator/' . $member)); ?>"
        data-nonce="<?php echo esc_attr(wp_create_nonce('wp_rest')); ?>">
        <header class="st-chat-header"><span class="st-chat-avatar" aria-hidden="true">●</span>
            <div><h2><?php echo esc_html($name); ?></h2><p>Privát tagi beszélgetés</p></div>
        </header>
        <ol class="st-chat-log" role="log" aria-label="Beszélgetés" tabindex="0"></ol>
        <button class="st-chat-jump" type="button" hidden>Legutóbbi üzenetek ↓</button>
        <p class="st-chat-status" role="status">Betöltés…</p>
        <form hidden>
            <label>Üzeneted<textarea name="message" required maxlength="2000" rows="2" placeholder="Írj üzenetet…"></textarea></label>
            <output class="st-chat-count">0 / 2000</output>
            <button type="submit">Küldés</button>
        </form>
    </section>
    <?php
}
