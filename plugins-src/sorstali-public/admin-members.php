<?php
defined('ABSPATH') || exit;

function sorstali_enqueue_members_admin_styles(): void {
    wp_enqueue_style('sorstali-admin-members', plugins_url('admin-members.css', __FILE__), [], '0.9.32');
    wp_enqueue_style('sorstali-member-card', plugins_url('member-card.css', __FILE__), [], '0.9.32');
}

function sorstali_can_review_member_details(): bool {
    return current_user_can('manage_options') && current_user_can('edit_users');
}

function sorstali_admin_member_direction(int $id): array {
    if (!sorstali_can_review_member_details()) {
        return ['class' => '', 'label' => ''];
    }
    $options = [
        ['class' => 'st-direction-pink', 'label' => 'Nő, férfit keres'],
        ['class' => 'st-direction-blue', 'label' => 'Férfi, nőt keres'],
        ['class' => 'st-direction-pink-rainbow', 'label' => 'Nő, nőt keres'],
        ['class' => 'st-direction-blue-rainbow', 'label' => 'Férfi, férfit keres'],
    ];
    return $options[sorstali_matching_direction($id)] ?? ['class' => '', 'label' => 'Nincs megadott párkeresési irány'];
}

function sorstali_member_search(string $search, int $page): WP_User_Query {
    $query = new WP_User_Query();
    $add_search = static function ($current) use ($query, $search) {
        if ($current !== $query) {
            return;
        }
        global $wpdb;
        $pattern = '%' . $wpdb->esc_like($search) . '%';
        if (function_exists('sorstali_security_member_search') && defined('SORSTALI_VAULT_MODE') && SORSTALI_VAULT_MODE === 'vault') {
            // Encrypted profiles: exact-token search via the vault's blind index (no LIKE over personal data).
            $ids = array_map('intval', sorstali_security_member_search($search));
            $in = $ids ? implode(',', $ids) : '0';
            $current->query_where .= $wpdb->prepare(
                " AND ({$wpdb->users}.display_name LIKE %s OR {$wpdb->users}.user_login LIKE %s
                    OR {$wpdb->users}.user_email LIKE %s OR {$wpdb->users}.ID IN ($in))",
                $pattern, $pattern, $pattern
            );
            return;
        }
        $current->query_where .= $wpdb->prepare(
            " AND ({$wpdb->users}.display_name LIKE %s OR {$wpdb->users}.user_login LIKE %s
                OR {$wpdb->users}.user_email LIKE %s OR EXISTS (
                    SELECT 1 FROM {$wpdb->usermeta} st_profile
                    WHERE st_profile.user_id = {$wpdb->users}.ID AND st_profile.meta_key = %s
                        AND st_profile.meta_value LIKE %s
                ))",
            $pattern, $pattern, $pattern, '_sorstali_member_profile', $pattern
        );
    };
    if ($search !== '') {
        add_action('pre_user_query', $add_search);
    }
    try {
        $query->prepare_query(['meta_key' => '_sorstali_member_profile', 'number' => 25,
            'paged' => $page, 'orderby' => 'display_name', 'order' => 'ASC']);
        $query->query();
    } finally {
        if ($search !== '') {
            remove_action('pre_user_query', $add_search);
        }
    }
    return $query;
}

function sorstali_admin_location(array $data): string {
    $country = $data['country'] ?? 'HU';
    return implode(' · ', array_filter([sorstali_location_data('countries')[$country] ?? $country,
        $data['county'] ?? '', $data['city'] ?? '']));
}

function sorstali_render_member_view(int $id, string $view): void {
    if (!sorstali_can_review_member_details()) {
        wp_die('Ehhez nincs jogosultságod.', '', ['response' => 403]);
    }
    $member = get_userdata($id);
    $profile = get_user_meta($id, '_sorstali_member_profile', true);
    if (!$member || !is_array($profile)) {
        wp_die('A tagi adatlap nem érhető el.', '', ['response' => 404]);
    }
    $direction = sorstali_admin_member_direction($id);
    $title = $view === 'profile' ? 'Tagi adatlap' : 'Kitöltött kérdőív';
    ?>
    <div class="wrap st-members">
        <p><a href="<?php echo esc_url(admin_url('admin.php?page=sorstali-members')); ?>">← Vissza a tagokhoz</a></p>
        <header class="st-members-hero <?php echo esc_attr($direction['class']); ?>"><h1><?php echo esc_html($title); ?></h1>
            <p><?php echo esc_html(($profile['display_name'] ?? $member->display_name) . ' · #' . $id); ?></p>
            <p><?php echo esc_html($direction['label']); ?></p>
        </header>
        <?php if ($view === 'questionnaire') {
            sorstali_render_submitted_questionnaire($id);
        } else {
            $fields = [
                'Teljes név' => $profile['full_name'] ?? '',
                'Becenév' => $profile['display_name'] ?? '',
                'E-mail-cím' => $member->user_email,
                'Telefonszám' => $profile['phone'] ?? '',
                'Születési dátum' => $profile['birth_date'] ?? '',
                'Lakhely' => sorstali_admin_location($profile),
                'Kapcsolati cél' => sorstali_profile_goals()[$profile['relationship_goal'] ?? ''] ?? '',
                'Keresési körzet' => !empty($profile['country_wide']) ? 'Országos' : implode(', ', $profile['accepted_counties'] ?? []),
                'Bemutatkozás' => sorstali_member_introduction($id),
            ];
            ?>
            <h2>Profilkártya</h2>
            <?php $card = sorstali_member_card_data($id); ?>
            <section class="member-card st-admin-profile-preview <?php echo esc_attr($direction['class']); ?>">
                <?php sorstali_match_card_header($card); ?>
                <p><strong><?php echo esc_html($direction['label']); ?></strong></p>
                <?php sorstali_render_member_card_gallery($card['photos']); ?>
                </div>
            </section>
            <h2>Adminisztrációs adatok</h2>
            <dl class="st-members-card"><?php foreach ($fields as $label => $value) : ?>
                <dt><?php echo esc_html($label); ?></dt><dd><?php echo esc_html($value !== '' ? $value : '—'); ?></dd>
            <?php endforeach; ?></dl>
            <?php if (get_user_meta($id, '_sorstali_photo_proof', true)) : ?>
                <p><a class="button" target="_blank" rel="noopener noreferrer" href="<?php echo esc_url(sorstali_photo_url($id, 'proof')); ?>">Ellenőrző szelfi megnyitása</a>
                    <br><strong><?php echo esc_html(sorstali_proof_admin_hint($id)); ?></strong></p>
            <?php endif; ?>
        <?php } ?>
    </div>
    <?php
}

function sorstali_render_submitted_questionnaire(int $id): void {
    $record = get_user_meta($id, '_sorstali_ananke_v3', true);
    if (($record['status'] ?? '') !== 'completed') {
        echo '<p>Még nincs beküldött kérdőív.</p>';
        return;
    }

    $path = __DIR__ . '/site/admin-questionnaire.json';
    $catalog = is_readable($path) ? json_decode(file_get_contents($path), true) : null;
    if (!$catalog || ($record['questionnaire_version'] ?? $catalog['version']) !== $catalog['version']) {
        echo '<p>Ehhez a kérdőívverzióhoz jelenleg nincs megjeleníthető kérdéslista.</p>';
        return;
    }
    echo '<p>A legutóbb beküldött válaszok.</p>';
    foreach ($catalog['sections'] as $section) {
        echo '<section class="st-members-card"><h2>' . esc_html($section['title']) . '</h2><dl>';
        foreach ($section['questions'] as $question) {
            $scope = $question['sensitive'] ?? '';
            if (($scope === 'direction' && !sorstali_has_direction_consent($record))
                || ($scope === 'worldview' && !in_array('worldview', $record['sensitive_consents'] ?? [], true))) {
                continue;
            }
            $value = $record['answers'][$question['id']] ?? null;
            if ($question['type'] === 'location' && is_array($value)) {
                $rows = $value['residences'] ?? [$value];
                $answer = implode(' / ', array_map('sorstali_admin_location', array_filter($rows, 'is_array')));
            } elseif (isset($question['options']) && $value !== null) {
                $choices = array_map(static function ($choice) use ($question) {
                    return is_int($choice) || (is_string($choice) && ctype_digit($choice))
                        ? ($question['options'][(int) $choice] ?? '') : '';
                }, (array) $value);
                $answer = implode(' · ', array_filter($choices));
            } else {
                $answer = is_scalar($value) ? (string) $value : '';
            }
            echo '<dt>' . esc_html($question['text']) . '</dt><dd>' . esc_html($answer !== '' ? $answer : '—') . '</dd>';
        }
        echo '</dl></section>';
    }
    echo '<section class="st-members-card"><h2>Személyes prioritások</h2><dl>';
    foreach (['priority_five' => 'Öt fontos érték', 'relationship_values' => 'Három kiemelt érték'] as $key => $label) {
        $values = array_intersect_key($catalog['priorities'], array_flip($record[$key] ?? []));
        echo '<dt>' . esc_html($label) . '</dt><dd>' . esc_html(implode(' · ', $values) ?: '—') . '</dd>';
    }
    echo '</dl></section>';
}
