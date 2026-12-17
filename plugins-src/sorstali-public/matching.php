<?php
defined('ABSPATH') || exit;

function sorstali_matching_rules(): array {
    static $rules;
    if ($rules === null) {
        $file = __DIR__ . '/site/matching-rules.json';
        $rules = is_readable($file) ? (json_decode(file_get_contents($file), true) ?: []) : [];
    }
    return $rules;
}

function sorstali_candidate(int $id): ?array {
    $direction = sorstali_matching_direction($id);
    if ($direction === null || get_user_meta($id, '_sorstali_onboarding_approved', true) !== '1'
        || !sorstali_support_member_ready($id)
        || sorstali_member_suspended($id)) {
        return null;
    }
    $profile = get_user_meta($id, '_sorstali_member_profile', true);
    $record = get_user_meta($id, '_sorstali_ananke_v3', true);
    $answers = $record['answers'];
    $location = !empty($answers['A05']['city']) ? $answers['A05'] : $profile;
    $zone = new DateTimeZone('Europe/Budapest');
    $birth = DateTimeImmutable::createFromFormat('!Y-m-d', $profile['birth_date'] ?? '', $zone);
    $today = new DateTimeImmutable('today', $zone);
    if (!$birth || $birth->format('Y-m-d') !== ($profile['birth_date'] ?? '') || $birth > $today
        || empty($profile['relationship_goal']) || sorstali_match_index($answers['A08'] ?? null) === 4) {
        return null;
    }
    $age = $birth->diff($today)->y;
    return $age < 18 ? null : [
        'id' => $id, 'age' => $age, 'direction' => $direction, 'profile' => $profile, 'location' => $location,
        'answers' => $answers, 'priorities' => array_unique($record['relationship_values'] ?? []),
        'consents' => $record['sensitive_consents'] ?? [], 'revision' => $record['matching_revision'] ?? '',
    ];
}

function sorstali_match_index($value): ?int {
    if (is_array($value) && count($value) === 1) {
        $value = reset($value);
    }
    return is_int($value) ? $value : null;
}

function sorstali_match_accepts_location(array $mine, array $other): bool {
    $country = $mine['location']['country'] ?? 'HU';
    $other_country = $other['location']['country'] ?? 'HU';
    if ($country !== $other_country) {
        // WP offers domestic regions only. Use explicit relocation willingness for cross-border suggestions.
        return sorstali_match_index($mine['answers']['A06'] ?? null) === 5
            && sorstali_match_index($mine['answers']['B20'] ?? null) !== 4;
    }
    if ($country !== 'HU') {
        return strcasecmp($mine['location']['city'], $other['location']['city']) === 0
            || (sorstali_match_index($mine['answers']['A06'] ?? null) ?? -1) >= 2;
    }
    return !empty($mine['profile']['country_wide'])
        || in_array($other['location']['county'] ?? '', $mine['profile']['accepted_counties'] ?? [], true);
}

function sorstali_match_direction_score(array $mine, array $other, array $rules, bool $open): ?int {
    $weighted = $counted = $possible = $dimensions = 0;
    $add = static function ($affinity, $weight) use (&$weighted, &$counted, &$possible, &$dimensions) {
        $possible += $weight;
        if (is_numeric($affinity)) {
            $weighted += $affinity * $weight;
            $counted += $weight;
            $dimensions++;
        }
    };
    foreach ($rules['questions'] as $id => $rule) {
        $left = sorstali_match_index($mine['answers'][$id] ?? null);
        $right = sorstali_match_index($other['answers'][$id] ?? null);
        $scope = $rule['sensitive'] ?? '';
        if ($left === null || ($scope !== '' && (!in_array($scope, $mine['consents'], true)
            || !in_array($scope, $other['consents'], true)))) {
            continue;
        }
        $affinity = null;
        if ($right !== null) {
            if ($rule['mode'] === 'categorical') {
                $affinity = $left === $right ? 1 : ($rule['different'] ?? 0.7);
            } elseif ($rule['mode'] === 'matrix') {
                $affinity = $rule['matrix'][$left][$right] ?? null;
            } elseif (isset($rule['axis'][$left], $rule['axis'][$right])) {
                $affinity = 1 - abs($rule['axis'][$left] - $rule['axis'][$right]);
                if ($open && !empty($rule['complement'])) {
                    $affinity = max($affinity, $rules['openness']['floor']);
                }
            }
        }
        $add($affinity, $rule['weight']);
    }
    foreach ($rules['cross'] as $rule) {
        $left = sorstali_match_index($mine['answers'][$rule['mine']] ?? null);
        $right = sorstali_match_index($other['answers'][$rule['theirs']] ?? null);
        if ($left === null) {
            continue;
        }
        $row = isset($rule['mapMine']) ? ($rule['mapMine'][$left] ?? null) : $left;
        $column = isset($rule['mapTheirs']) ? ($rule['mapTheirs'][$right] ?? null) : $right;
        $add($rule['matrix'][$row][$column] ?? null, $rule['weight']);
    }
    if ($mine['priorities']) {
        $overlap = count(array_intersect($mine['priorities'], $other['priorities']));
        $add($other['priorities'] ? min(1, $overlap / $rules['priority']['top']) : null, $rules['priority']['weight']);
    }
    return $dimensions >= $rules['minimum']['dimensions'] && $possible > 0
        && $counted / $possible >= $rules['minimum']['coverage'] ? (int) round(100 * $weighted / $counted) : null;
}

function sorstali_match_score(array $a, array $b): ?int {
    $rules = sorstali_matching_rules();
    if (!$rules || $a['id'] === $b['id'] || [1, 0, 2, 3][$a['direction']] !== $b['direction']) {
        return null;
    }
    $country = $a['location']['country'] ?? 'HU';
    $same_region = $country === ($b['location']['country'] ?? 'HU') && ($country === 'HU'
        ? $a['location']['county'] === $b['location']['county']
        : strcasecmp($a['location']['city'], $b['location']['city']) === 0);
    $open = true;
    foreach ([[$a, $b], [$b, $a]] as [$mine, $other]) {
        $answers = $mine['answers'];
        if ($other['age'] < ($answers['A03'] ?? 18) || $other['age'] > ($answers['A04'] ?? 110)
            || !sorstali_match_accepts_location($mine, $other)
            || (!$same_region && (sorstali_match_index($answers['A06'] ?? null) ?? -1) < $rules['minimum']['differentRegion']
                && sorstali_match_index($answers['B20'] ?? null) === $rules['minimum']['refusesMove'])) {
            return null;
        }
        foreach ($rules['dealbreakers'] as $rule) {
            if (in_array($rule['code'], $answers['E64'] ?? [], true)
                && (empty($rule['onlyIfDifferentCounty']) || !$same_region)
                && in_array(sorstali_match_index($other['answers'][$rule['question']] ?? null), $rule['blocked'], true)) {
                return null;
            }
        }
        $openness = sorstali_match_index($answers[$rules['openness']['id']] ?? null);
        $open = $open && $openness !== null && $openness <= $rules['openness']['max'];
    }
    $ab = sorstali_match_direction_score($a, $b, $rules, $open);
    $ba = sorstali_match_direction_score($b, $a, $rules, $open);
    return $ab !== null && $ba !== null ? min($ab, $ba) : null;
}

function sorstali_pair_history(?int $first = null, ?int $second = null): array {
    $query = ['post_type' => 'sorstali_pair', 'post_status' => 'private', 'numberposts' => -1, 'fields' => 'ids'];
    if ($first !== null && $second !== null) {
        $query['meta_query'] = ['relation' => 'OR'];
        foreach (['_sorstali_a', '_sorstali_b'] as $side) {
            $query['meta_query'][] = ['key' => $side, 'value' => [$first, $second], 'compare' => 'IN'];
        }
    }
    $ids = get_posts($query);
    if ($ids) {
        update_meta_cache('post', $ids);
    }
    $seen = $busy = [];
    foreach ($ids as $id) {
        $a = (int) get_post_meta($id, '_sorstali_a', true);
        $b = (int) get_post_meta($id, '_sorstali_b', true);
        $closed = get_post_meta($id, '_sorstali_closed', true)
            || get_post_meta($id, '_sorstali_accept_a', true) === 'no'
            || get_post_meta($id, '_sorstali_accept_b', true) === 'no';
        if ($closed || sorstali_pair_is_current($id)) {
            $seen[min($a, $b)][max($a, $b)] = true;
            if (!$closed) {
                $busy[$a] = $busy[$b] = true;
            }
        }
    }
    return [$seen, $busy];
}

function sorstali_algorithm_suggestions(): array {
    [$seen, $busy] = sorstali_pair_history();
    $ids = array_map('intval', get_users(['meta_key' => '_sorstali_onboarding_approved', 'meta_value' => '1',
        'fields' => 'ID', 'orderby' => 'ID', 'order' => 'ASC']));
    if ($ids) {
        update_meta_cache('user', $ids);
    }
    $groups = [[], [], [], []];
    foreach ($ids as $id) {
        if (!isset($busy[$id]) && ($candidate = sorstali_candidate($id))) {
            $groups[$candidate['direction']][] = $candidate;
        }
    }
    $best = [];
    foreach ([[0, 1], [2, 2], [3, 3]] as [$from, $to]) {
        foreach ($groups[$from] as $first) {
            foreach ($groups[$to] as $second) {
                $a = min($first['id'], $second['id']);
                $b = max($first['id'], $second['id']);
                if (($from === $to && $first['id'] >= $second['id']) || isset($seen[$a][$b])) {
                    continue;
                }
                $score = sorstali_match_score($first, $second);
                if ($score !== null) {
                    $best[] = compact('a', 'b', 'score');
                }
            }
        }
    }
    usort($best, static function ($a, $b) { return ($b['score'] <=> $a['score']) ?: ([$a['a'], $a['b']] <=> [$b['a'], $b['b']]); });
    return array_slice($best, 0, 30);
}

function sorstali_review_suggestion(int $first, int $second, bool $approve): string {
    global $wpdb;
    $a = min($first, $second);
    $b = max($first, $second);
    if (!$a || $a === $b || ($approve && !sorstali_pair_message_key())) {
        return 'A bemutatás jelenleg nem indítható el.';
    }
    $lock = 'sorstali-pairs-' . md5($wpdb->posts);
    if ((string) $wpdb->get_var($wpdb->prepare('SELECT GET_LOCK(%s, 3)', $lock)) !== '1') {
        return 'A bemutatásokat éppen frissítik. Próbáld újra.';
    }
    try {
        $left = sorstali_candidate($a);
        $right = sorstali_candidate($b);
        [$seen, $busy] = sorstali_pair_history($a, $b);
        $score = $left && $right ? sorstali_match_score($left, $right) : null;
        if ($score === null || isset($seen[$a][$b]) || isset($busy[$a]) || isset($busy[$b])) {
            return 'Ez a javaslat már nem indítható. A lista frissült.';
        }
        $status = $approve
            ? ['_sorstali_external_chat' => '1', '_sorstali_chat_released' => '1']
            : ['_sorstali_closed' => '1', '_sorstali_moderator_declined' => '1'];
        $id = wp_insert_post(['post_type' => 'sorstali_pair', 'post_status' => 'private', 'post_title' => 'Bemutatás',
            'meta_input' => ['_sorstali_a' => $a, '_sorstali_b' => $b,
                '_sorstali_accept_a' => 'pending', '_sorstali_accept_b' => 'pending',
                '_sorstali_revision_a' => $left['revision'], '_sorstali_revision_b' => $right['revision'],
                '_sorstali_match_score' => $score,
            ] + $status], true);
        if (is_wp_error($id) || !$id) {
            return 'A döntés nem menthető.';
        }
        return $approve ? 'A bemutatás elindult. Mindkét tag válaszára vár.' : 'A javaslatot elutasítottad.';
    } finally {
        $wpdb->get_var($wpdb->prepare('SELECT RELEASE_LOCK(%s)', $lock));
    }
}
