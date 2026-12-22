<?php
defined('ABSPATH') || exit;

add_action('rest_api_init', static function () {
    register_rest_route('sorstali/v1', '/questionnaire', [
        'methods' => ['GET', 'POST'],
        'permission_callback' => static function () { return is_user_logged_in(); },
        'callback' => 'sorstali_questionnaire_request',
    ]);
});

function sorstali_questionnaire_request(WP_REST_Request $request) {
    $user_id = get_current_user_id();
    $key = '_sorstali_ananke_v3';
    $stored = get_user_meta($user_id, $key, true);
    if ($request->get_method() === 'GET') {
        if (is_array($stored)) {
            unset($stored['retained_pair_ids']);
            if (!sorstali_has_direction_consent($stored)) {
                unset($stored['answers']['A01']);
            }
            if (isset($stored['edit_draft']) && !sorstali_has_direction_consent($stored['edit_draft'])) {
                unset($stored['edit_draft']['answers']['A01']);
            }
        }
        return sorstali_questionnaire_response(['rows' => is_array($stored) ? [$stored] : []]);
    }

    $input = $request->get_json_params();
    if (is_array($input) && ($input['withdraw_direction'] ?? false) === true) {
        if (!is_array($stored)) {
            return sorstali_questionnaire_response(['status' => 'saved']);
        }
        $next = $stored;
        unset($next['answers']['A01'], $next['direction_consent']);
        $next['sensitive_consents'] = array_values(array_diff($stored['sensitive_consents'] ?? [], ['direction']));
        if (isset($next['edit_draft'])) {
            unset($next['edit_draft']['answers']['A01'], $next['edit_draft']['direction_consent']);
            $next['edit_draft']['sensitive_consents'] = array_values(array_diff($next['edit_draft']['sensitive_consents'] ?? [], ['direction']));
        }
        if ($next !== $stored && !update_user_meta($user_id, $key, wp_slash($next), $stored)
            && get_user_meta($user_id, $key, true) !== $next) {
            return new WP_Error('not_saved', 'A hozzájárulás visszavonását nem sikerült rögzíteni. Próbáld újra.', ['status' => 409]);
        }
        return sorstali_questionnaire_response(['status' => 'saved']);
    }
    if (strlen($request->get_body()) > 24000 || !is_array($input) || !is_array($input['answers'] ?? null)) {
        return new WP_Error('invalid_answers', 'Érvénytelen válaszok.', ['status' => 400]);
    }

    $record = sorstali_questionnaire_record($input);
    if (is_wp_error($record)) {
        return $record;
    }
    if (in_array('direction', $record['sensitive_consents'], true)) {
        $consented = $stored['edit_draft'] ?? (is_array($stored) ? $stored : []);
        $record['direction_consent'] = sorstali_has_direction_consent($consented)
            ? $consented['direction_consent']
            : ['text_version' => 'st-direction-1', 'accepted_at_utc' => gmdate('c')];
    }
    if (($stored['status'] ?? '') === 'completed') {
        // Keep the submitted answers active until the member explicitly submits changes.
        if ($record['status'] === 'draft') {
            $record = array_replace($stored, ['edit_draft' => $record]);
        } else {
            $previous = $stored;
            unset($previous['matching_revision'], $previous['edit_draft'], $previous['retained_pair_ids']);
            $changed = $previous !== $record;
            if ($changed && ($input['accept_match_reset'] ?? false) !== true) {
                return new WP_Error('match_reset_required', 'Erősítsd meg a függő bemutatási javaslatok lezárását.', ['status' => 409]);
            }
            $record['matching_revision'] = $changed ? wp_generate_uuid4() : ($stored['matching_revision'] ?? '');
            $record['retained_pair_ids'] = $changed
                ? sorstali_accepted_current_pairs($user_id)
                : ($stored['retained_pair_ids'] ?? []);
        }
    }
    if ($record !== $stored && update_user_meta($user_id, $key, wp_slash($record), is_array($stored) ? $stored : '') === false
        && get_user_meta($user_id, $key, true) !== $record) {
        return new WP_Error('not_saved', 'A válaszok mentése nem sikerült.', ['status' => 500]);
    }
    return sorstali_questionnaire_response(['status' => 'saved', 'response_status' => !empty($record['edit_draft']) ? 'draft' : $record['status']]);
}

function sorstali_questionnaire_response(array $data): WP_REST_Response {
    $response = new WP_REST_Response($data);
    $response->header('Cache-Control', 'private, no-store');
    return $response;
}

function sorstali_questionnaire_record(array $input) {
    $raw_consents = $input['sensitive_consents'] ?? [];
    $consents = is_array($raw_consents) ? array_values(array_filter(['direction', 'worldview'], static function ($scope) use ($raw_consents) { return in_array($scope, $raw_consents, true); })) : [];
    $answers = [];
    $missing = [];
    $invalid = [];
    foreach (sorstali_questionnaire_manifest() as $question) {
        $id = $question['id'];
        if (isset($question['scope']) && !in_array($question['scope'], $consents, true)) {
            continue;
        }
        $value = $input['answers'][$id] ?? null;
        if ($value === null) {
            if ($question['required']) {
                $missing[] = $id;
            }
            continue;
        }
        $answer = sorstali_questionnaire_answer($question, $value);
        if ($answer === null) {
            $invalid[] = $id;
        } else {
            $answers[$id] = $answer;
            if ($question['type'] === 'location' && $question['required'] && (!sorstali_location_complete($answer) || array_filter($answer['residences'] ?? [], static function ($row) {
                return !sorstali_location_complete($row);
            }))) {
                $missing[] = $id;
            }
        }
    }
    if (isset($answers['A03'], $answers['A04']) && $answers['A03'] > $answers['A04']) {
        $invalid[] = 'A04';
    }
    if ($invalid) {
        return new WP_Error('invalid_answers', 'Ellenőrizd a megjelölt válaszokat.', ['status' => 400, 'fields' => $invalid]);
    }

    $codes = ['emotional_safety', 'honesty', 'fidelity', 'commitment', 'mutual_attention', 'shared_goals', 'autonomy', 'humor', 'physical_closeness', 'conflict_skills', 'family_values', 'mutual_support'];
    $five = sorstali_questionnaire_priorities($input['priority_five'] ?? [], $codes, 5);
    $top = sorstali_questionnaire_priorities($input['relationship_values'] ?? [], $five, 3);
    $complete = ($input['complete'] ?? false) === true;
    if ($complete && ($missing || count($five) !== 5 || count($top) !== 3)) {
        return new WP_Error('incomplete', 'A kérdőív még hiányos.', ['status' => 400, 'missing' => $missing]);
    }

    return [
        'questionnaire_version' => 'ananke-v3-2026-11',
        'status' => $complete ? 'completed' : 'draft',
        'answers' => $answers,
        'sensitive_consents' => $consents,
        'priority_five' => $five,
        'relationship_values' => $top,
    ];
}

function sorstali_has_direction_consent(array $record): bool {
    return in_array('direction', $record['sensitive_consents'] ?? [], true)
        && ($record['direction_consent']['text_version'] ?? '') === 'st-direction-1';
}

function sorstali_matching_direction(int $user_id): ?int {
    $record = get_user_meta($user_id, '_sorstali_ananke_v3', true);
    if (!is_array($record) || ($record['status'] ?? '') !== 'completed' || !sorstali_has_direction_consent($record)) {
        return null;
    }
    $direction = $record['answers']['A01'] ?? null;
    if (is_array($direction) && count($direction) === 1) {
        $direction = reset($direction);
    }
    return is_int($direction) && in_array($direction, [0, 1, 2, 3], true) ? $direction : null;
}

function sorstali_directions_match(int $first, int $second): bool {
    $a = sorstali_matching_direction($first);
    return $a !== null && [1, 0, 2, 3][$a] === sorstali_matching_direction($second);
}

function sorstali_questionnaire_priorities($values, array $allowed, int $limit): array {
    if (!is_array($values)) {
        return [];
    }
    $filtered = array_filter($values, static function ($value) use ($allowed) {
        return in_array($value, $allowed, true);
    });
    return array_slice(array_values(array_unique($filtered)), 0, $limit);
}

function sorstali_questionnaire_answer(array $question, $value) {
    if ($question['type'] === 'integer') {
        if (is_string($value) && ctype_digit($value)) {
            $value = (int) $value;
        }
        return is_int($value) && $value >= $question['min'] && $value <= $question['max'] ? $value : null;
    }
    if ($question['type'] === 'location') {
        if (!is_array($value)) {
            return null;
        }
        $rows = $value['residences'] ?? [$value];
        if (!is_array($rows) || !$rows || count($rows) > 10) {
            return null;
        }
        $residences = [];
        foreach ($rows as $row) {
            $location = is_array($row) ? sorstali_normalize_location($row, true) : null;
            if ($location === null) {
                return null;
            }
            $residences[] = $location;
        }
        if (count($residences) === 1) {
            return $residences[0];
        }
        $primary = $value['primary'] ?? null;
        if ($primary !== null && (!is_int($primary) || !isset($residences[$primary]))) {
            return null;
        }
        $main = $residences[$primary] ?? ['county' => '', 'city' => ''];
        return $main + ['residences' => $residences, 'primary' => $primary];
    }

    $choices = is_array($value) ? $value : [$value];
    if (!$choices || count($choices) > $question['options'] || ($question['type'] === 'single' && count($choices) !== 1)) {
        return null;
    }
    foreach ($choices as $choice) {
        if (!is_int($choice) || $choice < 0 || $choice >= $question['options']) {
            return null;
        }
    }
    if (count(array_unique($choices)) !== count($choices)
        || (isset($question['exclusive']) && count($choices) > 1 && in_array($question['exclusive'], $choices, true))) {
        return null;
    }
    sort($choices, SORT_NUMERIC);
    return $choices;
}

// Keep in sync with base44/shared/questionnaire-v3.ts.
function sorstali_questionnaire_manifest(): array {
    return [
        ['id' => 'A01', 'type' => 'single', 'required' => true, 'scope' => 'direction', 'options' => 4],
        ['id' => 'A02', 'type' => 'integer', 'required' => true, 'options' => 0, 'min' => 18, 'max' => 110],
        ['id' => 'A03', 'type' => 'integer', 'required' => true, 'options' => 0, 'min' => 18, 'max' => 110],
        ['id' => 'A04', 'type' => 'integer', 'required' => true, 'options' => 0, 'min' => 18, 'max' => 110],
        ['id' => 'A05', 'type' => 'location', 'required' => true, 'options' => 0],
        ['id' => 'A06', 'type' => 'single', 'required' => true, 'options' => 6],
        ['id' => 'A07', 'type' => 'single', 'required' => true, 'options' => 4],
        ['id' => 'A08', 'type' => 'single', 'required' => true, 'options' => 4],
        ['id' => 'A09', 'type' => 'single', 'required' => true, 'options' => 5],
        ['id' => 'A10', 'type' => 'single', 'required' => true, 'options' => 5],
        ['id' => 'B11', 'type' => 'single', 'required' => true, 'options' => 4],
        ['id' => 'B12', 'type' => 'single', 'required' => true, 'options' => 5],
        ['id' => 'B13', 'type' => 'single', 'required' => true, 'options' => 5],
        ['id' => 'B14', 'type' => 'single', 'required' => true, 'options' => 4],
        ['id' => 'B15', 'type' => 'multi', 'required' => true, 'options' => 5, 'exclusive' => 4],
        ['id' => 'B16', 'type' => 'single', 'required' => true, 'options' => 5],
        ['id' => 'B17', 'type' => 'single', 'required' => true, 'options' => 5],
        ['id' => 'B18', 'type' => 'single', 'required' => true, 'options' => 5],
        ['id' => 'B19', 'type' => 'single', 'required' => true, 'options' => 5],
        ['id' => 'B20', 'type' => 'single', 'required' => true, 'options' => 5],
        ['id' => 'B21', 'type' => 'single', 'required' => true, 'options' => 5],
        ['id' => 'B22', 'type' => 'single', 'required' => true, 'options' => 5],
        ['id' => 'C23', 'type' => 'single', 'required' => true, 'options' => 5],
        ['id' => 'C24', 'type' => 'single', 'required' => true, 'options' => 5],
        ['id' => 'C25', 'type' => 'single', 'required' => true, 'options' => 4],
        ['id' => 'C26', 'type' => 'single', 'required' => true, 'options' => 5],
        ['id' => 'C27', 'type' => 'single', 'required' => true, 'options' => 5],
        ['id' => 'C28', 'type' => 'single', 'required' => true, 'options' => 5],
        ['id' => 'C29', 'type' => 'single', 'required' => true, 'options' => 5],
        ['id' => 'C30', 'type' => 'single', 'required' => true, 'options' => 5],
        ['id' => 'C31', 'type' => 'single', 'required' => true, 'options' => 5],
        ['id' => 'C32', 'type' => 'single', 'required' => true, 'options' => 5],
        ['id' => 'C33', 'type' => 'single', 'required' => true, 'options' => 5],
        ['id' => 'C34', 'type' => 'single', 'required' => true, 'options' => 5],
        ['id' => 'C35', 'type' => 'single', 'required' => true, 'options' => 5],
        ['id' => 'C36', 'type' => 'single', 'required' => true, 'options' => 5],
        ['id' => 'C37', 'type' => 'single', 'required' => true, 'options' => 5],
        ['id' => 'C38', 'type' => 'single', 'required' => true, 'options' => 5],
        ['id' => 'C39', 'type' => 'single', 'required' => true, 'options' => 5],
        ['id' => 'D40', 'type' => 'single', 'required' => true, 'options' => 5],
        ['id' => 'D41', 'type' => 'single', 'required' => true, 'options' => 5],
        ['id' => 'D42', 'type' => 'single', 'required' => true, 'options' => 5],
        ['id' => 'D43', 'type' => 'single', 'required' => true, 'options' => 5],
        ['id' => 'D44', 'type' => 'single', 'required' => true, 'options' => 5],
        ['id' => 'D45', 'type' => 'single', 'required' => true, 'options' => 5],
        ['id' => 'D46', 'type' => 'single', 'required' => true, 'options' => 5],
        ['id' => 'D47', 'type' => 'single', 'required' => true, 'options' => 5],
        ['id' => 'D48', 'type' => 'single', 'required' => true, 'options' => 5],
        ['id' => 'D49', 'type' => 'single', 'required' => true, 'options' => 5],
        ['id' => 'D50', 'type' => 'single', 'required' => true, 'options' => 5],
        ['id' => 'D51', 'type' => 'single', 'required' => true, 'options' => 5],
        ['id' => 'D52', 'type' => 'single', 'required' => true, 'options' => 5],
        ['id' => 'D53', 'type' => 'single', 'required' => true, 'options' => 5],
        ['id' => 'E54', 'type' => 'single', 'required' => false, 'options' => 7, 'scope' => 'worldview'],
        ['id' => 'E55', 'type' => 'single', 'required' => false, 'options' => 6, 'scope' => 'worldview'],
        ['id' => 'E56', 'type' => 'single', 'required' => true, 'options' => 5],
        ['id' => 'E57', 'type' => 'single', 'required' => true, 'options' => 5],
        ['id' => 'E58', 'type' => 'single', 'required' => true, 'options' => 5],
        ['id' => 'E59', 'type' => 'single', 'required' => true, 'options' => 5],
        ['id' => 'E60', 'type' => 'single', 'required' => true, 'options' => 5],
        ['id' => 'E61', 'type' => 'single', 'required' => true, 'options' => 5],
        ['id' => 'E62', 'type' => 'single', 'required' => true, 'options' => 5],
        ['id' => 'E63', 'type' => 'single', 'required' => true, 'options' => 5],
        ['id' => 'E64', 'type' => 'multi', 'required' => true, 'options' => 8, 'exclusive' => 7],
        ['id' => 'E65', 'type' => 'single', 'required' => true, 'options' => 5],
    ];
}

