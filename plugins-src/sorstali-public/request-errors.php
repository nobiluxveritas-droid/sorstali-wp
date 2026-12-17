<?php
defined('ABSPATH') || exit;

add_filter('rest_post_dispatch', static function ($response, $server, $request) {
    if ($response->get_status() < 400 || strpos($request->get_route(), '/sorstali/v1/') !== 0) {
        return $response;
    }
    $data = $response->get_data();
    if (!is_array($data) || !isset($data['code'], $data['message'])) {
        return $response;
    }
    $local_codes = [
        'chat_unavailable', 'invalid_message', 'not_saved', 'member_incomplete',
        'contact_details', 'rate_limited', 'profile_locked', 'invalid_profile',
        'profile_not_saved', 'invalid_phone', 'invalid_birth_date', 'invalid_location',
        'invalid_preferences', 'invalid_county', 'missing_counties', 'invalid_answers',
        'match_reset_required', 'incomplete', 'invalid_form', 'delivery_failed',
        'onboarding_required', 'not_found', 'unavailable', 'closed', 'invalid_input',
        'invalid_decision', 'chat_locked',
    ];
    if (!in_array($data['code'], $local_codes, true)) {
        $messages = [
            'rest_cookie_invalid_nonce' => 'Lejárt a munkamenet. Frissítsd az oldalt, vagy jelentkezz be újra.',
            'rest_not_logged_in' => 'A folytatáshoz jelentkezz be.',
            'rest_invalid_json' => 'A kérés feldolgozása nem sikerült. Próbáld újra.',
            'rest_no_route' => 'A kért szolgáltatás jelenleg nem érhető el.',
        ];
        $data['message'] = $messages[$data['code']] ?? 'A művelet nem sikerült. Próbáld újra.';
    }
    $data['data'] = (array) ($data['data'] ?? []);
    $data['data']['sorstali_hu'] = true;
    $response->set_data($data);
    return $response;
}, 100, 3);
