<?php
defined('ABSPATH') || exit;

add_action('rest_api_init', static function () {
    register_rest_route('sorstali/v1', '/forms/(?P<form>contact|newsletter)', [
        'methods' => 'POST',
        'permission_callback' => '__return_true',
        'callback' => 'sorstali_handle_public_form',
    ]);
});

function sorstali_handle_public_form(WP_REST_Request $request) {
    $input = $request->get_json_params();
    if (strlen($request->get_body()) > 24000 || !is_array($input)
        || ($input['consent'] ?? null) !== true || !empty($input['website'])) {
        return new WP_Error('invalid_form', 'Kérjük, ellenőrizd a megadott adatokat.', ['status' => 400]);
    }

    $form = $request->get_url_params()['form'];
    $name = sorstali_form_text($input, $form === 'contact' ? 'name' : 'first_name');
    $email = sorstali_form_text($input, 'email');
    if ($name === '' || strlen($name) > 240 || !is_email($email)) {
        return new WP_Error('invalid_form', 'Kérjük, ellenőrizd a megadott adatokat.', ['status' => 400]);
    }

    $key = 'sorstali_form_' . hash_hmac('sha256', $form . '|' . ($_SERVER['REMOTE_ADDR'] ?? ''), wp_salt('nonce'));
    if (get_transient($key)) {
        return new WP_Error('rate_limited', 'Kérjük, várj egy percet, mielőtt újra próbálkozol.', ['status' => 429]);
    }
    set_transient($key, 1, MINUTE_IN_SECONDS);

    if ($form === 'contact') {
        $message = sorstali_form_text($input, 'message', true);
        $subject = sorstali_form_text($input, 'subject');
        if (strlen($message) < 15 || strlen($message) > 16000 || strlen($subject) > 160) {
            delete_transient($key);
            return new WP_Error('invalid_form', 'Kérjük, ellenőrizd az üzeneted.', ['status' => 400]);
        }

        // Each topic goes to its own mailbox (see contact-routing.php).
        $topic = sorstali_contact_topic_key($subject);
        $subject = sorstali_contact_topics()[$topic][0];
        $sent = wp_mail(sorstali_contact_recipient($topic), 'SorsTali kapcsolat · ' . $subject,
            "Név: {$name}\nE-mail: {$email}\nTéma: {$subject}\n\n{$message}",
            ['Reply-To: ' . $email]);
        if ($sent) {
            return ['status' => 'received'];
        }
    } else {
        try {
            if (function_exists('FluentCrmApi')) {
                $contacts = FluentCrmApi('contacts');
                $subscriber = $contacts->getContact($email);
                if ($subscriber && ($subscriber->status !== 'pending' || $subscriber->source !== 'sorstali-footer')) {
                    // Preserve any existing subscription and suppression decisions.
                    return ['status' => 'pending'];
                }
                if (!$subscriber) {
                    $subscriber = $contacts->createOrUpdate([
                        'first_name' => $name,
                        'email' => $email,
                        'status' => 'pending',
                        'source' => 'sorstali-footer',
                    ]);
                }
                if ($subscriber && $subscriber->status === 'pending') {
                    $lists = FluentCrmApi('lists')->importBulk([[
                        'title' => 'SorsTali hírlevél',
                        'slug' => 'sorstali-hirlevel',
                    ]]);
                    $subscriber->attachLists([(int) $lists[0]->id]);
                    fluentcrm_update_subscriber_meta($subscriber->id, 'sorstali_footer_consent', [
                        'version' => 'footer-2026-10',
                        'recorded_at' => gmdate('c'),
                    ]);
                    if ($subscriber->sendDoubleOptinEmail()
                        || fluentcrm_get_subscriber_meta($subscriber->id, '_last_double_optin_timestamp')) {
                        return ['status' => 'pending'];
                    }
                }
            }
        } catch (Throwable $exception) {
            // Keep connector details out of a public response.
        }
    }

    delete_transient($key);
    return new WP_Error('delivery_failed', 'A kérés feldolgozása most nem sikerült.', ['status' => 503]);
}

function sorstali_form_text(array $input, string $key, bool $multiline = false): string {
    $value = $input[$key] ?? '';
    if (!is_string($value)) {
        return '';
    }
    return $multiline ? sanitize_textarea_field($value) : sanitize_text_field($value);
}

