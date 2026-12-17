<?php
defined('ABSPATH') || exit;

function sorstali_account_url(string $redirect = ''): string {
    $url = home_url('/login');
    return $redirect === '' ? $url : add_query_arg('redirect_to', $redirect, $url);
}

define('SORSTALI_REGISTRATION_TERMS', 'ST-ASZF-2026-11-19');
define('SORSTALI_REGISTRATION_PRIVACY', 'ST-ADAT-2026-11-20');

function sorstali_registration_documents_action(): string {
    return 'sorstali_registration_documents:' . SORSTALI_REGISTRATION_TERMS . ':' . SORSTALI_REGISTRATION_PRIVACY;
}

function sorstali_public_account_path(): string {
    $path = (string) parse_url($_SERVER['REQUEST_URI'] ?? '', PHP_URL_PATH);
    return trim($path, '/');
}

add_filter('pre_determine_locale', static function ($locale) {
    return in_array(sorstali_public_account_path(), ['login', 'register', 'wp-login.php'], true) ? 'hu_HU' : $locale;
});
add_filter('login_display_language_dropdown', static function ($display) {
    return in_array(sorstali_public_account_path(), ['login', 'register', 'wp-login.php'], true) ? false : $display;
});

add_action('login_enqueue_scripts', static function () {
    if (sorstali_public_account_path() !== 'register') {
        return;
    }
    wp_enqueue_script('sorstali-registration-location', plugins_url('registration-location.js', __FILE__), [], '0.9.15', true);
    sorstali_enqueue_rapidchat();
});

function sorstali_enqueue_rapidchat(): void {
    if (function_exists('rapidchat_enqueue_front_assets') && shortcode_exists('rapid_chat')) {
        add_filter('pre_option_rapidchat_auto_display', '__return_true');
        rapidchat_enqueue_front_assets();
        remove_filter('pre_option_rapidchat_auto_display', '__return_true');
        wp_enqueue_script('sorstali-rapidchat-labels', plugins_url('rapidchat-labels.js', __FILE__), ['rapidchat-widget'], '0.9.20', true);
        wp_add_inline_style('rapidchat-style', '#rapidchat-widget input:not([type=checkbox]),#rapidchat-widget textarea{color:#17263f;background:#fff}'
            . '#rapidchat-widget .rc-faq-item{flex-shrink:0}'
            . '#rapidchat-widget .rc-tab-login{min-height:0;overflow-y:auto}'
            . '#rapidchat-widget #chat-login-form{flex:none;overflow:visible;margin:0;padding:0;border:0;border-radius:0;box-shadow:none;background:transparent;}'
            . '#rapidchat-widget #chat-login-form :is(input,select,textarea,button){box-sizing:border-box;}');
    }
}

add_action('login_footer', static function () {
    if (sorstali_public_account_path() !== 'register') {
        return;
    }
    sorstali_render_rapidchat();
    if (wp_script_is('sorstali-registration-location', 'enqueued')) {
        wp_print_scripts(['sorstali-registration-location']);
    }
}, 5);

function sorstali_render_rapidchat(): void {
    if (!wp_script_is('rapidchat-widget', 'enqueued')) {
        return;
    }
    foreach (['rapidchat_prechat_show_message', 'rapidchat_prechat_require_message'] as $option) {
        add_filter('pre_option_' . $option, '__return_true');
    }
    $markup = do_shortcode('[rapid_chat]');
    $markup = preg_replace_callback('~(<option\b[^>]*>\s*)(General Support|Sales|Billing)(\s*</option>)~', static function ($match) {
        return $match[1] . sorstali_registration_chat_translation($match[2], $match[2]) . $match[3];
    }, $markup);
    echo strtr($markup, [
        '>Frequently Asked Questions<' => '>Gyakori kérdések<',
        '👋 Questions? Chat with us live!' => '👋 Kérdésed van? Írj a SorsTali csapatának!',
    ]);
    foreach (['rapidchat_prechat_show_message', 'rapidchat_prechat_require_message'] as $option) {
        remove_filter('pre_option_' . $option, '__return_true');
    }
    wp_print_scripts(['sorstali-rapidchat-labels']);
}

function sorstali_home_rapidchat_html(string $html): string {
    sorstali_enqueue_rapidchat();
    if (!wp_script_is('rapidchat-widget', 'enqueued')) {
        return $html;
    }

    ob_start();
    wp_print_styles(['rapidchat-style']);
    $styles = ob_get_clean();
    ob_start();
    sorstali_render_rapidchat();
    $widget = ob_get_clean();

    return str_replace(['</head>', '</body>'], [$styles . '</head>', $widget . '</body>'], $html);
}

function sorstali_registration_chat_translation(string $translation, string $original): string {
    $labels = [
        'Home' => 'Kezdőlap',
        'Messages' => 'Üzenetek',
        'Help' => 'Súgó',
        'Search FAQs' => 'Keresés a gyakori kérdésekben',
        'Search instant answers...' => 'Keress a válaszok között…',
        'Open chat widget' => 'SorsTali chat megnyitása',
        'Away • Leave a message' => 'Jelenleg távol • Hagyj üzenetet',
        'Online • Typically replies in minutes' => 'Elérhető • Írhatsz nekünk',
        'Team is currently offline' => 'Most nincs elérhető munkatárs',
        'Your name' => 'Neved',
        'Email address' => 'E-mail-címed',
        'How can we help you?' => 'Miben segíthetünk?',
        'Type your question or message here…' => 'Írd ide az üzenetedet…',
        'Start Live Chat' => 'Beszélgetés indítása',
        'Send Message' => 'Üzenet küldése',
        'Frequently Asked Questions' => 'Gyakori kérdések',
        'Department' => 'Téma',
        'General Support' => 'Általános segítség',
        'Sales' => 'Érdeklődés',
        'Billing' => 'Számlázás',
        'Select a department' => 'Válassz témát',
        'Jane Doe' => 'Kovács Anna',
        'jane@example.com' => 'anna@pelda.hu',
        'So we can reach you if the chat drops.' => 'Erre a címre válaszolhatunk, ha megszakad a beszélgetés.',
        'Close' => 'Bezárás',
        'Back' => 'Vissza',
        'Toggle Sound' => 'Hang be- vagy kikapcsolása',
        'Options' => 'Beállítások',
        'Minimize chat' => 'Chat összecsukása',
        '➕ Start New Chat' => '➕ Új beszélgetés indítása',
        '📧 Email Transcript' => '📧 Beszélgetés elküldése e-mailben',
        'End Chat Session' => 'Beszélgetés lezárása',
        'End Chat Session?' => 'Lezárod a beszélgetést?',
        'Are you sure you want to end this live conversation? You will be able to review your transcript.' => 'Lezárás után is visszaolvashatod a beszélgetést.',
        'Yes, End Chat' => 'Igen, lezárom',
        'Cancel' => 'Mégse',
        'How was our support?' => 'Milyen volt a segítségnyújtás?',
        'Your feedback helps us continuously improve.' => 'A visszajelzésed segít, hogy jobban segítsünk.',
        'Any additional comments? (Optional)' => 'További észrevétel (nem kötelező)',
        'Submit Feedback' => 'Visszajelzés küldése',
        '🎉 Thank you for your feedback!' => '🎉 Köszönjük a visszajelzésed!',
        'Start New Conversation' => 'Új beszélgetés indítása',
        'New Chat' => 'Új beszélgetés',
        'Recent Conversation' => 'Legutóbbi beszélgetés',
        'Old Conversations' => 'Korábbi beszélgetések',
        'Send Transcript' => 'Beszélgetés elküldése e-mailben',
        'End Chat' => 'Beszélgetés lezárása',
        'Your session has expired. Please reload the page and try again.' => 'Lejárt a munkamenet. Frissítsd az oldalt, majd próbáld újra.',
        'Your chat session has expired. Please start a new conversation.' => 'Lejárt a chat munkamenete. Indíts új beszélgetést.',
        'Invalid request.' => 'Érvénytelen kérés.',
        'Please slow down.' => 'Várj egy kicsit, majd próbáld újra.',
        'No active conversation.' => 'Nincs aktív beszélgetés.',
        'Conversation not found.' => 'A beszélgetés nem található.',
        'Access denied.' => 'Ehhez nincs hozzáférésed.',
        'Unauthorized' => 'Ehhez nincs hozzáférésed.',
        'That message is too long.' => 'Az üzenet túl hosszú.',
        'Message text or attachment is required!' => 'Írj üzenetet, vagy csatolj fájlt.',
        'You are sending messages too quickly.' => 'Várj egy kicsit a következő üzenet küldése előtt.',
        'This chat session has ended.' => 'A beszélgetés lezárult.',
        'Failed to submit the message.' => 'Az üzenet küldése nem sikerült.',
        'No file was provided.' => 'Válassz csatolandó fájlt.',
        'File upload failed.' => 'A fájlfeltöltés nem sikerült.',
        'Rating is required.' => 'Válassz értékelést.',
        'Too many attempts. Please wait a few minutes and try again.' => 'Túl sok próbálkozás. Várj néhány percet, majd próbáld újra.',
        'Please enter a valid name and email address!' => 'Adj meg egy nevet és egy érvényes e-mail-címet.',
        'Please enter a valid email address!' => 'Adj meg érvényes e-mail-címet.',
        'Could not start a chat session. Please try again.' => 'A beszélgetést nem sikerült elindítani. Próbáld újra.',
        'Could not start a conversation. Please try again.' => 'A beszélgetést nem sikerült elindítani. Próbáld újra.',
        'No operators are configured. Please try again later.' => 'A chat jelenleg nem érhető el. Írj az info@sorstali.hu címre.',
        'That file is too large. The limit is %s.' => 'A fájl túl nagy. A mérethatár %s.',
        'Too many uploads. Please wait a moment and try again.' => 'Túl sok feltöltés. Várj egy kicsit, majd próbáld újra.',
        'Too many transcript requests. Please try again later.' => 'Túl sok kérés. Később próbáld újra.',
        'That attachment is not valid. Please upload the file again.' => 'Érvénytelen csatolmány. Töltsd fel újra a fájlt.',
        'Invalid conversation. You are not a participant.' => 'Ehhez a beszélgetéshez nincs hozzáférésed.',
    ];
    return $labels[$original] ?? $translation;
}
add_filter('gettext_rapidchat', 'sorstali_registration_chat_translation', 10, 2);
add_filter('gettext_rapidchat-pro', 'sorstali_registration_chat_translation', 10, 2);

// The upstream widget still embeds several visible strings in its JavaScript.
add_filter('script_loader_src', static function ($src, $handle) {
    if ($handle !== 'rapidchat-widget' || !in_array(sorstali_public_account_path(), ['', 'register'], true)
        || !defined('RAPIDCHAT_DIR') || !is_readable(RAPIDCHAT_DIR . '/js/chat-widget.js')) {
        return $src;
    }
    return add_query_arg('sorstali_rapidchat_hu', '0.9.20-' . filemtime(RAPIDCHAT_DIR . '/js/chat-widget.js'), home_url('/'));
}, 10, 2);

add_action('init', static function () {
    if (!isset($_GET['sorstali_rapidchat_hu']) || sorstali_public_account_path() !== ''
        || !in_array($_SERVER['REQUEST_METHOD'] ?? '', ['GET', 'HEAD'], true) || !defined('RAPIDCHAT_DIR')) {
        return;
    }
    $source = @file_get_contents(RAPIDCHAT_DIR . '/js/chat-widget.js');
    if ($source === false) {
        status_header(404);
        exit;
    }
    header('Content-Type: application/javascript; charset=UTF-8');
    header('Cache-Control: public, max-age=86400');
    header('X-Content-Type-Options: nosniff');
    if ($_SERVER['REQUEST_METHOD'] === 'GET') {
        echo strtr($source, [
            // Opening the form is not a conversation creation attempt.
            'findOrCreateConversation();' => "resumeOrShow('login');",
            "'Failed to send'" => "'A küldés nem sikerült'",
            '>Retry</button>' => '>Újrapróbálás</button>',
            "'Unable to send message.'" => "'Az üzenetet nem sikerült elküldeni.'",
            "'Error submitting message.'" => "'Az üzenetet nem sikerült elküldeni. Próbáld újra.'",
            "'This conversation is no longer available.'" => "'Ez a beszélgetés már nem érhető el.'",
            "'Could not start a conversation. Please try again.'" => "'A beszélgetést nem sikerült elindítani. Próbáld újra.'",
            "'Server connection error. Please try again.'" => "'Kapcsolati hiba. Próbáld újra.'",
            "'Failed to upload attachment.'" => "'A csatolmány feltöltése nem sikerült.'",
            "'Upload error. Please try again.'" => "'A feltöltés nem sikerült. Próbáld újra.'",
            "'Could not authenticate.'" => "'Az azonosítás nem sikerült. Ellenőrizd a megadott adatokat.'",
            "'Transcript emailed!'" => "'A beszélgetést elküldtük e-mailben.'",
            "'Failed to send transcript.'" => "'A beszélgetést nem sikerült elküldeni e-mailben.'",
            "'Today'" => "'Ma'",
            "'Yesterday'" => "'Tegnap'",
        ]);
    }
    exit;
}, 20);

add_filter('login_errors', static function ($message) {
    if (!in_array(sorstali_public_account_path(), ['login', 'wp-login.php'], true)
        || strpos($message, 'Incorrect Username or Password') === false) {
        return $message;
    }
    return strtr($message, [
        'Incorrect Username or Password' => 'Helytelen felhasználónév, e-mail-cím vagy jelszó.',
        'ERROR:' => 'Hiba:',
        'attempt(s) left' => 'próbálkozás maradt.',
    ]);
}, 100);

add_filter('wp_login_errors', static function ($errors) {
    if (!in_array(sorstali_public_account_path(), ['login', 'register'], true)) {
        return $errors;
    }
    $messages = [
        'empty_username' => 'Add meg a felhasználóneved vagy az e-mail-címed.',
        'empty_password' => 'Add meg a jelszavad.',
        'invalid_username' => 'Ellenőrizd a felhasználónevet vagy az e-mail-címet.',
        'invalid_email' => 'Ellenőrizd a megadott e-mail-címet.',
        'incorrect_password' => 'A jelszó helytelen. Próbáld újra, vagy kérj új jelszót.',
        'username_exists' => 'Ez a felhasználónév már foglalt. Válassz másikat.',
        'email_exists' => 'Ehhez az e-mail-címhez már tartozik fiók. Jelentkezz be, vagy kérj új jelszót.',
        'invalidcombo' => 'A megadott adatokkal nem található fiók.',
        'invalidkey' => 'A jelszó-visszaállító link érvénytelen. Kérj újat.',
        'expiredkey' => 'Lejárt a jelszó-visszaállító link. Kérj újat.',
        'password_reset_mismatch' => 'A két megadott jelszó különbözik.',
        'password_reset_empty' => 'Adj meg egy új jelszót.',
        'registerfail' => 'A regisztráció jelenleg nem sikerült. Próbáld újra később.',
    ];
    foreach ($errors->get_error_codes() as $code) {
        if ($errors->get_error_data($code) === 'message' || strpos((string) $code, 'sorstali_') === 0
            || $code === 'registration_throttled' || !isset($messages[$code])) {
            continue;
        }
        $data = $errors->get_error_data($code);
        $errors->remove($code);
        $errors->add($code, $messages[$code], $data);
    }
    return $errors;
}, 100);

// The links generated by WordPress may open wp-login.php directly.
add_filter('login_headerurl', static function () { return home_url('/'); });
add_filter('login_headertext', static function () { return 'SorsTali'; });
add_action('login_enqueue_scripts', static function () {
    wp_enqueue_style('sorstali-account', plugins_url('account.css', __FILE__), ['login'], '0.9.20');
    wp_enqueue_script('sorstali-validation', plugins_url('validation.js', __FILE__), [], '0.9.20', false);
});

function sorstali_brand_account_email(array $email): array {
    if (strpos($email['message'], 'data-sorstali-mail') !== false) {
        return $email;
    }
    $headers = $email['headers'] ?? [];
    if (is_string($headers)) {
        $headers = preg_split('/\r\n|\n|\r/', $headers, -1, PREG_SPLIT_NO_EMPTY);
    }
    $original_headers = $headers;
    $headers = array_values(array_filter($headers, static function ($header) {
        return stripos(ltrim($header), 'Content-Type:') !== 0;
    }));
    $headers[] = 'Content-Type: text/html; charset=UTF-8';

    $message = $email['message'];
    if (preg_match('~<body\b[^>]*>(.*)</body\s*>~is', $message, $matches)) {
        $body = $matches[1];
    } elseif (preg_match('~<(?:p|div|table|a|h[1-6]|br|span|img)\b~i', $message)
        && preg_grep('~^Content-Type:\s*text/html~i', $original_headers)) {
        $body = $message;
    } else {
        $parts = preg_split('~(https?://[^\s<>]+)~i', $message, -1, PREG_SPLIT_DELIM_CAPTURE);
        $body = '';
        foreach ($parts as $index => $part) {
            $body .= $index % 2 === 0 ? esc_html($part) : '<a href="' . esc_url($part) . '">' . esc_html($part) . '</a>';
        }
        $body = nl2br($body);
    }
    $logo = esc_url(plugins_url('site/65f5d7069_SorsTaliaranyszinuszivemblemaval.png', __FILE__));
    $email['message'] = '<!doctype html><html lang="hu"><body style="margin:0;color:#17263f;font-family:Arial,sans-serif">'
        . '<table data-sorstali-mail="1" role="presentation" width="100%" cellpadding="0" cellspacing="0" bgcolor="#f7f1e9" style="background:linear-gradient(135deg,#f5dae3,#f7f1e9 65%)"><tr><td align="center" style="padding:24px 12px">'
        . '<table role="presentation" width="100%" cellpadding="0" cellspacing="0" style="max-width:560px;background:#fffdfa;border:1px solid #e5d7dc;border-radius:20px">'
        . '<tr><td align="center" style="padding:22px;color:#17263f;font-size:25px;font-weight:bold"><img src="' . $logo . '" alt="SorsTali" width="216" style="display:block;max-width:100%;height:auto"></td></tr>'
        . '<tr><td style="padding:24px;font-size:16px;line-height:1.6;overflow-wrap:anywhere;word-break:break-word">' . $body . '</td></tr>'
        . '</table></td></tr></table></body></html>';
    $email['headers'] = $headers;
    return $email;
}

add_filter('wp_mail', 'sorstali_brand_account_email', 99);

add_filter('wp_new_user_notification_email', static function (array $email, WP_User $user): array {
    if (!in_array('subscriber', $user->roles, true)) {
        return $email;
    }
    $email['subject'] = 'Állítsd be a SorsTali-jelszavad';
    return $email;
}, 10, 2);

add_filter('retrieve_password_notification_email', static function (array $email, string $key, string $login): array {
    $url = add_query_arg(['action' => 'rp', 'key' => $key, 'login' => rawurlencode($login)], network_site_url('wp-login.php', 'login'));
    $email['subject'] = 'SorsTali – Jelszó visszaállítása';
    $email['message'] = "Szia!\n\nA SorsTali-fiókodhoz jelszó-visszaállítást kértek. Új jelszót ezen a linken állíthatsz be:\n\n"
        . $url . "\n\nHa nem te kérted a visszaállítást, hagyd figyelmen kívül ezt az e-mailt. A jelszavad csak akkor változik, ha újat állítasz be.\n\nA SorsTali csapata";
    return $email;
}, 10, 3);

add_filter('wp_2fa_mail_default_settings', static function (array $settings): array {
    return array_replace($settings, [
        'login_code_email_subject' => 'SorsTali – Belépési ellenőrző kód',
        'login_code_email_body' => '<p>Szia, {user_display_name}!</p><p>Ezzel az egyszer használatos kóddal léphetsz be a SorsTali-fiókodba:</p><p><strong>{login_code}</strong></p><p>Ha nem te próbáltál belépni, hagyd figyelmen kívül ezt az üzenetet.</p>',
        'login_code_setup_email_subject' => 'SorsTali – A kétlépcsős azonosítás beállítási kódja',
        'login_code_setup_email_body' => '<p>Szia, {user_display_name}!</p><p>A kétlépcsős azonosítás beállításához írd be ezt a kódot a SorsTali felületén:</p><p><strong>{login_code}</strong></p><p>Ha nem te indítottad a beállítást, hagyd figyelmen kívül ezt az üzenetet.</p>',
        'reset_password_code_email_subject' => 'SorsTali – Jelszó-visszaállítási ellenőrző kód',
        'reset_password_code_email_body' => '<p>Szia!</p><p>Ha te kérted a jelszó visszaállítását, add meg ezt az egyszer használatos kódot a SorsTali felületén:</p><p><strong>{login_code}</strong></p><p>Ha nem te kérted, hagyd figyelmen kívül ezt az üzenetet.</p>',
        'user_backup_codes_email_subject' => 'SorsTali – Biztonsági tartalékkódok',
        'user_backup_codes_email_body' => '<p>Szia!</p><p>Ezek a(z) {user_login_name} SorsTali-fiók biztonsági tartalékkódjai. Tartsd őket biztonságos helyen. Mindegyik kód egyszer használható.</p>{backup_codes}',
    ]);
});


function sorstali_member_account_destination(): string {
    return home_url('/fiok');
}

add_filter('login_redirect', static function ($redirect, $requested, $user) {
    if ($user instanceof WP_User && in_array('subscriber', $user->roles, true) && !$user->has_cap('edit_posts')) {
        $chat = home_url('/fiok/chat');
        if (untrailingslashit((string) wp_parse_url($requested, PHP_URL_PATH))
            === wp_parse_url($chat, PHP_URL_PATH)) {
            parse_str((string) wp_parse_url($requested, PHP_URL_QUERY), $query);
            if (isset($query['beszelgetes']) && is_string($query['beszelgetes'])
                && ctype_digit($query['beszelgetes']) && absint($query['beszelgetes'])) {
                return add_query_arg('beszelgetes', absint($query['beszelgetes']), $chat);
            }
        }
        return sorstali_member_account_destination();
    }
    return $redirect;
}, 99, 3);

add_action('admin_init', static function () {
    global $pagenow;
    $user = wp_get_current_user();
    if (!in_array($pagenow, ['index.php', 'profile.php', 'admin.php'], true)
        || ($_SERVER['REQUEST_METHOD'] ?? '') !== 'GET'
        || !in_array('subscriber', $user->roles, true) || $user->has_cap('edit_posts')) {
        return;
    }
    if ($pagenow === 'profile.php' && ($_GET['show'] ?? '') === 'wp-2fa-setup') {
        return;
    }
    if ($pagenow === 'admin.php' && !empty($_GET['page'])) {
        return;
    }
    wp_safe_redirect(sorstali_member_account_destination());
    exit;
}, 99);

add_filter('show_admin_bar', static function ($show) {
    $user = wp_get_current_user();
    return in_array('subscriber', $user->roles, true) && !$user->has_cap('edit_posts') ? false : $show;
});


// Serve the original authentication controller with a SorsTali presentation.
add_action('template_redirect', static function () {
    $path = trim((string) wp_parse_url($_SERVER['REQUEST_URI'] ?? '', PHP_URL_PATH), '/');
    if (!in_array($path, ['login', 'register'], true) || !in_array($_SERVER['REQUEST_METHOD'] ?? '', ['GET', 'POST', 'HEAD'], true)) {
        return;
    }

    global $pagenow, $error, $interim_login, $user_login, $action;
    $pagenow = 'wp-login.php';
    $registration = $path === 'register';
    $requested_action = isset($_REQUEST['action']) && is_string($_REQUEST['action']) ? $_REQUEST['action'] : '';
    if (!$registration && in_array($requested_action, ['rp', 'resetpass'], true)) {
        // Core scopes its reset cookie to the link's path and posts to wp-login.php.
        $destination = network_site_url('wp-login.php', 'login');
        $key = $_GET['key'] ?? null;
        $login = $_GET['login'] ?? null;
        nocache_headers();
        header('Referrer-Policy: no-referrer');
        if ($_SERVER['REQUEST_METHOD'] === 'GET' && is_string($key) && is_string($login) && $key !== '' && $login !== '') {
            $destination = add_query_arg([
                'action' => 'rp',
                'key' => rawurlencode(wp_unslash($key)),
                'login' => rawurlencode(wp_unslash($login)),
            ], $destination);
        } else {
            $destination = add_query_arg('action', 'lostpassword', $destination);
        }
        wp_safe_redirect($destination, 303);
        exit;
    }
    if ($registration) {
        $_GET['action'] = $_REQUEST['action'] = 'register';
        add_filter('login_message', static function ($message) {
            return $message . '<div class="message"><strong>Mielőtt regisztrálsz</strong><br>'
                . 'A tagi profilhoz kötelező profilképet megadnod. A tagok biztonsága érdekében a profilképedet egy külön ellenőrző szelfivel kell megerősítened. '
                . 'A szelfin látszódjon az arcod és egy papírlap, amelyre jól olvashatóan ráírtad a becenevedet és a készítés napjának dátumát.</div>';
        });
        add_action('user_register', static function ($id) {
            $location = sorstali_registration_location();
            if (is_array($location) && $location['country'] !== '') {
                add_user_meta($id, '_sorstali_registration_location', wp_slash($location), true);
            }
            add_user_meta($id, '_sorstali_last_application_activity', time(), true);
            add_user_meta($id, '_sorstali_registration_documents', [
                'terms_version' => SORSTALI_REGISTRATION_TERMS,
                'privacy_version' => SORSTALI_REGISTRATION_PRIVACY,
                'accepted_at_utc' => gmdate('c'),
            ], true);
        });
        add_filter('pre_option_users_can_register', static function () { return '1'; }, 20);
        add_filter('pre_option_default_role', static function () { return 'subscriber'; });
        add_filter('registration_redirect', static function () {
            return add_query_arg('checkemail', 'registered', home_url('/login'));
        });
        add_filter('registration_errors', static function ($errors) {
            $nonce = $_POST['sorstali_documents_nonce'] ?? '';
            if (!is_string($nonce) || !wp_verify_nonce(wp_unslash($nonce), sorstali_registration_documents_action())) {
                $errors->add('sorstali_documents_expired', 'Frissítsd az oldalt, és jelöld be újra a két dokumentumot.');
            }
            if (($_POST['sorstali_accept_terms'] ?? '') !== '1') {
                $errors->add('sorstali_terms_required', 'A regisztrációhoz fogadd el az ÁSZF-et.');
            }
            if (($_POST['sorstali_accept_privacy'] ?? '') !== '1') {
                $errors->add('sorstali_privacy_required', 'A regisztrációhoz jelöld be az adatkezelési tájékoztatót is.');
            }
            if (sorstali_registration_location() === null) {
                $errors->add('sorstali_location_invalid', 'Ellenőrizd a lakhely országát és települését. Magyarországnál válaszd ki a vármegyét vagy Budapestet is.');
            }
            $key = 'sorstali_reg_' . hash_hmac('sha256', $_SERVER['REMOTE_ADDR'] ?? '', wp_salt('nonce'));
            $attempts = (int) get_transient($key);
            if ($attempts >= 5) {
                $errors->add('registration_throttled', 'Túl sok próbálkozás. Próbáld meg később.');
            } else {
                set_transient($key, $attempts + 1, 10 * MINUTE_IN_SECONDS);
            }
            return $errors;
        });
    } elseif ($requested_action === 'register') {
        wp_safe_redirect(home_url('/register'));
        exit;
    } elseif ($requested_action === '' || $requested_action === 'login') {
        if (is_user_logged_in() && empty($_GET['checkemail']) && empty($_GET['interim-login'])
            && ($_SERVER['REQUEST_METHOD'] ?? '') !== 'POST') {
            $return = isset($_GET['redirect_to']) && is_string($_GET['redirect_to']) ? wp_unslash($_GET['redirect_to']) : '';
            wp_safe_redirect($return !== '' ? wp_validate_redirect($return, home_url('/fiok')) : home_url('/fiok'));
            exit;
        }
    }

    nocache_headers();
    header('X-Robots-Tag: noindex, nofollow');
    status_header(200);
    add_filter('site_url', static function ($url, $path, $scheme) {
        if (!in_array($scheme, ['login', 'login_post'], true)) {
            return $url;
        }
        if ($path === 'wp-login.php') {
            return home_url('/login');
        }
        if ($path === 'wp-login.php?action=register') {
            return home_url('/register');
        }
        return $url;
    }, 10, 3);
    add_filter('login_redirect', static function ($redirect, $requested, $user) {
        return $requested === '' && $user instanceof WP_User ? home_url('/fiok') : $redirect;
    }, 10, 3);
    add_action('login_footer', static function () use ($registration) {
        $url = $registration ? home_url('/login') : home_url('/register');
        $label = $registration ? 'Már van fiókom' : 'Új SorsTali-fiókot hozok létre';
        printf('<p class="sorstali-account-link"><a href="%s">%s</a></p>', esc_url($url), esc_html($label));
    });
    require ABSPATH . 'wp-login.php';
    exit;
}, -1);

add_action('register_form', static function () {
    if (trim((string) wp_parse_url($_SERVER['REQUEST_URI'] ?? '', PHP_URL_PATH), '/') !== 'register') {
        return;
    }
    echo '<p class="sorstali-account-note">A felhasználónév lesz a beceneved. Válassz olyan nevet, amelyet szívesen megmutatsz egy bemutatásnál. A jelszó beállításához e-mailt küldünk. Az e-mail-címed a fiók működtetéséhez használjuk.</p>';
    sorstali_render_registration_location();
    wp_nonce_field(sorstali_registration_documents_action(), 'sorstali_documents_nonce', false);
    printf('<p class="sorstali-account-note"><label><input type="checkbox" name="sorstali_accept_terms" value="1" required> Elolvastam és elfogadom az <a href="%s" target="_blank" rel="noopener">ÁSZF</a>-et.</label></p>',
        esc_url(home_url('/altalanos-szerzodesi-feltetelek')));
    printf('<p class="sorstali-account-note"><label><input type="checkbox" name="sorstali_accept_privacy" value="1" required> Elolvastam az <a href="%s" target="_blank" rel="noopener">Adatkezelési tájékoztató</a>t.</label></p>',
        esc_url(home_url('/adatkezelesi-tajekoztato')));
});


function sorstali_2fa_labels(): array {
    return [
        'Backup codes generated' => 'A tartalékkódok elkészültek',
        'Here are your backup codes:' => 'A biztonsági tartalékkódjaid:',
        'Copy' => 'Másolás',
        'Download' => 'Letöltés',
        'Print' => 'Nyomtatás',
        'Send via email' => 'Küldés e-mailben',
        'Codes sent to your email.' => 'A tartalékkódokat elküldtük az e-mail-címedre.',
        "I'm ready, close the wizard" => 'Kész vagyok, bezárom a beállítást',
        'Generate backup codes' => 'Tartalékkódok létrehozása',
        'Regenerate backup codes' => 'Új tartalékkódok létrehozása',
        'Backup codes' => 'Biztonsági tartalékkódok',
        'Copied!' => 'Másolva!',
        'Backup Codes Generated' => 'A tartalékkódok elkészültek',
        'Store these codes somewhere safe. Each code can only be used once.' => 'Tárold a kódokat biztonságos helyen. Mindegyik kód egyszer használható.',
        'Copy Codes' => 'Kódok másolása',
        'Print codes' => 'Kódok nyomtatása',
        'Send Codes via email' => 'Kódok küldése e-mailben',
        "I'm ready, close popup" => 'Kész vagyok, bezárom az ablakot',
        'Failed to generate backup codes.' => 'A tartalékkódok létrehozása sikertelen. Próbáld újra.',
        'Failed to send email.' => 'Az e-mail küldése sikertelen. Próbáld újra.',
        'Invalid codes format.' => 'A kódok formátuma érvénytelen.',
        'Invalid request. Please try again.' => 'Érvénytelen kérés. Próbáld újra.',
        'Network error. Please try again.' => 'Hálózati hiba történt. Próbáld újra.',
        'ERROR: Invalid backup code.' => 'A biztonsági tartalékkód érvénytelen.',
        'Close wizard' => 'Beállítás bezárása',
        'Select backup method' => 'Válassz tartalék azonosítási módot',
        'Continue' => 'Tovább',
        'Primary Method:' => 'Elsődleges azonosítási mód:',
        'No enabled primary method' => 'Az elsődleges azonosítási mód még nincs beállítva.',
        'Configure Now.' => 'Beállítom',
        'Secondary Method(s):' => 'Tartalék azonosítási módok:',
        'No enabled secondary methods' => 'Még nincs tartalék azonosítási mód.',
        '2FA Configuration' => 'A kétlépcsős azonosítás beállításai',
        '2FA Setup' => 'Beállítás',
        'Remove 2FA' => 'Kétlépcsős azonosítás kikapcsolása',
        '%d unused backup codes remaining.' => 'Még %d fel nem használt tartalékkódod van.',
        'Page generated by' => 'A funkciót biztosítja:',
        'WP 2FA Plugin' => 'WP 2FA',
        'Close' => 'Bezárás',
        'Go back' => 'Vissza',
        'Yes' => 'Igen',
        'No' => 'Nem',
        'Are you sure?' => 'Biztosan bezárod?',
        'Any unsaved changes will be lost!' => 'A mentetlen módosítások elvesznek.',
        'Please enter the verification code.' => 'Írd be az ellenőrző kódot.',
        'Invalid or expired OTP code. Please try again.' => 'A kód érvénytelen vagy lejárt. Próbáld újra.',
        'Invalid code. Please enter the correct OTP code generated by your Authenticator app.' => 'A kód érvénytelen. Írd be a hitelesítő alkalmazásban megjelenő aktuális kódot.',
        'The QR code image cannot be generated on this server. Enter the key below into your authenticator app by hand instead.' => 'A QR-kód most nem jeleníthető meg. Írd be a beállítókulcsot kézzel a hitelesítő alkalmazásba.',
        'Please type in the one-time code sent to your email address to finalize the setup' => 'A beállítás befejezéséhez írd be az e-mailben kapott egyszer használatos kódot.',
        'Use my user email' => 'A fiókom e-mail-címét használom',
        'Use another email address' => 'Másik e-mail-címet használok',
        'Setting up HOTP (one-time code via email)' => 'E-mailes azonosítás beállítása',
        'Email 2FA configured successfully!' => 'Sikeresen beállítottad az e-mailes azonosítást.',
        'Backup codes are optional but strongly recommended. Click the button below to generate your list.' => 'Tartalékkódokat az alábbi gombbal hozhatsz létre.',
        'Two-factor authentication is now enabled for your account. As a next step, we recommend setting up backup codes. These let you log in if you ever cannot use your main 2FA method, for example if you lose your phone, it runs out of battery, or you have trouble receiving emails. Each backup code works only once, so store them somewhere safe.' => 'A kétlépcsős azonosítás aktív. Tartalékkóddal akkor is be tudsz lépni, ha éppen nem férsz hozzá a hitelesítő alkalmazáshoz vagy az e-mailjeidhez. Minden kód egyszer használható. Tartsd őket biztonságos helyen.',
    ];
}

add_filter('gettext_wp-2fa', static function ($translation, $original) {
    $hu = [
        'Verification Code:' => 'Ellenőrző kód:',
        'Log In' => 'Belépés',
        'Log in' => 'Belépés',
        'Or, use a backup code.' => 'Belépés biztonsági tartalékkóddal',
        'Please enter the two-factor authentication (2FA) verification code below to login. Depending on your 2FA setup, you can get the code from the 2FA app or it was sent to you by email.' => 'A belépéshez írd be a hitelesítő alkalmazásban megjelenő kódot. Ha e-mailes hitelesítést állítottál be, a kódot e-mailben találod.',
        'Note: if you are supposed to receive an email but did not receive any, please click the Resend Code button to request another code.' => 'Ha e-mailben várod a kódot, kérhetsz új kódot a Kód újraküldése gombbal.',
        'Resend Code' => 'Kód újraküldése',
        'Your login just got more secure' => 'Mostantól biztonságosabb a belépésed',
        'Congratulations! You have enabled two-factor authentication for your user.' => 'Sikeresen bekapcsoltad a kétlépcsős azonosítást a fiókodban.',
        'You’ve just helped towards making this website more secure!' => 'Ezzel biztonságosabbá tetted a fiókodat.',
        'Generate list of backup codes' => 'Tartalékkódok létrehozása',
        "I'll set this up later" => 'Később állítom be',
        'I’ll set this up later' => 'Később állítom be',
        'Configure 2FA now' => 'Kétlépcsős azonosítás beállítása',
        'Remind me on next login' => 'Emlékeztessen a következő belépéskor',
        "This website's administrator requires you to enable two-factor authentication (2FA) %s." => 'A fiókod használatához be kell állítanod a kétlépcsős azonosítást (%s).',
        'no grace period' => 'türelmi idő nélkül',
        'Failing to configure 2FA within this time period will result in a locked account. For more information, please contact your website administrator.' => 'Ha nem állítod be időben a kétlépcsős azonosítást, a fiókod zárolódik. Ha segítségre van szükséged, fordulj a SorsTali csapatához.',
        'Setting up TOTP (one-time code via app)' => 'Hitelesítő alkalmazás beállítása',
        'Download and start the application of your choice' => 'Nyisd meg a telefonodon a hitelesítő alkalmazást, például a Google Authenticatort.',
        'From within the application scan the QR code provided on the left. Otherwise, enter the following code manually in the application:' => 'A hitelesítő alkalmazásban válaszd a Fiók hozzáadása, majd a QR-kód beolvasása lehetőséget. Ha nem tudod beolvasni, írd be ezt a beállítókulcsot az alkalmazásba:',
        'Click the "I\'m ready" button below when you complete the application setup process to proceed with the wizard.' => 'A fiók hozzáadása után kattints a Tovább gombra.',
        "I'm Ready" => 'Tovább',
        'Validate & Save' => 'Ellenőrzés és mentés',
        'Please type in the one-time code from your chosen authentication app to finalize the setup.' => 'A beállítás befejezéséhez írd be a hitelesítő alkalmazásban látható egyszer használatos kódot.',
        'Please type in the one-time code from your authenticator app to finalize setup.' => 'A beállítás befejezéséhez írd be a hitelesítő alkalmazásban látható egyszer használatos kódot.',
        'TOTP configured successfully!' => 'Sikeresen beállítottad a hitelesítő alkalmazást.',
        'Copy key' => 'Beállítókulcs másolása',
        'A new code has been sent.' => 'Elküldtük az új ellenőrző kódot.',
        'Send me another code' => 'Kérek új kódot',
        'Failed to send setup email.' => 'Nem sikerült elküldeni a beállításhoz szükséges e-mailt.',
        'Almost there…' => 'Már csak az ellenőrzés van hátra',
        'Verify configuration' => 'A beállítás ellenőrzése',
        'One-time code via 2FA app' => 'Egyszer használatos kód hitelesítő alkalmazásból',
        'COPY' => 'MÁSOLÁS',
        'Cancel' => 'Mégse',
        'Close this dialog window' => 'Ablak bezárása',
        'Log out' => 'Kijelentkezés',
        'Configure 2FA' => 'Kétlépcsős azonosítás beállítása',
        'Reconfigure 2FA' => 'Kétlépcsős azonosítás újrabeállítása',
        'Two-factor authentication settings' => 'Kétlépcsős azonosítás',
        'Add two-factor authentication to strengthen the security of your user account.' => 'Védd a SorsTali-fiókodat kétlépcsős azonosítással.',
    ];
    $normalized = str_replace('’', "'", $original);
    if ($normalized === "Congratulations! You have enabled two-factor authentication for your user. You've just helped towards making this website more secure!") {
        return 'Sikeresen bekapcsoltad a kétlépcsős azonosítást a fiókodban.';
    }
    return $hu[$original] ?? $hu[$normalized] ?? sorstali_2fa_labels()[$normalized] ?? $translation;
}, 10, 2);

// WP 2FA may use previously saved English label content instead of gettext.
add_filter('wp_2fa_wizard_localized_data', static function ($data) {
    if (is_string($data['i18n']['backupCodesGenerated'] ?? null)) {
        $data['i18n']['backupCodesGenerated'] = strtr($data['i18n']['backupCodesGenerated'], [
            'Backup codes generated' => sorstali_2fa_labels()['Backup codes generated'],
            'Here are your backup codes:' => sorstali_2fa_labels()['Here are your backup codes:'],
        ]);
    }
    return $data;
});

add_filter('the_title', static function ($title, $post_id) {
    if (!is_admin() && is_page('fiok-biztonsag') && (int) $post_id === get_queried_object_id()
        && $title === 'WP 2FA User Profile') {
        return 'Fiókbiztonság';
    }
    return $title;
}, 10, 2);

add_filter('document_title_parts', static function ($parts) {
    if (is_page('fiok-biztonsag') && ($parts['title'] ?? '') === 'WP 2FA User Profile') {
        $parts['title'] = 'Fiókbiztonság';
    }
    return $parts;
});

add_filter('gettext', static function ($translation, $original, $domain) {
    if ($domain !== 'default' || (did_action('login_head') === 0 && !in_array(sorstali_public_account_path(), ['login', 'register'], true))) {
        return $translation;
    }
    return [
        'Please enter your username or email address. You will receive an email message with instructions on how to reset your password.' => 'Add meg a felhasználónevedet vagy az e-mail-címedet. E-mailben küldjük a jelszó visszaállításához szükséges lépéseket.',
        'Log In' => 'Belépés', '← Go to %s' => '← Vissza a(z) %s oldalra', '← Back to %s' => '← Vissza a(z) %s oldalra'][$original] ?? $translation;
}, 10, 3);

add_action('wp_enqueue_scripts', static function () {
    if (is_page('fiok-biztonsag')) {
        wp_enqueue_style('sorstali-2fa', plugins_url('account.css', __FILE__), [], '0.9.11');
        wp_enqueue_script('sorstali-2fa-labels', plugins_url('security-labels.js', __FILE__), [], '0.9.27', true);
        wp_localize_script('sorstali-2fa-labels', 'sorstaliSecurityLabels', sorstali_2fa_labels());
    }
});
add_filter('body_class', static function ($classes) {
    if (is_page('fiok-biztonsag')) {
        $classes[] = 'sorstali-security-page';
    }
    return $classes;
});
add_filter('the_content', static function ($content) {
    if (!is_page('fiok-biztonsag') || !is_main_query() || !in_the_loop() || !is_user_logged_in()) {
        return $content;
    }
    return '<section class="sorstali-security-card"><img alt="SorsTali" width="78" src="' . esc_url(plugins_url('site/3925ad937_FateDate_Logo.png', __FILE__))
        . '"><h2>Kétlépcsős azonosítás</h2><p>A QR-kódot a telefonod hitelesítő alkalmazásával olvasd be. Az alkalmazásban válaszd a fiók hozzáadását, majd a QR-kód beolvasását.</p>'
        . $content . '</section>';
});
