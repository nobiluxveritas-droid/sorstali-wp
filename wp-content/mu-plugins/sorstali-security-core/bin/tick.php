<?php
/**
 * Server cron entry point (wePanel cron), independent of visitor traffic:
 *   php /path/to/wp-content/mu-plugins/sorstali-security-core/bin/tick.php
 * Refuses to run from the web.
 */
if (PHP_SAPI !== 'cli') {
    http_response_code(404);
    exit;
}
$root = dirname(__DIR__, 4);
define('DOING_CRON', true);
require $root . '/wp-load.php';
echo json_encode(\SorsTali\Security\WP\Heartbeat::tick()), PHP_EOL;
