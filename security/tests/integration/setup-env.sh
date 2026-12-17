#!/usr/bin/env bash
# Builds a throw-away WordPress + separate vault database for the SorsTali
# security integration tests. Synthetic data only. Never point this at a
# real database.
#
# Needs: php (sodium, gd, pdo_mysql, mysqli), a MariaDB/MySQL server reachable
# as root via `mariadb` (or MYSQL_CMD), wp-cli (WP_CLI), WordPress core in WP_DIR.
set -euo pipefail

REPO="$(cd "$(dirname "$0")/../../.." && pwd)"
WP_DIR="${WP_DIR:-/tmp/wpenv/wp}"
PRIVATE="${PRIVATE:-/tmp/wpenv/private}"
WP_CLI="${WP_CLI:-php /tmp/wp-cli.phar --allow-root}"
MYSQL_CMD="${MYSQL_CMD:-sudo mariadb}"
URL="${WP_URL:-http://127.0.0.1:8089}"

$MYSQL_CMD <<SQL
DROP DATABASE IF EXISTS st_wp; DROP DATABASE IF EXISTS st_vault;
CREATE DATABASE st_wp; CREATE DATABASE st_vault;
CREATE USER IF NOT EXISTS 'st_wp'@'localhost' IDENTIFIED BY 'wp-test-only-pass';
CREATE USER IF NOT EXISTS 'st_vault'@'localhost' IDENTIFIED BY 'vault-test-only-pass';
CREATE USER IF NOT EXISTS 'st_vault_admin'@'localhost' IDENTIFIED BY 'vault-admin-test-only';
REVOKE ALL PRIVILEGES, GRANT OPTION FROM 'st_vault'@'localhost';
GRANT ALL ON st_wp.* TO 'st_wp'@'localhost';
GRANT ALL ON st_vault.* TO 'st_vault_admin'@'localhost';
FLUSH PRIVILEGES;
SQL

rm -rf "$PRIVATE"; mkdir -p "$PRIVATE/photos"; chmod 700 "$PRIVATE" "$PRIVATE/photos"

cat > "$WP_DIR/wp-config.php" <<PHP
<?php
define('DB_NAME', 'st_wp'); define('DB_USER', 'st_wp'); define('DB_PASSWORD', 'wp-test-only-pass');
define('DB_HOST', 'localhost'); define('DB_CHARSET', 'utf8mb4'); define('DB_COLLATE', '');
\$table_prefix = 'wp_';
foreach (['AUTH_KEY','SECURE_AUTH_KEY','LOGGED_IN_KEY','NONCE_KEY','AUTH_SALT','SECURE_AUTH_SALT','LOGGED_IN_SALT','NONCE_SALT'] as \$k) {
    define(\$k, 'test-only-' . \$k . '-not-secret');
}
define('WP_DEBUG', true); define('WP_DEBUG_DISPLAY', false); define('WP_DEBUG_LOG', '$PRIVATE/debug.log');
define('WP_ENVIRONMENT_TYPE', 'local');
define('DISALLOW_FILE_EDIT', true);
define('SORSTALI_ENV', 'TEST');
define('SORSTALI_VAULT_DSN', 'mysql:host=localhost;dbname=st_vault;charset=utf8mb4');
define('SORSTALI_VAULT_DB_USER', 'st_vault');
define('SORSTALI_VAULT_DB_PASSWORD', 'vault-test-only-pass');
define('SORSTALI_KEYRING_PATH', '$PRIVATE/keyring.json');
define('SORSTALI_PRIVATE_DIR', '$PRIVATE/photos');
define('SORSTALI_LOCKDOWN_FILE', '$PRIVATE/LOCKDOWN');
define('WP_HOME', '$URL');
define('WP_SITEURL', '$URL');
if (!defined('SORSTALI_VAULT_MODE')) { define('SORSTALI_VAULT_MODE', getenv('ST_VAULT_MODE') ?: 'vault'); }
if (!defined('SORSTALI_VAULT_POLICY')) { define('SORSTALI_VAULT_POLICY', getenv('ST_VAULT_POLICY') ?: 'enforce'); }
define('SORSTALI_REQUIRE_2FA', getenv('ST_REQUIRE_2FA') ?: 'report');
define('SORSTALI_ALARM_WEBHOOK_URL', 'http://127.0.0.1:8090/hook');
define('SORSTALI_ALARM_WEBHOOK_SECRET', 'test-only-webhook-secret-0123456789abcdef');
define('SORSTALI_HEARTBEAT_URL', '');
if (!defined('ABSPATH')) { define('ABSPATH', __DIR__ . '/'); }
require_once ABSPATH . 'wp-settings.php';
PHP

# Code under test
rm -rf "$WP_DIR/wp-content/mu-plugins" "$WP_DIR/wp-content/plugins/sorstali-public"
mkdir -p "$WP_DIR/wp-content/mu-plugins"
ln -s "$REPO/security/mu-plugins/sorstali-security-core.php" "$WP_DIR/wp-content/mu-plugins/sorstali-security-core.php"
ln -s "$REPO/security/mu-plugins/sorstali-security-core" "$WP_DIR/wp-content/mu-plugins/sorstali-security-core"
ln -s "$REPO/wp-content/mu-plugins/sorstali-security.php" "$WP_DIR/wp-content/mu-plugins/sorstali-security.php"
cp "$REPO/security/tests/integration/fixtures/test-hellopack.php" "$WP_DIR/wp-content/mu-plugins/zz-test-hellopack.php"
cp -r "$REPO/plugins-src/sorstali-public" "$WP_DIR/wp-content/plugins/sorstali-public"

cd "$WP_DIR"
export ST_VAULT_MODE=off  # the vault does not exist yet while core installs
$WP_CLI core install --url="$URL" --title="SorsTali TEST" --admin_user=st-admin \
  --admin_password="$(php -r 'echo bin2hex(random_bytes(16));')" --admin_email=admin@example.invalid --skip-email >/dev/null
$WP_CLI rewrite structure '/%postname%/' --hard >/dev/null
$WP_CLI option update users_can_register 0 >/dev/null
$WP_CLI plugin activate sorstali-public >/dev/null

# Vault: keyring outside web root, schema with the admin account, narrow runtime grants.
$WP_CLI sorstali-security keyring-create "$PRIVATE/keyring.json"
SORSTALI_VAULT_ADMIN_PASSWORD='vault-admin-test-only' $WP_CLI sorstali-security install \
  --admin-dsn='mysql:host=localhost;dbname=st_vault;charset=utf8mb4' --admin-user=st_vault_admin \
  | grep '^  GRANT' | sed 's/^  //' | $MYSQL_CMD
unset ST_VAULT_MODE
$WP_CLI sorstali-security provision --all
echo "environment ready: $WP_DIR"
