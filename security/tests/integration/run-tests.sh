#!/usr/bin/env bash
# Runs unit + integration + HTTP regression tests against the throw-away
# environment built by setup-env.sh. Usage: bash run-tests.sh [phpunit args]
set -uo pipefail
REPO="$(cd "$(dirname "$0")/../../.." && pwd)"
WP_DIR="${WP_DIR:-/tmp/wpenv/wp}"
PKG="$REPO/security/mu-plugins/sorstali-security-core"
FIX="$REPO/security/tests/integration/fixtures"
export ST_WP_DIR="$WP_DIR" ST_WEBHOOK_LOG="${ST_WEBHOOK_LOG:-/tmp/st-webhook.log}"
export ST_HTTP_BASE=http://127.0.0.1:8089 ST_HTTP_BASE_2FA=http://127.0.0.1:8091
export SORSTALI_CHAT_KEY="$(php -r 'echo base64_encode(str_repeat("B", 32));')"

pids=()
php -S 127.0.0.1:8090 "$FIX/webhook-receiver.php" >/tmp/st-srv-webhook.log 2>&1 & pids+=($!)
php -S 127.0.0.1:8089 -t "$WP_DIR" "$FIX/router.php" >/tmp/st-srv-wp.log 2>&1 & pids+=($!)
ST_REQUIRE_2FA=enforce php -S 127.0.0.1:8091 -t "$WP_DIR" "$FIX/router.php" >/tmp/st-srv-wp2fa.log 2>&1 & pids+=($!)
trap 'kill "${pids[@]}" 2>/dev/null' EXIT
sleep 1
cd "$PKG"
vendor/bin/phpunit --log-junit /tmp/st-junit.xml "$@"
