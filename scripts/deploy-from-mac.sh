#!/usr/bin/env bash
# Deploy SorsTali theme + mu-plugins from this Mac to the mHosting server over SSH.
# The host firewall blocks foreign datacenter IPs, so deploys run from a Hungarian IP.
#
# Usage:
#   scripts/deploy-from-mac.sh           # dry run: shows what would change, changes nothing
#   scripts/deploy-from-mac.sh --apply   # really upload
#
# Needs an ~/.ssh/config entry "sorstali" (HostName we053.tarhely.com, User sorstali,
# IdentityFile ~/.ssh/sorstali_deploy). WP_PATH defaults to ~/public_html on the server.
set -euo pipefail

cd "$(dirname "$0")/.."
REMOTE="${SORSTALI_SSH:-sorstali}"
WP_PATH="${SORSTALI_WP_PATH:-public_html}"
APPLY=0; [[ "${1:-}" == "--apply" ]] && APPLY=1

git fetch -q origin main
if [[ -n "$(git status --porcelain)" ]]; then echo "Local changes present, aborting."; exit 1; fi
git checkout -q main && git merge -q --ff-only origin/main
echo "Deploying commit $(git rev-parse --short HEAD) to $REMOTE:$WP_PATH"

# Safety: target must be a WordPress root.
ssh "$REMOTE" "test -f '$WP_PATH/wp-config.php' && test -d '$WP_PATH/wp-content'" \
  || { echo "No WordPress at $REMOTE:$WP_PATH, aborting."; exit 1; }

FLAGS=(-rlptz --itemize-changes)
(( APPLY )) || FLAGS+=(--dry-run)

rsync "${FLAGS[@]}" --delete wp-content/themes/sorstali/ "$REMOTE:$WP_PATH/wp-content/themes/sorstali/"
rsync "${FLAGS[@]}" wp-content/mu-plugins/ "$REMOTE:$WP_PATH/wp-content/mu-plugins/"

(( APPLY )) && echo "Done." || echo "Dry run only. Re-run with --apply to upload."
