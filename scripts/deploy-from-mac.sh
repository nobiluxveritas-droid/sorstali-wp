#!/usr/bin/env bash
# Deploy SorsTali theme + mu-plugins from this Mac to mHosting over FTPS (TLS required).
# The host firewall blocks foreign datacenter IPs, so deploys run from this Mac.
#
# The FTP account is rooted at wp-content/, so it can't touch wp-config.php or the DB.
# Its password lives only in the macOS Keychain. Add it once in Terminal:
#   security add-internet-password -s we053.tarhely.com -a 'FTP_USER_HERE' -r 'ftp ' -w
# (it prompts for the password; nothing is echoed or saved in this repo).
#
# Usage:
#   SORSTALI_FTP_USER='deploy@sorstali.hu' scripts/deploy-from-mac.sh           # dry run
#   SORSTALI_FTP_USER='deploy@sorstali.hu' scripts/deploy-from-mac.sh --apply   # upload
set -euo pipefail

cd "$(dirname "$0")/.."
HOST="${SORSTALI_FTP_HOST:-we053.tarhely.com}"
USER_NAME="${SORSTALI_FTP_USER:?Set SORSTALI_FTP_USER to the FTP username}"
APPLY=0; [[ "${1:-}" == "--apply" ]] && APPLY=1

git fetch -q origin main
if [[ -n "$(git status --porcelain)" ]]; then echo "Local changes present, aborting."; exit 1; fi
git checkout -q main && git merge -q --ff-only origin/main
echo "Commit $(git rev-parse --short HEAD) -> ftps://$HOST (wp-content root)"

PASS="$(security find-internet-password -s "$HOST" -a "$USER_NAME" -w 2>/dev/null)" \
  || { echo "No Keychain entry for $USER_NAME@$HOST. See the header of this script."; exit 1; }
NETRC="$(mktemp)"; trap 'rm -f "$NETRC"' EXIT; chmod 600 "$NETRC"
printf 'machine %s login %s password %s\n' "$HOST" "$USER_NAME" "$PASS" > "$NETRC"; unset PASS

CURL=(curl -sS --fail --ssl-reqd --netrc-file "$NETRC" --connect-timeout 20 --max-time 120)

# Sanity check: the FTP root must look like wp-content.
LISTING="$("${CURL[@]}" --list-only "ftp://$HOST/" | tr -d '\r')"
grep -qx "themes" <<<"$LISTING" && grep -qx "plugins" <<<"$LISTING" \
  || { echo "FTP root doesn't look like wp-content (no themes/ and plugins/), aborting."; exit 1; }

upload_dir() { # local_dir remote_dir
  local src="$1" dst="$2" f rel
  while IFS= read -r -d '' f; do
    rel="${f#"$src"/}"
    if (( APPLY )); then
      "${CURL[@]}" --ftp-create-dirs -T "$f" "ftp://$HOST/$dst/$rel" && echo "uploaded $dst/$rel"
    else
      echo "would upload $dst/$rel"
    fi
  done < <(find "$src" -type f ! -name '.DS_Store' -print0)
}

upload_dir wp-content/themes/sorstali themes/sorstali
upload_dir wp-content/mu-plugins mu-plugins

(( APPLY )) && echo "Done." || echo "Dry run only. Re-run with --apply to upload."
