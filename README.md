# SorsTali WordPress

Custom theme and must-use plugins for SorsTali. **No third-party plugins, no Jetpack.**
All code lives here; the server only receives it through the deploy workflow.

## Contents

| Path | What |
|---|---|
| `wp-content/mu-plugins/sorstali-security.php` | Hardening: XML-RPC off, user enumeration blocked, login throttling, security headers, app passwords restricted |
| `wp-content/themes/sorstali/` | Block theme (theme.json, templates, header/footer) |
| `config/wp-config-hardening.php` | Lines to paste into the server's `wp-config.php` by hand |
| `.github/workflows/deploy.yml` | Lint on every push; deploy to the server via rsync over SSH on `main` |

## How it connects

1. **Code (theme, mu-plugins):** Claude edits this repo → push to `main` → GitHub Actions copies the files to the server over SSH.
2. **Content (posts, pages, media):** WordPress core REST API with an application password for a dedicated `claude-api` user (Editor role). No plugin needed.

## One-time server setup

1. Hosting with SSH access. Create an SSH key pair for deploys only; add the public key to the server's `~/.ssh/authorized_keys`.
2. In GitHub → Settings → Environments → `production`, add secrets:
   - `SSH_HOST`, `SSH_USER`, `SSH_PORT` (optional, default 22)
   - `SSH_KEY` – the private deploy key
   - `SSH_KNOWN_HOSTS` (optional, recommended) – output of `ssh-keyscan -p <port> <host>`
   - `WP_PATH` – absolute path of the WordPress root on the server
3. Paste `config/wp-config-hardening.php` into `wp-config.php`.
4. Create user `claude-api` (Editor), generate an application password for it, store it as a secret (`WP_APP_PASSWORD`). Never paste it in chat.
5. Activate the **SorsTali** theme in wp-admin.

Until the secrets exist, the deploy job skips itself.
