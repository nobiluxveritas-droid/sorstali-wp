# Telepítési útmutató

**Élesítés csak a projektvezető jóváhagyásával.** Először staging (másolat) oldalon.
A Security Core a `wp-content/mu-plugins/` alatt van, így a main-re olvasztáskor a meglévő FTPS-telepítés
felviszi. Bekapcsolt védelem nélkül (wp-config sorok nélkül) csak a Guardian, a RestGuard és a beállító oldal
fut; adatot nem mozgat. A `sorstali-public` plugint zip-ből kell feltölteni (Bővítmények → Új → Feltöltés),
mert a médiafájljai nincsenek a repóban. Egyszerű, lépésenkénti változat: `ELESITES_LEPESEK.md`.

## 1. Előkészítés
1. Teljes mentés + restore-próba.
2. A tárhely-követelmények ellenőrzése (HOSTING_REQUIREMENTS.md).
3. Privát könyvtár a webgyökéren kívül: `~/sorstali-private/` (0700), benne `photos/` (0700).
4. Második adatbázis (pl. `sorstali_vault`) + admin user + runtime user.

## 2. Fájlok
- `sorstali-security-core.php` és `sorstali-security-core/` → `wp-content/mu-plugins/` (FTPS-sel automatikusan; a tesztek és a fejlesztői eszközök a `security/` mappában maradnak).
- `sorstali-public` 0.10.0 → `wp-content/plugins/sorstali-public/` (a médiafájlok a 0.9.38-ból maradnak).

## 3. wp-config.php (értékek a helyszínen, **soha** nem GitHubra)
```php
define('SORSTALI_VAULT_DSN', 'mysql:host=localhost;dbname=<vault_db>;charset=utf8mb4');
define('SORSTALI_VAULT_DB_USER', '<runtime_user>');
define('SORSTALI_VAULT_DB_PASSWORD', '<jelszó>');
define('SORSTALI_KEYRING_PATH', '/home/<user>/sorstali-private/keyring.json');
define('SORSTALI_PRIVATE_DIR', '/home/<user>/sorstali-private/photos');
define('SORSTALI_LOCKDOWN_FILE', '/home/<user>/sorstali-private/LOCKDOWN');
define('SORSTALI_VAULT_MODE', 'off');        // off → shadow → vault
define('SORSTALI_VAULT_POLICY', 'monitor');  // monitor → enforce
define('SORSTALI_REQUIRE_2FA', 'enforce');   // döntés: mindenkinek kötelező. ELŐTTE a WP 2FA-ban minden szerepkörre kötelezővé tenni!
define('SORSTALI_CSP_MODE', 'report');
define('SORSTALI_OUTBOUND_MODE', 'report');
// Riasztás – csak jóváhagyott címzettekkel:
define('SORSTALI_ALARM_WEBHOOK_URL', '');            // https://…
define('SORSTALI_ALARM_WEBHOOK_SECRET', '');         // ≥32 karakter
define('SORSTALI_ALARM_ESCALATION_WEBHOOK_URL', '');
define('SORSTALI_ALARM_ESCALATION_WEBHOOK_SECRET', '');
define('SORSTALI_ALARM_EMAILS', 'info@sorstali.hu'); // jóváhagyott címzett
define('SORSTALI_HEARTBEAT_URL', '');
define('SORSTALI_HEARTBEAT_SECRET', '');
```
Opcionális: `SORSTALI_QUOTA_MODERATION`, `SORSTALI_QUOTA_PAIR_VIEW`, `SORSTALI_QUOTA_MATCHING`,
`SORSTALI_LOGIN_FAIL_ALERT`, `SORSTALI_OUTBOUND_ALLOW`, `SORSTALI_RATE_READ/WRITE/PUBLIC`, `SORSTALI_ENV`.

## 4. Inicializálás (SSH, WP-CLI)
```bash
wp sorstali-security status
wp sorstali-security keyring-create /home/<user>/sorstali-private/keyring.json
# kulcsgyűrű azonnali mentése külön, offline helyre!
SORSTALI_VAULT_ADMIN_PASSWORD='…' wp sorstali-security install \
  --admin-dsn='mysql:host=localhost;dbname=<vault_db>;charset=utf8mb4' --admin-user=<vault_admin>
# a kiírt GRANT parancsokat a DB-adminnal futtatni
wp sorstali-security provision --all
wp sorstali-security integrity-baseline
```
Cron (wePanel, 5 percenként, ajánlott): `php /home/<user>/public_html/wp-content/mu-plugins/sorstali-security-core/bin/tick.php`

SSH nélkül ugyanezek a lépések a WordPress adminban: **Eszközök → SorsTali Biztonság**. A kulcsgyűrű, a fotók és a vészfék-jelző alapértelmezett helye: a WordPress mappája melletti `sorstali-private/` (a webgyökéren kívül); felülírható a `SORSTALI_PRIVATE_BASE` konstanssal.

## 5. Fokozatos bekapcsolás
Lásd DATABASE_MIGRATION.md (shadow → migrate → verify → vault+monitor → cutover → enforce).
Minden lépés után: `wp sorstali-security status`, `audit-verify`, incidenspanel (Eszközök → SorsTali Alarm).

## 6. Chatek átállítása
Vault módban az új üzenetek már beszélgetésenkénti kulccsal készülnek. A régiekhez: `migrate-chat --dry-run`, `migrate-chat`, `verify-chat` (DATABASE_MIGRATION.md 9–11. lépés).

## 7. Riasztás élesítése
Címzettek és csatorna jóváhagyása után: `SORSTALI_ALARM_TEST_ALLOWED=1` ideiglenesen, `wp sorstali-security alarm-test`,
kézbesítés ellenőrzése, majd a teszt-engedély visszavétele.
