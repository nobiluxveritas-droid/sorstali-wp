# Változásnapló

## Javasolt verziók
- **sorstali-public 0.10.0** (most: `0.10.0-rc4`) – minor emelés: új függőség (Security Core), adattárolás változik, RapidChat-kód eltávolítva.
- **SorsTali Security Core 0.1.0** (most: `0.1.0-rc3`) – új mu-plugin.

## sorstali-public 0.10.0-rc4 (2026-12-17) – közösségvédelem
- **Kapcsolati űrlap témánként külön címre** (8 téma, új: Visszaélés/biztonság, Fiókfelfüggesztés – fellebbezés, Sajtó). Címek: Közösségvédelem admin oldal; üres = info@sorstali.hu. A React-csomag neve `index-BpDd_Hzg-t8.js` lett (csak a 3 új listaelem került bele).
- **Tagok bejelentése** a párosítás kártyáján (`/fiok/jelentes`): csak bemutatott tag jelenthető, okok listából, megjegyzés titkosítva, naponta max. 5 bejelentés.
- **Automatikus felfüggesztés**: alapból 10 különböző bejelentő 7 napon belül (állítható). Kijelentkeztetés, belépés tiltva, párosítás szünetel, e-mail a tagnak és a biztonsági címre. Admin: visszaengedés / végleges törlés. Admint és moderátort sosem függeszt fel.
- **Élő szelfi-feladat**: város neve visszafelé + szám a papíron + véletlen kézjel, 30 percig érvényes; mobilon közvetlenül a kamerát nyitja. Az admin a jóváhagyásnál látja, mit kell látnia a képen. Jóváhagyás után a feladat adatai is törlődnek.
- Tesztek: +6 integrációs (`CommunitySafetyTest`).

## sorstali-public 0.10.0-rc3 / Security Core 0.1.0-rc3 (2026-12-17)
- Beállító és állapot oldal (Eszközök → SorsTali Biztonság): ellenőrzés, gombos bekapcsolás SSH nélkül, titkosítás- és chat-szál állapot (csak darabszámok és a tárolt titkosított forma), próbariasztás.
- A Security Core a `wp-content/mu-plugins/` alá költözött (az FTPS-telepítés viszi); a tesztek és fejlesztői eszközök a `security/` mappában.
- A privát mappa (kulcsgyűrű, fotók, vészfék) alapértelmezése: a WordPress melletti `sorstali-private/`.
- Élesítési útmutató és élő teszt ellenőrző lista (`ELESITES_LEPESEK.md`, `ELO_TESZT_ELLENORZO_LISTA.md`).

## sorstali-public 0.10.0-rc2 / Security Core 0.1.0-rc2 (2026-12-17)
- **Chat-titkosítás:** páros és support chat beszélgetésenkénti kulccsal (Vault séma v2: `stv_channels`), csak résztvevők nyithatják meg, admin sem; régi üzenetek olvashatók maradnak; `migrate-chat`, `verify-chat`, `rollback-chat`, `rotate-chat` parancsok; pár törlésekor kriptográfiai törlés.
- **Csak +36-os telefonszám** (döntés 2026-12-17); `06…` és `0036…` automatikusan +36-ra alakítva.
- Napló: MySQL 8 kompatibilis zárolás (a runtime user továbbra is csak INSERT/SELECT a naplón).
- Javasolt konfiguráció: 2FA `enforce`, riasztás az info@sorstali.hu címre.
- Tesztek: +14 unit (beszélgetés-titkosítás), +6 integrációs (chat, migráció, telefonszám).

## sorstali-public 0.10.0-rc1 (2026-12-17)
### Biztonság
- Fotók tárolása és kiszolgálása a Security Core-on át (tagonkénti kulcs, webgyökéren kívüli titkosított fájl), ha `SORSTALI_VAULT_MODE=vault`.
- Fotóválaszok: `Cache-Control: private, no-store, max-age=0` (régi úton is).
- Admin tagkeresés vault módban vak indexszel (nem `LIKE` a nyílt adatban).
### Eltávolítva
- RapidChat operátor-kód (`rapidchat-operator.php`, beégetett admin e-mail címmel), `rapidchat-labels.js`, a RapidChat szkript-betöltése, fordítási proxy és a nyitóoldali beillesztés.
### Változatlan (regressziós tesztekkel védve)
- 0.9.38 karbantartási kapu és HelloPack admin REST kivétel.
- Profil, kérdőív, párosítás, chat, support, adatmegőrzés üzleti logikája (a profil/kérdőív/bemutatkozás/regisztrációs hely a MetaBridge-en át átlátszóan a Vaultba kerül).

## Security Core 0.1.0-rc1 (2026-12-17) – új
- Kripto: XChaCha20-Poly1305 AEAD, AAD-kötés, borítékos titkosítás (KEK → tagonkénti DEK), vak index.
- Kulcsgyűrű fájl szigorú ellenőrzéssel; KEK/DEK rotáció, KEK kivezetés, crypto-shredding.
- Secure Vault külön adatbázisban, célhoz kötött Policy (monitor/enforce), kvóták, Lockdown.
- Hash-láncolt audit napló PII-redaktálással.
- SorsTali Alarm: P1–P4, dedup/cooldown, eszkaláció, retry, HMAC webhook, e-mail, heartbeat, incidenspanel.
- Guardian: jogosultság-, bővítmény-, opció-, login-, kimenő forgalom-, CSP-, feltöltés- és fájlintegritás-figyelés.
- RestGuard: hitelesítés, alkalmazásjelszó-tiltás, rate limit, 2FA report/enforce, no-store.
- Migráció: copy / verify / cutover / rollback (régi fotókkal együtt).
- GDPR: WP adatexportáló/törlő integráció, fióktörléskor crypto-shredding.
- WP-CLI: `wp sorstali-security …` (status, install, migrate, verify, cutover, rollback, rotate-*, integrity-*, audit-verify, alarm-test, lockdown, restrict).
- Tesztek: 66 unit, 23 integrációs, 14 HTTP regressziós; GitHub Actions workflow (telepítés nélkül).

## Nyitott (következő verzió)
- Index-kulcs rotáció, B változat (KMS / külön futtatókörnyezet).
