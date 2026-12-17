# Független kódellenőrzés – átadás (ChatGPT vagy más reviewer)

Ez a csomag egy független, kritikus felülvizsgálathoz készült. **Kérjük, keress hibát, ne megerősítést.**
Két AI egyetértése nem helyettesíti a penetrációs tesztet és az emberi auditort.

## Mit kell ellenőrizni
Kiindulás: sorstali-public 0.9.38 (repó commit `25b8b64`, a csomag zip-jének SHA-256-ja egyezett).
Változás: a `claude/project-thread-2l9uuk` ág / a csatolt `sorstali-security-review-*.zip`.

| Terület | Fájlok |
|---|---|
| Kripto és kulcsok | `security/mu-plugins/sorstali-security-core/src/Crypto/*` |
| Vault, Policy, blob | `src/Vault/*`, `src/Files/*` |
| Napló, riasztás | `src/Audit/*`, `src/Alarm/*` |
| WordPress-integráció | `src/WP/*` (ChatCrypto, ChatMigration, MetaBridge, Context, Relations, Photos, RestGuard, Guardian, Migration, Privacy, Cli) |
| Loader | `security/mu-plugins/sorstali-security-core.php` |
| Plugin-változások | `git diff 25b8b64 -- plugins-src/` (account.php, admin-members.php, member.php, sorstali-public.php, RapidChat törlés) |
| Tesztek | `security/mu-plugins/sorstali-security-core/tests/**`, `security/tests/integration/*` |
| Dokumentáció | `docs/security/*` |

## Konkrét kérdések a reviewernek
1. **AEAD/AAD**: `Aead::aad()` hossz-előtagolása egyértelmű-e; a fejléc AAD-be vétele helyes-e; nonce-kezelés.
2. **Policy megkerülés**: van-e olyan útvonal (WP core függvény, REST, admin oldal, cron, WP-CLI), ahol a `Context` rossz célt vezet le (`Context::purpose()`), és így egy tag más adatát `self`-ként vagy `system`-ként éri el?
3. **MetaBridge**: a `get/update/add/delete_user_metadata` szűrők minden WP-útvonalat lefednek-e (pl. `get_user_meta` üres kulccsal = összes meta, `WP_User_Query` meta_query, `wp_usermeta` közvetlen SQL a 0.9.38-ban, pl. retention.php)?
4. **Relations::sharePair** megfelel-e pontosan a 0.9.38 `sorstali_pair_members_allowed` logikájának (rekurzió miatt újraimplementálva)?
5. **Fail-closed**: kulcs/Vault hiba esetén biztosan nincs nyílt szöveges írás, és nincs törlés (retention)?
6. **Napló**: a hash-lánc `FOR UPDATE` zárolása versenyhelyzetben helyes-e; a `verify` észlel-e törlést/átrendezést?
7. **Riasztás**: lehet-e a P1-et elnyomni (dedup/cooldown), vagy PII-t juttatni az értesítésbe (Redactor megkerülése)?
8. **Képek**: `ImageSanitizer` – polyglot, dekompressziós bomba, EXIF-tájolás, memóriahatár.
9. **HelloPack kivétel** (0.9.38 `maintenance.php`): maradt-e szűk; a HTTP tesztek valóban a front controlleren mennek-e át?
10. **Migráció**: `cutover` / `rollback` adatvesztés-mentes-e minden ágon (régi fotók, hiányzó értékek, részleges futás)?
11. **Chat**: `Vault::channelSeal/channelOpen`, `ChatCrypto::participants()` – meg lehet-e kerülni a résztvevő-ellenőrzést (pl. pár post meta átírása, support moderátor opció átállítása = admin jog), és a régi/új formátum együttélése enged-e visszaminősítést?
12. **Rate limit**: transient alapú – megkerülhető-e (kulcsképzés, IP vs. user)?
13. Bármi, ami az A változatot a valósnál erősebbnek tünteti fel a dokumentációban.

## Ismert, szándékos korlátok (nem kell hibaként jelenteni, de értékeld)
- A változat: a kulcsgyűrűt és a Vault DB-jelszót ugyanaz a PHP-folyamat olvassa → PHP-kódfuttatás ellen csak észlelés van.
- Chat: a régi közös kulcs a migráció és a visszaállíthatóság miatt megmarad, amíg Balázs jóvá nem hagyja a törlését. Tag törlésekor a páros beszélgetései nem törlődnek (a másik tag adata is).
- Moderátor (staff) olvashatja a kérdőívet is (kvótával, naplózva) – üzleti igény, felülvizsgálandó.
- 2FA állapot a `wp_2fa_enabled_methods` meta alapján – feltételezés.
- Az index-kulcs nem rotálható még.

## Tesztek futtatása
```bash
# Unit (SQLite, gyors)
cd security/mu-plugins/sorstali-security-core && composer install && vendor/bin/phpunit --testsuite unit
# Teljes (WordPress 7.2 + MariaDB/MySQL, szintetikus adat)
bash security/tests/integration/setup-env.sh   # WP_DIR, WP_CLI, MYSQL_CMD env változókkal
cd security/mu-plugins/sorstali-security-core && bash ../../tests/integration/run-tests.sh
```
Eredmény (2026-12-17): 123 teszt, 1575 állítás, 0 hiba – részletek: `SECURITY_TEST_RESULTS.md`.
A GitHub Actions `security-tests.yml` ugyanezt futtatja minden PR-en (MySQL 8-cal).

## A csomag nem tartalmaz
Valódi személyes adatot, API-kulcsot, adatbázis-jelszót, titkosítási kulcsot, éles konfigurációt.
A tesztekben szereplő jelszavak és kulcsok `test-only` jelölésűek és csak a helyi, eldobható környezetben élnek.
A 0.9.38 médiafájljai (mp4/png/webp) nem részei a review-csomagnak.

## Visszajelzés formája
Kérjük: megállapítás · súlyosság (Kritikus/Magas/Közepes/Alacsony) · fájl:sor · kihasználási forgatókönyv · javasolt javítás.
