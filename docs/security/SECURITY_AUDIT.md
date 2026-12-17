# SorsTali biztonsági audit – kiindulás: sorstali-public 0.9.38

Dátum: 2026-12-17 · Hatókör: a `SorsTali_Claude_Code_Security_Atadas_2026-12-17.zip` csomag forrása
(`01_forras/sorstali-public-0.9.38.zip`, SHA-256 egyezett a `FORRAS_SHA256SUMS.txt` értékkel), a repó
meglévő `wp-content/mu-plugins/sorstali-security.php` keményítése, valamint a csomag leírásai.
Nem volt hozzáférés az élő szerverhez, adatbázishoz, a bővítmények beállításaihoz és a React-forráshoz.

> Ez a dokumentum forráskód-vizsgálat, nem penetrációs teszt. Két AI egyetértése sem helyettesíti
> a független, emberi biztonsági felülvizsgálatot.

## 1. Rövid összefoglaló

A 0.9.38 működőképes, de a legérzékenyebb adatok (profil, telefonszám, születési dátum, helyadat,
Ananké-kérdőív – benne különleges kategóriás válaszok –, bemutatkozás) **nyílt szövegként** álltak a
`wp_usermeta` táblában. A fotók, a páros chat és a support chat titkosítva voltak, de **egyetlen közös
kulccsal**, amely ugyanabból a PHP-folyamatból elérhető. Így bármely bővítmény vagy SQL-szivárgás
az összes tag adatát egyszerre kiadta volna.

Ez a változat (Security Core 0.1.0 + sorstali-public 0.10.0-dev) a profil-, kérdőív-, bemutatkozás-,
regisztrációs hely- és összes fotóadatot **tagonkénti kulccsal titkosítva**, külön adatbázisba
(Secure Vault) helyezi, célhoz kötött hozzáférés-ellenőrzéssel, hash-láncolt naplóval és a SorsTali Alarm
riasztórendszerrel. A páros chat és a support chat beszélgetésenként saját kulcsot kapott (F-05).

## 2. Megállapítások

Súlyosság: Kritikus / Magas / Közepes / Alacsony. Állapot: Javítva / Részben / Nyitott / Döntés kell.

| ID | Súlyosság | Megállapítás | Hely (0.9.38) | Állapot |
|---|---|---|---|---|
| F-01 | Kritikus | Profil (név, telefon, születési dátum, település, megyék), kérdőív (különleges adatok), bemutatkozás, regisztrációs hely nyílt szövegként a `wp_usermeta`-ban | profile.php, questionnaire.php, member.php, account.php | **Javítva** (vault módban): MetaBridge → Vault, XChaCha20-Poly1305, tagonkénti DEK |
| F-02 | Kritikus | Fotók (profil, igazoló szelfi, galéria) közös kulccsal, usermeta-ban base64-ként; egy kulcs = minden kép | member.php `sorstali_store_photo` | **Javítva**: tagonkénti DEK, fájl webgyökéren kívül (0600), EXIF-törlés újrakódolással, AAD-kötés |
| F-03 | Magas | Admin tagkeresés `LIKE` a sorosított profil-metán (nyílt szövegben keres) | admin-members.php | **Javítva**: vak index (HMAC) név-tokenekre és E.164 telefonra |
| F-04 | Magas | Nincs AAD/kontextuskötés: egy titkosított érték átmásolható másik taghoz/mezőhöz | member.php, chat.php | **Javítva**: vault-mezőknél alany UUID + mező + DEK-verzió, chatnél beszélgetés UUID + kulcsverzió + szerző (+ moderátor) az AAD-ben |
| F-05 | Magas | Páros chat (`sorstali_message`) és support chat közös kulccsal (`SORSTALI_CHAT_KEY` vagy support key), nincs per-pár elkülönítés, nincs AAD | chat.php, support-chat.php | **Javítva** (vault módban): beszélgetésenkénti 256 bites kulcs a Vaultban, XChaCha20-Poly1305, csak a résztvevők nyithatják meg (admin sem), tömeges megnyitás kvóta + riasztás, pár törlésekor kriptográfiai törlés; `migrate-chat` / `verify-chat` / `rollback-chat`. A régi kulcsot a jóváhagyott átállásig megtartjuk |
| F-06 | Magas | Support kulcsfájl a webgyökéren kívül, de ugyanaz a PHP-folyamat olvassa → nem izoláció | support-chat.php | **Részben**: a keyring fájl ugyanígy elérhető (A változat korlátja, lásd HOSTING_REQUIREMENTS) |
| F-07 | Magas | 2FA kényszerítése a WP 2FA beállításain múlik, a REST-útvonalakon nincs ellenőrzés | – | **Döntés megvan** (2026-12-17: mindenkinek kötelező): RestGuard `enforce`. A WP 2FA-ban is minden szerepkörre kötelezővé kell tenni; a meta-kulcs feltételezés, élőben ellenőrizendő |
| F-08 | Magas | RapidChat-maradvány: operátor-kód beégetett admin e-mail címmel, külső szkript-betöltés, fordítási proxy | rapidchat-operator.php, account.php, rapidchat-labels.js | **Javítva**: kód eltávolítva. A `rapidchat_accounts` tábla létezése ismeretlen; mentés + jóváhagyás nélkül nem töröltünk semmit |
| F-09 | Közepes | Fotóválaszok cache-elhetők (nincs `no-store`) | member.php `sorstali_serve_photo` | **Javítva**: `private, no-store`, CSP sandbox, nosniff, CORP |
| F-10 | Közepes | Nincs bulk-olvasás korlát: egy kompromittált admin/moderátor fiók végiglapozhatja az összes tagot | – | **Javítva**: célonkénti óránkénti kvóta, túllépéskor P1 `BULK_SENSITIVE_READ`, enforce módban tiltás |
| F-11 | Közepes | Nincs hamisításbiztos napló kényes hozzáférésekről | – | **Javítva** (A szint): hash-lánc, a runtime DB-usernek csak INSERT/SELECT joga, heartbeat a lánc fejével |
| F-12 | Közepes | Nincs incidensriasztás | – | **Javítva**: SorsTali Alarm (P1–P4, dedup, cooldown, eszkaláció, retry, heartbeat). Címzettek jóváhagyásra várnak |
| F-13 | Közepes | Harmadik feles képhosztok a React buildben (unsplash, wixstatic, base44) | build assets | **Nyitott**: React forrás nincs a csomagban; CSP Report-Only jelenti. Javasolt: képek saját tárhelyre |
| F-14 | Közepes | Kapcsolati űrlap PII-t e-mailben küld (info@), FluentSMTP naplózhatja | forms.php | **Nyitott**: FluentSMTP naplózás kikapcsolása/megőrzés beállítása – élő ellenőrzés kell |
| F-15 | Közepes | Google Chat webhook értesítés – tartalma ellenőrizendő PII szempontból | forms.php | **Nyitott**: csak eseménytípust küldjön; élő konfiguráció nem látható |
| F-16 | Közepes | Adatmegőrzés (retention) olvasáskor futó logikára épül; Vault-kiesés ne vezessen törléshez | retention.php | **Javítva**: Vault-hiba esetén nincs törlés (teszt: `testVaultOutageNeverDeletesMembers`) |
| F-17 | Alacsony | Telefonszám: forrás nemzetközi formátumot is enged, a korábbi igény +36 | profile.php | **Javítva** (döntés 2026-12-17): csak +36, a `06…`/`0036…` alakot +36-ra alakítja. Meglévő külföldi számot a tag a következő mentéskor módosítani kénytelen |
| F-18 | Alacsony | Nincs CSP | – | **Részben**: CSP Report-Only + riport végpont; enforce csak a riportok átnézése után |
| F-19 | Info | A kulcs a wp-config-ban ≠ független kulcskezelés | – | Dokumentálva: A változat nem egyenértékű a B változattal |

## 3. Megtartott, nem módosított működés
- 0.9.38 karbantartási kapu és a **HelloPack admin REST kivétel** változatlan; regressziós tesztek: 1 pozitív + 7 negatív eset (névtelen, nonce nélkül, előfizető, `rest_route` csempészés, másik névtér, path traversal, sorstali névtér).
- A repó meglévő `sorstali-security.php` keményítése (XML-RPC tiltás, felhasználó-felsorolás tiltás, login throttling, fejlécek, alkalmazásjelszó-korlátozás) változatlan, és a tesztkörnyezetben együtt fut az új kóddal.
- Nincs általános REST-korlátozás feloldás, nincs új általános kivétel.

## 4. Javasolt implementációs sorrend (és ami megvalósult)
1. Security Core könyvtár (kripto, kulcsgyűrű, Vault, napló, Alarm) – **kész, unit tesztekkel**.
2. WordPress-réteg árnyék (`shadow`) módban: másolás a Vaultba, olvasás továbbra is régiből – **kész**.
3. Vault mód: olvasás/írás a Vaultból, célhoz kötött policy (`monitor` → `enforce`) – **kész, integrációs tesztekkel**.
4. Fotók átállítása, régi fotók migrációja – **kész** (`migrate` / `verify` / `cutover` / `rollback`).
5. Guardian (bővítmény-/jogosultság-/fájlváltozás figyelés), RestGuard, Lockdown – **kész**.
6. Páros és support chat beszélgetésenkénti kulcsra – **kész**.
7. B változat (független futtatókörnyezet / KMS) – **tárhelyváltás kell, jóváhagyás szükséges**.
