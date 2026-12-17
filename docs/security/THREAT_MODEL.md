# Fenyegetésmodell (STRIDE + bővítménykompromittálódás)

## Védendő értékek
| Érték | Besorolás | Hol él (vault módban) |
|---|---|---|
| Kérdőív (Ananké A–F, értékek, irány-hozzájárulás) | Különleges kategória (GDPR 9. cikk) | Vault `stv_records`, tagonkénti DEK |
| Igazoló szelfi | Személyazonosító | Titkosított fájl webgyökéren kívül |
| Profil (név, telefon, születés, település) | Személyes | Vault |
| Profil- és galériaképek | Személyes | Titkosított fájl |
| Páros/support chat | Bizalmas | WP posts-ban ciphertext, beszélgetésenkénti kulcs a Vaultban |
| Párosítási gráf (ki kivel) | Bizalmas | WP posts/postmeta (nyílt) |
| E-mail, jelszóhash | Személyes / hitelesítő | WP `users` (WP core) |
| KEK (kulcsgyűrű), blind-index kulcs | Titok | Fájl webgyökéren kívül (A) / KMS (B) |
| Vault DB jelszó | Titok | wp-config konstans |

## Támadók
- **T1 Névtelen internetes támadó** – REST, űrlapok, feltöltés, brute force.
- **T2 Rosszindulatú tag** – más tag adatainak elérése (IDOR), fotó-URL találgatás, chat-üzenet áthelyezés.
- **T3 Kompromittált moderátor/admin fiók** – tömeges lekérdezés, export, jogemelés.
- **T4 Kompromittált bővítmény** – (a) csak SQL-olvasás (SQLi), (b) PHP-kódfuttatás a WP-folyamatban, (c) ellátási lánc frissítés.
- **T5 Mentés/naplószivárgás** – DB-dump, Backuply archívum, debug.log, FluentSMTP levélnapló.
- **T6 Tárhely-szolgáltató / szerver-szintű támadó.**
- **T7 AI-eszköz (OneMCP)** – túl széles jogosultságú MCP-hozzáférés.

## Forgatókönyvek és válasz

| # | Forgatókönyv | STRIDE | Védelem ebben a változatban | Maradék kockázat |
|---|---|---|---|---|
| S1 | T4a: SQLi a WP DB-ben, teljes `wp_usermeta` dump | I | Érzékeny mezők csak marker (`st-vault:v1`) a WP DB-ben; a Vault külön DB-ben, a WP DB-user nem éri el (teszt) | Párosítási gráf (ki kivel), e-mailek továbbra is kiszivárognak; a chat csak ciphertext |
| S2 | T4a: SQLi a Vault DB-hez is | I | Rekordok XChaCha20-Poly1305-tel titkosítva, a DEK-ek KEK-kel csomagolva, a KEK nincs DB-ben | – |
| S3 | T4b: PHP-kódfuttatás a WP-folyamatban | I, E | **A változatban nem megelőzhető**: a folyamat olvashatja a kulcsgyűrűt és a Vault DB jelszót. Észlelés: Guardian (bővítmény/fájl/jog változás → P1/P2), kvóták (tömeges olvasás → P1), integritás-ellenőrzés, heartbeat | Csak a B változat (külön futtatókörnyezet/KMS, csak szűk API) adja meg az elkülönítést |
| S4 | T2: IDOR – más tag fotója `/fiok/kepek?member=X` | I | Objektumszintű policy (`pair_view` csak élő, jóváhagyott páron belül; igazoló szelfi soha), P3 `FORBIDDEN_OBJECT_ACCESS` | – |
| S5 | T2: titkosított érték átmásolása másik taghoz | T | AAD köti alany UUID-hoz, mezőhöz, DEK-verzióhoz; chatnél beszélgetéshez és szerzőhöz → visszafejtés hibát dob, sorozatnál P1 | – |
| S6 | T3: admin végiglapozza a tagokat | I | Célhoz kötött hozzáférés, óránkénti kvóta, P1 `BULK_SENSITIVE_READ`, napló minden hozzáférésről | Kvótán belüli lassú lopás → napló-elemzés szükséges |
| S7 | T3: jogemelés (új admin, szerepkör-váltás) | E | Guardian P1 `PRIVILEGE_ESCALATION`, munkamenetek visszavonása szerepkör-változáskor | – |
| S8 | T4c: védő bővítmény kikapcsolása (WP 2FA, Loginizer, Kadence) | T | P1 `PROTECTION_DISABLED` | – |
| S9 | T1: kártékony fájl feltöltése (polyglot, SVG, PHP) | T, E | MIME-ellenőrzés tartalomból, GD újrakódolás, futtatható kiterjesztés tiltása, uploads-ban PHP-észlelés | – |
| S10 | T5: mentés kiszivárog | I | Vault-adat titkosítva; kulcsgyűrű **ne** kerüljön ugyanabba a mentésbe | Ha a kulcsgyűrű is benne van, a védelem elvész – üzemeltetési szabály |
| S11 | Napló manipulálása | R | Hash-lánc, runtime user csak INSERT/SELECT, `audit-verify`, heartbeat a lánc fejével | A Vault DB admin jogú user tudja módosítani (külső gyűjtő a B-ben) |
| S12 | T7: OneMCP széles jogokkal | I, E | Nem a kód része; PLUGIN_SECURITY_AUDIT ajánlás: kikapcsolás vagy minimális jog; alkalmazásjelszavas REST tiltva a sorstali névtérben | Élő konfiguráció ellenőrizendő |
| S13 | Vault/kulcsgyűrű elérhetetlen | D | Fail-closed: nincs nyílt szöveges visszaesés; nincs törlés; P1 `KEY_ACCESS_ANOMALY` | Szolgáltatás-kiesés |
| S14 | WP leáll → riasztás is leáll | D | Heartbeat külső fogadóra (dead-man) | Külső fogadó még nincs kiválasztva |
| S15 | T6 tárhely-szolgáltató | I | Nincs védelem A-ban | B-ben KMS/HSM |

## Bizalmi határok
1. Böngésző ↔ WordPress (HTTPS, cookie + nonce, CSP).
2. WordPress-folyamat ↔ Vault DB (külön DB-user, szűk grantok).
3. WordPress-folyamat ↔ kulcsgyűrű fájl (A: ugyanaz a felhasználó → **gyenge határ**).
4. WordPress ↔ riasztási csatornák (HMAC-aláírt webhook, PII-mentes tartalom).
