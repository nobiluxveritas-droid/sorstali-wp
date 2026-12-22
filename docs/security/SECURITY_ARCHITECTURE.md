# SorsTali biztonsági architektúra

Komponensek: **Security Core** (mu-plugin, `wp-content/mu-plugins/sorstali-security-core`), benne a
**Secure Vault**, a **Guardian** és a **SorsTali Alarm**; valamint a módosított `sorstali-public` 0.10.0-dev.

## Két változat – nem egyenértékűek

| | A változat (most megvalósítva) | B változat (cél) |
|---|---|---|
| Futtatás | Ugyanaz a PHP-folyamat és OS-felhasználó, mint a WordPress | Külön szolgáltatás / konténer, saját OS-identitás |
| Kulcs | `keyring.json` a webgyökéren kívül (0600) | Külső KMS/HSM, a kulcs sosem hagyja el |
| Adat | Külön Vault adatbázis, külön, szűk jogú DB-user | Külön adatbázis, amit **csak** a Vault szolgáltatás ér el |
| Elérés a WP-ből | PHP-függvényhívás, policy a folyamatban | Hitelesített, szűk API (pl. mTLS + rövid tokenek) |
| Véd SQL-szivárgás ellen | Igen | Igen |
| Véd PHP-kódfuttatás (kompromittált bővítmény) ellen | **Nem** – csak észlel (Guardian, kvóták, Alarm) | Részben: a támadó csak az API-n át, kvótával, naplózva fér hozzá |
| Tárhely | Magyar Hosting Basic-en futtatható (ellenőrzendő: sodium, cron) | VPS / felhő, KMS – tárhelyváltás |

A kód úgy készült, hogy a B változatra a `KeyProvider` interfész (KMS-implementáció) és a Vault
PDO-kapcsolat helyett egy API-kliens cseréjével lehessen átállni.

## Kriptográfia
- AEAD: libsodium `crypto_aead_xchacha20poly1305_ietf` (saját algoritmus nincs).
- Formátum: `"ST" | verzió(1) | nonce(24) | ciphertext+tag`; a fejléc is az AAD része.
- AAD: hossz-előtagolt mezők: alany UUID, mezőnév, DEK-verzió (+ formátum). Másik taghoz/mezőhöz másolt rekord nem fejthető vissza.
- Borítékos titkosítás: tagonként 256 bites DEK (CSPRNG), amit az aktív KEK csomagol (`stv_deks`, KEK-azonosítóval és verzióval).
- Vak index: HMAC-SHA256 (külön index-kulcs), 16 bájtra vágva, csak normalizált név-tokenekre és E.164 telefonra.
- Nincs nyílt szöveges visszaesés: kulcs/Vault hiba → kivétel, a kérés hibával áll meg, nincs írás nyílt szövegbe.

## Azonosítók
- `subject_id`: véletlen UUIDv4 (nem sorszám, nem a WP user ID).
- Belső kód: 20 karakter, CSPRNG, elutasításos mintavétel (torzításmentes), 62 jeles ábécé (A–Z, a–z, 0–9), kb. 119 bit.

## Chat-titkosítás
Minden beszélgetés (`pair:<pár id>`, `support:<tag id>`) saját 256 bites kulcsot kap, a KEK csomagolja, a `stv_deks`-ben a beszélgetés véletlen UUID-ja alatt. Az üzenet a `post_content`-ben `stc1:<verzió>:<base64>` alakban áll. AAD: beszélgetés UUID + kulcsverzió + kötés (pár: pár id + szerző; support: tag + moderátor + szerző). A résztvevőket a Security Core olvassa ki a szerveroldali adatokból (pár post meta, support moderátor opció), nem a hívótól. Csak résztvevő (`chat` cél) és a CLI-migráció nyithat meg beszélgetést; adminisztrátor és moderátor nem olvashat páros chatet. Monitor módban is tilt. Óránként legfeljebb 60 különböző beszélgetés, felette P1. Pár törlésekor kriptográfiai törlés.

## Hozzáférés-szabályozás (Policy)
Minden olvasás/írás egy **céllal** történik: `self`, `pair_view`, `moderation`, `matching`, `system`,
`dsar_export`, `break_glass`, `migration`, `registration`. A Context a kérésből vezeti le (CLI → migration,
cron → system, saját adat → self, admin párosítás-oldal → matching, egyéb staff → moderation, más tag → pair_view).
- `pair_view`: csak olvasás, csak jóváhagyott, kiadott, le nem zárt páron belül; igazoló szelfi és regisztrációs hely soha.
- `moderation`: staff, olvasás (+ fotó törlés), óránként 120 alany.
- `break_glass`: admin, friss újrahitelesítés (≤15 perc), indoklás ≥10 karakter, óránként 5, P2 riasztás.
- `monitor` módban a tiltás csak naplóz és riaszt; `enforce` módban tilt.

## Guardian
Szerepkör-változás, új privilegizált fiók, alkalmazásjelszó, super admin, bővítmény be-/kikapcsolás
(védő bővítmény kikapcsolása = P1), kényes opciók változása, privilegizált belépés új hálózatról,
sikertelen belépések, kimenő HTTP-hostok (report mód), CSP Report-Only, futtatható feltöltések tiltása,
fájlintegritás (alapvonal + gyors/teljes ellenőrzés, uploads-ban PHP).

## RestGuard
`/sorstali/v1/*`: névtelen csak a nyilvános útvonalakon; alkalmazásjelszavas hívás tiltva; korlátozott
fiók 403; rate limit (olvasás 120 / írás 30 / nyilvános 20 per 5 perc); 2FA `report` vagy `enforce`;
minden válasz `no-store`; Lockdown alatt 503.

## Lockdown (vészfék)
Fájl- vagy opció-jelző. Bekapcsolva a Vault csak a tag saját adatának olvasását és a rendszerfolyamatokat engedi (minden más hozzáférés, pl. moderátori olvasás és minden írás tiltva), a tagi REST-útvonalak 503-at adnak, a nyilvános útvonalak működnek. Feloldás csak WP-CLI-ből.

## SorsTali Alarm
Lásd INCIDENT_RESPONSE.md. P1/P2 azonnali kézbesítés, P3 óránkénti összesítő, P4 csak napló;
dedup + cooldown, súlyosság-emelés, nyugtázatlan P1 eszkaláció (5 perc, majd 10 percenként),
kimenő sor újrapróbálással, kézbesítési hiba jelzése a másik csatornán, HMAC-aláírt webhook,
heartbeat külső fogadónak (a napló-lánc fejével).

## Módok (fokozatos bevezetés)
`SORSTALI_VAULT_MODE`: `off` → `shadow` (másol, de a régiből olvas) → `vault`.
`SORSTALI_VAULT_POLICY`: `monitor` → `enforce`. `SORSTALI_REQUIRE_2FA`, `SORSTALI_CSP_MODE`,
`SORSTALI_OUTBOUND_MODE`: `off` / `report` / `enforce`.
