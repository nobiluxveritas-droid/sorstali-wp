# Adatfolyam-térkép (vault mód)

```
Böngésző ──HTTPS──> WordPress (PHP)
                     │  sorstali-public 0.10 (REST /sorstali/v1, /fiok/*)
                     │      get/update_user_meta('_sorstali_member_profile' …)
                     ▼
                 MetaBridge (mu-plugin, priority 1 metadata szűrők)
                     │  Context: aktor + cél (self / pair_view / moderation / matching / system / …)
                     ▼
                 Vault ──Policy.decide()──> engedély / tiltás (+ Alarm)
                     │        │
                     │        └──> AuditLog (hash-lánc, stv_audit, csak INSERT)
                     ▼
     FileKeyProvider (keyring.json, webgyökéren kívül) ── KEK ── csomagolt DEK (stv_deks)
                     ▼
     Vault DB (stv_records: XChaCha20-Poly1305 ciphertext)   Privát fájltár (fotók .bin, 0600)
```

## Mezőnként

| Adat | Bejövő útvonal | Tárolás előtte (0.9.38) | Tárolás most | Ki olvashatja (cél) |
|---|---|---|---|---|
| Profil | POST /sorstali/v1/profile, regisztráció | usermeta nyílt | Vault, DEK(tag) | self; pár (jóváhagyott, kiadott chat); moderátor (kvóta); matching (staff/cron) |
| Kérdőív | POST /sorstali/v1/questionnaire | usermeta nyílt | Vault | self; pár; moderátor; matching |
| Bemutatkozás | profil űrlap | usermeta nyílt | Vault | self; pár; moderátor |
| Regisztrációs hely | regisztráció | usermeta nyílt | Vault | self; moderátor (párnak **nem**) |
| Profilkép / galéria | /fiok/kepek feltöltés | usermeta, közös kulcs | privát fájl, DEK(tag), EXIF nélkül | self; pár; moderátor |
| Igazoló szelfi | /fiok/kepek | usermeta, közös kulcs | privát fájl, DEK(tag) | self; moderátor (párnak **soha**) |
| Kereső index | admin tagkeresés | LIKE a nyílt adaton | HMAC vak index (név-token, E.164) | staff |
| Páros chat | REST chat | posts, közös kulcs | posts: `stc1:` ciphertext, kulcs beszélgetésenként a Vaultban | csak a pár két tagja (admin sem) |
| Support chat | support-chat | posts, közös kulcs | posts: `stc1:` ciphertext, kulcs tagonként a Vaultban | a tag + a beállított support moderátor |
| Kapcsolati űrlap | /forms/contact | e-mail + Fluent | változatlan | info@ |
| Riasztás | Alarm | – | stv_incidents (PII-mentes) → webhook/e-mail | jóváhagyott címzettek |
| Napló | minden Vault-hozzáférés | – | stv_audit (pszeudonim azonosítók, redaktált részletek) | admin (WP-CLI / incidenspanel) |

## Replikák, amelyekre figyelni kell
- **Objektum-cache**: a MetaBridge a WP meta-cache előtt válaszol, így a visszafejtett érték nem kerül a WP objektum-cache-be; a kibontott DEK-ek csak az adott kérés memóriájában élnek. Tartós objektum-cache (Redis/Memcached) bekapcsolása előtt ezt újra ellenőrizni kell.
- **Mentések**: a WP DB mentése már csak markert tartalmaz; a Vault DB és a fotótár mentése titkosított; a kulcsgyűrűt **külön** kell menteni.
- **Naplók**: a Redactor e-mail/telefon/IP/cookie/token mintákat kitakar; a `debug.log` élesben kikapcsolandó.
- **E-mailek**: FluentSMTP naplózás (F-14).
- **Régi adatok**: cutover után a régi usermeta értékek helyén marker áll; a cutover előtti mentések még nyílt adatot tartalmaznak → megőrzési idő után törlendők (jóváhagyással).
