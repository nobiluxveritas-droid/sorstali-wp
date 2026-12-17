# OWASP ASVS 4.0.3 megfeleltetés (válogatott, releváns követelmények)

Állapot: ✅ megvalósítva és tesztelve · 🟡 részben / konfigurációfüggő · ❌ nyitott · ➖ nem a kód hatásköre

| ASVS | Követelmény | Állapot | Hol / bizonyíték |
|---|---|---|---|
| V1.4.1 | Megbízható végrehajtási pontokon kényszerített hozzáférés | ✅ | Vault Policy minden olvasás/írásnál; VaultTest, VaultIntegrationTest |
| V1.6.1 | Kulcskezelési szabályzat | ✅ | KEY_MANAGEMENT.md |
| V1.6.2 | Kulcsok elkülönítése a fogyasztóktól | 🟡 | A változat: fájl a webgyökéren kívül; B: KMS |
| V2.8 / V2.7 | Többfaktoros hitelesítés | 🟡 | RestGuard 2FA report/enforce; WP 2FA élő beállítás ellenőrizendő |
| V2.2.1 | Brute force védelem | 🟡 | meglévő `sorstali-security.php` throttling + Loginizer/Kadence; Guardian LOGIN_FAILURES |
| V3.3.1/3.3.3 | Munkamenet érvénytelenítése jelszó-/szerepkör-változáskor | ✅ | Plugin.php; testSessionRevocationAndRestriction |
| V4.1.3 | Legkisebb jogosultság | ✅ | célhoz kötött Policy, külön DB-userek; testRuntimeDbAccount…, testWordPressDbAccount… |
| V4.2.1 | IDOR védelem | ✅ | testOtherMemberCannotReadOrWrite…, testPhotoUrlsAreObjectLevelProtected |
| V4.2.2 | CSRF | ✅ | REST cookie + nonce (HTTP teszt: nonce nélkül 401) |
| V4.3.1 | Admin felületek többfaktoros védelme | 🟡 | WP 2FA konfiguráció |
| V5.1.4 | Bemenet-validálás | 🟡 | 0.9.38 validáció változatlan; képek tartalom alapú ellenőrzése ✅ |
| V6.2.1 | Biztonságos hibakezelés kriptónál | ✅ | AEAD hibánál kivétel, nincs nyílt visszaesés; CryptoTest |
| V6.2.2 | Bevált algoritmus, saját kripto nélkül | ✅ | libsodium XChaCha20-Poly1305 |
| V6.2.5 | Nincs nem biztonságos mód | ✅ | csak AEAD |
| V6.2.6 | Nonce egyediség | ✅ | 192 bites véletlen nonce; testNonceIsRandomPerEncryption |
| V6.3.1 | CSPRNG | ✅ | random_bytes; IdentityTest |
| V6.4.1/6.4.2 | Kulcsrotáció, kulcsanyag nem kerül ki | ✅ | rotate-kek/dek; testKekRotation…, testDekRotation… |
| V7.1.1 | Nem naplózunk hitelesítő adatot | ✅ | Redactor; testLogsAndAlertsContainNoPersonalData |
| V7.1.2 | Nem naplózunk érzékeny adatot | ✅ | pszeudonim azonosítók; testAuditStoresNoPersonalData |
| V7.3.3/7.3.4 | Naplóvédelem, integritás | 🟡 | hash-lánc + INSERT-only grant; külső gyűjtő a B változatban |
| V8.1.1 | Érzékeny adat nem cache-elődik | ✅ | no-store REST és fotó válaszokra |
| V8.2.2 | Kliensoldalon nincs érzékeny tárolás | ➖ | React forrás nem érhető el |
| V8.3.4 | Érzékeny adatok azonosítása és védelme | ✅ | DATA_FLOW_MAP.md |
| V8.3.8 | Megőrzés, törlés | 🟡 | crypto-shredding ✅; mentések megőrzése üzemeltetési feladat |
| V9.1.1 | TLS | ➖ | tárhely (ZeroSSL) |
| V10.3.2 | Bővítmények integritása | 🟡 | Integrity alapvonal + Guardian; aláírás-ellenőrzés nincs |
| V12.2.1 | Feltöltött fájltípus ellenőrzése tartalom alapján | ✅ | ImageSanitizer; testRejectsMaliciousUpload |
| V12.4.1 | Feltöltések a webgyökéren kívül | ✅ | FileBlobStorage; testPhotosAreEncryptedOutsideWebRoot… |
| V12.5.2 | Feltöltések nem futtathatók | ✅ | titkosított .bin, futtatható kiterjesztés tiltva, uploads PHP-észlelés |
| V13.2.1 | REST hitelesítés/jogosultság | ✅ | RestGuard; HTTP tesztek |
| V13.4 | Rate limiting | ✅ | testRestRateLimit |
| V14.4.3 | CSP | 🟡 | Report-Only; enforce később |
| V14.4.4/14.4.5 | nosniff, HSTS | 🟡 | nosniff ✅; HSTS a meglévő `sorstali-security.php`-ban van, de `SORSTALI_HSTS` alapból ki – bekapcsolandó |
| V14.2.1 | Komponensek naprakészek | ❌ | Elementor/Fluent frissítések elmaradtak (képernyőkép) |
