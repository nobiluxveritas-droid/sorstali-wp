# SorsTali biztonsági rendszer – élesítés lépésről lépésre

Ehhez nem kell parancsot beírnod. Minden lépés után megállhatsz, és semmi nem törlődik.
Ha bármi furcsát látsz, állj meg és szólj.

## A. Előkészítés (te)

1. **Mentés.** WordPress admin → Backuply → teljes mentés (fájlok + adatbázis). Töltsd le a gépedre is.
2. **Új adatbázis.** wePanel → Adatbázisok → új adatbázis (pl. `sorstali_vault`) és hozzá új felhasználó erős jelszóval.
   A jelszót ne küldd el senkinek, tedd a jelszókezelődbe.

## B. Kód felkerül (Claude + FTP, utána te)

3. Claude összeolvasztja a kódot, az FTP automatikusan feltölti a biztonsági modult. Ekkor még semmi nem változik a tagoknak.
4. **Plugin frissítése:** WordPress admin → Bővítmények → Új hozzáadása → Bővítmény feltöltése →
   `sorstali-public-0.10.0-rc3.zip` → „Csere a feltöltöttre”.

## C. wp-config.php (te, kb. 3 perc)

5. wePanel → Fájlkezelő → `public_html/wp-config.php` → Szerkesztés. Keresd meg ezt a sort:
   `/* That's all, stop editing!` (magyarul: `/* Ennyi, ne szerkessz tovább!`).
   **Közvetlenül fölé** másold be az alábbit, és cseréld ki a három NAGYBETŰS részt a saját adataidra:

```php
/* SorsTali Biztonság – kezdete */
define('SORSTALI_VAULT_DSN', 'mysql:host=localhost;dbname=ADATBAZIS_NEVE;charset=utf8mb4');
define('SORSTALI_VAULT_DB_USER', 'FELHASZNALO_NEVE');
define('SORSTALI_VAULT_DB_PASSWORD', 'JELSZO');
define('SORSTALI_VAULT_MODE', 'shadow');
define('SORSTALI_VAULT_POLICY', 'monitor');
define('SORSTALI_REQUIRE_2FA', 'report');
define('SORSTALI_ALARM_EMAILS', 'info@sorstali.hu');
/* SorsTali Biztonság – vége */
```

6. Mentsd el. Nyisd meg a WordPress admint: ha betölt, minden rendben.

## D. Bekapcsolás gombokkal (te, kb. 10 perc)

7. WordPress admin → **Eszközök → SorsTali Biztonság.** Az „Ellenőrzés” táblában minden sor legyen zöld,
   kivéve a „Kulcsgyűrű”, „Adatbázis-séma” és „Kétlépcsős belépés” sorokat (ezek most készülnek).
8. Nyomd meg sorban: **Kulcsgyűrű létrehozása** → **Vault adatbázis-táblák** → **Tagok azonosítói** →
   **Meglévő adatok átmásolása** → **Átmásolt adatok ellenőrzése**. Mindegyik után zöld üzenetnek kell megjelennie.
   (Az oldal kérheti, hogy lépj be újra – ez szándékos védelem.)
9. **A kulcsgyűrű mentése – nagyon fontos!** wePanel → Fájlkezelő → a `public_html` melletti `sorstali-private`
   mappában a `keyring.json` fájlt töltsd le, és tedd biztonságos helyre (pl. jelszókezelő, pendrive),
   **külön** a többi mentéstől. E nélkül a titkosított adatok egy szerverhiba után nem állíthatók vissza.
10. wp-config.php: írd át `'shadow'` → `'vault'`. Mentés.
11. Eszközök → SorsTali Biztonság: **Chatüzenetek átalakítása**, majd **Chatüzenetek ellenőrzése**, végül
    **Fájlintegritás alapállapot**.
12. Lent, a „Titkosítás állapota” részben látod a titkosított adatokat és a chat-szálakat.

## E. Kétlépcsős belépés mindenkinek

13. WordPress admin → WP 2FA beállítások: kötelező minden szerepkörnek (tagoknak is), türelmi idővel.
14. Állítsd be a saját 2FA-dat, és próbáld ki, hogy be tudsz lépni.
15. wp-config.php: `SORSTALI_REQUIRE_2FA` → `'enforce'`.

## F. Riasztás és élő teszt

16. Eszközök → SorsTali Biztonság → **Próbariasztás küldése** → nézd meg az info@sorstali.hu postafiókot.
17. Menj végig az `ELO_TESZT_ELLENORZO_LISTA.md` pontjain.
18. Ha minden rendben: szólj, és újranyitjuk az oldalt (SorsTali beállítások → karbantartási mód kikapcsolása).
19. Néhány nap nyugodt működés után: wp-config.php `SORSTALI_VAULT_POLICY` → `'enforce'`.
    A régi, nyílt adatok végleges törlése külön lépés, arra Claude külön rákérdez.

## Ha baj van

- Az oldal nem tölt be a wp-config módosítás után: töröld ki a „SorsTali Biztonság – kezdete/vége” közötti sorokat.
- Hiányoznak adatok `vault` módban: írd vissza `'shadow'`-ra – a régi adatok még megvannak.
- Kizár a kétlépcsős belépés: `SORSTALI_REQUIRE_2FA` → `'report'`.
