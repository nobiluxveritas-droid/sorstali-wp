# Bővítmény-biztonsági audit

Forrás: a csomag `02_wp_bovitmenyek/LELTAR.md` (2026-12-15-i képernyőképek, 23 aktív bővítmény). Élő
beállításokat nem láttunk; minden ajánlás ellenőrzést igényel. **Semmit nem kapcsoltunk ki és nem töröltünk.**

## Kockázati besorolás

| Bővítmény | Kockázat | Miért | Ajánlás |
|---|---|---|---|
| OneMCP + Pro 1.1.0 | **Kritikus** | Külső AI-eszköz hozzáférése a WP-hez; ha admin jogú tokennel fut, minden adatot elér (a Vault A változat sem véd PHP-szintű hozzáférés ellen) | Ha nem nélkülözhetetlen: kikapcsolás (döntés: Balázs). Ha marad: külön, minimális jogú felhasználó, csak szükséges eszközök, token rotáció, Guardian figyeli az alkalmazásjelszavakat |
| HelloPack Client 3.2.12 | Magas | Távoli frissítéseket telepít (ellátási lánc); admin REST kivétel kell neki | Megtartva a szűk kivétellel; Guardian P2 minden bővítmény-változásra; integritás-alapvonal frissítés után |
| Backuply + Pro 1.6.1 | Magas | Teljes DB- és fájlmentés – ha a kulcsgyűrű is belekerül, a titkosítás értelmét veszti | A kulcsgyűrű könyvtárát zárd ki; mentés titkosítva, külső helyre; restore-próba |
| FluentSMTP 2.5.0 | Közepes | Levélnapló PII-t tárolhat (kapcsolati űrlap) | Naplózás ki vagy rövid megőrzés |
| Fluent Forms + Pro, FluentCRM + Pro | Közepes | Űrlap-bejegyzések, kontaktok a WP DB-ben, nyíltan | Csak szükséges mezők, megőrzési idő, nem kerülhet bele kérdőív-adat |
| Elementor + Pro, Ultimate Addons | Közepes | Nagy támadási felület; frissítések lemaradva (képen) | Frissítés; csak a szükséges widgetek |
| Kadence Security Pro 9.0.10.1 | Közepes (átfedés) | Login-védelem, WAF, fájlfigyelés – átfed a Loginizerrel és a Guardiannel | Egy login-limitáló maradjon (javaslat: Kadence VAGY Loginizer); a fájlfigyelés mehet párhuzamosan |
| Loginizer + Pro 2.1.4 | Alacsony (átfedés) | Brute force – átfed | Lásd fent; ne zárja ki a HelloPacket |
| WP 2FA 4.3.0 | Alacsony | Szükséges | Kötelező TOTP adminnak/moderátornak; tagoknak döntés kell. A RestGuard a `wp_2fa_enabled_methods` user-metát nézi – **élőben ellenőrizendő** |
| Site Kit by Google | Közepes | Telemetria, privát oldalak mérése | Privát oldalak (`/fiok/*`) kizárása, IP-anonimizálás |
| Yoast SEO + Premium | Alacsony | Privát tartalom indexelése | `noindex` a privát CPT-kre és `/fiok/*`-ra |
| CookieAdmin + Pro | Alacsony | – | Csak szükséges sütik alapértelmezésben |
| RapidChat / Pro | – | Törölve; kódmaradványok eltávolítva ebben a verzióban | Maradványtáblák (pl. `rapidchat_accounts`) törlése csak mentés + jóváhagyás után |

## Védelmek bővítménykompromittálódás ellen (amit a kód ad)
1. Érzékeny adatok nincsenek a WP DB-ben → SQL-szintű bővítményhiba nem szivárogtatja őket.
2. Védő bővítmény kikapcsolása → P1. Bármely bővítmény telepítés/frissítés → P2.
3. Fájlintegritás alapvonal (mu-plugins, plugins, wp-config) → kritikus fájl változás P1.
4. Tömeges olvasás kvóta → P1, enforce módban tiltás.
5. Kimenő HTTP hostlista (report mód) → ismeretlen host P3.
6. Lockdown vészfék WP-CLI-ből.

Ezek PHP-kódfuttatásra képes bővítmény ellen **észlelést** adnak, nem megelőzést (lásd A/B változat).
