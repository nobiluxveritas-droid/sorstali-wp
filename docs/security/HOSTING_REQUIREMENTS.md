# Tárhely-követelmények

Jelenlegi: Magyar Hosting (mHosting) Basic, wePanel, sorstali.hu. Az alábbiakat **élőben ellenőrizni kell**;
a csomag szerint egyik sem igazolt.

## A változat – minimum (a jelenlegi tárhelyen várhatóan teljesíthető)
| Követelmény | Miért | Ellenőrzés |
|---|---|---|
| PHP ≥ 7.4 (javasolt 8.2/8.3), `sodium` kiterjesztés | XChaCha20-Poly1305 | `wp sorstali-security status` |
| `gd`, `fileinfo` | Képellenőrzés, EXIF-törlés újrakódolással | status |
| `pdo_mysql` | Vault kapcsolat | status |
| **Második adatbázis** + két DB-user (admin + runtime), táblaszintű GRANT | Vault elkülönítés | wePanel: lehet-e privilégiumokat táblánként adni? Ha nem: a runtime user DB-szintű jogokat kap, **a napló INSERT-only védelme gyengül** – dokumentálandó |
| Írható könyvtár a webgyökéren **kívül** (pl. `~/sorstali-private/`) | Kulcsgyűrű, fotók, lockdown jelző | wePanel fájlkezelő |
| Cron 5 percenként (`php .../bin/tick.php`) | Riasztás-kézbesítés, eszkaláció, integritás, heartbeat | wePanel Cron |
| WP-CLI vagy SSH | Telepítés, migráció, vészfék feloldás | SSH engedélyezve (de GitHub runnerekről blokkolt) |
| Kimenő HTTPS a riasztási webhookhoz | Alarm | – |
| Mentés külön helyre + restore-próba | RPO/RTO | Backuply |

Javasolt RPO: 24 óra (napi mentés), RTO: 4 óra. A kulcsgyűrű mentése külön, offline.

## B változat – blokkolók a jelenlegi csomagon
- Külön OS-felhasználó / konténer a Vault szolgáltatásnak – osztott tárhelyen nem elérhető.
- Külső KMS (pl. felhős KMS) vagy HSM – szerződés + költség, jóváhagyás kell.
- Hálózati szabályok (csak a WP érje el a Vault API-t) – VPS szükséges.
- Független naplógyűjtő (append-only, külső).

Javaslat: a B változathoz egy kis, EU-s VPS vagy felhős konténer a Vault szolgáltatásnak, KMS-sel.
Ez infrastruktúraváltás: **projektvezetői döntés** szükséges.
