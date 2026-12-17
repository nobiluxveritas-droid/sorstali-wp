# Visszaállítási terv

| Helyzet | Teendő | Adatvesztés |
|---|---|---|
| Hiba `shadow` módban | `SORSTALI_VAULT_MODE=off` | Nincs (régi adat az elsődleges) |
| Hiba `vault` módban, cutover előtt | `SORSTALI_VAULT_MODE=shadow`; a vault módban történt módosítások: `wp sorstali-security rollback --yes` visszaírja őket | Nincs |
| Hiba cutover után | `wp sorstali-security rollback --dry-run`, majd `--yes`; ezután `SORSTALI_VAULT_MODE=shadow` vagy `off` | Nincs, ha a kulcsgyűrű és a Vault DB ép |
| Chat-átállás után hiba | `wp sorstali-security rollback-chat --yes` (régi közös kulccsal visszatitkosít), majd mód `shadow` | Nincs, ha a régi kulcs még megvan |
| Policy túl szigorú (jogos hozzáférés tiltva) | `SORSTALI_VAULT_POLICY=monitor` | Nincs |
| 2FA enforce kizár felhasználókat | `SORSTALI_REQUIRE_2FA=report` | Nincs |
| Lockdown bekapcsolva | `wp sorstali-security lockdown off` | Nincs |
| Teljes visszalépés 0.9.38-ra | 1) rollback --yes, 2) mód `off`, 3) 0.9.38 plugin vissza, 4) mu-plugin eltávolítás | Nincs, ha a rollback lefutott |
| Kulcsgyűrű elveszett | Visszaállítás az offline mentésből. Mentés nélkül a Vault adatai **nem** állíthatók vissza – a cutover előtti WP-mentésből lehet visszatölteni | Cutover óta bevitt adatok |
| Vault DB sérült | Vault DB visszaállítása mentésből + `audit-verify` | Utolsó mentés óta |

Fontos: a RapidChat eltávolítása és a 0.10.0 kódváltozások a régi plugin-zip visszatöltésével visszafordíthatók;
a RapidChat adatbázis-maradványokhoz nem nyúltunk.
