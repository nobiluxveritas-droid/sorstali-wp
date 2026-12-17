# Adatbázis-migráció (0.9.38 usermeta → Secure Vault)

**Élesben csak a projektvezető kifejezett jóváhagyása után futtatható.** Minden lépés külön parancs,
visszafordítható a `cutover`-ig, és a `cutover` után is van `rollback`.

## Érintett adatok
`_sorstali_member_profile`, `_sorstali_ananke_v3`, `_sorstali_introduction`, `_sorstali_registration_location`
és a fotók: `_sorstali_photo_profile`, `_sorstali_photo_proof`, `_sorstali_photo_gallery_1..10`
(a régi fotók a régi közös kulccsal visszafejtve, újrakódolva, tagonkénti kulccsal titkosítva).
Chatüzenetek: külön lépésben (`migrate-chat`), helyben újratitkosítva, lásd lent.

## Vault séma (`stv_` előtag, külön adatbázis)
`stv_meta`, `stv_channels` (v2: beszélgetések), `stv_subjects` (wp_user_id ↔ véletlen UUID, státusz), `stv_deks` (csomagolt DEK, KEK id, verzió),
`stv_records` (alany, mező, DEK-verzió, ciphertext, blob-hash), `stv_blind_index`, `stv_audit` (hash-lánc),
`stv_incidents`, `stv_outbox`, `stv_integrity`.

Runtime DB-user jogai: `stv_audit` csak SELECT+INSERT; `stv_blind_index` SELECT/INSERT/DELETE;
a többi SELECT/INSERT/UPDATE; **nincs** DELETE a rekordokon kívül szükségesnél, nincs DROP/CREATE/ALTER,
nincs hozzáférés a WP adatbázishoz. A sémát külön admin DB-user hozza létre (`install`).

## Lépések
| # | Parancs | Hatás | Visszafordítás |
|---|---|---|---|
| 0 | Teljes mentés (WP DB + uploads + Vault DB + kulcsgyűrű külön) **és restore-próba** | – | – |
| 1 | `wp sorstali-security migrate --dry-run` | Csak számol | – |
| 2 | wp-config: `SORSTALI_VAULT_MODE=shadow` | Új írások a Vaultba is mennek; olvasás a régiből | mód vissza `off`-ra |
| 3 | `wp sorstali-security migrate` | Minden régi értéket a Vaultba másol; a régi érintetlen | Vault-rekordok figyelmen kívül hagyhatók |
| 4 | `wp sorstali-security verify` | Minden értéket visszafejt és összehasonlít; hiba esetén **nem** szabad tovább menni | – |
| 5 | wp-config: `SORSTALI_VAULT_MODE=vault`, `SORSTALI_VAULT_POLICY=monitor` | Olvasás/írás a Vaultból; tiltás csak riaszt | mód vissza `shadow`-ra (a régi adat még megvan) |
| 6 | Néhány nap figyelés (riasztások, napló, hibák) | – | – |
| 7 | `wp sorstali-security cutover --backup-ref=<mentés azonosító> --yes` | Előtte rollback dry-run; a régi értékek helyére marker kerül | `rollback --yes` |
| 8 | `SORSTALI_VAULT_POLICY=enforce` | Tiltás valóban tilt | vissza `monitor`-ra |
| 9 | `wp sorstali-security migrate-chat --dry-run`, majd `migrate-chat` | Régi chatüzenetek újratitkosítása beszélgetésenkénti kulccsal (vault módban az új üzenetek már így készülnek) | `rollback-chat --yes` |
| 10 | `wp sorstali-security verify-chat` | Minden üzenet olvasható-e | – |
| 11 | Jóváhagyás után: régi `SORSTALI_CHAT_KEY` / support kulcsfájl eltávolítása (előtte külön mentés) | A régi kulcs megszűnik | mentésből |

## Biztonsági tulajdonságok
- Nyílt szöveg csak a PHP memóriájában; nincs ideiglenes fájl, nincs naplózott érték.
- `cutover` csak vault módban és sikeres verify + rollback dry-run után fut.
- Tesztelve szintetikus adatokon: `testMigrationCopyVerifyCutoverRollback`, `testLegacyPhotoMigration…` (lásd SECURITY_TEST_RESULTS.md).
- A cutover előtti mentések még nyílt adatot tartalmaznak: megőrzési idő után, jóváhagyással törlendők.
