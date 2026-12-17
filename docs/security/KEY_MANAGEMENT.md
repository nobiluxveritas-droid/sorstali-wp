# Kulcskezelés

## Kulcshierarchia
| Kulcs | Hossz | Hol | Mire |
|---|---|---|---|
| KEK (`k1`, `k2`, …) | 256 bit | `keyring.json` (A) / KMS (B) | DEK-ek csomagolása |
| Index-kulcs | 256 bit | `keyring.json` | vak index HMAC |
| DEK (tagonként, verziózott) | 256 bit | `stv_deks`, KEK-kel csomagolva | a tag rekordjai és fotói |
| Beszélgetés-kulcs (páronként / support-szálanként, verziózott) | 256 bit | `stv_deks` a beszélgetés UUID-ja alatt, KEK-kel csomagolva | chatüzenetek |
| Régi közös kulcsok (`SORSTALI_CHAT_KEY`, support key, `sorstali_photo_key`) | – | környezet / fájl | csak a régi chat + régi fotók migrációjáig és a visszaállíthatóság idejéig; törlésük jóváhagyással |

## Szabályok
- Nyers kulcs **soha** nem kerül `wp_options`-be, frontendre, GitHubra, naplóba vagy nyilvános fájlba.
- A kulcsgyűrű: abszolút útvonal, nem szimlink, webgyökéren kívül, jogosultság legfeljebb 0600 (a kód ellenőrzi, különben nem indul).
- A wp-config-ban csak az **útvonal** szerepel (`SORSTALI_KEYRING_PATH`), nem a kulcs.
- A kulcsgyűrű mentése **külön** a DB- és fájlmentéstől (pl. jelszókezelőben vagy offline adathordozón, két példányban). Kulcsgyűrű nélkül a Vault adatai visszaállíthatatlanok – ez szándékos.

## Műveletek (WP-CLI)
| Parancs | Mit csinál |
|---|---|
| `wp sorstali-security keyring-create <útvonal>` | Új kulcsgyűrű (egyszer, telepítéskor) |
| `wp sorstali-security rotate-kek` | Új KEK, aktívvá teszi, minden DEK-et újracsomagol (rekordok nem változnak) |
| `wp sorstali-security retire-kek <id>` | Régi KEK eltávolítása, csak ha már egy DEK sem használja |
| `wp sorstali-security rotate-dek <wp_user_id>` | Egy tag DEK-jének cseréje: rekordok és fotók újratitkosítása, régi DEK megsemmisítése |
| `wp sorstali-security rotate-chat pair:<id>` | Új kulcsverzió egy beszélgetésnek (a régi üzenetek olvashatók maradnak) |
| crypto-shredding | Fióktörléskor a tag DEK-jei törlődnek → a mentésekben maradt titkosított adat is olvashatatlan |

Javasolt: KEK-rotáció évente és minden gyanús esemény után; DEK-rotáció egy tagra incidens esetén.
Minden rotáció P4 `KEY_ROTATED` naplóbejegyzést ad. Hibás vagy hiányzó kulcsgyűrű: P1 `KEY_ACCESS_ANOMALY`.

## Ismert korlátok
- A változatban a kulcsgyűrűt ugyanaz a PHP-folyamat olvassa, mint a WordPress → kódfuttatásra képes támadó megszerezheti. Ez a B változattal (KMS) oldható meg.
- Az index-kulcs rotációja még nincs implementálva (újraindexelés kell hozzá) – következő verzió.
- Kulcs-visszavonás = KEK-rotáció + régi KEK kivezetése; egy tag kulcsának visszavonása = DEK-rotáció vagy shred.
