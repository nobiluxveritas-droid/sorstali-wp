# Élő teszt – ellenőrző lista (Balázsnak)

Két tesztfiókra lesz szükséged (pl. két saját e-mail címmel), és a saját admin fiókodra. Valódi tag adatát ne
használd tesztre. Pipáld ki, ami működik. Ami nem, azt írd meg Claude-nak: melyik pont, mit láttál.

## Tagként (1. tesztfiók)
- [ ] Regisztráció és belépés működik, a kétlépcsős kódot kéri.
- [ ] Adatlap: a név, telefonszám, születési dátum helyesen jelenik meg.
- [ ] Adatlap mentése működik.
- [ ] Telefonszám `06 30 123 4567` alakban → elfogadja, és `+36301234567` lesz belőle.
- [ ] Telefonszám külföldi számmal (pl. `+44 7911 123456`) → hibaüzenetet ad.
- [ ] Ananké-kérdőív: megnyílik, egy válasz módosítható és menthető.
- [ ] Profilkép feltöltése: megjelenik. Igazoló szelfi feltöltése: megjelenik neked.
- [ ] Support chat: írj egy üzenetet.

## Moderátorként
- [ ] Látod a support üzenetet, tudsz rá válaszolni, és a tag látja a választ.
- [ ] A tag profilképe és igazoló szelfije megnyílik a moderálásnál.

## Párként (1. és 2. tesztfiók, ha összepárosítod őket)
- [ ] Mindketten látják a bemutatást, és tudnak egymásnak írni a chatben.
- [ ] A 2. tesztfiók **nem** látja az 1. igazoló szelfijét.

## Adminként
- [ ] Eszközök → SorsTali Biztonság: az ellenőrzés minden sora zöld.
- [ ] „Titkosítás állapota”: a tagok száma stimmel; a chat-szálaknál a „Régi közös kulccsal” oszlop 0,
      az utolsó oszlopban értelmetlen karaktersor áll (`stc1:…`). Ennyit látna egy támadó.
- [ ] Eszközök → SorsTali Alarm: nincs piros P1 incidens (a teszt miatti P2/P3 bejegyzés rendben van).
- [ ] Próbariasztás megérkezett az info@sorstali.hu címre.
- [ ] Az admin tagkeresőben név alapján megtalálod a tesztfiókot.

## Kívülről (kijelentkezve, vagy privát böngészőablakban)
- [ ] A főoldal karbantartási módban zárva van (amíg ki nem nyitjuk).
- [ ] Egy tag képének címe (pl. `/fiok/kepek?view=profile&member=…`) nem mutat képet, hanem a belépéshez visz.

Ha minden pipa megvan: szólj, és újranyitjuk az oldalt.
