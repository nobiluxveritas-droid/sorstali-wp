# Incidenskezelés és SorsTali Alarm

Az Alarm jelzése **nem** jogi minősítés: "vizsgálat szükséges (nem igazolt adatlopás)". Az adatvédelmi
incidens megállapítása és a 72 órás NAIH-bejelentés a felelős döntése.

## Súlyosság és kézbesítés
| Szint | Események (típuskód) | Kézbesítés | Cooldown |
|---|---|---|---|
| P1 | VAULT_UNAUTHORIZED_ACCESS, KEY_ACCESS_ANOMALY, BULK_SENSITIVE_READ, DECRYPT_FAILURE_SERIES, AUDIT_TAMPER, PRIVILEGE_ESCALATION, CRITICAL_FILE_CHANGED, PROTECTION_DISABLED, LOCKDOWN_ENGAGED | azonnal, minden csatornán; nyugtázatlanul 5 perc után eszkalációs csatorna, utána 10 percenként | 5 perc |
| P2 | ADMIN_LOGIN_UNUSUAL, TWO_FACTOR_BYPASS_ATTEMPT, PRIVILEGED_ACCOUNT_CHANGED, APP_PASSWORD_CREATED, PLUGIN_CHANGED, BACKUP_FAILED, VULNERABLE_COMPONENT, ALERT_DELIVERY_FAILED, HEARTBEAT_FAILED, BREAK_GLASS_ACCESS, POLICY_VIOLATION, FILE_CHANGED | azonnal | 15 perc |
| P3 | RATE_LIMITED, LOGIN_FAILURES, FORBIDDEN_OBJECT_ACCESS, UPLOAD_REJECTED, OUTBOUND_UNKNOWN_HOST | óránkénti összesítő | 60 perc |
| P4 | CSP_VIOLATION, CONFIG_CHANGED, KEY_ROTATED, BACKUP_OK, TEST_ALERT | csak napló | 24 óra |

Dedup: azonos típus + komponens + kulcs nyitott incidensbe számlálódik; magasabb súlyosság azonnal újra értesít.
Kézbesítési hiba: újrapróbálás (30 s, 2 p, 8 p, 30 p, 1 óra…), és P2 `ALERT_DELIVERY_FAILED` a másik csatornán.
Az értesítés tartalma: incidens-azonosító, súlyosság, típus, komponens, környezet, UTC + budapesti idő,
állapot, következő lépés. **Nincs** benne név, e-mail, telefon, teljes IP, kérdőív, kép, üzenet, token, kulcs.

## Csatornák

Döntés (2026-12-17): riasztás e-mailben az **info@sorstali.hu** címre. Javasolt kiegészítés: ingyenes külső heartbeat-figyelő (pl. healthchecks.io), amely szintén az info@ címre ír, ha az oldal elhallgat. Tesztlevél csak külön jóváhagyással.

- Webhook (HMAC-SHA256 aláírt, csak HTTPS) – pl. Google Chat / Slack / saját fogadó.
- Eszkalációs webhook (második személy vagy SMS-átjáró – fizetős szolgáltatás csak jóváhagyással).
- E-mail (WordPress `wp_mail`, FluentSMTP) – nem lehet az egyetlen csatorna.
- Heartbeat: 5 percenként aláírt jelzés egy **külső** fogadónak; ha kimarad, az ottani monitor riaszt (dead-man).

## Teendők P1 esetén
1. Incidenspanel: WP admin → Eszközök → SorsTali Alarm. Nyugtázás (az eszkaláció leáll).
2. Felmérés: `wp sorstali-security audit-verify`, a napló bejegyzései az incidens korrelációs azonosítójával.
3. Szükség esetén vészfék: panelen (újrahitelesítéssel) vagy `wp sorstali-security lockdown on`.
4. Érintett fiók: `wp sorstali-security restrict <id>` (munkamenetek visszavonása, REST tiltva).
5. Kulcs-gyanú: `rotate-kek`, majd `retire-kek` a régire; tag-szintű gyanú: `rotate-dek <id>`.
6. Gyökérok, javítás, `integrity-baseline` csak jóváhagyott állapotra.
7. Lezárás: "megoldva" vagy "téves riasztás" + indoklás; dokumentáció; jogi értékelés.

## Hamis pozitív esetek
- Admin belépés új hálózatról (mobilnet, utazás) → P2; nyugtázni.
- Jóváhagyott bővítményfrissítés → P2 + FILE_CHANGED; utána `integrity-baseline`.
- Moderációs csúcsnap → kvóta-riasztás; kvóta emelhető (`SORSTALI_QUOTA_MODERATION`).
- CSP-jelentések böngészőbővítményektől → P4, csak napló.

## Tesztelés
Szintetikus tesztriasztás: `SORSTALI_ALARM_TEST_ALLOWED=1` mellett `wp sorstali-security alarm-test` – TEST_ALERT jelöléssel.
Valódi címzettnek tesztüzenet csak a projektvezető jóváhagyása után.
