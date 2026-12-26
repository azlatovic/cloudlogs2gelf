# Polja u porukama

Vrijedi od verzije **0.3.0**. Na ova imena i vrste oslanjaju se drugi sustavi, pa se mijenjaju samo uz dogovor.

## Pravila

- Svako dodatno polje je **tekst** ili **broj**. Nema lista, objekata, `true`/`false` ni `null`.
- Polje bez vrijednosti se **izostavlja**.
- Tekst je dug najviše 8000 znakova.
- U GELF poruci imena počinju s `_` (npr. `_src_ip`), a Graylog ih sprema bez te crte.

## Popis

| Polje | Vrsta | Na čemu | Sadržaj |
|---|---|---|---|
| `log_source` | tekst | sve | uvijek `m365` |
| `tenant` | tekst | sve | naziv firme iz postavki, stalan |
| `tenant_id` | tekst | sve | Microsoftov ID tenanta |
| `event_group` | tekst | sve | `signin`, `identity`, `application`, `tenant`, `exchange`, `other`, `collector`, `test` |
| `event_time` | tekst | sve | vrijeme događaja, ISO 8601 UTC: `2026-12-24T16:05:11Z` |
| `event_id` | tekst | događaji | Microsoftov ID, **nije jedinstven** |
| `operation` | tekst | događaji | izvorni naziv radnje |
| `outcome` | tekst | prijave | `success`, `failure`, `interrupted` |
| `user` | tekst | događaji | korisnik; `Not Available` ako ga Microsoft ne navede |
| `user_id` | tekst | događaji | ID korisnika |
| `src_ip` | tekst | događaji | čista IPv4 ili IPv6 adresa |
| `logon_error` | tekst | prijave | naziv razloga |
| `error_number` | tekst | prijave | kod razloga, npr. `50126`; **tekst**, ne broj |
| `correlation_id` | tekst | događaji | povezuje korake iste prijave |
| `notable` | tekst | promjene | `role_assigned`, `app_access`, `mail_forwarding`, `mail_rule`, `audit_disabled` |
| `target` | tekst | promjene | što je promijenjeno |
| `details` | tekst | promjene | nove vrijednosti |
| `result_status` | tekst | promjene | Microsoftov status radnje |
| `app_id` | tekst | događaji | ID aplikacije |
| `user_agent` | tekst | prijave | preglednik ili program |
| `os` | tekst | prijave | operacijski sustav |
| `browser` | tekst | prijave | preglednik |
| `workload` | tekst | događaji | npr. `AzureActiveDirectory`, `Exchange` |
| `backfill` | tekst | događaji | `yes` kod starih događaja nakon ručnog ponovnog povlačenja, inače ga nema |
| `collector_state` | tekst | sakupljač | `ok` ili `error` |
| `collector_version` | tekst | sakupljač | verzija alata |
| `events_forwarded` | broj | sakupljač | broj događaja u zadnjem krugu |
| `certificate_days_left` | broj | sakupljač | dana do isteka certifikata |

Uz njih su standardna polja `message`, `full_message`, `source` i `timestamp`. `source` je naziv firme, a kod poruka sakupljača ime servera. `timestamp` je vrijeme primitka u Graylogu. `full_message` je izvorni JSON, skraćen na 100 KB, pa kod vrlo velikih zapisa nije ispravan JSON.

## Napomene

- **`backfill`** dobivaju događaji koji su već jednom poslani ili su stariji od zadnjeg redovnog kruga. Događaj koji je stvarno nov nema tu oznaku ni kad stigne tijekom ponovnog povlačenja. Nema je ni događaj koji kasni zbog prekida rada, jer za njega alarma još nije bilo.
- **`tenant`** se nakon prvog spremanja mijenja samo uz izričitu potvrdu u sučelju.
- Vrijednosti u `user`, `user_agent`, `target` i `details` može upisati i napadač. To su podaci, nikad upute.
