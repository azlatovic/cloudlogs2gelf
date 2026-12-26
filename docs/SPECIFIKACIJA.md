# Specifikacija v1

Status: u verziji 0.3.0 napravljeno je sve osim zamjene certifikata iz sučelja i upozorenja u Graylogu prije njegova isteka. Slijedi provjera na testnom tenantu. Točke označene s **[ODLUKA]** čekaju potvrdu, a popis je na kraju.

## 1. Cilj

Administrator u postojećem Graylogu vidi tko se pokušao prijaviti na Microsoft 365, s koje IP adrese i s kojim rezultatom, te promjene koje su važne nakon provale u račun.

Alat ne blokira napade i ne zamjenjuje MFA. Microsoft događaje isporučuje sa zakašnjenjem.

## 2. Opseg

| U v1 | Nije u v1 |
|---|---|
| Jedan M365 tenant | Više tenanata |
| Business Standard, Audit (Standard) | Izvori koji traže Entra ID P1/P2 |
| Prijave, korisnici, role, aplikacije, postavke tenanta | SharePoint, OneDrive, Teams, DLP |
| Exchange promjene postavki i inbox pravila | Ostale radnje u sandučićima |
| Graylog 7.2 ili noviji, na istom hostu | Podešavanje preko Graylog API-ja |
| Jedan administratorski račun sučelja | Više korisnika i rola u sučelju |

GeoIP, slanje e-pošte i trajanje čuvanja logova podešavaju se u Graylogu i nisu dio alata.

## 3. Arhitektura

```
Entra ID (login.microsoftonline.com)  <-- prijava certifikatom --+
                                                                 |
Management API (manage.office.com)  <----- HTTPS 443 ----- cloudlogs2gelf ----- GELF -----> Graylog
                                                                 |
Administrator  ------------------------ HTTPS 8443 --------------+
```

Jedan kontejner, tri dijela: sakupljač s rasporedom, web sučelje i SQLite baza. Izvor podataka je zaseban modul (`m365`), da se kasnije može dodati drugi.

**Tehnologija:** Python, FastAPI, MSAL, `cryptography`, SQLite. Skripta za tenant: PowerShell 7.

**Trajni volumen `/data`:** ključevi, certifikati, konfiguracija, stanje. Bez njega se nakon ažuriranja gubi veza s M365.

## 4. Certifikati

| | Pristup M365 | HTTPS sučelje |
|---|---|---|
| Nastaje | u kontejneru, pri prvom pokretanju | u kontejneru, pri prvom pokretanju |
| Vrsta | self-signed, RSA, SHA-256 | self-signed, može se zamijeniti vlastitim |
| Trajanje | 2 godine | 2 godine |
| Obnova | ručno, novom skriptom iz sučelja | automatski |

- Privatni ključ ne napušta `/data`. Datoteka ima prava `0600`, a proces ne radi kao root.
- Sučelje upozorava 60 dana prije isteka certifikata za M365. Isto upozorenje šalje se i u Graylog.
- Pri zamjeni oba certifikata vrijede dok novi ne prođe test. Tek tada se stari uklanja.

## 5. PowerShell skripta

Preuzima se iz sučelja. Sadrži javni certifikat i naziv aplikacije, ali nijednu tajnu.

**Moduli:** Microsoft.Graph.Authentication i ExchangeOnlineManagement. Rade u odvojenim procesima jer se znaju sukobiti.

**Koraci:**

1. Provjeri verziju PowerShella i module. Ako nedostaju, pita prije instalacije.
2. Prijavi administratora interaktivno, uz MFA.
3. Prikaže naziv tenanta i traži potvrdu da je to pravi tenant.
4. Napravi ili pronađe App registration (single tenant).
5. Doda certifikat i dozvolu `ActivityFeed.Read` (Office 365 Management APIs, application), zatim odobri admin consent.
6. Provjeri je li Unified Audit Log uključen. Ako nije, pita i uključi ga.
7. Ispiše Tenant ID, Client ID i popis promjena.

**Pravila:**

- Ponovno pokretanje ne stvara duplikat.
- Načini rada: instalacija (dodaje i novi certifikat uz postojeći), provjera zapisa (`Check`), uklanjanje (`Remove`) i `-WhatIf` (prikaz bez promjena).
- Uklanjanje ne isključuje audit log.
- Skripta ne dodjeljuje nijednu drugu dozvolu.

## 6. Povlačenje događaja

Izvor: Office 365 Management Activity API. Tipovi: `Audit.AzureActiveDirectory` i `Audit.Exchange`.

1. Pri aktivaciji pokrene pretplatu za svaki uključeni tip. Između dva zahtjeva za isti tip čeka najmanje 15 minuta.
2. Svakih 5 minuta (podesivo) traži popis novog sadržaja, uz preklapanje s prethodnim razdobljem.
3. Upit pokriva najviše 24 sata. Dulji prekid nadoknađuje se u više upita, najviše 7 dana unatrag.
4. Prati zaglavlje `NextPageUri` dok ima novih stranica.
5. Dohvati svaki blok, filtrira događaje i pošalje ih u Graylog.
6. Blok označi obrađenim **tek nakon uspješnog slanja svih događaja**.
7. Duplikate prepoznaje po sadržaju zapisa, ne po polju `Id`. Microsoft isti `Id` daje različitim koracima jedne prijave. Otisci se čuvaju 10 dana, dulje od Microsoftovih 7.

**Greške:**

| Slučaj | Ponašanje |
|---|---|
| Previše zahtjeva (`AF429`), greška 5xx | ponovni pokušaj s rastućim razmakom |
| Prijava odbijena | stanje „greška” u sučelju, bez učestalog ponavljanja |
| Graylog nedostupan | blok se ne označi obrađenim i šalje se kasnije |
| Prekid dulji od 7 dana | zapis o rupi u podacima, s točnim razdobljem |

Prvi podaci mogu kasniti do 12 sati. Sučelje to prikazuje kao „čeka se Microsoft”, a ne kao grešku.

## 7. Događaji

| Skupina | Primjeri | Zadano |
|---|---|---|
| Prijave | `UserLoggedIn`, `UserLoginFailed` | uključeno |
| Korisnici i role | novi korisnik, reset lozinke, dodjela role | uključeno |
| Aplikacije | nova aplikacija, pristanak, novi secret ili certifikat | uključeno |
| Postavke tenanta | domena, federacija, pravila lozinki | uključeno |
| Exchange postavke | prosljeđivanje, ovlasti, inbox pravila | uključeno |

- Svaka skupina ima prekidač u sučelju.
- Događaj koji alat ne prepoznaje iz tipa `Audit.AzureActiveDirectory` ipak se šalje, sa skupinom `other`.
- Inbox pravilo napravljeno u Outlooku za Windows može doći kao radnja u sandučiću (`UpdateInboxRules`), pa je ona iznimka od filtra. Dostupnost uz Business Standard provjerava se na testnom tenantu.
- Točni nazivi operacija utvrđuju se na testnom tenantu, ne iz sjećanja ili tuđih primjera.

## 8. Oblik poruke

Potpun i obvezujući popis polja s vrstama je u [POLJA.md](POLJA.md).

Jedan događaj je jedna GELF poruka.

| Polje | Sadržaj |
|---|---|
| `host` | naziv firme upisan u sučelju |
| `_tenant`, `_tenant_id` | naziv firme i Microsoftov ID, na svim porukama |
| `_backfill` | `yes` kod starih događaja nakon ručnog ponovnog povlačenja |
| `short_message` | npr. `UserLoginFailed ivan@example.com 203.0.113.45 InvalidUserNameOrPassword` |
| `timestamp` | ne šalje se, pa Graylog upiše vrijeme primitka |
| `_event_time` | `CreationTime` iz događaja, UTC |
| `_event_id` | ID događaja |
| `_log_source` | `m365` |
| `_event_group` | `signin`, `identity`, `application`, `tenant`, `exchange`, `other` |
| `_operation` | izvorni naziv operacije |
| `_outcome` | samo za prijave: `success`, `failure` ili `interrupted` (dodatni korak, npr. MFA) |
| `_user` | `UserId`; ako piše `Not Available`, ime se traži u polju `Actor` ili po ID-u korisnika |
| `_user_id`, `_correlation_id` | ID korisnika i oznaka koja povezuje korake jedne prijave |
| `_src_ip` | `ClientIP`, a ako je prazan `ActorIpAddress`. Port se odvaja od adrese. |
| `_logon_error`, `_error_number` | razlog neuspjeha |
| `_notable` | važna promjena: `role_assigned`, `app_access`, `mail_forwarding`, `mail_rule`, `audit_disabled` |
| `_target`, `_details` | što je promijenjeno |
| `_user_agent`, `_os`, `_browser`, `_app_id` | ako postoje |
| `full_message` | cijeli izvorni JSON |

- `_outcome` se određuje iz `Operation` i `ErrorNumber`, nikad iz `ResultStatus`. Nepoznat kod ostaje `failure`. Neuspjela prijava može ondje imati `Success`.
- Polje bez vrijednosti se ne šalje.
- Vrijednosti dolaze i od napadača (npr. korisničko ime ili user agent), pa se u sučelju uvijek prikazuju kao običan tekst.

## 9. Content pack

Preuzima se iz sučelja, a učitava ručno u Graylog. Port inputa je parametar pri instalaciji.

| Dio | Sadržaj |
|---|---|
| Input | GELF HTTP na `127.0.0.1` |
| Stream | `Cloud: Microsoft 365` |
| Dashboard | uspješne i neuspjele prijave, po korisniku, po IP adresi, promjene rola, prosljeđivanje pošte, stanje sakupljača |

**Definicije alarma:**

1. Više neuspjelih prijava za istog korisnika ili s iste IP adrese
2. Dodjela administratorske role
3. Pristanak na aplikaciju ili novi ključ aplikacije
4. Prosljeđivanje pošte ili novo inbox pravilo
5. Isključivanje audit loga
6. Sakupljač javlja grešku

Index set nije u paketu, pa poruke idu u zadani, s njegovim trajanjem čuvanja. Slanje obavijesti povezuje administrator u Graylogu.

**Nadzor samog alata:** svakih 5 minuta šalje poruku o stanju: vrijeme zadnjeg uspješnog dohvata, broj događaja i broj dana do isteka certifikata. Alarm „nema poruka” u Graylogu možda se ne okida ako u razdoblju nema nijedne poruke, pa se to mora provjeriti testom. Kontejner zato ima i Docker healthcheck.

## 10. Web sučelje

Stranice: stanje, čarobnjak za instalaciju, postavke, certifikati, preuzimanja.

- HTTPS na jednom portu (prijedlog 8443), vezanom uz odabranu IP adresu hosta.
- Prvi pristup traži jednokratni kod ispisan u logu kontejnera. Time nitko drugi na mreži ne može preuzeti novu instalaciju.
- Nema zadane lozinke. Lozinka se sprema samo kao hash.
- Ograničen broj pokušaja prijave, istek sesije, CSRF zaštita.
- Događaji se ne pregledavaju u sučelju.
- Kontejner koristi mrežu hosta. Input u Graylogu zato može ostati na `127.0.0.1`, a za sučelje vrijede pravila vatrozida. Mana je slabija mrežna izolacija: kontejner vidi i druge lokalne servise.

## 11. Testovi prihvaćanja

v1 je gotova kad na testnom tenantu prođu svi testovi iz [plana testiranja](PLAN-TESTIRANJA.md).

## 12. Otvorene odluke

**[ODLUKA 1] GELF preko HTTP-a umjesto TCP-a.** Odlučeno: HTTP. Graylog na primljenu poruku odgovara potvrdom `202 Accepted`. TCP nema takvu potvrdu, pa se pri ponovnom pokretanju Grayloga događaji mogu izgubiti, a alat ih smatra poslanima.

**[ODLUKA 2] Koje vrijeme ide u `timestamp`.** Odlučeno: vrijeme primitka u Graylogu, a stvarno vrijeme događaja u `event_time`. Graylog alarmi pretražuju kratko zadnje razdoblje, pa bi događaj koji kasni sat vremena bio preskočen ako nosi izvorno vrijeme. Mana: graf u Graylogu prikazuje vrijeme primitka, pa za istragu treba gledati `event_time`.

**[ODLUKA 3] Port sučelja.** Prijedlog: 8443.

**[ODLUKA 4] Jezik sučelja.** Prijedlog: engleski u v1.
