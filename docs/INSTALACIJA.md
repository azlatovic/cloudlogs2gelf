# Instalacija v0.3.1

Ova verzija povlači događaje iz Microsoft 365 i šalje ih u Graylog. Koristite je zasad samo na testnom okruženju.

Trebate:

- Ubuntu Server 24.04 LTS na kojem radi i Graylog 7.2 ili noviji, te SSH pristup sa `sudo`
- računalo s PowerShellom 7.2 ili novijim i preglednikom (može biti i sam server, vidi korak 3)
- Global Administrator račun **testnog** tenanta
- izlaz na HTTPS (443) sa servera; pri instalaciji prema Docker Hubu, PyPI-ju i Ubuntu repozitoriju, a poslije prema `login.microsoftonline.com` i `manage.office.com`

## 1. Server

```bash
sudo apt-get install -y git
git clone https://github.com/azlatovic/cloudlogs2gelf.git
cd cloudlogs2gelf
sudo bash install.sh
```

Skripta instalira Docker ako ga nema, napravi image i pokrene kontejner. Postojeći Docker ne dira. Na kraju ispiše adresu i kod:

```
  Open:       https://10.0.0.5:8443
  Setup code: ABCD-EFGH-IJKL-MNOP
```

Drugi port ili adresa: `sudo bash install.sh 10.0.0.5 9443`.

**Pristup preko SSH tunela.** Ako sučelje ne želite otvoriti na mreži:

```bash
sudo bash install.sh 127.0.0.1                      # na serveru
ssh -L 8443:127.0.0.1:8443 korisnik@server       # na vašem računalu
```

Zatim otvorite `https://localhost:8443`.

> Kontejner koristi mrežu hosta, pa za port sučelja vrijede pravila vatrozida. Ako server ima javnu adresu, koristite tunel.

## 2. Prvi pristup

1. Otvorite ispisanu adresu. Preglednik upozorava na self-signed certifikat, što je očekivano.
2. Upišite kod i postavite lozinku od najmanje 12 znakova.
3. Preuzmite `setup-m365.ps1`.

## 3. Povezivanje tenanta

Na računalu gdje je skripta:

```powershell
pwsh -ExecutionPolicy Bypass -File ./setup-m365.ps1 -WhatIf   # samo prikaz
pwsh -ExecutionPolicy Bypass -File ./setup-m365.ps1           # stvarno
```

Skripta pita prije instalacije Microsoftovih modula, pokaže naziv tenanta i traži potvrdu. Prijavljujete se dvaput: za aplikaciju i za audit log.

**Bez preglednika, izravno na serveru:** dodajte `-DeviceCode`. Skripta ispiše kod, a prijavu potvrdite s bilo kojeg uređaja. Neki tenanti takvu prijavu blokiraju. Skriptu na serveru možete ispisati i bez sučelja:

```bash
sudo docker compose exec -T cloudlogs2gelf python -m cloudlogs2gelf script > setup-m365.ps1
```

Na kraju Tenant ID i Client ID upišite u sučelje i kliknite **Save and test**. Očekivana poruka je `Connected. The app can read the audit feed.` Nova dozvola ponekad treba nekoliko minuta, pa test po potrebi ponovite.

## 4. Provjera ima li prijava s IP adresom

Testnim korisnikom se jednom prijavite ispravno i triput s krivom lozinkom. Nakon nekoliko sati:

```powershell
pwsh -ExecutionPolicy Bypass -File ./setup-m365.ps1 -Action Check
```

Skripta ispisuje samo brojeve, bez korisnika i adresa. `with IP address` mora biti veći od nule.

## 5. Graylog

1. U sučelju otvorite **2. Connect Graylog** i preuzmite content pack.
2. U Graylogu otvorite **System → Content Packs**, učitajte datoteku i instalirajte paket. Adresu `127.0.0.1` i port `12202` ostavite, osim ako je port zauzet.
3. Otvorite **Streams**. Ako je `Cloud: Microsoft 365` pauziran, pokrenite ga. Bez toga dashboard i alarmi ostaju prazni. Poruke koje stignu dok je pauziran ne ulaze u njega ni kasnije; za njih u sučelju koristite **Fetch old events again**.
4. U **System → Inputs** provjerite radi li `cloudlogs2gelf (GELF HTTP)`.
5. U cloudlogs2gelf kliknite **Save and test**. Očekivana poruka je `Graylog accepted the test message.`
6. U koraku 3 upišite **Tenant name**, čitljiv naziv firme koji se neće mijenjati, i kliknite **Start collecting**. Bez naziva sakupljanje čeka.

Prvi događaji mogu kasniti do 12 sati. U Graylogu odmah trebaju stizati poruke o stanju, svakih 5 minuta: `event_group:collector`.

Korisne pretrage:

| Što | Upit |
|---|---|
| Neuspjele prijave | `event_group:signin AND outcome:failure` |
| Točna lozinka, ali tražen još jedan korak (npr. MFA) | `event_group:signin AND outcome:interrupted` |
| Svi koraci jedne prijave | `correlation_id:"..."` |
| Prijave s jedne adrese | `src_ip:"203.0.113.45"` |
| Važne promjene | `_exists_:notable` |

Vrijeme poruke u Graylogu je vrijeme primitka. Stvarno vrijeme događaja je u polju `event_time`, u UTC-u.

Alarmi nemaju obavijest. Dodajte je u **Alerts → Event Definitions**. `cloudlogs2gelf: silent` se može oglasiti odmah nakon instalacije paketa, dok sakupljač još ne radi.

### Alarmi za aunox (neobavezno)

Paket sadrži i tri alarma za aunox: `aunox: attack`, `aunox: errors` i `aunox: silent`. Bez aunoxa prva dva miruju, a `aunox: silent` se instalira **isključen**. Uključite ga tek kad aunox (0.8.6 ili noviji) šalje poruke o stanju u ovaj Graylog. Ulaz za aunox nije u paketu, jer mora slušati na mreži: dodajte zaseban GELF HTTP ulaz, na drugom portu i s postavljenim *Authorization Header*.

## 6. Provjera i primjeri

U Graylogu izvezite pretragu `log_source:m365` kao CSV, sa svim poljima, i pokrenite:

```bash
python3 tools/graylog_report.py export.csv
```

Alat radi lokalno. Ispiše verziju, ishode prijava, kašnjenje i popunjenost polja, a u `primjeri.json` zapiše anonimizirane primjere poruka. Sam CSV sadrži osobne podatke, pa ga obrišite nakon provjere.

Popis svih polja: [POLJA.md](POLJA.md).

## Održavanje

| Radnja | Naredba |
|---|---|
| Ažuriranje | `git pull && sudo bash install.sh` |
| Log | `sudo docker compose logs cloudlogs2gelf` |
| Zaboravljena lozinka | `sudo docker compose exec cloudlogs2gelf python -m cloudlogs2gelf reset-password`, zatim `sudo docker compose restart` i novi kod iz loga |
| Uklanjanje aplikacije iz tenanta | `pwsh -File ./setup-m365.ps1 -Action Remove` |

**Certifikati** su u Docker volumenu `cloudlogs2gelf-data`, izvan imagea, pa ažuriranje ne prekida vezu. `docker compose down` ih čuva, a **`docker compose down -v` ih trajno briše**. Tada treba ponovno pokrenuti PS skriptu.

HTTPS certifikat se obnavlja pri pokretanju kontejnera ako mu je ostalo manje od 60 dana.

**Backup** sadrži privatni ključ, pa ga čuvajte kao lozinku:

```bash
sudo docker compose stop
sudo tar -czf cloudlogs2gelf-backup.tgz -C /var/lib/docker/volumes/cloudlogs2gelf-data/_data .
sudo chmod 600 cloudlogs2gelf-backup.tgz
sudo docker compose start
```

## Razvoj

```bash
python3 -m venv .venv && . .venv/bin/activate
pip install -r requirements-dev.txt
python -m pytest
```
