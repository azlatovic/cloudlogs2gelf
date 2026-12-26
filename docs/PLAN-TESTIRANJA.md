# Plan testiranja

Prvo testni tenant, zatim produkcija. Produkcija ne počinje dok ne prođu svi testovi iz faze 2.

Ovaj repozitorij je javan. Rezultate zapisujte bez pravih korisnika, IP adresa, Tenant ID-a i ključeva.

## Faza 0: priprema testnog tenanta

Radi se s verzijom 0.1, prije razvoja povlačenja događaja. Upute: [INSTALACIJA.md](INSTALACIJA.md).

- [ ] Postoji administratorski račun s MFA-om (Global Administrator).
- [ ] Postoje dva testna korisnika, od kojih barem jedan ima Business Standard licencu.
- [ ] Audit log je uključen. Provjerava ga i po potrebi uključuje `setup-m365.ps1`.
- [ ] Zabilježeno je jesu li uključeni Security defaults.

**Ručna proba podataka**

- [ ] Testni korisnik se jednom uspješno prijavi i triput upiše krivu lozinku. Zabilježite vrijeme i svoju javnu IP adresu.
- [ ] Nakon nekoliko sati pokrenite `setup-m365.ps1 -Action Check`.
- [ ] Zapisi sadrže korisnika, IP adresu i razlog neuspjeha.

Zadnja točka odlučuje o cijelom projektu. Microsoftova dokumentacija navodi da je `ClientIP` za Entra događaje prazan, a objavljeni primjeri stvarnih prijava ga sadrže. Ako IP nedostaje, stajemo i mijenjamo pristup prije daljnjeg razvoja.

## Faza 1: instalacija na testu

- [ ] Kontejner se instalira s `sudo bash install.sh`.
- [ ] Prvi pristup sučelju traži kod iz loga.
- [ ] PS skripta prikaže ispravan tenant i napravi aplikaciju.
- [ ] Aplikacija u Entra ID-u ima samo `ActivityFeed.Read`.
- [ ] Drugo pokretanje skripte ne stvara duplikat.
- [ ] Content pack se instalira u Graylog bez greške.
- [ ] Test veze prolazi prema Microsoftu i Graylogu.

## Faza 2: testovi

| # | Radnja | Očekivano |
|---|---|---|
| 1 | Uspješna prijava | `outcome: success`, točan korisnik i IP |
| 2 | Tri krive lozinke | tri zapisa `outcome: failure`, s razlogom |
| 3 | Prijava s druge mreže, npr. mobitelom | druga IP adresa |
| 4 | Prijava nepostojećim korisnikom | zabilježiti pojavljuje li se i kako |
| 5 | Dodjela pa uklanjanje admin role testnom korisniku | dva zapisa i alarm |
| 6 | Reset lozinke | zapis `identity` |
| 7 | Nova aplikacija i pristanak | zapisi `application` i alarm |
| 8 | Inbox pravilo u webu i u Outlooku za Windows | oba zapisa, ili zabilježeno ograničenje |
| 9 | Prosljeđivanje pošte na sandučiću | zapis `exchange` i alarm |
| 10 | Graylog ugašen 30 minuta | nakon povratka nema rupe ni duplikata |
| 11 | Kontejner ugašen 24 sata | nakon povratka nema rupe ni duplikata |
| 12 | Kontejner obrisan i ponovno stvoren, isti volumen | radi bez nove PS skripte |
| 13 | Zamjena certifikata | nema prekida u povlačenju |
| 14 | Certifikat uklonjen iz Entra ID-a | jasna greška u sučelju i alarm |
| 15 | Kontejner zaustavljen | provjeriti okida li se alarm „nema poruka” |
| 16 | Mjerenje kašnjenja kroz 3 dana | zabilježen medijan i najveće kašnjenje |

Za testove 10 i 11 usporedite broj zapisa u Graylogu i u Purview portalu za isto razdoblje.

Prosljeđivanje, rolu i aplikaciju nakon testa uklonite.

## Faza 3: produkcija

**Uvjeti**

- [ ] Svi testovi su prošli ili su ograničenja prihvaćena.
- [ ] Alat je na testu radio 7 dana bez intervencije.
- [ ] U Graylogu ima dovoljno prostora, prema količini s testa preračunatoj na broj korisnika.
- [ ] Interno je dogovoreno tko smije vidjeti zapise i koliko se čuvaju. Zapisi sadrže osobne podatke, pa uključite osobu zaduženu za GDPR.

**Koraci**

- [ ] Nova instalacija s vlastitim volumenom i certifikatom. Ništa se ne kopira s testa.
- [ ] PS skripta prvo s `-WhatIf`, zatim stvarno pokretanje.
- [ ] Prvi tjedan alarmi samo za administratora, dok se ne podese pragovi.
- [ ] Backup volumena `/data`. Sadrži privatni ključ, pa ga čuvajte kao lozinku.

**Povratak na staro**

1. Zaustaviti kontejner.
2. Pokrenuti PS skriptu u načinu za uklanjanje.
3. Ukloniti content pack iz Grayloga.

Pošta, korisnici i prijave pritom nisu pogođeni, jer alat samo čita.
