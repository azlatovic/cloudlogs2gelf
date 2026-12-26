# cloudlogs2gelf

Forwards Microsoft 365 audit and sign-in logs to Graylog (GELF). Self-hosted, runs as a single container. More cloud sources may follow.

> **Status: early development.** Version 0.3 collects events and forwards them to Graylog. It is being tested on a first tenant and is not ready for production.

## What it does

See who tried to sign in to your Microsoft 365 tenant, from which IP address, and with what result, in the Graylog server you already run.

- Pulls audit events on a schedule and catches up after downtime
- Forwards sign-ins, user and role changes, app registrations and consents, tenant settings, and Exchange configuration changes
- Signs in to Microsoft with a certificate, so there is no client secret to store
- Generates a PowerShell script that registers the app in your tenant
- Generates a Graylog content pack with the input, stream, dashboard and alert definitions
- Has a small HTTPS admin interface for setup and status

## Requirements

- Microsoft 365 Business Standard. Other plans that include Audit (Standard) should work but are not yet tested.
- An administrator who can register an app and grant admin consent (needed once, during setup)
- Graylog 7.2 or newer
- Docker with Compose, on the Graylog server itself (the container uses the host network)
- PowerShell 7.2 or newer on any workstation, for the setup script
- Outbound HTTPS (443) to `login.microsoftonline.com` and `manage.office.com`

No inbound access from the internet is needed.

## Setup

On Ubuntu Server 24.04:

```bash
git clone https://github.com/azlatovic/cloudlogs2gelf.git
cd cloudlogs2gelf
sudo bash install.sh
```

1. Open the address the installer prints, enter the setup code, and set a password.
2. Download the PowerShell script, run it, and sign in as a tenant administrator.
3. Enter the Tenant ID and Client ID that the script prints, and run the connection test.
4. Download the content pack, install it in Graylog, and start its stream.
5. Test the Graylog connection, enter a tenant name, and start collecting.

More documentation, in Croatian: [installation](docs/INSTALACIJA.md), [message fields](docs/POLJA.md), [specification](docs/SPECIFIKACIJA.md), [test plan](docs/PLAN-TESTIRANJA.md).

After first activation, Microsoft can take up to 12 hours to deliver the first events.

## How it works

```
Microsoft 365  <--HTTPS--  cloudlogs2gelf  --GELF-->  Graylog
```

Events come from the Office 365 Management Activity API. The container's app has one permission, `ActivityFeed.Read`. It can read audit records. It cannot read mail or files, and it cannot change anything in the tenant.

## Limitations

- **Not real time.** Microsoft delivers events with a delay, and not always in order. Use this for monitoring and alerting, not for blocking attacks as they happen.
- **Seven-day window.** Microsoft does not return content older than 7 days, so a longer outage leaves a gap.
- **No risk scores or Conditional Access logs.** Those need Microsoft Entra ID P1 or P2.
- **One tenant** per installation.

## Privacy

Audit events contain personal data such as user names and IP addresses. How long they are kept is controlled by your Graylog index set. Never post real events, tenant IDs or keys in issues.

## Security

See [SECURITY.md](SECURITY.md) for how to report a vulnerability.

## License

[MIT](LICENSE)

Not affiliated with or endorsed by Microsoft or Graylog. Product names are trademarks of their respective owners.
