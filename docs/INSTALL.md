# Installation

You need:

- Ubuntu Server 24.04 or 26.04 with Graylog 7.2 or newer on it, installed directly or in Docker, and `sudo`
- a computer with PowerShell 7.2 or newer and a browser
- a Global Administrator account of the tenant
- outbound HTTPS (443) from the server: during installation to GitHub, Docker Hub, PyPI and the Ubuntu repositories, later only to `login.microsoftonline.com` and `manage.office.com`

## 1. Server

```bash
curl -fsSL https://raw.githubusercontent.com/azlatovic/cloudlogs2gelf/main/install.sh | sudo bash
```

This installs Docker if there is none, builds the image and starts the container from `/opt/cloudlogs2gelf`. An existing Docker is left as it is. At the end it prints the address and a code:

```
  Open:       https://192.0.2.5:8443
  Setup code: ABCD-EFGH-IJKL-MNOP
```

Another address or port: add `-s -- 192.0.2.5 9443` after `bash`.

**Through an SSH tunnel,** if the interface should not be open to the network:

```bash
curl -fsSL https://raw.githubusercontent.com/azlatovic/cloudlogs2gelf/main/install.sh | sudo bash -s -- 127.0.0.1   # on the server
ssh -L 8443:127.0.0.1:8443 user@server                                                                              # on your computer
```

Then open `https://localhost:8443`. If the server has a public address, use the tunnel.

## 2. First visit

1. Open the printed address. The browser warns about the self-signed certificate. That is expected.
2. Enter the code and set a password of at least 12 characters.
3. Download `setup-m365.ps1`.

## 3. Microsoft 365

On the computer that has the script:

```powershell
pwsh -ExecutionPolicy Bypass -File ./setup-m365.ps1 -WhatIf   # only shows what would change
pwsh -ExecutionPolicy Bypass -File ./setup-m365.ps1           # does it
```

The script asks before it installs Microsoft's modules, shows the name of the tenant and asks for confirmation. You sign in twice: for the app and for the audit log. A new tenant may need `Enable-OrganizationCustomization` first; the script asks, and it cannot be undone.

**Without a browser,** add `-DeviceCode`. The script prints a code, and you confirm the sign-in on any device. Some tenants block this kind of sign-in.

Enter the Tenant ID and the Client ID in step 1 of the interface and click **Save and test**. Expected: `Connected. The app can read the audit feed.` A new permission can take a few minutes, so repeat the test if needed.

## 4. Graylog

1. In step 2 of the interface download the content pack.
2. In Graylog open **System → Content Packs**, upload the file and install it. Keep the suggested address and port unless the port is taken. The address is `127.0.0.1` when Graylog runs directly on the server and `0.0.0.0` when it runs in a container.
3. Open **Streams** and start `Cloud: Microsoft 365`. Messages that arrive while it is paused never enter it; for those use **Fetch old events again**.
4. In **System → Inputs**, `cloudlogs2gelf (GELF HTTP)` must be running.
5. In step 2 of the interface click **Save and test**. Expected: `Graylog accepted the test message.`
6. In step 3 enter the **tenant name**, a readable company name that will not change, and click **Start collecting**.

If Graylog runs in a container of your own, publish the port for this server only: `127.0.0.1:12202:12202/tcp`. A Graylog installed by aunox has this already.

The first events can take up to 12 hours. Status messages must arrive at once, every 5 minutes: `event_group:collector`.

| What | Query |
|---|---|
| Failed sign-ins | `event_group:signin AND outcome:failure` |
| Right password, one more step asked (such as MFA) | `event_group:signin AND outcome:interrupted` |
| All steps of one sign-in | `correlation_id:"..."` |
| Sign-ins from one address | `src_ip:"203.0.113.45"` |
| Important changes | `_exists_:notable` |

The time of a message in Graylog is the time of arrival. The time of the event is in `event_time`, in UTC.

**Alerts by mail.** Enter the recipients in step 2 before you download the content pack. The alerts then come with a mail notification. Graylog sends the mail, so it needs a mail server: `transport_email_*` in its `server.conf`, or `sudo bash /opt/aunox/deploy/mail.sh` if aunox installed it. Without recipients the alerts have no notification; add your own in **Alerts → Event Definitions**. Recipients can be changed later in **Alerts → Notifications**. `cloudlogs2gelf: silent` can fire right after the pack is installed, while the collector is not running yet.

**With aunox:** aunox brings its own alerts (its Settings, **Send alarms**). It also reports password guessing against Microsoft 365. Disable the two alerts `M365: many failed sign-ins ...` then, or the same attack is mailed twice.

## 5. Do sign-ins carry an IP address?

Sign in with a test user once correctly and three times with a wrong password. A few hours later:

```powershell
pwsh -ExecutionPolicy Bypass -File ./setup-m365.ps1 -Action Check
```

It prints only counts. `with IP address` must be more than zero.

A closer look: export the search `log_source:m365` from Graylog as CSV with all fields and run `python3 tools/graylog_report.py export.csv`. It works locally, prints outcomes and delays, and writes anonymized samples to `samples.json`. The CSV holds personal data, so delete it afterwards.

## Maintenance

**Updating from 0.3.2 or older, with alerts:** the content pack changed. In Graylog uninstall the old pack and install the new one. This removes and creates the input too, so do both in one go. The alerts `aunox: ...` are gone from this pack; take them from aunox.

Run the `docker compose` commands in `/opt/cloudlogs2gelf`.

| Task | Command |
|---|---|
| Update | on the page, **Updates** at the bottom, or the same command as for the installation |
| No updates from the page | `sudo systemctl disable --now cloudlogs2gelf-update.path` and `sudo rm /var/lib/cloudlogs2gelf-update/status/ready`. The installation command sets it up again |
| Log of the last update | `sudo less /var/log/cloudlogs2gelf-update.log` |
| Log | `sudo docker compose logs cloudlogs2gelf` |
| Change the password | on the page, **Change password** at the bottom |
| Forgotten password | `sudo docker compose exec cloudlogs2gelf python -m cloudlogs2gelf set-password`, it asks for a new one |
| Remove the app from the tenant | `pwsh -File ./setup-m365.ps1 -Action Remove` |

**Certificates** are in the Docker volume `cloudlogs2gelf-data`, outside the image, so an update does not break the connection. `docker compose down` keeps them, **`docker compose down -v` deletes them for good**, and the PowerShell script must be run again. The certificate for Microsoft 365 is valid for 2 years; the interface warns 60 days before.

**A backup** holds the private key, so keep it like a password:

```bash
sudo docker compose stop
sudo tar -czf cloudlogs2gelf-backup.tgz -C /var/lib/docker/volumes/cloudlogs2gelf-data/_data .
sudo chmod 600 cloudlogs2gelf-backup.tgz
sudo docker compose start
```

## Development

```bash
python3 -m venv .venv && . .venv/bin/activate
pip install -r requirements-dev.txt
python -m pytest
```
