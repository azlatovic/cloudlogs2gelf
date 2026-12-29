# Security policy

## Reporting a vulnerability

Please do not open a public issue for a security problem.

Use **Security > Report a vulnerability** in this repository. The report stays private between you and the maintainer.

Include the version, the steps to reproduce, and the impact you see. Remove real user names, IP addresses, tenant IDs, tokens and keys first.

This is a small project maintained on a best-effort basis, so there is no guaranteed response time.

## Supported versions

Only the latest version receives security fixes.

## If a private key leaks

1. In the Microsoft Entra admin center, open the app registration and remove the certificate.
2. In `/opt/cloudlogs2gelf` run `docker compose down -v`, which deletes the old key and all settings, then install again and run the new setup script.
3. Review the app's service principal sign-ins, if your license shows them.

The app holds only the `ActivityFeed.Read` permission. A leaked key exposes audit records, including user names and IP addresses, but not mail or files.
