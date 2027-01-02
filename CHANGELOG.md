# Changelog

## 0.4.0 - 2027-01-02
- Update from the page: "Updates" at the bottom looks for a newer version on a click, shows what it changes, and installs it. Nothing is updated by itself. The container gets no rights on the server; a small service of the server does the work, with the same installer as before.
- After this update: run the installation command once by hand, it sets that service up. Nothing to change in Graylog.

## 0.3.4 - 2027-01-02
- Change the password on the page, or with `set-password` on the command line. Both sign everyone else out.

## 0.3.3 - 2026-12-29
- Mail for the alerts of the content pack, sent by Graylog.
