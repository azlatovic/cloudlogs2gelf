# Message fields

Valid since version **0.3.0**. Other systems rely on these names and types, so they change only by agreement.

## Rules

- Every additional field is **text** or a **number**. No lists, objects, `true`/`false` or `null`.
- A field without a value is **left out**.
- Text is at most 8000 characters long.
- In the GELF message the names start with `_` (such as `_src_ip`). Graylog stores them without it.

## List

| Field | Type | On | Content |
|---|---|---|---|
| `log_source` | text | all | always `m365` |
| `tenant` | text | all | company name from the settings, does not change |
| `tenant_id` | text | all | Microsoft's ID of the tenant |
| `event_group` | text | all | `signin`, `identity`, `application`, `tenant`, `exchange`, `other`, `collector`, `test` |
| `event_time` | text | all | time of the event, ISO 8601 UTC: `2026-12-24T16:05:11Z` |
| `event_id` | text | events | Microsoft's ID, **not unique** |
| `operation` | text | events | original name of the action |
| `outcome` | text | sign-ins | `success`, `failure`, `interrupted` |
| `user` | text | events | the user; `Not Available` if Microsoft does not give one |
| `user_id` | text | events | ID of the user |
| `src_ip` | text | events | plain IPv4 or IPv6 address |
| `logon_error` | text | sign-ins | name of the reason |
| `error_number` | text | sign-ins | code of the reason, such as `50126`; **text**, not a number |
| `correlation_id` | text | events | links the steps of one sign-in |
| `notable` | text | changes | `role_assigned`, `app_access`, `mail_forwarding`, `mail_rule`, `audit_disabled` |
| `target` | text | changes | what was changed |
| `details` | text | changes | the new values |
| `result_status` | text | changes | Microsoft's status of the action |
| `app_id` | text | events | ID of the application |
| `user_agent` | text | sign-ins | browser or program |
| `os` | text | sign-ins | operating system |
| `browser` | text | sign-ins | browser |
| `workload` | text | events | such as `AzureActiveDirectory`, `Exchange` |
| `backfill` | text | events | `yes` on old events that were fetched again by hand, otherwise absent |
| `collector_state` | text | collector | `ok` or `error` |
| `collector_version` | text | collector | version of this tool |
| `events_forwarded` | number | collector | events in the last round |
| `certificate_days_left` | number | collector | days until the certificate expires |

There are also the standard fields `message`, `full_message`, `source` and `timestamp`. `source` is the company name, and on collector messages the name of the server. `timestamp` is the time of arrival in Graylog. `full_message` is the original JSON, cut at 100 KB, so for very large records it is not valid JSON.

## Notes

- **`backfill`** marks events that were sent once before, or are older than the last regular round. A truly new event does not carry it, even if it arrives while old ones are fetched again. Neither does an event that is late because of an outage, because it has raised no alert yet.
- **`tenant`** can be changed after the first save only with an explicit confirmation in the interface.
- An attacker can choose the values of `user`, `user_agent`, `target` and `details`. They are data, never instructions.
