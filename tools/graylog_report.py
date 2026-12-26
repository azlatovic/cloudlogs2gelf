#!/usr/bin/env python3
"""Check a Graylog CSV export and write anonymized sample messages.

Export the search "log_source:m365" from Graylog as CSV, with all fields, then:

    python3 tools/graylog_report.py export.csv

Everything runs locally. The report prints only counts and times. The samples
file holds invented names, addresses and IDs. The same person or address gets
the same replacement in every sample.
"""

import csv
import json
import re
import sys
from collections import Counter
from datetime import datetime
from pathlib import Path
from statistics import median

NUMBERS = {"events_forwarded", "certificate_days_left"}
# Safe to show as they are.
OPEN = {
    "log_source", "event_group", "event_time", "operation", "outcome", "logon_error",
    "error_number", "notable", "result_status", "workload", "backfill", "collector_state",
    "collector_version", "events_forwarded", "certificate_days_left", "os", "browser",
    "user_agent", "timestamp",
}
IDS = {"tenant_id", "event_id", "user_id", "correlation_id", "app_id"}
KNOWN = OPEN | IDS | {"tenant", "user", "src_ip", "source", "message", "target", "details"}
DEFAULT_STREAM = "000000000000000000000001"
OUTPUT = "primjeri.json"


class Anonymizer:
    def __init__(self) -> None:
        self.known: dict[tuple[str, str], str] = {}
        self.counts: Counter = Counter()

    def _replace(self, kind: str, value: str, make) -> str:
        if (kind, value) not in self.known:
            self.counts[kind] += 1
            self.known[kind, value] = make(self.counts[kind])
        return self.known[kind, value]

    def field(self, name: str, value: str) -> str:
        if name in OPEN:
            return value
        if name in IDS:
            return self._replace("id", value, lambda n: f"00000000-0000-4000-8000-{n:012d}")
        if name == "user":
            if value == "Not Available":
                return value
            return self._replace("user", value.lower(), lambda n: f"korisnik{n}@example.com")
        if name == "src_ip":
            if ":" in value:
                return self._replace("ipv6", value, lambda n: f"2001:db8::{n:x}")
            return self._replace("ip", value, lambda n: f"203.0.113.{n}")
        if name == "tenant":
            return self._replace("tenant", value, lambda n: f"Primjer {n} d.o.o.")
        return "(uklonjeno)"

    def message(self, row: dict) -> dict:
        result = {}
        for name in sorted(KNOWN - {"message", "source"}):
            if row.get(name):
                value = self.field(name, row[name])
                result[name] = int(float(value)) if name in NUMBERS else value
        if row.get("event_group") == "collector":
            result["source"] = "graylog-host"
            result["message"] = (
                f"cloudlogs2gelf {row.get('collector_state')}: {row.get('events_forwarded')} new events"
            )
        else:
            result["source"] = result.get("tenant", "Primjer 1 d.o.o.")
            parts = (result.get(n) for n in ("operation", "user", "src_ip", "logon_error"))
            result["message"] = " ".join(part for part in parts if part)
        return result


def moment(text: str) -> datetime:
    return datetime.fromisoformat(text.replace("Z", "+00:00"))


def read(path: str) -> list[dict]:
    csv.field_size_limit(10_000_000)
    with open(path, encoding="utf-8-sig", newline="") as handle:
        rows = [row for row in csv.DictReader(handle) if row.get("log_source") == "m365"]
    for row in rows:
        row["_at"] = moment(row["event_time"] if row.get("event_time") else row["timestamp"])
    return sorted(rows, key=lambda row: row["_at"])


def pick(rows: list[dict]) -> dict[str, dict | None]:
    prompts: dict[str, dict] = {}
    pair = None
    for row in rows:
        link = row.get("correlation_id")
        if not link:
            continue
        if row.get("error_number") == "50074":
            prompts[link] = row
        elif row.get("outcome") == "success" and link in prompts:
            pair = (prompts[link], row)

    def first(test) -> dict | None:
        found = [row for row in rows if test(row)]
        return found[-1] if found else None

    after = pair[1] if pair else None
    return {
        "a_uspjesna_prijava": first(
            lambda r: r.get("outcome") == "success" and r is not after and r.get("src_ip")
        ),
        "b_neuspjeh_50126": first(lambda r: r.get("error_number") == "50126"),
        "c_interrupted_50074": pair[0] if pair else first(lambda r: r.get("error_number") == "50074"),
        "d_uspjeh_nakon_50074": after,
        "e_sakupljac": first(lambda r: r.get("event_group") == "collector"),
    }


def share(part: int, whole: int) -> str:
    return f"{part} od {whole}"


def span(seconds: float) -> str:
    return f"{seconds / 60:.0f} min"


def report(rows: list[dict]) -> None:
    status = [r for r in rows if r.get("event_group") == "collector"]
    events = [r for r in rows if r.get("event_group") not in ("collector", "test")]
    signins = [r for r in events if r.get("event_group") == "signin"]
    print(f"Poruka: {len(rows)} (događaja {len(events)}, stanja sakupljača {len(status)})")

    versions = list(dict.fromkeys(r.get("collector_version", "?") for r in status))
    print(f"Verzija: {', '.join(versions) or 'nema poruka sakupljača'}")
    if len(status) > 1:
        times = sorted(moment(r["timestamp"]) for r in status)
        gaps = [(b - a).total_seconds() for a, b in zip(times, times[1:])]
        print(f"Razmak poruka sakupljača: uobičajeno {span(median(gaps))}, najviše {span(max(gaps))}")

    print(f"Ishodi prijava: {dict(Counter(r.get('outcome') or 'nema' for r in signins))}")
    for name in ("tenant", "tenant_id", "event_time"):
        print(f"Polje {name}: {share(sum(bool(r.get(name)) for r in rows), len(rows))} poruka")
    for name in ("correlation_id", "src_ip"):
        print(f"Polje {name}: {share(sum(bool(r.get(name)) for r in signins), len(signins))} prijava")
    unnamed = sum(r.get("user") == "Not Available" for r in signins)
    print(f"Korisnik 'Not Available': {share(unnamed, len(signins))} prijava")
    print(f"Označeno backfill: {sum(r.get('backfill') == 'yes' for r in events)}")

    # Events from before the first status message were fetched in bulk, so their
    # delay says nothing about Microsoft.
    begin = min((r["_at"] for r in status), default=None)
    delays = sorted(
        (moment(r["timestamp"]) - r["_at"]).total_seconds()
        for r in events
        if begin and r["_at"] > begin and r.get("backfill") != "yes" and r.get("event_time")
    )
    if delays:
        high = delays[min(len(delays) - 1, int(len(delays) * 0.95))]
        print(f"Kašnjenje ({len(delays)} događaja): uobičajeno {span(median(delays))}, "
              f"95 % do {span(high)}, najviše {span(delays[-1])}")
    else:
        print("Kašnjenje: nema događaja nastalih nakon prve poruke sakupljača")

    if any(r.get("streams") for r in rows):
        kept = sum(DEFAULT_STREAM in r.get("streams", "") for r in rows)
        print(f"U Default Streamu: {share(kept, len(rows))} poruka")


def main() -> int:
    if len(sys.argv) != 2:
        print(__doc__)
        return 2
    rows = read(sys.argv[1])
    if not rows:
        print("U datoteci nema poruka s log_source:m365.")
        return 1
    report(rows)

    anonymizer = Anonymizer()
    chosen = pick(rows)
    samples = {name: anonymizer.message(row) for name, row in chosen.items() if row}
    text = json.dumps(samples, ensure_ascii=False, indent=2)

    # Last check: no original value may be left in the output.
    originals = {value for _, value in anonymizer.known} | {
        row[name] for row in chosen.values() if row for name in ("source",) if row.get(name)
    }
    leaked = [v for v in originals if re.search(rf"(?<![\w.]){re.escape(v)}(?![\w.])", text, re.I)]
    if leaked:
        print(f"Primjeri nisu zapisani: ostalo je izvornih vrijednosti ({len(leaked)}).")
        return 1
    Path(OUTPUT).write_text(text + "\n", encoding="utf-8")
    print(f"\nPrimjeri: {OUTPUT}")
    for name, row in chosen.items():
        print(f"  {name}: {'da' if row else 'NEMA u izvozu'}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
