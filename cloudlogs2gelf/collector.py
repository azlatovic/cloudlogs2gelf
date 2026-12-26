"""The scheduled job: fetch new audit content and forward it to Graylog.

Rules that keep the data complete:
- A blob counts as done only after Graylog accepted all of its events.
- The position moves forward only when every blob before it is done.
- Sent events are remembered, so a repeated blob does not create duplicates.
"""

import logging
import socket
from collections.abc import Callable
from datetime import datetime, timedelta, timezone
from threading import Event, Lock, Thread

from . import __version__, events
from .certs import CertPair
from .feed import Feed, FeedError
from .gelf import DEFAULT_URL, GelfError, GelfRejected, GelfSender
from .store import Store

log = logging.getLogger("cloudlogs2gelf")

INTERVAL = 300
WINDOW = timedelta(hours=24)  # The most one request may cover.
OVERLAP = timedelta(hours=2)
RETENTION = timedelta(days=7) - timedelta(minutes=10)
SUBSCRIBE_PAUSE = timedelta(minutes=16)  # Microsoft allows one start per 15 minutes.
GONE = {"AF20050", "AF20051", "AF20052"}  # This content can never be fetched.


def utcnow() -> datetime:
    return datetime.now(timezone.utc).replace(microsecond=0)


def enabled_groups(store: Store) -> set[str]:
    stored = store.get("groups")
    if stored is None:
        return set(events.GROUPS)
    return {name for name in stored.split(",") if name in events.GROUPS}


class Collector:
    def __init__(
        self,
        store: Store,
        pair: CertPair,
        feed_factory: Callable[..., Feed] = Feed,
        sender_factory: Callable[[str], GelfSender] = GelfSender,
        now: Callable[[], datetime] = utcnow,
    ):
        self.store, self.pair, self.now = store, pair, now
        self.feed_factory, self.sender_factory = feed_factory, sender_factory
        self.host = socket.gethostname()
        self._wake = Event()
        self._stop = Event()
        self._running = Lock()
        self._thread: Thread | None = None

    # Life cycle

    def start(self) -> None:
        self._thread = Thread(target=self._loop, name="collector", daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()
        self._wake.set()
        if self._thread:
            self._thread.join(timeout=8)

    def run_soon(self) -> None:
        self._wake.set()

    @property
    def active(self) -> bool:
        return self.store.get("collect") == "1"

    @property
    def busy(self) -> bool:
        return self._running.locked()

    def _loop(self) -> None:
        while not self._stop.is_set():
            self._wake.clear()
            if self.active:
                try:
                    self.run_once()
                except Exception:  # The job must survive any surprise.
                    log.exception("Unexpected error in the collector")
                    self.store.set(last_error="Unexpected error. See the container log.")
            self._wake.wait(INTERVAL)

    # One round

    def run_once(self) -> bool:
        with self._running:
            return self._round()

    def _round(self) -> bool:
        started = self.now()
        if self.store.get("refetch_days"):
            # Requested in the interface. Done here, never in the middle of a round.
            self._start_refetch(self.store.get("refetch_days"))
        sender = self.sender_factory(self.store.get("gelf_url", DEFAULT_URL))
        groups = enabled_groups(self.store)
        problems: list[str] = []
        sent = 0
        try:
            if not self.store.get("source_name"):
                raise FeedError("Enter the tenant name in step 3. Collection waits for it.")
            feed = self.feed_factory(
                self.pair,
                self.store.get("m365_tenant_id", ""),
                self.store.get("m365_client_id", ""),
                self._stop.wait,
            )
            types = events.content_types(groups)
            active = feed.enabled_types() if types else set()
            for content_type in types:
                if self._stop.is_set():
                    break
                try:
                    if content_type not in active and not self._subscribe(feed, content_type):
                        continue
                    sent += self._collect(feed, sender, content_type, groups)
                except FeedError as error:
                    problems.append(f"{content_type}: {error}")
        except FeedError as error:
            problems.append(str(error))
        except GelfError as error:
            problems.append(str(error))

        self.store.set(last_run=started.isoformat(), last_error=" ".join(problems))
        if not problems:
            self.store.set(last_success=started.isoformat())
            self.store.forget_before((started - timedelta(days=10)).isoformat())
        for problem in problems:
            log.warning("%s", problem)
        self._report(sender, problems, sent)
        return not problems

    def _start_refetch(self, days: str) -> None:
        """Read old content again. What was due before now will be marked as backfill."""
        for content_type in (events.ENTRA, events.EXCHANGE):
            position = self.store.get(f"position:{content_type}")
            until = datetime.fromisoformat(position) - OVERLAP if position else self.now()
            key = f"backfill_until:{content_type}"
            self.store.set(**{key: max(until.isoformat(), self.store.get(key, ""))})
            self.store.delete(f"position:{content_type}")
        self.store.new_generation()
        self.store.set(first_look_days=days)
        self.store.delete("refetch_days")

    def _is_old(self, content_type: str, blob: dict, window_start: datetime) -> bool:
        """True for content that an earlier round already covered, sent or not."""
        until = self.store.get(f"backfill_until:{content_type}")
        if not until:
            return False
        try:
            created = datetime.fromisoformat(blob["contentCreated"])
        except (KeyError, TypeError, ValueError):
            created = window_start
        if created.tzinfo is None:
            created = created.replace(tzinfo=timezone.utc)
        return created < datetime.fromisoformat(until)

    def _subscribe(self, feed: Feed, content_type: str) -> bool:
        key = f"subscribed:{content_type}"
        last = self.store.get(key)
        if last and self.now() - datetime.fromisoformat(last) < SUBSCRIBE_PAUSE:
            return False
        self.store.set(**{key: self.now().isoformat()})
        feed.subscribe(content_type)
        log.info("Subscription started for %s", content_type)
        return True

    def _collect(self, feed: Feed, sender: GelfSender, content_type: str, groups: set[str]) -> int:
        now = self.now()
        floor = now - RETENTION
        key = f"position:{content_type}"
        stored = self.store.get(key)
        if stored:
            position = datetime.fromisoformat(stored)
            if position < floor:
                gap = f"{content_type}: no data from {position:%Y-%m-%d %H:%M} to {floor:%Y-%m-%d %H:%M} UTC."
                log.error("Gap: %s", gap)
                self.store.set(last_gap=gap)
                position = floor
            start = max(position - OVERLAP, floor)
        else:
            days = timedelta(days=int(self.store.get("first_look_days", "1")))
            start = max(now - days, floor)

        sent = 0
        while start < now:
            end = min(start + WINDOW, now)
            for blob in feed.blobs(content_type, start, end):
                if self._stop.is_set():
                    return sent
                if self.store.blob_done(blob["contentId"]):
                    continue
                try:
                    records = feed.records(blob["contentUri"])
                except FeedError as error:
                    if error.code not in GONE:
                        raise
                    log.error("Content is no longer available: %s", error)
                    self.store.set(last_gap=f"{content_type}: {error}")
                    records = []
                old = self._is_old(content_type, blob, start)
                sent += self._forward(sender, content_type, records, groups, old)
                self.store.finish_blob(blob["contentId"], now.isoformat())
            self.store.set(**{key: end.isoformat()})
            start = end
        return sent

    def _forward(
        self,
        sender: GelfSender,
        content_type: str,
        records: list[dict],
        groups: set[str],
        old: bool,
    ) -> int:
        done: dict[str, None] = {}  # Ordered, with a fast lookup.
        sent = 0
        tenant, tenant_id = self.store.get("source_name", ""), self.store.get("m365_tenant_id", "")
        # First all names, because the record without a name may come first.
        self.store.remember_users(dict(filter(None, map(events.known_user, records))))
        try:
            for record in records:
                group = events.classify(content_type, record)
                identifier = events.fingerprint(record)
                if group not in groups or identifier in done:
                    continue
                state = self.store.event_state(identifier)
                if state == "sent":
                    continue
                backfill = old or state == "earlier"
                try:
                    message = events.to_gelf(
                        record, group, tenant, tenant_id, backfill, self.store.user_name
                    )
                    sender.send(message)
                    sent += 1
                except GelfRejected as error:
                    log.error("Event %s skipped: %s", record.get("Id"), error)
                    self.store.add("events_skipped", 1)
                done[identifier] = None
        finally:
            # Also after a failure, so the next try does not repeat these.
            self.store.remember_events(list(done), self.now().isoformat())
            self.store.add("events_sent", sent)
        return sent

    def _report(self, sender: GelfSender, problems: list[str], sent: int) -> None:
        """Tell Graylog how the collector is doing, so silence can raise an alert."""
        state = "error" if problems else "ok"
        message = events.build(
            self.host,
            f"cloudlogs2gelf {state}: " + (" ".join(problems) or f"{sent} new events"),
            {
                "log_source": "m365",
                "tenant": self.store.get("source_name"),
                "tenant_id": self.store.get("m365_tenant_id"),
                "event_group": "collector",
                "event_time": events.iso_utc(self.now()),
                "collector_state": state,
                "collector_version": __version__,
                "events_forwarded": sent,
                "certificate_days_left": self.pair.days_left,
            },
        )
        try:
            sender.send(message)
        except (GelfError, GelfRejected) as error:
            log.warning("Status message not sent: %s", error)
