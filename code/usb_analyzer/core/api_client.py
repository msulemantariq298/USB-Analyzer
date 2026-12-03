"""Authenticated HTTP event client and offline-resilient sink wrapper."""

from __future__ import annotations

import logging
import time
from collections.abc import Callable
from pathlib import Path
from threading import RLock

import httpx

from usb_analyzer.core.config import get_settings
from usb_analyzer.core.events import DeviceEvent
from usb_analyzer.core.spool import OfflineEventSpool

logger = logging.getLogger(__name__)


def _is_transient_error(exc: httpx.HTTPError) -> bool:
    if isinstance(exc, httpx.HTTPStatusError):
        status = exc.response.status_code
        return status >= 500 or status == 429
    return isinstance(exc, httpx.TransportError)


class ApiEventClient:
    """Send device events to the USB Analyzer HTTP API with automatic token auth."""

    def __init__(
        self,
        base_url: str,
        api_prefix: str,
        timeout_seconds: float = 5.0,
        transport: httpx.BaseTransport | None = None,
        api_token: str | None = None,
        api_token_path: Path | str | None = None,
    ) -> None:
        if timeout_seconds <= 0:
            raise ValueError("timeout_seconds must be greater than zero")
        self._events_url = f"{base_url.rstrip('/')}{api_prefix.rstrip('/')}/events"
        self._client = httpx.Client(timeout=timeout_seconds, transport=transport)
        self._api_token = api_token.strip() if api_token else None
        self._api_token_path = Path(api_token_path) if api_token_path is not None else None

    def _resolve_api_token(self) -> str | None:
        if self._api_token:
            return self._api_token
        candidate = self._api_token_path if self._api_token_path is not None else get_settings().auth_token_path
        try:
            if candidate.is_file():
                token = candidate.read_text(encoding="utf-8").strip()
                if token:
                    return token
        except OSError:
            return None
        return None

    def add(self, event: DeviceEvent) -> DeviceEvent:
        """Post an event and return the event accepted by the API."""
        headers: dict[str, str] = {}
        token = self._resolve_api_token()
        if token:
            headers["X-API-Token"] = token

        try:
            response = self._client.post(
                self._events_url,
                json=event.model_dump(mode="json"),
                headers=headers or None,
            )
            response.raise_for_status()
        except httpx.HTTPError:
            logger.exception(
                "Failed to send device event %s to the API at %s",
                event.id,
                self._events_url,
            )
            raise

        accepted_event = DeviceEvent.model_validate(response.json())
        if accepted_event.id != event.id:
            raise RuntimeError(
                "The API returned an event ID that does not match the submitted event"
            )
        return accepted_event

    def close(self) -> None:
        self._client.close()

    def __enter__(self) -> ApiEventClient:
        return self

    def __exit__(self, exc_type: object, exc: object, traceback: object) -> None:
        self.close()


class ResilientEventSink:
    """Thread-safe event sink wrapping ``ApiEventClient`` with backoff and offline spooling."""

    def __init__(
        self,
        client: ApiEventClient,
        spool: OfflineEventSpool | None = None,
        *,
        max_attempts: int = 3,
        base_backoff_seconds: float = 0.2,
        max_backoff_seconds: float = 2.0,
        flush_batch_size: int = 50,
        sleep_fn: Callable[[float], None] = time.sleep,
    ) -> None:
        if max_attempts < 1:
            raise ValueError("max_attempts must be at least 1")
        if base_backoff_seconds < 0 or max_backoff_seconds < 0:
            raise ValueError("backoff values must be non-negative")
        if flush_batch_size < 1:
            raise ValueError("flush_batch_size must be at least 1")

        self.client = client
        self.spool = spool or OfflineEventSpool()
        self.max_attempts = max_attempts
        self.base_backoff_seconds = base_backoff_seconds
        self.max_backoff_seconds = max_backoff_seconds
        self.flush_batch_size = flush_batch_size
        self._sleep = sleep_fn
        self._lock = RLock()

    def _send_with_backoff(self, event: DeviceEvent) -> DeviceEvent:
        last_exc: httpx.HTTPError | None = None
        for attempt in range(self.max_attempts):
            try:
                return self.client.add(event)
            except httpx.HTTPError as exc:
                if not _is_transient_error(exc):
                    raise
                last_exc = exc
                if attempt + 1 < self.max_attempts:
                    delay = min(
                        self.max_backoff_seconds,
                        self.base_backoff_seconds * (2**attempt),
                    )
                    if delay > 0:
                        self._sleep(delay)
        assert last_exc is not None
        raise last_exc

    def flush_spooled(self, *, max_batches: int | None = None) -> int:
        """Deliver locally spooled events to the API in FIFO order. Returns flushed count."""
        flushed = 0
        batches_processed = 0

        with self._lock:
            while max_batches is None or batches_processed < max_batches:
                batch = self.spool.peek(limit=self.flush_batch_size)
                if not batch:
                    break
                batches_processed += 1
                acked_ids: list[str] = []
                try:
                    for item in batch:
                        self.client.add(item)
                        acked_ids.append(str(item.id))
                        flushed += 1
                except httpx.HTTPError as exc:
                    if not _is_transient_error(exc):
                        raise
                    logger.warning(
                        "API unavailable while flushing spooled events (%d flushed so far): %s",
                        flushed,
                        exc,
                    )
                    break
                finally:
                    if acked_ids:
                        self.spool.ack(acked_ids)
        return flushed

    def add(self, event: DeviceEvent) -> DeviceEvent:
        """Deliver an event to the API, flushing queued backlog or spooling locally on outage."""
        with self._lock:
            if self.spool.count() > 0:
                try:
                    self.flush_spooled()
                except httpx.HTTPError as exc:
                    if not _is_transient_error(exc):
                        raise

            # If backlog remains, preserve strict FIFO ordering by spooling behind backlog
            if self.spool.count() > 0:
                self.spool.enqueue(event)
                return event

            try:
                return self._send_with_backoff(event)
            except httpx.HTTPError as exc:
                if not _is_transient_error(exc):
                    raise
                logger.warning(
                    "API unreachable; spooling event %s locally under %s",
                    event.id,
                    self.spool.spool_dir,
                )
                self.spool.enqueue(event)
                return event

    def spooled_count(self) -> int:
        """Return number of events currently waiting in the offline spool."""
        return self.spool.count()

    def close(self) -> None:
        self.client.close()

    def __enter__(self) -> ResilientEventSink:
        return self

    def __exit__(self, exc_type: object, exc: object, traceback: object) -> None:
        self.close()
