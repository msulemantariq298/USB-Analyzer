import hashlib
import math
import secrets
import time
from collections import deque
from dataclasses import dataclass, field
from typing import Any, NamedTuple


class KeystrokeMetric(NamedTuple):
    timestamp: float
    key_token: str


@dataclass
class InjectionAlert:
    """Alert generated when typing dynamics exceed human biological limits."""

    detected_at: float
    keystroke_count: int
    duration_seconds: float
    characters_per_second: float
    average_iki_ms: float
    std_dev_iki_ms: float
    is_robotic: bool
    summary: str
    distinct_key_transitions: int = 0
    distinct_keys: int = 0
    confidence: float = 0.0
    device_attribution_method: str = "unattributed"
    evidence: dict[str, Any] = field(default_factory=dict)


class KeystrokeDynamicsTracker:
    """Analyzes inter-keystroke intervals (IKIs) to detect automated BadUSB injection.

    Privacy invariant: incoming key identifiers are hashed immediately with an
    ephemeral per-session salt so plaintext typed characters are never stored or logged.
    """

    def __init__(
        self,
        window_size: int = 15,
        burst_threshold_cps: float = 22.0,
        max_avg_iki_ms: float = 45.0,
        robotic_std_dev_ms: float = 8.0,
        min_distinct_transitions: int = 3,
        min_distinct_keys: int = 2,
        attribution_method: str = "unattributed",
    ) -> None:
        self.window_size = window_size
        self.burst_threshold_cps = burst_threshold_cps
        self.max_avg_iki_ms = max_avg_iki_ms
        self.robotic_std_dev_ms = robotic_std_dev_ms
        self.min_distinct_transitions = min_distinct_transitions
        self.min_distinct_keys = min_distinct_keys
        self.attribution_method = attribution_method
        self._salt = secrets.token_bytes(16)
        self._history: deque[KeystrokeMetric] = deque(maxlen=window_size)
        self._last_alert_time: float = 0.0

    def _matches_short_robotic_burst(self) -> bool:
        """Detect compressed ultra-robotic short payloads (8-14 distinct keys at <=12ms IKI)."""
        if len(self._history) < 8:
            return False
        tail = list(self._history)[-8:]
        tail_span = max(0.001, tail[-1].timestamp - tail[0].timestamp)
        tail_ikis = [(tail[i].timestamp - tail[i - 1].timestamp) * 1000.0 for i in range(1, len(tail))]
        tail_avg = sum(tail_ikis) / len(tail_ikis)
        tail_std = math.sqrt(sum((x - tail_avg) ** 2 for x in tail_ikis) / len(tail_ikis))
        tail_transitions = sum(1 for i in range(1, len(tail)) if tail[i].key_token != tail[i - 1].key_token)
        return tail_avg <= 12.0 and tail_std <= 3.0 and tail_transitions >= 6 and (len(tail) / tail_span) >= 75.0

    def _hash_key_token(self, key: str) -> str:
        digest = hashlib.blake2b(
            self._salt + key.encode("utf-8", errors="replace"),
            digest_size=8,
        ).hexdigest()
        return digest

    def record_keystroke(
        self,
        key: str = "key",
        timestamp: float | None = None,
        *,
        is_auto_repeat: bool = False,
        attribution_method: str | None = None,
    ) -> InjectionAlert | None:
        """Record a keystroke timing event and evaluate sliding window for injection attacks."""
        if is_auto_repeat:
            return None

        ts = timestamp if timestamp is not None else time.monotonic()
        token = self._hash_key_token(key)
        self._history.append(KeystrokeMetric(timestamp=ts, key_token=token))

        if len(self._history) < self.window_size and not self._matches_short_robotic_burst():
            return None

        metrics = list(self._history)
        span = max(0.001, metrics[-1].timestamp - metrics[0].timestamp)
        cps = len(metrics) / span
        ikis_ms = [
            (metrics[i].timestamp - metrics[i - 1].timestamp) * 1000.0
            for i in range(1, len(metrics))
        ]
        avg_iki = sum(ikis_ms) / len(ikis_ms)
        variance = sum((x - avg_iki) ** 2 for x in ikis_ms) / len(ikis_ms)
        std_dev = math.sqrt(variance)
        is_robotic = std_dev <= self.robotic_std_dev_ms

        distinct_keys = len({item.key_token for item in metrics})
        distinct_transitions = sum(
            1
            for idx in range(1, len(metrics))
            if metrics[idx].key_token != metrics[idx - 1].key_token
        )

        # Eliminate false positives from holding down a single key (OS typematic auto-repeat)
        if distinct_transitions < self.min_distinct_transitions or distinct_keys < self.min_distinct_keys:
            return None

        short_burst = len(metrics) < self.window_size and self._matches_short_robotic_burst()
        speed_exceeded = short_burst or cps >= self.burst_threshold_cps or (
            avg_iki <= self.max_avg_iki_ms and len(metrics) >= 10
        )
        if not speed_exceeded:
            return None

        if ts - self._last_alert_time < 1.0:
            return None
        self._last_alert_time = ts

        confidence = 0.65
        if cps >= 80.0:
            confidence += 0.15
        elif cps >= 40.0:
            confidence += 0.10
        if is_robotic:
            confidence += 0.10
        if distinct_transitions >= 6:
            confidence += 0.08
        confidence = round(min(0.98, confidence), 2)

        method = attribution_method or self.attribution_method
        evidence: dict[str, Any] = {
            "cps": round(cps, 2),
            "avg_iki_ms": round(avg_iki, 2),
            "std_dev_ms": round(std_dev, 2),
            "duration_ms": round(span * 1000.0, 2),
            "keystroke_count": len(self._history),
            "distinct_key_transitions": distinct_transitions,
            "distinct_keys": distinct_keys,
            "is_robotic": is_robotic,
            "confidence": confidence,
            "device_attribution_method": method,
        }

        alert = InjectionAlert(
            detected_at=ts,
            keystroke_count=len(self._history),
            duration_seconds=round(span, 4),
            characters_per_second=round(cps, 1),
            average_iki_ms=round(avg_iki, 2),
            std_dev_iki_ms=round(std_dev, 2),
            is_robotic=is_robotic,
            summary=(
                f"BadUSB injection detected: {round(cps, 1)} chars/sec "
                f"(avg IKI {round(avg_iki, 1)}ms, std dev {round(std_dev, 1)}ms, "
                f"{distinct_transitions} key transitions, "
                f"{'robotic cadence' if is_robotic else 'high-speed burst'})"
            ),
            distinct_key_transitions=distinct_transitions,
            distinct_keys=distinct_keys,
            confidence=confidence,
            device_attribution_method=method,
            evidence=evidence,
        )
        self._history.clear()
        return alert

    def reset(self) -> None:
        self._history.clear()
        self._last_alert_time = 0.0
