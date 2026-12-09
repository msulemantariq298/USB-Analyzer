"""Keystroke-timing analysis for BadUSB / Rubber Ducky injection detection.

Privacy invariant: only timing statistics are kept. Key identifiers are hashed with an
ephemeral per-tracker salt on arrival (used solely to count distinct keys/transitions,
which filters out typematic auto-repeat). No key value is stored, logged or returned.

Confidence model
================
A verdict is produced only when several *independent* signals agree. High typing
speed alone, or a single short burst alone, never yields a high-confidence verdict.

Signals over the sliding window (default 15 key-downs, auto-repeat excluded):

* **rate** — mean inter-key interval (IKI) <= 45 ms or >= 22 chars/s. Fast human
  typists sustain ~8-12 chars/s (100-140 WPM) and peak at roughly 15-20 chars/s on
  short familiar digraph runs, so 22 chars/s over a full window is at or beyond the human
  ceiling. On its own this is only *low* confidence (fast typists, rollover) and is
  not reported.
* **cadence** — robotic timing consistency: IKI standard deviation <= 8 ms OR
  coefficient of variation (std/mean) <= 0.20. Human IKI CV is typically 0.3-0.6 even
  for expert typists; injectors emit keys on a fixed schedule (USB poll interval or
  scripted delay), so their spread is tiny. The absolute 8 ms bound covers very fast
  injection where OS message scheduling jitter inflates CV.
* **extreme rate** — mean IKI <= 12 ms (>= 80 chars/s): physically impossible for a
  human across distinct keys except in simultaneous NKRO chords.
* **sustained burst length** — >= 15 consecutive key-downs with no gap > 60 ms. NKRO
  chords (steno, gaming) are fast but come in bursts of a few keys separated by
  100+ ms pauses, so they never form a sustained run.
* **key diversity** — >= 6 distinct key transitions for high confidence (>= 3 to be
  considered at all). Holding one key down (typematic repeat) never qualifies.

Verdict levels:

* ``high`` (score >= 0.85): rate + sustained burst (>= window) + diversity (>= 6) + no
  gap > 60 ms + (cadence OR extreme rate). Eligible for automatic containment
  (subject to policy: device context, console enrollment and mode — see
  ``PolicyEngine._injection_gate``).
* ``medium`` (0.60-0.79): rate + cadence on a short burst (8-14 keys), or a long
  extreme-rate run without robotic cadence. Alert only — never auto-blocks.
* ``low``: rate only. Not reported.

Barcode scanners in keyboard-emulation mode *are* robotic and legitimately reach
``high``; they are handled by context (enrolled console devices and strong-identity
whitelist entries are never automatically contained), not by weakening detection.
"""

import hashlib
import math
import secrets
import time
from collections import deque
from dataclasses import dataclass, field
from typing import Any, NamedTuple

_LEVEL_RANK = {"none": 0, "low": 1, "medium": 2, "high": 3}


class KeystrokeMetric(NamedTuple):
    timestamp: float
    key_token: str


@dataclass
class InjectionAlert:
    """Alert generated when typing dynamics indicate automated keystroke injection."""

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
    confidence_level: str = "medium"
    signals: dict[str, bool] = field(default_factory=dict)
    burst_length: int = 0
    coefficient_of_variation: float = 0.0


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
        *,
        robotic_cv: float = 0.20,
        short_burst_min_keys: int = 8,
        burst_gap_ms: float = 60.0,
        extreme_avg_iki_ms: float = 12.0,
        high_min_transitions: int = 6,
        alert_cooldown_seconds: float = 1.0,
    ) -> None:
        self.window_size = max(short_burst_min_keys, window_size)
        self.burst_threshold_cps = burst_threshold_cps
        self.max_avg_iki_ms = max_avg_iki_ms
        self.robotic_std_dev_ms = robotic_std_dev_ms
        self.min_distinct_transitions = min_distinct_transitions
        self.min_distinct_keys = min_distinct_keys
        self.attribution_method = attribution_method
        self.robotic_cv = robotic_cv
        self.short_burst_min_keys = short_burst_min_keys
        self.burst_gap_ms = burst_gap_ms
        self.extreme_avg_iki_ms = extreme_avg_iki_ms
        self.high_min_transitions = high_min_transitions
        self.alert_cooldown_seconds = alert_cooldown_seconds
        self._salt = secrets.token_bytes(16)
        self._history: deque[KeystrokeMetric] = deque(maxlen=self.window_size)
        self._last_alert_time: float = float("-inf")
        self._last_alert_rank: int = 0
        self._burst_run: int = 0
        self._last_ts: float | None = None

    def tuning(self) -> dict[str, Any]:
        """Return the thresholds so derived per-device trackers can be built identically."""
        return {
            "window_size": self.window_size,
            "burst_threshold_cps": self.burst_threshold_cps,
            "max_avg_iki_ms": self.max_avg_iki_ms,
            "robotic_std_dev_ms": self.robotic_std_dev_ms,
            "min_distinct_transitions": self.min_distinct_transitions,
            "min_distinct_keys": self.min_distinct_keys,
            "robotic_cv": self.robotic_cv,
            "short_burst_min_keys": self.short_burst_min_keys,
            "burst_gap_ms": self.burst_gap_ms,
            "extreme_avg_iki_ms": self.extreme_avg_iki_ms,
            "high_min_transitions": self.high_min_transitions,
            "alert_cooldown_seconds": self.alert_cooldown_seconds,
        }

    def _hash_key_token(self, key: str) -> str:
        return hashlib.blake2b(
            self._salt + key.encode("utf-8", errors="replace"),
            digest_size=8,
        ).hexdigest()

    def record_keystroke(
        self,
        key: str = "key",
        timestamp: float | None = None,
        *,
        is_auto_repeat: bool = False,
        attribution_method: str | None = None,
    ) -> InjectionAlert | None:
        """Record a key-down timing event and evaluate the window for injection."""
        if is_auto_repeat:
            return None

        ts = timestamp if timestamp is not None else time.monotonic()
        if self._last_ts is not None and (ts - self._last_ts) * 1000.0 <= self.burst_gap_ms:
            self._burst_run += 1
        else:
            self._burst_run = 1
        self._last_ts = ts
        self._history.append(KeystrokeMetric(timestamp=ts, key_token=self._hash_key_token(key)))

        n = len(self._history)
        if n < self.short_burst_min_keys:
            return None

        metrics = list(self._history)
        span = max(0.001, metrics[-1].timestamp - metrics[0].timestamp)
        cps = n / span
        ikis_ms = [(metrics[i].timestamp - metrics[i - 1].timestamp) * 1000.0 for i in range(1, n)]
        avg_iki = sum(ikis_ms) / len(ikis_ms)
        std_dev = math.sqrt(sum((x - avg_iki) ** 2 for x in ikis_ms) / len(ikis_ms))
        cv = std_dev / avg_iki if avg_iki > 0 else 0.0
        max_iki = max(ikis_ms)

        distinct_keys = len({item.key_token for item in metrics})
        distinct_transitions = sum(1 for i in range(1, n) if metrics[i].key_token != metrics[i - 1].key_token)
        # Typematic auto-repeat / single held key never counts as injection.
        if distinct_transitions < self.min_distinct_transitions or distinct_keys < self.min_distinct_keys:
            return None

        rate = cps >= self.burst_threshold_cps or avg_iki <= self.max_avg_iki_ms
        if not rate:
            return None
        cadence = std_dev <= self.robotic_std_dev_ms or cv <= self.robotic_cv
        extreme_rate = avg_iki <= self.extreme_avg_iki_ms
        sustained = max_iki <= self.burst_gap_ms
        long_burst = n >= self.window_size and self._burst_run >= self.window_size
        diverse = distinct_transitions >= self.high_min_transitions
        signals = {
            "rate": rate,
            "cadence": cadence,
            "extreme_rate": extreme_rate,
            "sustained": sustained,
            "long_burst": long_burst,
            "key_diversity": diverse,
        }

        if long_burst and diverse and sustained and (cadence or extreme_rate):
            level = "high"
            confidence = 0.85
            if cadence and extreme_rate:
                confidence += 0.05
            if distinct_transitions >= 10:
                confidence += 0.03
            confidence += min(0.05, max(0, self._burst_run - self.window_size) / 100.0)
            confidence = min(0.98, confidence)
        elif cadence or (long_burst and extreme_rate and sustained):
            level = "medium"
            confidence = 0.60
            if extreme_rate:
                confidence += 0.10
            if cadence and sustained:
                confidence += 0.05
            confidence = min(0.79, confidence)
        else:
            return None  # "low": speed alone is never reported

        rank = _LEVEL_RANK[level]
        # Cooldown suppresses repeats, but an escalation (medium -> high) is always reported.
        if (ts - self._last_alert_time) < self.alert_cooldown_seconds and rank <= self._last_alert_rank:
            return None
        self._last_alert_time = ts
        self._last_alert_rank = rank
        confidence = round(confidence, 2)

        method = attribution_method or self.attribution_method
        is_robotic = cadence
        evidence: dict[str, Any] = {
            "cps": round(cps, 2),
            "avg_iki_ms": round(avg_iki, 2),
            "std_dev_ms": round(std_dev, 2),
            "coefficient_of_variation": round(cv, 3),
            "max_iki_ms": round(max_iki, 2),
            "duration_ms": round(span * 1000.0, 2),
            "keystroke_count": n,
            "burst_length": self._burst_run,
            "distinct_key_transitions": distinct_transitions,
            "distinct_keys": distinct_keys,
            "is_robotic": is_robotic,
            "signals": dict(signals),
            "confidence": confidence,
            "confidence_level": level,
            "device_attribution_method": method,
        }
        style = "robotic cadence" if is_robotic else "superhuman sustained rate"
        label = "BadUSB injection detected" if level == "high" else "Possible automated keystroke burst"
        alert = InjectionAlert(
            detected_at=ts,
            keystroke_count=n,
            duration_seconds=round(span, 4),
            characters_per_second=round(cps, 1),
            average_iki_ms=round(avg_iki, 2),
            std_dev_iki_ms=round(std_dev, 2),
            is_robotic=is_robotic,
            summary=(
                f"{label} ({level} confidence): {round(cps, 1)} chars/sec "
                f"(avg IKI {round(avg_iki, 1)}ms, std dev {round(std_dev, 1)}ms, "
                f"{distinct_transitions} key transitions, burst {self._burst_run} keys, {style})"
            ),
            distinct_key_transitions=distinct_transitions,
            distinct_keys=distinct_keys,
            confidence=confidence,
            device_attribution_method=method,
            evidence=evidence,
            confidence_level=level,
            signals=signals,
            burst_length=self._burst_run,
            coefficient_of_variation=round(cv, 3),
        )
        if level == "high":
            self._history.clear()
        return alert

    def reset(self) -> None:
        self._history.clear()
        self._last_alert_time = float("-inf")
        self._last_alert_rank = 0
        self._burst_run = 0
        self._last_ts = None
