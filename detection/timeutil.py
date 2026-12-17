"""Timestamp helpers shared by the correlation window logic.

Telemetry timestamps come from the loader (``utc``), Sysmon-shaped records
(``UtcTime``) or pre-shaped events (``timestamp``).  They are ISO-8601
strings; anything unparseable returns ``None`` so callers can mark the
group's time confidence as reduced instead of guessing an order.
"""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Optional

_EPOCH = datetime(1970, 1, 1, tzinfo=timezone.utc)


def parse_timestamp(value: Any) -> Optional[datetime]:
    """Parse an ISO-8601 timestamp into an aware UTC datetime or None."""
    if not isinstance(value, str) or not value.strip():
        return None
    text = value.strip()
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


def is_default_epoch(value: Any) -> bool:
    """True when a timestamp is the normalizer's 1970 placeholder."""
    parsed = parse_timestamp(value)
    return parsed is not None and parsed == _EPOCH


def span_seconds(values: Any) -> Optional[float]:
    """Return (max - min) in seconds for parseable timestamps, else None."""
    times = [parse_timestamp(item) for item in values]
    times = [item for item in times if item is not None]
    if len(times) < 2:
        return None
    return (max(times) - min(times)).total_seconds()


def sort_events(events: Any) -> Any:
    """Stable sort by normalized timestamp; ties keep the original order.

    Events without a parseable timestamp are kept after the timed ones in
    their original order, so a reversed input with valid timestamps is
    analysed exactly like the timestamp order.
    """
    items = list(events)
    keyed = []
    for index, event in enumerate(items):
        stamp = parse_timestamp(event.get("timestamp")) if isinstance(event, dict) else None
        if stamp is None:
            keyed.append((1, _EPOCH, index, event))
        else:
            keyed.append((0, stamp, index, event))
    keyed.sort(key=lambda item: (item[0], item[1], item[2]))
    return [item[3] for item in keyed]

