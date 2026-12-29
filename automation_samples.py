"""Original portfolio samples by Echo Frame.

Demonstrates API retry logic, CSV cleaning automation, and
security-minded redaction. Standard library only. AI assistance
was used to draft these samples; they are not client work.
"""
from __future__ import annotations

import csv
import io
import re
import time
from collections.abc import Callable, Iterable
from typing import TypeVar

T = TypeVar("T")


def retry(call: Callable[[], T], *, attempts: int = 3, base_delay: float = 0.1,
          sleep: Callable[[float], None] = time.sleep) -> T:
    """Call `call` with exponential backoff; re-raise the last error."""
    if attempts < 1:
        raise ValueError("attempts must be >= 1")
    last: Exception | None = None
    for attempt in range(attempts):
        try:
            return call()
        except Exception as exc:  # caller decides which errors are retryable
            last = exc
            if attempt < attempts - 1:
                sleep(base_delay * (2 ** attempt))
    assert last is not None
    raise last


def clean_csv(text: str, required: Iterable[str]) -> list[dict[str, str]]:
    """Parse CSV, trim whitespace, drop blank rows, require columns."""
    reader = csv.DictReader(io.StringIO(text))
    fields = [f.strip() for f in (reader.fieldnames or [])]
    missing = [c for c in required if c not in fields]
    if missing:
        raise ValueError(f"missing columns: {', '.join(missing)}")
    rows = []
    for raw in reader:
        row = {(k or '').strip(): (v or '').strip() for k, v in raw.items()}
        if any(row.values()):
            rows.append(row)
    return rows


_SECRET = re.compile(r"(?i)(api[_-]?key|token|password|secret)\s*[:=]\s*\S+")


def redact_secrets(text: str) -> str:
    """Redact common secret assignments before logging."""
    return _SECRET.sub(lambda m: f"{m.group(1)}=[REDACTED]", text)


def safe_filename(name: str) -> str:
    """Return a conservative filename, rejecting path traversal."""
    cleaned = re.sub(r"[^A-Za-z0-9._-]+", "_", name).strip('._')
    if not cleaned or cleaned in {'.', '..'}:
        raise ValueError("invalid filename")
    return cleaned
