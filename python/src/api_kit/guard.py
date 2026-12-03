"""Ingest guards (SPEC section 8)."""

import hashlib
from dataclasses import dataclass
from typing import Any, Mapping, Sequence

from .canonical import dumps


@dataclass(frozen=True)
class GuardOptions:
    max_move: float = 0.20
    min_keep_ratio: float = 0.7
    confirmations_needed: int = 2
    max_prev_age_s: float = 6 * 3600


@dataclass(frozen=True)
class GuardResult:
    action: str  # "accept" | "reject" | "force"
    reason: str | None = None


def check(
    prev: Mapping[str, Sequence[float]] | None,
    new: Mapping[str, Sequence[float]],
    *,
    prev_age_s: float = 0,
    prior_sightings: int = 0,
    options: GuardOptions = GuardOptions(),
) -> GuardResult:
    """Plausibility of `new` against `prev` (both `code -> numbers`).

    `prior_sightings` counts earlier consecutive ticks that produced this same rejected candidate
    (store `fingerprint(new)` and a count). Too-few rejections are never forced.
    """
    if not prev:
        return GuardResult("accept")
    if len(new) < len(prev) * options.min_keep_ratio:
        return GuardResult("reject", f"too_few:{len(new)}/{len(prev)}")
    offender = None
    for code in sorted(prev):
        if code not in new:
            continue
        if any(p != 0 and abs(n - p) / abs(p) > options.max_move for p, n in zip(prev[code], new[code])):
            offender = code
            break
    if offender is None:
        return GuardResult("accept")
    reason = f"moved:{offender}"
    if prior_sightings + 1 >= options.confirmations_needed or prev_age_s > options.max_prev_age_s:
        return GuardResult("force", f"force:{reason}")
    return GuardResult("reject", reason)


def monotonic_ok(stored_as_of: str | None, incoming_as_of: str) -> bool:
    """Reject a snapshot older than the stored one (ISO dates compare as strings)."""
    return stored_as_of is None or incoming_as_of >= stored_as_of


def fingerprint(value: Any) -> str:
    return hashlib.sha256(dumps(value).encode("utf-8")).hexdigest()
