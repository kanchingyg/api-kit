"""Scopes and registries (SPEC section 2)."""

import json
from collections.abc import Iterable
from dataclasses import dataclass


@dataclass(frozen=True)
class Registry:
    defaults: tuple[str, ...]
    allowed: tuple[str, ...]

    def __init__(self, defaults: Iterable[str], allowed: Iterable[str]):
        d, a = tuple(defaults), tuple(allowed)
        if not set(d) <= set(a):
            raise ValueError("defaults must be a subset of allowed")
        object.__setattr__(self, "defaults", d)
        object.__setattr__(self, "allowed", a)

    def normalize(self, scopes: Iterable[str] | None) -> list[str]:
        """None means defaults. Trim, drop empties and duplicates, keep order. Unknown is an error."""
        if scopes is None:
            return list(self.defaults)
        out: list[str] = []
        for s in scopes:
            s = str(s).strip()
            if not s or s in out:
                continue
            if s not in self.allowed:
                raise ValueError(f"unknown scope: {s}")
            out.append(s)
        return out

    def granted(self, stored: str | list | None) -> list[str]:
        """Scopes of a stored column. NULL, empty or unparseable means defaults, never everything."""
        if stored is None or stored == "":
            return list(self.defaults)
        data = stored
        if isinstance(stored, str):
            try:
                data = json.loads(stored)
            except ValueError:
                return list(self.defaults)
        if not isinstance(data, list):
            return list(self.defaults)
        return [s for s in data if isinstance(s, str)]


def has_all(granted: Iterable[str], required: Iterable[str]) -> bool:
    g = set(granted)
    return all(r in g for r in required)
