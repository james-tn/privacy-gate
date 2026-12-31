"""Finds known people in free text: prompts, tool results, traces, logs, messages.

This catches people who are in your directory. It does not find strangers, and
it will not catch deliberate spelling games such as "D a n a". Treat it as a
tripwire behind good intake rules, not as the only control.
"""

from __future__ import annotations

import re
import unicodedata
from collections.abc import Iterable, Iterator, Mapping
from dataclasses import dataclass
from typing import Any

from .identity import Person

_WORD = re.compile(r"[^\W_]+")
_PATTERNS = {
    "email": re.compile(r"\b[\w.+-]+@[\w-]+(?:\.[\w-]+)+\b"),
    "ssn": re.compile(r"\b\d{3}-\d{2}-\d{4}\b"),
    "phone": re.compile(r"(?<!\w)(?:\+?1[ .-]?)?(?:\(\d{3}\)|\d{3})[ .-]\d{3}[ .-]\d{4}\b"),
}


def clean(text: str) -> str:
    """Drop invisible characters and compatibility forms used to hide text."""
    return "".join(c for c in unicodedata.normalize("NFKC", text) if unicodedata.category(c) != "Cf")


def strings(value: Any) -> Iterator[str]:
    """Every string inside nested data, including dictionary keys."""
    if isinstance(value, str):
        yield value
    elif isinstance(value, Mapping):
        for key, item in value.items():
            yield from strings(key)
            yield from strings(item)
    elif isinstance(value, (list, tuple, set, frozenset)):
        for item in value:
            yield from strings(item)


def _fold(word: str) -> str:
    decomposed = unicodedata.normalize("NFKD", word)
    return "".join(c for c in decomposed if not unicodedata.combining(c)).casefold()


def _words(text: str) -> tuple[str, ...]:
    return tuple(_fold(m.group()) for m in _WORD.finditer(clean(text)))


@dataclass(frozen=True)
class Hit:
    """Where something was found. Deliberately does not say what."""

    kind: str
    start: int
    end: int


class IdentityScanner:
    def __init__(self, people: Iterable[Person], *, surnames: bool = False) -> None:
        self._index: dict[tuple[str, ...], str] = {}
        for person in people:
            for name in person.names:
                *given, surname = [_words(part) for part in name.split()] or [()]
                if surname and surnames:
                    self._index.setdefault(surname, "surname")
                if not given or not surname:
                    continue
                first = tuple(word for part in given for word in part)
                # "O'Brien" is also written "OBrien", so index both.
                for last in {surname, ("".join(surname),)}:
                    self._index[(*first, *last)] = "name"
                    self._index[(*last, *first)] = "name"
                self._index[("".join((*first, *surname)),)] = "name"
            for identifier in (person.person_id, *person.identifiers):
                parts = _words(identifier)
                if parts:
                    self._index[parts] = "identifier"
        self._longest = max(map(len, self._index), default=0)

    def find(self, text: str) -> list[Hit]:
        text = clean(text)
        words = [(_fold(m.group()), m.start(), m.end()) for m in _WORD.finditer(text)]
        hits: list[Hit] = []
        i = 0
        while i < len(words):
            for size in range(min(self._longest, len(words) - i), 0, -1):
                kind = self._index.get(tuple(w[0] for w in words[i : i + size]))
                if kind:
                    hits.append(Hit(kind, words[i][1], words[i + size - 1][2]))
                    i += size - 1
                    break
            i += 1
        for kind, pattern in _PATTERNS.items():
            hits.extend(Hit(kind, m.start(), m.end()) for m in pattern.finditer(text))
        return sorted(hits, key=lambda h: (h.start, -h.end))

    def redact(self, text: str, replacement: str = "[removed]", about: Person | None = None) -> tuple[str, int]:
        """Remove identities. If you know who the text is `about`, their first or
        last name is removed on its own too, when it starts with a capital."""
        text = clean(text)
        hits = self.find(text)
        if about:
            alone = {word for name in about.names for word in _words(name) if len(word) > 1}
            for m in _WORD.finditer(text):
                if m.group()[0].isupper() and _fold(m.group()) in alone:
                    hits.append(Hit("name", m.start(), m.end()))
            hits.sort(key=lambda h: (h.start, -h.end))
        out: list[str] = []
        position = count = 0
        for hit in hits:
            if hit.end <= position:
                continue
            out += [text[position : max(position, hit.start)], replacement]
            position, count = hit.end, count + 1
        return "".join(out) + text[position:], count
