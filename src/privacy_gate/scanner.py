"""Finds known people in free text: prompts, tool results, traces, logs, messages.

This catches people who are in your directory. It does not find strangers, and
it will not catch deliberate spelling games such as "D a n a". Treat it as a
tripwire behind good intake rules, not as the only control.
"""

from __future__ import annotations

import re
import unicodedata
from collections.abc import Callable, Iterable, Iterator, Mapping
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


def _position(found: tuple[Hit, Person | None]) -> tuple[int, int]:
    return found[0].start, -found[0].end


class IdentityScanner:
    def __init__(self, people: Iterable[Person], *, surnames: bool = False) -> None:
        self._index: dict[tuple[str, ...], str] = {}
        self._owner: dict[tuple[str, ...], Person | None] = {}  # None when two people are written the same way

        def add(written: tuple[str, ...], kind: str, person: Person) -> None:
            self._index[written] = kind
            self._owner[written] = person if self._owner.get(written, person) == person else None

        for person in people:
            for name in person.names:
                *given, surname = [_words(part) for part in name.split()] or [()]
                if surname and surnames and self._index.get(surname, "surname") == "surname":
                    add(surname, "surname", person)
                if not given or not surname:
                    continue
                first = tuple(word for part in given for word in part)
                # "O'Brien" is also written "OBrien", so index both.
                for last in {surname, ("".join(surname),)}:
                    add((*first, *last), "name", person)
                    add((*last, *first), "name", person)
                add(("".join((*first, *surname)),), "name", person)
            for identifier in (person.person_id, *person.identifiers):
                parts = _words(identifier)
                if parts:
                    add(parts, "identifier", person)
        self._longest = max(map(len, self._index), default=0)

    def find(self, text: str) -> list[Hit]:
        return [hit for hit, _ in self._find(text)]

    def _find(self, text: str) -> list[tuple[Hit, Person | None]]:
        text = clean(text)
        words = [(_fold(m.group()), m.start(), m.end()) for m in _WORD.finditer(text)]
        hits: list[tuple[Hit, Person | None]] = []
        i = 0
        while i < len(words):
            for size in range(min(self._longest, len(words) - i), 0, -1):
                written = tuple(w[0] for w in words[i : i + size])
                if kind := self._index.get(written):
                    hits.append((Hit(kind, words[i][1], words[i + size - 1][2]), self._owner[written]))
                    i += size - 1
                    break
            i += 1
        for kind, pattern in _PATTERNS.items():
            hits.extend((Hit(kind, m.start(), m.end()), None) for m in pattern.finditer(text))
        return sorted(hits, key=_position)

    def redact(
        self,
        text: str,
        replacement: str = "[removed]",
        about: Person | None = None,
        token: Callable[[Person], str] | None = None,
    ) -> tuple[str, int]:
        """Remove identities. If you know who the text is `about`, their first or
        last name is removed on its own too, when it starts with a capital.

        Give `token` to put a person's token in place of their name. Anyone it
        cannot be sure about, such as two people with one name, is still removed.
        """
        text = clean(text)
        hits = self._find(text)
        if about:
            alone = {word for name in about.names for word in _words(name) if len(word) > 1}
            for m in _WORD.finditer(text):
                if m.group()[0].isupper() and _fold(m.group()) in alone:
                    hits.append((Hit("name", m.start(), m.end()), about))
            hits.sort(key=_position)
        out: list[str] = []
        position = count = 0
        for hit, person in hits:
            if hit.end <= position:
                continue
            out += [text[position : max(position, hit.start)], token(person) if token and person else replacement]
            position, count = hit.end, count + 1
        return "".join(out) + text[position:], count
