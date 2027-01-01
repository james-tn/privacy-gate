"""Where records enter, before any agent, queue or log sees them.

Only listed fields pass. Protected activity is dropped here rather than hidden
later, so no agent can be tempted by it and no log keeps it.
"""

from __future__ import annotations

from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass, field
from typing import Any

from .audit import AuditLog
from .identity import Directory, Pseudonymiser, UnknownPerson
from .policy import Policy
from .scanner import IdentityScanner, strings


class Rejected(ValueError):
    """The record did not enter. The message never repeats its contents."""


@dataclass(frozen=True)
class Source:
    """What one source system may send.

    fields:  name -> function that converts the value, for example by rounding a
             time to a part of the day. Exact times and places can identify a
             person as surely as a name can.
    text:    free-text fields, which are scanned and redacted.
    """

    name: str
    person_field: str
    category: str | None = None
    category_field: str | None = None
    fields: Mapping[str, Callable[[Any], Any]] = field(default_factory=dict)
    text: frozenset[str] = frozenset()


class Intake:
    def __init__(
        self,
        policy: Policy,
        directory: Directory,
        pseudonymiser: Pseudonymiser,
        scanner: IdentityScanner,
        audit: AuditLog,
        sources: Iterable[Source],
        *,
        tokens_in_text: bool = True,
    ) -> None:
        """`tokens_in_text` puts tokens in place of names in free text, so an agent can still tell who shared a
        room. Turn it off to remove names outright. In our test that cut correct answers from 60 of 60 to 34."""
        self._policy, self._directory, self._pseudonymiser = policy, directory, pseudonymiser
        self._scanner, self._audit = scanner, audit
        self._sources = {s.name: s for s in sources}
        self._token = pseudonymiser.token_for if tokens_in_text else None

    def accept(self, source_name: str, record: Mapping[str, Any]) -> dict[str, Any] | None:
        """Return the safe record, or None if it was protected activity."""
        source = self._sources.get(source_name)
        if source is None:
            raise Rejected("Unknown source")
        category = record.get(source.category_field) if source.category_field else source.category
        if isinstance(category, str) and category in self._policy.protected:
            # Count it, but do not say whose it was or what it was.
            self._audit.record("intake.protected_dropped", source=source.name)
            return None
        if not isinstance(category, str) or category not in self._policy.categories:
            raise self._reject(source, "Unknown category")
        try:
            person = self._directory.resolve(record[source.person_field])
        except (KeyError, UnknownPerson):
            raise self._reject(source, "Person not found") from None

        safe: dict[str, Any] = {
            "token": self._pseudonymiser.token_for(person),
            "source": source.name,
            "category": category,
        }
        for name, convert in source.fields.items():
            if name in record:
                try:
                    value = convert(record[name])
                except Exception:  # noqa: BLE001 - the original error may quote the value
                    raise self._reject(source, f"Field '{name}' could not be read") from None
                if any(self._scanner.find(text) for text in strings(value)):
                    raise self._reject(source, f"Field '{name}' contains an identity")
                safe[name] = value
        for name in source.text:
            if name in record:
                safe[name], _ = self._scanner.redact(str(record[name]), about=person, token=self._token)
        return safe

    def _reject(self, source: Source, reason: str) -> Rejected:
        self._audit.record("intake.rejected", source=source.name, reason=reason)
        return Rejected(reason)
