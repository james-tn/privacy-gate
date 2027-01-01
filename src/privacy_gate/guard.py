"""Checks around the agent: what people type, what tools return, what gets sent.

Call these at every point where text crosses into or out of the agent, and on
whatever your tracing library exports. Traces are a second copy of the chat.
"""

from __future__ import annotations

import re
from typing import TypeVar

from .audit import AuditLog
from .scanner import IdentityScanner, strings

T = TypeVar("T")


class IdentityLeak(RuntimeError):
    """Text naming a person reached a point where it must not. Nothing was sent."""


NAMED_PERSON_REPLY = (
    "I can't look people up by name, because my answer would show who is behind a case. "
    "Ask about a case number instead."
)


class AgentGuard:
    def __init__(self, scanner: IdentityScanner, audit: AuditLog, only: re.Pattern[str] | None = None) -> None:
        r"""`only` is a pattern for the questions you allow. Everything else gets the same refusal.

        Without it, a refusal shows that the person asked about is in your directory, because questions about
        strangers are let through. Match the whole question, as in r"\AReview claim C\d+\Z". A looser pattern
        still gives people away: "Is Dana behind C-1?" is refused, but the same question about a stranger is not.
        """
        self._scanner, self._audit, self._only = scanner, audit, only

    def question(self, text: str) -> str | None:
        """Return a refusal if someone asks about a named person, otherwise None.

        Do not swap the name for a token here. Answering "that is P-7K2" is a
        lookup service, and it undoes the pseudonyms one question at a time.
        """
        if self._scanner.find(text):
            self._audit.record("guard.named_person_asked")
        elif self._only is None or self._only.search(text):
            return None
        return NAMED_PERSON_REPLY

    def check(self, point: str, value: T) -> T:
        """Return the value unchanged, or raise IdentityLeak. Accepts nested data."""
        for text in strings(value):
            hits = self._scanner.find(text)
            if hits:
                self._audit.record("guard.leak_blocked", point=point, kinds=sorted({h.kind for h in hits}))
                raise IdentityLeak(f"Identity found at {point}")
        return value
