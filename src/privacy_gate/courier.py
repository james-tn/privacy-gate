"""Contacting the person behind a token, without telling the agent who it is.

Run this next to the vault, never inside the agent. The agent hands over an
envelope: a token, a case and the name of a message. It learns only whether the
message went out.
"""

from __future__ import annotations

from collections.abc import Callable, Mapping

from .audit import AuditLog
from .identity import Directory, Person, Vault


class Courier:
    def __init__(
        self,
        vault: Vault,
        directory: Directory,
        audit: AuditLog,
        send: Callable[[Person, str], None],
        messages: Mapping[str, str],
        belongs: Callable[[str, str], bool],
    ) -> None:
        """`belongs(case_id, token)` must answer from your records, not from what the agent says.

        `messages` are the only texts that can be sent. An agent that could write its own could be tricked into
        sending anything to anyone.
        """
        self._vault, self._directory, self._audit = vault, directory, audit
        self._send, self._messages, self._belongs = send, messages, belongs
        self._sent: set[tuple[str, str, str]] = set()

    def deliver(self, *, case_id: str, token: str, message: str) -> bool:
        """Send one message once. Every refusal looks the same to the caller; the reason goes to the audit log."""
        person_id = self._vault.get(token)
        if message not in self._messages:
            problem = "There is no such message"
        elif person_id is None:
            problem = "This token is not known"
        elif not self._belongs(case_id, token):
            problem = "This person is not part of the case"
        elif (case_id, token, message) in self._sent:
            problem = "This was already sent"
        else:
            self._send(self._directory.get(person_id), self._messages[message])
            self._sent.add((case_id, token, message))
            self._audit.record("courier.sent", case=case_id, token=token, message=message)
            return True
        self._audit.record("courier.refused", reason=problem)
        return False
