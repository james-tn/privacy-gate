"""Turning a token back into a person: asked for, approved, opened, recorded.

The service that holds the vault runs these checks itself. An approval recorded
by an agent is only a message until this code has verified it.
"""

from __future__ import annotations

import secrets
from collections.abc import Callable
from dataclasses import dataclass, replace
from datetime import UTC, datetime, timedelta
from typing import Protocol

from .audit import AuditLog
from .identity import Directory, Person, Vault
from .policy import Decision, Outcome, Policy, Principal, Request, tighten
from .scanner import IdentityScanner


class Refused(PermissionError):
    def __init__(self, *reasons: str) -> None:
        super().__init__("; ".join(reasons))
        self.reasons = reasons


@dataclass(frozen=True)
class Reveal:
    reveal_id: str
    request: Request
    requested_at: datetime
    approver_roles: frozenset[str]
    status: str = "pending"
    decided_by: str = ""
    expires_at: datetime | None = None
    version: int = 0


class RevealStore(Protocol):
    def get(self, reveal_id: str) -> Reveal | None: ...

    def save(self, reveal: Reveal, expected_version: int) -> None:
        """Save only if the stored version is `expected_version`, else raise Refused."""
        ...


class MemoryRevealStore:
    def __init__(self) -> None:
        self._items: dict[str, Reveal] = {}

    def get(self, reveal_id: str) -> Reveal | None:
        return self._items.get(reveal_id)

    def save(self, reveal: Reveal, expected_version: int) -> None:
        current = self._items.get(reveal.reveal_id)
        if (current.version if current else 0) != expected_version:
            raise Refused("Someone else has already acted on this request")
        self._items[reveal.reveal_id] = reveal


SecondOpinion = Callable[[Request], tuple[Outcome, str]]


class RevealService:
    ACTION = "reveal"

    def __init__(
        self,
        policy: Policy,
        vault: Vault,
        directory: Directory,
        audit: AuditLog,
        store: RevealStore | None = None,
        second_opinion: SecondOpinion | None = None,
        clock: Callable[[], datetime] = lambda: datetime.now(UTC),
    ) -> None:
        self._policy, self._vault, self._directory, self._audit = policy, vault, directory, audit
        self._scanner = IdentityScanner(directory)
        self._store = store or MemoryRevealStore()
        self._second_opinion, self._clock = second_opinion, clock
        self._grant = timedelta(minutes=policy.setting(self.ACTION, "grant_minutes", 60))
        self._wait = timedelta(hours=policy.setting(self.ACTION, "decide_within_hours", 24))
        if not policy.setting(self.ACTION, "approver_roles"):
            raise ValueError("The reveal action must name approver_roles")

    def request(self, request: Request) -> Reveal:
        request = replace(request, action=self.ACTION, reason=self._scanner.redact(request.reason)[0])
        decision = self._check(request)
        self._log("reveal.requested", request, request.actor, decision, request.reason)
        if decision.outcome is Outcome.DENY:
            raise Refused(*decision.reasons)
        reveal = Reveal(secrets.token_urlsafe(16), request, self._clock(), decision.approver_roles, version=1)
        self._store.save(reveal, 0)
        return reveal

    def decide(self, reveal_id: str, approver: Principal, approve: bool, reason: str = "") -> Reveal:
        reveal = self._find(reveal_id)
        problem = None
        if reveal.status != "pending":
            problem = "This request has already been decided"
        elif not reveal.approver_roles & approver.roles:
            problem = "This role may not approve a reveal"
        elif approver.subject == reveal.request.actor.subject:
            problem = "You cannot approve your own request"
        elif not self.is_open(reveal):
            problem = "This request has expired"
        if problem:
            self._log("reveal.decision_refused", reveal.request, approver, reason=problem)
            raise Refused(problem)
        decided = replace(
            reveal,
            status="approved" if approve else "refused",
            decided_by=approver.subject,
            expires_at=self._clock() + self._grant if approve else None,
            version=reveal.version + 1,
        )
        self._store.save(decided, reveal.version)
        self._log(f"reveal.{decided.status}", reveal.request, approver, reason=reason)
        return decided

    def open(self, reveal_id: str, caller: Principal) -> Person:
        """Return the person. Every condition is checked again at this moment."""
        reveal = self._find(reveal_id)
        problems = []
        if reveal.status != "approved":
            problems.append("This reveal has not been approved")
        elif not self.is_open(reveal):
            problems.append("This reveal has expired")
        if caller.subject != reveal.request.actor.subject:
            problems.append("This reveal was approved for someone else")
        # Use the caller's roles now, so a removed role takes effect at once.
        decision = self._policy.evaluate(replace(reveal.request, actor=caller))
        if decision.outcome is Outcome.DENY:
            problems.extend(decision.reasons)
        person_id = self._vault.get(reveal.request.token)
        if person_id is None:
            problems.append("This token is not known")
        if problems:
            self._log("reveal.open_refused", reveal.request, caller, reason="; ".join(problems))
            raise Refused(*problems)
        person = self._directory.get(person_id)
        self._log("reveal.opened", reveal.request, caller)
        return person

    def is_open(self, reveal: Reveal) -> bool:
        """True while a request can still be decided, or an approved one still opened."""
        if reveal.status == "pending":
            return self._clock() <= reveal.requested_at + self._wait
        return reveal.status == "approved" and reveal.expires_at is not None and self._clock() < reveal.expires_at

    def _find(self, reveal_id: str) -> Reveal:
        reveal = self._store.get(reveal_id)
        if reveal is None:
            raise Refused("There is no such request")
        return reveal

    def _check(self, request: Request) -> Decision:
        decision = self._policy.evaluate(request)
        if self._second_opinion is None or decision.outcome is Outcome.DENY:
            return decision
        try:
            outcome, reason = self._second_opinion(request)
        except Exception:  # noqa: BLE001 - a missing review is not a passed review
            outcome, reason = Outcome.DENY, "The review did not complete"
        return tighten(decision, outcome, reason)

    def _log(
        self, event: str, request: Request, actor: Principal, decision: Decision | None = None, reason: str = ""
    ) -> None:
        self._audit.record(
            event,
            actor=actor.subject,
            case=request.case_id,
            token=request.token,
            purpose=request.purpose,
            authority=request.authority,
            outcome=decision.outcome.name if decision else None,
            checks=list(decision.reasons) if decision else None,
            reason=self._scanner.redact(reason)[0],
            policy=self._policy.version,
        )
