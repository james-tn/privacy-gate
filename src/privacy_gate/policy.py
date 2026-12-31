"""The binding decision. Plain code and a config file, no model.

A model may review a decision and make it stricter through `tighten`. Nothing a
model says can make it looser.
"""

from __future__ import annotations

import tomllib
from collections.abc import Mapping
from dataclasses import dataclass, replace
from enum import IntEnum
from pathlib import Path
from typing import Any


class Outcome(IntEnum):
    """Ordered from strictest to loosest."""

    DENY = 0
    NEEDS_APPROVAL = 1
    ALLOW = 2


@dataclass(frozen=True)
class Principal:
    """Who is asking. Build this from a validated sign-in, never from message text."""

    subject: str
    roles: frozenset[str]


@dataclass(frozen=True)
class Request:
    """What is being asked.

    Fill in categories, lookback_days, sources and score from your own case
    record. If an agent supplies them, the agent is marking its own work.
    """

    action: str
    actor: Principal
    purpose: str
    authority: str
    categories: frozenset[str] = frozenset()
    lookback_days: int = 0
    sources: int = 0
    score: float = 0.0
    reason: str = ""
    token: str = ""
    case_id: str = ""


@dataclass(frozen=True)
class Decision:
    outcome: Outcome
    reasons: tuple[str, ...]
    policy_version: str
    approver_roles: frozenset[str] = frozenset()


class PolicyError(ValueError):
    """The policy is incomplete or contradicts itself. The gate will not start."""


class Policy:
    def __init__(self, config: Mapping[str, Any]) -> None:
        try:
            self.version = str(config["version"])
            self.protected = frozenset(config["protected"])
            self._authorities = {k: frozenset(v["purposes"]) for k, v in config["authorities"].items()}
            self._actions = {k: dict(v) for k, v in config["actions"].items()}
            for name, rule in self._actions.items():
                for required in ("roles", "purposes", "categories"):
                    if required not in rule:
                        raise PolicyError(f"Action '{name}' has no {required}")
                if self.protected & set(rule["categories"]):
                    raise PolicyError(f"Action '{name}' allows a protected category")
                if "escalate_below_sources" in rule and not rule.get("escalate_to_roles"):
                    raise PolicyError(f"Action '{name}' does not say who to escalate to")
        except (KeyError, TypeError, AttributeError) as error:
            raise PolicyError(f"Incomplete policy: {error}") from error
        self.categories = frozenset(c for rule in self._actions.values() for c in rule["categories"])

    @classmethod
    def load(cls, path: str | Path) -> Policy:
        return cls(tomllib.loads(Path(path).read_text(encoding="utf-8")))

    def setting(self, action: str, name: str, default: Any = None) -> Any:
        return self._actions.get(action, {}).get(name, default)

    def evaluate(self, request: Request) -> Decision:
        try:
            problems = self._problems(request)
        except Exception:  # noqa: BLE001 - an unreadable request is refused, not guessed at
            problems = ["The request could not be checked"]
        if problems:
            return Decision(Outcome.DENY, tuple(problems), self.version)
        approvers, reason = self._approvers(self._actions[request.action], request)
        if approvers:
            return Decision(Outcome.NEEDS_APPROVAL, (reason,), self.version, approvers)
        return Decision(Outcome.ALLOW, ("Within authority and proportionate",), self.version)

    @staticmethod
    def _approvers(rule: Mapping[str, Any], r: Request) -> tuple[frozenset[str], str]:
        if r.sources < rule.get("escalate_below_sources", 0):
            return frozenset(rule["escalate_to_roles"]), "Thin evidence, so a more senior person must decide"
        return frozenset(rule.get("approver_roles", ())), "A person must decide this"

    def _problems(self, r: Request) -> list[str]:
        rule = self._actions.get(r.action)
        if rule is None:
            return ["This action is not in the policy"]
        found = []
        if self.protected & r.categories:
            found.append("It relies on protected activity")
        if not r.actor.subject or not set(rule["roles"]) & r.actor.roles:
            found.append("This role may not do this")
        if r.purpose not in self._authorities.get(r.authority, frozenset()):
            found.append("No legal authority covers this purpose")
        if r.purpose not in rule["purposes"]:
            found.append("This purpose is not allowed for this action")
        if r.categories - set(rule["categories"]) - self.protected:
            found.append("It uses data this action may not use")
        if r.lookback_days > rule.get("max_lookback_days", 0):
            found.append("It looks further back than is proportionate")
        if r.sources < rule.get("min_sources", 0):
            found.append("Too few independent sources support it")
        if r.score < rule.get("min_score", 0):
            found.append("The concern is too low to justify this")
        if rule.get("reason_required") and not r.reason.strip():
            found.append("No reason was given")
        return found


def tighten(decision: Decision, outcome: Outcome, reason: str) -> Decision:
    """Apply a second opinion, for example from a model. It can only be stricter."""
    if outcome >= decision.outcome:
        return decision
    return replace(decision, outcome=outcome, reasons=(*decision.reasons, f"Second review: {reason}"))
