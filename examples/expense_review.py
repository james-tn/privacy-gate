"""An expense review where the agent never learns whose expenses it is reading.

Run: python examples/expense_review.py
"""

from __future__ import annotations

import secrets
from pathlib import Path

from privacy_gate import (
    AgentGuard,
    AuditLog,
    Directory,
    IdentityScanner,
    Intake,
    MemoryVault,
    Person,
    Policy,
    Principal,
    Pseudonymiser,
    Refused,
    Request,
    RevealService,
    Source,
    first_broken_entry,
)

policy = Policy.load(Path(__file__).with_name("policy.toml"))
directory = Directory([Person("104233", ("Dana Okafor",), ("dana.okafor@example.com",))])
vault, audit, scanner = MemoryVault(), AuditLog(), IdentityScanner(directory)
guard = AgentGuard(scanner, audit)
reveals = RevealService(policy, vault, directory, audit)
intake = Intake(
    policy,
    directory,
    Pseudonymiser(secrets.token_bytes(32), "expense-review", vault),
    scanner,
    audit,
    [
        Source("claims", "employee", category="expense", fields={"amount": float}, text=frozenset({"note"})),
        Source("trips", "traveller", category="travel", fields={"nights": int}),
        Source("hr", "employee", category_field="kind"),
    ],
)


def agent(records: list[dict]) -> dict:
    """Stands in for your model. It only ever sees what `intake` let through."""
    return {"token": records[0]["token"], "score": 80, "why": "The same hotel was claimed twice"}


def main() -> None:
    claim = intake.accept(
        "claims",
        {"employee": "dana.okafor@example.com", "amount": 412, "note": "Dana Okafor's hotel", "bank": "****1881"},
    )
    trip = intake.accept("trips", {"traveller": "104233", "nights": 2})
    dropped = intake.accept("hr", {"employee": "104233", "kind": "union_activity"})
    print("The agent sees:   ", claim)
    print("Union record:     ", dropped)

    finding = guard.check("agent_output", agent([claim, trip]))
    print("The agent says:   ", finding["why"])
    print("Asked by name:    ", guard.question("Is Dana Okafor under review?"))

    analyst = Principal("analyst@example.com", frozenset({"analyst"}))
    supervisor = Principal("supervisor@example.com", frozenset({"supervisor"}))
    # Categories and sources come from the records, not from the agent.
    evidence = [claim, trip]
    reveal = reveals.request(
        Request(
            action="reveal",
            actor=analyst,
            purpose="expense_review",
            authority="expense_policy_7",
            categories=frozenset(r["category"] for r in evidence),
            sources=len({r["source"] for r in evidence}),
            lookback_days=30,
            score=finding["score"],
            reason=finding["why"],
            token=finding["token"],
            case_id="C-1",
        )
    )
    try:
        reveals.open(reveal.reveal_id, analyst)
    except Refused as refusal:
        print("Before approval:  ", refusal)
    reveals.decide(reveal.reveal_id, supervisor, approve=True)
    print("After approval:   ", reveals.open(reveal.reveal_id, analyst).names[0])
    print("Audit trail intact:", first_broken_entry(audit.entries) is None)


if __name__ == "__main__":
    main()
