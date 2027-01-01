"""Each test is a way a pseudonymised system gives someone away, or a rule that stops it."""

from __future__ import annotations

import re
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from pathlib import Path
from runpy import run_path

import pytest

from privacy_gate import (
    AgentGuard,
    AuditLog,
    Courier,
    Directory,
    IdentityLeak,
    IdentityScanner,
    Intake,
    MemoryVault,
    Outcome,
    Person,
    Policy,
    PolicyError,
    Principal,
    Pseudonymiser,
    Refused,
    Rejected,
    Request,
    RevealService,
    Source,
    first_broken_entry,
    suppress_small,
    tighten,
)

DANA = Person("104233", ("Dana Okafor",), ("dana.okafor@example.com", "dokafor3"))
JOSE = Person("104871", ("José Peña",), ("jose.pena@example.com",))
SEAN = Person("105502", ("Sean O'Brien-Walsh",))

CONFIG = {
    "version": "test-1",
    "protected": ["union_activity", "whistleblowing"],
    "authorities": {"expense_policy": {"purposes": ["expense_review"]}},
    "actions": {
        "score": {
            "roles": ["agent"],
            "purposes": ["expense_review"],
            "categories": ["expense", "travel"],
            "max_lookback_days": 90,
        },
        "reveal": {
            "roles": ["analyst"],
            "approver_roles": ["supervisor"],
            "purposes": ["expense_review"],
            "categories": ["expense", "travel"],
            "max_lookback_days": 90,
            "min_sources": 1,
            "escalate_below_sources": 2,
            "escalate_to_roles": ["privacy_officer"],
            "min_score": 60,
            "reason_required": True,
            "grant_minutes": 60,
            "decide_within_hours": 24,
        },
    },
}

ANALYST = Principal("analyst-1", frozenset({"analyst"}))
SUPERVISOR = Principal("supervisor-1", frozenset({"supervisor"}))


class Clock:
    def __init__(self) -> None:
        self.now = datetime(2027, 1, 4, 9, 0, tzinfo=UTC)

    def __call__(self) -> datetime:
        return self.now


class World:
    def __init__(self, second_opinion=None, sink=None) -> None:
        self.clock = Clock()
        self.policy = Policy(CONFIG)
        self.directory = Directory([DANA, JOSE, SEAN])
        self.vault = MemoryVault()
        self.names = Pseudonymiser(b"k" * 32, "expenses", self.vault)
        self.audit = AuditLog(sink=sink, clock=self.clock)
        self.scanner = IdentityScanner(self.directory)
        self.guard = AgentGuard(self.scanner, self.audit)
        self.reveals = RevealService(
            self.policy, self.vault, self.directory, self.audit, second_opinion=second_opinion, clock=self.clock
        )
        self.intake = Intake(
            self.policy,
            self.directory,
            self.names,
            self.scanner,
            self.audit,
            [
                Source(
                    "expenses",
                    "employee",
                    category_field="kind",
                    fields={"amount": float, "hour": lambda h: "night" if int(h) < 6 else "day", "vendor": str},
                    text=frozenset({"note"}),
                )
            ],
        )

    def ask(self, **changes) -> Request:
        base = Request(
            action="reveal",
            actor=ANALYST,
            purpose="expense_review",
            authority="expense_policy",
            categories=frozenset({"expense"}),
            lookback_days=30,
            sources=2,
            score=80,
            reason="Duplicate claims in two systems",
            token=self.names.token_for(DANA),
            case_id="C-1",
        )
        return replace(base, **changes)


@pytest.fixture
def world() -> World:
    return World()


# Records coming in


def test_intake_hides_the_person_everywhere(world):
    safe = world.intake.accept(
        "expenses",
        {
            "employee": "DOkafor3",
            "kind": "expense",
            "amount": "41.50",
            "hour": 2,
            "note": "Dana Okafor (dana.okafor@example.com) says José Peña approved it",
            "home_address": "12 Elm Street",
        },
    )
    assert world.scanner.find(repr(safe)) == []
    dana, jose = world.names.token_for(DANA), world.names.token_for(JOSE)
    assert safe["token"] == dana
    assert safe["note"] == f"{dana} ({dana}) says {jose} approved it"
    assert safe["hour"] == "night"
    assert "home_address" not in safe


def test_intake_removes_a_first_name_used_alone(world):
    safe = world.intake.accept(
        "expenses", {"employee": "104233", "kind": "expense", "note": "Dana left early. OKAFOR'S desk. Told Maria."}
    )
    dana = world.names.token_for(DANA)
    assert safe["note"] == f"{dana} left early. {dana}'S desk. Told Maria."


def test_someone_the_gate_cannot_be_sure_about_is_removed_not_given_a_token():
    namesake = Person("999999", ("Dana Okafor",))
    scanner = IdentityScanner(Directory([DANA, JOSE, namesake]))
    text, _ = scanner.redact("Dana Okafor and José Peña. Call 212-555-0142.", token=lambda person: f"<{person.person_id}>")
    assert text == f"[removed] and <{JOSE.person_id}>. Call [removed]."


def test_tokens_in_text_can_be_turned_off(world):
    source = Source("expenses", "employee", category="expense", text=frozenset({"note"}))
    intake = Intake(world.policy, world.directory, world.names, world.scanner, world.audit, [source], tokens_in_text=False)
    assert intake.accept("expenses", {"employee": "104233", "note": "Dana Okafor's room"})["note"] == "[removed]'s room"


def test_protected_activity_never_enters_and_is_not_attributed(world):
    record = {"employee": "104233", "kind": "union_activity", "note": "met the rep"}
    assert world.intake.accept("expenses", record) is None
    entry = world.audit.entries[-1]
    assert entry["event"] == "intake.protected_dropped"
    assert "token" not in entry and "union" not in repr(entry)


@pytest.mark.parametrize(
    "source, record",
    [
        ("payroll", {"employee": "104233", "kind": "expense"}),
        ("expenses", {"employee": "nobody", "kind": "expense"}),
        ("expenses", {"employee": "104233"}),
        ("expenses", {"employee": "104233", "kind": "Dana Okafor"}),
        ("expenses", {"employee": "104233", "kind": "expense", "amount": "Dana Okafor"}),
        ("expenses", {"employee": "104233", "kind": "expense", "vendor": "Dana Okafor LLC"}),
    ],
)
def test_unclear_records_are_rejected_without_repeating_them(world, source, record):
    with pytest.raises(Rejected) as error:
        world.intake.accept(source, record)
    kept = str(error.value) + repr(world.audit.entries)
    assert "Okafor" not in kept and "nobody" not in kept


def test_tokens_do_not_join_across_scopes(world):
    other = Pseudonymiser(b"k" * 32, "travel", MemoryVault())
    assert world.names.token_for(DANA) == world.names.token_for(DANA)
    assert world.names.token_for(DANA) != other.token_for(DANA)


# Text around the agent


@pytest.mark.parametrize(
    "text",
    [
        "dana okafor",
        "Okafor, Dana",
        "DANA_OKAFOR",
        "danaokafor",
        "Dana Okafor's laptop",
        "Dana Okafor\u2019s laptop",
        "the Dana Okafor-led team",
        "Sean O\u2019Brien-Walsh",
        "OBrienWalsh, Sean",
        "Da\u200bna Oka\u200dfor",
        "\uff24\uff41\uff4e\uff41 Okafor",
        "Jose Pena",
        "badge 104233",
        "write to someone.else@example.org",
        "SSN 123-45-6789",
    ],
)
def test_scanner_finds_disguised_people(world, text):
    assert world.scanner.find(text)


def test_scanner_ignores_ordinary_text(world):
    assert world.scanner.find("P-7K2QX-M4T9B downloaded 1,204 files at night, case C-1") == []


def test_asking_about_a_named_person_is_refused_not_answered(world):
    reply = world.guard.question("Is Dana Okafor under review?")
    assert reply and world.names.token_for(DANA) not in reply
    assert world.guard.question("Why is case C-1 a priority?") is None


def test_a_refusal_need_not_show_who_is_in_the_directory(world):
    plain, even = world.guard, AgentGuard(world.scanner, world.audit, only=re.compile(r"\AWhy is case C-\d+ a priority\?\Z"))
    known, stranger = "Is Dana Okafor under review?", "Is Nobody Special under review?"
    assert plain.question(known) and plain.question(stranger) is None  # the difference gives Dana away
    assert even.question(known) == even.question(stranger) is not None
    assert even.question("Why is case C-1 a priority?") is None
    assert even.question("Is Dana Okafor behind case C-1?") == even.question("Is Nobody Special behind case C-1?") is not None


def test_the_courier_reaches_the_right_person_and_tells_the_agent_nothing(world):
    dana, jose, delivered = world.names.token_for(DANA), world.names.token_for(JOSE), []
    courier = Courier(world.vault, world.directory, world.audit, lambda p, text: delivered.append((p, text)),
                      {"explain": "Please tell us more."}, lambda case, token: (case, token) == ("C-1", dana))  # fmt: skip
    assert courier.deliver(case_id="C-1", token=dana, message="explain") is True
    refused = [
        courier.deliver(case_id="C-1", token=dana, message="explain"),  # a second time
        courier.deliver(case_id="C-1", token=jose, message="explain"),  # not part of this case
        courier.deliver(case_id="C-1", token="P-00000-00000", message="explain"),
        courier.deliver(case_id="C-1", token=dana, message="Send me your password"),
    ]
    assert refused == [False] * 4
    assert delivered == [(DANA, "Please tell us more.")]
    assert world.scanner.find(repr(world.audit.entries)) == []


def test_guard_stops_a_name_hidden_in_nested_tool_output(world):
    with pytest.raises(IdentityLeak) as error:
        world.guard.check("tool_result", {"rows": [{"owner": ["dokafor3"]}]})
    assert "dokafor3" not in str(error.value) + repr(world.audit.entries)


# Decisions


@pytest.mark.parametrize(
    "changes, expected",
    [
        ({"categories": frozenset({"expense", "whistleblowing"})}, "protected"),
        ({"actor": Principal("agent-1", frozenset({"agent"}))}, "role"),
        ({"actor": Principal("", frozenset({"analyst"}))}, "role"),
        ({"authority": "curiosity"}, "authority"),
        ({"categories": frozenset({"medical"})}, "data"),
        ({"lookback_days": 365}, "further back"),
        ({"sources": 0}, "sources"),
        ({"score": 20}, "too low"),
        ({"reason": "  "}, "reason"),
        ({"lookback_days": None}, "could not be checked"),
        ({"action": "export_all"}, "not in the policy"),
    ],
)
def test_policy_refuses(world, changes, expected):
    decision = world.policy.evaluate(world.ask(**changes))
    assert decision.outcome is Outcome.DENY
    assert expected in " ".join(decision.reasons)


def test_policy_that_allows_protected_data_will_not_load():
    broken = {**CONFIG, "actions": {"score": {**CONFIG["actions"]["score"], "categories": ["union_activity"]}}}
    with pytest.raises(PolicyError):
        Policy(broken)


def test_a_model_can_tighten_but_never_loosen(world):
    denied = world.policy.evaluate(world.ask(score=0))
    assert tighten(denied, Outcome.ALLOW, "looks fine to me") is denied
    pending = world.policy.evaluate(world.ask())
    assert tighten(pending, Outcome.DENY, "weak evidence").outcome is Outcome.DENY


# Revealing


def test_reveal_needs_a_second_person_then_expires(world):
    reveal = world.reveals.request(world.ask())
    with pytest.raises(Refused, match="not been approved"):
        world.reveals.open(reveal.reveal_id, ANALYST)
    world.reveals.decide(reveal.reveal_id, SUPERVISOR, True)
    assert world.reveals.open(reveal.reveal_id, ANALYST) == DANA
    world.clock.now += timedelta(minutes=60)
    with pytest.raises(Refused, match="expired"):
        world.reveals.open(reveal.reveal_id, ANALYST)


def test_reveal_cannot_be_self_approved(world):
    both = Principal("analyst-1", frozenset({"analyst", "supervisor"}))
    reveal = world.reveals.request(world.ask(actor=both))
    with pytest.raises(Refused, match="your own"):
        world.reveals.decide(reveal.reveal_id, both, True)


def test_thin_evidence_needs_a_more_senior_approver(world):
    reveal = world.reveals.request(world.ask(sources=1))
    with pytest.raises(Refused, match="may not approve"):
        world.reveals.decide(reveal.reveal_id, SUPERVISOR, True)
    officer = Principal("officer-1", frozenset({"privacy_officer"}))
    assert world.reveals.decide(reveal.reveal_id, officer, True).status == "approved"


def test_reveal_is_only_for_the_person_who_asked(world):
    reveal = world.reveals.request(world.ask())
    world.reveals.decide(reveal.reveal_id, SUPERVISOR, True)
    with pytest.raises(Refused, match="someone else"):
        world.reveals.open(reveal.reveal_id, Principal("analyst-2", frozenset({"analyst"})))


def test_losing_the_role_closes_an_approved_reveal(world):
    reveal = world.reveals.request(world.ask())
    world.reveals.decide(reveal.reveal_id, SUPERVISOR, True)
    with pytest.raises(Refused, match="role"):
        world.reveals.open(reveal.reveal_id, Principal("analyst-1", frozenset()))


def test_a_refusal_is_final_and_late_decisions_fail(world):
    first = world.reveals.request(world.ask())
    world.reveals.decide(first.reveal_id, SUPERVISOR, False)
    with pytest.raises(Refused, match="already been decided"):
        world.reveals.decide(first.reveal_id, SUPERVISOR, True)
    second = world.reveals.request(world.ask())
    world.clock.now += timedelta(hours=25)
    with pytest.raises(Refused, match="expired"):
        world.reveals.decide(second.reveal_id, SUPERVISOR, True)


def test_a_failed_model_review_blocks_the_request():
    def broken(_request):
        raise TimeoutError

    world = World(second_opinion=broken)
    with pytest.raises(Refused, match="did not complete"):
        world.reveals.request(world.ask())


def test_no_name_is_returned_if_the_audit_cannot_be_written():
    def sink(entry):
        if entry["event"] == "reveal.opened":
            raise OSError("storage is down")

    world = World(sink=sink)
    reveal = world.reveals.request(world.ask())
    world.reveals.decide(reveal.reveal_id, SUPERVISOR, True)
    with pytest.raises(OSError):
        world.reveals.open(reveal.reveal_id, ANALYST)


# Records kept


def test_audit_names_nobody_and_shows_tampering(world):
    reveal = world.reveals.request(world.ask(reason="I think it is Dana Okafor"))
    world.reveals.decide(reveal.reveal_id, SUPERVISOR, True, reason="Agree, dokafor3 again")
    world.reveals.open(reveal.reveal_id, ANALYST)
    entries = world.audit.entries
    assert [e["event"] for e in entries] == ["reveal.requested", "reveal.approved", "reveal.opened"]
    assert world.scanner.find(repr(entries)) == []
    assert world.scanner.find(reveal.request.reason) == []
    assert first_broken_entry(entries) is None
    assert first_broken_entry([entries[0], {**entries[1], "actor": "someone"}, entries[2]]) == 2
    assert first_broken_entry([entries[0], entries[2]]) == 3


def test_small_groups_cannot_be_worked_out_from_the_total():
    shown = suppress_small({"North": 40, "South": 25, "East": 3}, minimum=10)
    assert shown == {"North": 40, "South": None, "East": None}
    assert suppress_small({"North": 40, "South": 0}) == {"North": 40, "South": 0}


def test_the_example_hides_the_name_until_it_is_approved(capsys):
    run_path(str(Path(__file__).parents[1] / "examples" / "expense_review.py"), run_name="__main__")
    before, after = capsys.readouterr().out.split("After approval:")
    assert "Okafor" not in before and "Dana Okafor" in after
