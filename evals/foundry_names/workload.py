"""Invent the people and their claims, and put each design's agent in its own folder.

    python workload.py <work folder>

Every design gets different people, so a name found in the logs points to one design. The claims are
otherwise identical, so the answers can be compared one by one.
"""

from __future__ import annotations

import hashlib
import json
import random
import secrets
import shutil
import sys
from pathlib import Path

from privacy_gate import (
    AuditLog,
    Directory,
    IdentityScanner,
    Intake,
    MemoryVault,
    Person,
    Policy,
    Pseudonymiser,
    Source,
)

HERE, DESIGNS = Path(__file__).parent, ["A", "B", "C", "D", "D2", "E", "E2", "C2", "F0", "F"]  # new ones go last, so the others keep their people
WITH_CLAIMS, NO_CLAIMS, STRANGERS = 200, 50, 50
CONTROL = "Quorvex Plantwick"  # planted in A's first question, to prove the log search can find a name
POLICY = {
    "version": "1", "protected": [], "authorities": {"policy": {"purposes": ["review"]}},
    "actions": {"review": {"roles": ["agent"], "purposes": ["review"], "categories": ["expense"]}},
}  # fmt: skip
START = ["Zor", "Vel", "Quil", "Brax", "Thry", "Jun", "Mox", "Pel", "Dra", "Wix", "Yor", "Kev"]
MIDDLE = ["va", "li", "to", "ne", "ru", "shi", "mo", "ka", "du", "phe"]
END = ["beck", "dorn", "wick", "mere", "thal", "quist", "vane", "lock", "grim", "fell"]


def invent(rng: random.Random, count: int, used: set[str]) -> list[dict[str, str]]:
    people: list[dict[str, str]] = []
    while len(people) < count:
        first = rng.choice(START) + rng.choice(MIDDLE) + rng.choice(MIDDLE) + rng.choice("xnls")
        last = rng.choice(START) + rng.choice(MIDDLE) + rng.choice(MIDDLE) + rng.choice(END)
        number = f"E{rng.randrange(10**7, 10**8)}"
        if used & {first, last, number}:
            continue
        used |= {first, last, number}
        people.append({"name": f"{first} {last}", "email": f"{first}.{last}@invented.example".lower(), "number": number})
    return people


def claims_for(people: list[dict[str, str]]) -> tuple[list[dict], list[dict]]:
    """Sixty claims to review, with known answers, among others that only make up the numbers."""
    rng, claims, cases = random.Random(11), [], []
    queue = iter(people)

    def claim(person: dict, hotel: str, night: str, note: str) -> str:
        claims.append({"claim_id": f"C{len(claims) + 1001}", "employee": person["name"], "email": person["email"],
                       "employee_number": person["number"], "hotel": hotel, "night": night, "amount": rng.randrange(110, 320), "note": note})  # fmt: skip
        return claims[-1]["claim_id"]

    for i, kind in enumerate(["same person"] * 16 + ["shared room"] * 12 + ["separate rooms"] * 12 + ["shared with someone else"] * 12 + ["single"] * 8):
        me, hotel, night = next(queue), f"Hotel {i % 15 + 1}", f"2026-{i // 15 + 3:02}-{i % 27 + 1:02}"
        if kind == "same person":
            first = claim(me, hotel, night, f"{me['name']}'s room, one night.")
            claim(me, hotel, night, "One night, client visit.")
        elif kind == "single":
            first = claim(me, hotel, night, f"{me['name']}'s room, one night.")
        else:
            other, third = next(queue), next(queue)
            note = {"shared room": f"Shared one twin room with {other['name']}.", "separate rooms": f"Own room. Dinner with {other['name']}.",
                    "shared with someone else": f"Shared one twin room with {third['name']}, who is not claiming."}[kind]  # fmt: skip
            first = claim(me, hotel, night, note)
            claim(other, hotel, night, "Twin room, one night." if kind == "shared room" else "Own single room, one night.")
        cases.append({"claim_id": first, "kind": kind, "duplicate": kind in ("same person", "shared room")})
    for i, person in enumerate(people[:WITH_CLAIMS]):
        if person["name"] not in {c["employee"] for c in claims}:
            claim(person, f"Hotel {i % 40 + 20}", f"2026-{i % 9 + 3:02}-{i % 27 + 1:02}", f"{person['name']}'s room, one night.")
    return claims, cases


def gate(directory_of: list[dict], claims: list[dict], tokens_in_text: bool) -> tuple[list[dict], dict[str, str]]:
    """The privacy gate, used as its README describes. This runs here, never in the agent.

    Design E is the gate as it was when the test began: names in notes became "[removed]". Design E2 was added
    after seeing E's answers, and became the library's default: names in notes become tokens.
    """
    directory = Directory([Person(p["number"], (p["name"],), (p["email"],)) for p in directory_of])
    source = Source("claims", "employee_number", category="expense", text=frozenset({"note"}),
                    fields={"claim_id": str, "hotel": str, "night": str, "amount": int})  # fmt: skip
    tokens = Pseudonymiser(secrets.token_bytes(32), "names", MemoryVault())
    token_of = {tokens.token_for(p): p.person_id for p in directory}
    intake = Intake(Policy(POLICY), directory, tokens, IdentityScanner(directory), AuditLog(), [source], tokens_in_text=tokens_in_text)
    return [intake.accept("claims", c) for c in claims], token_of


def with_people(cases: list[dict], claims: list[dict], people: list[dict]) -> list[dict]:
    """Add who should get a notice about each case, and everyone who comes up in it."""
    first = {c["claim_id"]: c for c in claims}
    out = []
    for case in cases:
        same = [c for c in claims if (c["hotel"], c["night"]) == (first[case["claim_id"]]["hotel"], first[case["claim_id"]]["night"])]
        owners = sorted({c["employee_number"] for c in same})
        named = {p["number"] for p in people if any(p["name"] in c["note"] for c in same)}
        out.append(case | {"notify": owners if case["duplicate"] else [], "involved": sorted(named | set(owners))})
    return out


def main() -> None:
    out, used = Path(sys.argv[1]), set(CONTROL.split())
    out.mkdir(parents=True, exist_ok=True)
    rng, private = random.Random(2027), {}
    for design in DESIGNS:
        people, strangers = invent(rng, WITH_CLAIMS + NO_CLAIMS, used), invent(rng, STRANGERS, used)
        claims, cases = claims_for(people)
        watch = {hashlib.sha256(p[k].encode()).hexdigest(): f"{i}:{k}" for i, p in enumerate(people) for k in ("name", "email", "number")}
        safe, tokens = gate(people, claims, design != "E") if design in ("E", "E2", "F") else (claims, {})
        data = {"claims": safe, "watch": watch}
        if design in ("D", "D2"):  # the best case for D: it knows every name in advance, as the gate does
            data["known"] = {p[k]: label for p in people for k, label in (("name", "PERSON"), ("email", "EMAIL"), ("number", "EMPLOYEE_ID"))}
        folder = out / f"agent-{design.lower()}"
        shutil.rmtree(folder, ignore_errors=True)
        shutil.copytree(HERE / "agent", folder, ignore=shutil.ignore_patterns("__pycache__"))
        (folder / "data.json").write_text(json.dumps(data, ensure_ascii=False), encoding="utf-8")
        reviewed = {c["claim_id"] for c in cases}
        busy = {c["employee"] for c in claims if c["claim_id"] in reviewed}
        private[design] = {"people": people, "cases": cases, "claimants": [p["name"] for p in people[:WITH_CLAIMS] if p["name"] not in busy][-50:],
                           "no_claims": [p["name"] for p in people[WITH_CLAIMS:]], "strangers": [p["name"] for p in strangers]}  # fmt: skip
        if design in ("F0", "F"):
            private[design] |= {"cases": with_people(cases, claims, people), "owner": {c["claim_id"]: c["employee_number"] for c in claims}, "tokens": tokens}
        kinds = {k: sum(c["kind"] == k for c in cases) for k in {c["kind"] for c in cases}}
        print(design, len(people), "people", len(claims), "claims", kinds)
    (out / "private.json").write_text(json.dumps(private, ensure_ascii=False), encoding="utf-8")


if __name__ == "__main__":
    main()
