"""How often is a name found, depending on how someone writes it?

    python evals/leaks.py

Uses 1,500 invented people. The last group is there on purpose: these are the
ways a name still gets through.
"""

from __future__ import annotations

import random
import time

from privacy_gate import Directory, IdentityScanner, Person

FIRST = ["Aisha", "Benjamin", "Carmen", "Daniel", "Elena", "Fatima", "Grace", "Hassan", "Ines", "Javier", "Karen", "Liam", "Margaret", "Nikhil", "Olga", "Pablo", "Quinn", "Rosa", "Samuel", "Tamara", "Uma", "Victor", "Wei", "Ximena", "Yusuf", "Zoe", "José", "Zoë", "Seán", "Chloé"]
LAST = ["Abbott", "Banerjee", "Castillo", "Dixon", "Edwards", "Farouk", "Gallagher", "Hernandez", "Ito", "Johnson", "Khan", "Larsen", "Mbeki", "Navarro", "O'Brien", "Peña", "Qureshi", "Rodriguez", "Smith-Jones", "Tanaka", "Ueda", "Vargas", "Williams", "Xu", "Yamamoto", "Zimmerman", "Müller", "Søndergaard", "Nguyen", "D'Souza", "Adeyemi", "Brooks", "Chandra", "Delgado", "Eze", "Fischer", "Guerrero", "Huang", "Iyer", "Jensen", "Kovacs", "Lopez", "Mehta", "Novak", "Okafor", "Petrov", "Reyes", "Sato", "Torres", "Usman", "Vasquez", "Walker", "Young", "Zhang"]
NICKNAMES = {"Benjamin": "Ben", "Daniel": "Dan", "Margaret": "Peggy", "Samuel": "Sam", "Victor": "Vic", "Karen": "Kaz"}

CAUGHT = {
    "Plain": lambda f, l: f"{f} {l}",
    "Lower case": lambda f, l: f"{f} {l}".lower(),
    "Surname first": lambda f, l: f"{l}, {f}",
    "Possessive": lambda f, l: f"{f} {l}'s",
    "No accents": lambda f, l: f"{f} {l}".translate(str.maketrans("éëáñü", "eeanu")),
    "No apostrophe or hyphen": lambda f, l: f"{f} {l}".replace("'", "").replace("-", ""),
    "Joined with a dot or underscore": lambda f, l: f"{f}.{l}_",
    "Run together": lambda f, l: f"{f}{l}".replace("'", "").replace("-", ""),
    "Hidden characters inside": lambda f, l: f"{f[:2]}\u200b{f[2:]} {l[:1]}\u200d{l[1:]}",
}
MISSED = {
    "Nickname": lambda f, l: f"{NICKNAMES.get(f, f[:3] + 'ie')} {l}",
    "Misspelled": lambda f, l: f"{f} {l[:-2]}{l[-1]}{l[-2]}",
    "Initial and surname": lambda f, l: f"{f[0]}. {l}",
    "Spaced letters": lambda f, l: " ".join(f"{f}{l}"),
}
SENTENCES = ["{} moved to the third floor.", "I spoke to {} about the invoice", "Please ask ({}) first; thanks", "cc {} re: travel"]


def main() -> None:
    rng = random.Random(1)
    pairs = rng.sample([(f, l) for f in FIRST for l in LAST], 1500)
    people = [Person(str(i), (f"{f} {l}",)) for i, (f, l) in enumerate(pairs, 100_000)]
    scanner = IdentityScanner(Directory(people))
    for heading, group in (("Caught", CAUGHT), ("Known to get through", MISSED)):
        print(f"\n{heading}")
        for name, write in group.items():
            found = sum(bool(scanner.find(rng.choice(SENTENCES).format(write(f, l)))) for f, l in pairs)
            print(f"  {name:<34}{found / len(pairs):>7.1%}")
    clean = ["The invoice was paid on the 4th.", "Move the meeting to room 12.", "Brooks Street is closed.", "Young people like Grace Hall."]
    print(f"\nOrdinary sentences flagged: {sum(bool(scanner.find(c)) for c in clean)} of {len(clean)}")
    text = " ".join(SENTENCES).replace("{}", "someone") * 8
    start = time.perf_counter()
    for _ in range(500):
        scanner.find(text)
    print(f"Time to scan {len(text) / 1000:.1f} KB: {(time.perf_counter() - start) * 2:.2f} ms")


if __name__ == "__main__":
    main()
