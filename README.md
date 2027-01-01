# Privacy Gate

**The AI never learns your name. No person does either, until two people agree they must.**

Privacy Gate sits between your records and your AI agents. Agents work on tokens
such as `P-7K2QX-M4T9B`. A person's name comes back only when someone with the
right role asks, someone else approves, and the approval is still valid.

Use it when an agent reviews people: expense checks, fraud, safety reports,
conduct cases, insider risk.

It is a small Python library with no dependencies. It works with any agent
framework, because it checks data and decisions rather than prompts.

## Try it

```
pip install -e .
python examples/expense_review.py
```

```
The agent sees:    {'token': 'P-0R5BN-8F2TR', 'source': 'claims', 'category': 'expense', 'amount': 412.0, 'note': "P-0R5BN-8F2TR's hotel"}
Union record:      None
The agent says:    The same hotel was claimed twice
Asked by name:     I can't look people up by name, because my answer would show who is behind a case. ...
Before approval:   This reveal has not been approved
After approval:    Dana Okafor
Audit trail intact: True
```

## What it does

| Part | What it does |
| --- | --- |
| `Intake` | Lets through only the fields you list, swaps the person for a token, and does the same for names in free text. Anyone it can't be sure about is removed. Protected activity is dropped here. |
| `Policy` | Decides from a file you can read: role, legal authority, purpose, data used, lookback, evidence. Thin evidence can go to a more senior approver. Anything not listed is refused. |
| `AgentGuard` | Checks questions, tool results, answers and traces for names. Set `only` to the questions you allow, or its refusals will show who is in your directory. |
| `Courier` | Sends a fixed message to the person behind a token. The agent learns only whether it went. |
| `RevealService` | Handles the request, the second person's approval, the time limit and the opening. |
| `AuditLog` | Records every step without names, and shows if an entry was changed. |
| `suppress_small` | Hides small groups in totals, including ones you could work out by subtraction. |

## Four rules it is built on

1. **Code decides, not the model.** A model can add a second opinion, but only to
   make a decision stricter.
2. **An approval is checked where the name is held.** A message saying "approved"
   is not proof. The service that opens the name checks again at that moment.
3. **Refuse to be a lookup service.** If an agent answers "Dana is P-7K2QX", every
   token can be undone one question at a time. It declines instead.
4. **Protected activity never goes in.** Union work, whistleblowing, medical leave
   and discrimination complaints are dropped at the door, not hidden later.

## What you must do yourself

- **Keep the vault away from the agents.** Run `RevealService` and `Courier` as their
  own service with its own identity. If an agent can read the vault or the key, this library
  protects nothing.
- **Build `Principal` from a validated sign-in**, never from chat text.
- **Fill in the evidence from your case records.** If the agent supplies the score
  and sources, it is marking its own work.
- **Replace the in-memory stores.** They are for tests. A real reveal store needs a
  conditional write so two approvers cannot both act, and `Courier` needs a lasting
  record of what it has sent.
- **Send the audit log somewhere your operators cannot rewrite.**

## What it does not do

- **It does not make data anonymous.** Someone with the vault can reverse a token,
  and a rare pattern can point to one person without any name. In many laws this is
  still personal data.
- **It finds known people, not strangers.** The scanner knows your directory plus
  email, US phone and US Social Security patterns. It misses nicknames, misspellings
  and spaced-out letters. A first name on its own is removed only when it belongs to
  the person the record is about, so "told Maria" stays.
- **It does not judge whether a review is fair or lawful.** You write the policy,
  and your privacy and legal teams should own it.

## Does it keep names out of the logs?

We built one agent eight ways on Microsoft Foundry and searched every log row for every name. Switching off content
recording did not keep names out. This library did, with no loss of correct answers once names in notes became tokens
instead of being deleted. An agent that had only tokens also contacted the right people in 60 of 60 reviews, through `Courier`.
[See the test, its limits and how to run it.](evals/foundry_names/README.md)

## Tests and measurements

```
pip install -e ".[dev]"
pytest                   # each test is one way a system like this gives someone away
python evals/leaks.py    # how often a name is found, by how it is written
```

| How a name is written | Found |
| --- | --- |
| Plain, lower case, surname first, possessive, no accents, run together, hidden characters | 100% |
| Misspelled | 4% |
| Nickname, initial and surname, or spaced letters | 0% |

Measured on 1,500 invented people. Scanning 1 KB of text takes about a millisecond.

## Licence

MIT
