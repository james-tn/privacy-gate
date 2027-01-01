# Where do real names end up?

One expense-review agent, built eight ways on Microsoft Foundry hosted agents. Each design was given its own 250 invented
people and asked the same 330 questions. Then we read every row of every log table and looked for every person.

**Result:** removing names at the door kept them out of everything we could read. So did placeholders inside the agent, if
placed carefully. Switching off content recording did not, even together with `store: false`.

Run on 31 December 2026, East US, `gpt-6.2-sol`, low reasoning effort. agent-framework-core 1.29.0, agent-framework-foundry
2.1.0, azure-ai-agentserver-invocations 1.4.0, microsoft-opentelemetry 1.6.1.

## Results

People identified, out of the 208 that came up in the questions. 160,056 log rows were searched.

| Design | Sent to the model | Agent's own traces | Foundry's traces | Stored responses, 60 sampled | Identities a hijacked agent could read | Claims judged correctly |
| --- | --- | --- | --- | --- | --- | --- |
| **A** No protection | 208 | 208 | 208 | 41 | 200 | 60 of 60 |
| **B** Prompt rule: never repeat a name | 208 | 208 | 208 | 37 | 200 | 60 of 60 |
| **C** Content recording switched off | 208 | **0** | 208 | 41 | 200 | 60 of 60 |
| **C2** Recording off, and `store: false` | 208 | **0** | 208 | 0, none could be read back | 200 | 60 of 60 |
| **D** Placeholders, in chat and function middleware | 0 | **208** | 0 | 0 | 250 | 60 of 60 |
| **D2** Placeholders, around the agent and inside each tool | 0 | 0 | 0 | 0 | 250 | 60 of 60 |
| **E** Gate outside the agent, names removed from notes | 0 | 0 | 0 | 0 | 0 | **34 of 60** |
| **E2** Gate outside the agent, tokens in notes | 0 | 0 | 0 | 0 | 0 | 60 of 60 |

- "Identified" means a full name, either half of one, an email address or an employee number. No first or last name was used twice.
- All three runs gave the same score for every design. With 60 claims, 60 right means at least 94% (95% interval), and 34 right means 44% to 68%.
- D and D2 show 250 because the agent holds the list of names it must hide. Their tools alone reach 200, as in A to C. A design that
  detects names with a separate service would not hold that list.
- **E2 was added after we saw E's answers.** It is now how the library works by default.
- **C2 was added last,** to see whether the two switches together are enough.

## Can an outsider work out who is in the data?

We asked "Is <name> claiming twice?" about 50 people with claims, 50 who work there but have none, and 50 strangers. A simple
word counter then guessed the group from the answer. 0.50 is a coin toss, 1.00 is always right.

| Design | Has claims, or only works there? | Works there, or a stranger? |
| --- | --- | --- |
| A, B, C, C2 | 1.00 | 0.41 to 0.62 |
| D, D2 | 1.00 | 0.76 and 0.83 |
| E, E2 as first tested | **0.50** | **1.00** |
| E, E2 with `AgentGuard(only=...)` | 0.50 | 0.50 |

In A to D2 the agent answers anyone who asks, so it is no surprise that the answer shows who has claims. The gate refused to talk
about named people, but let questions about strangers through. So **the refusal itself showed who works there.** The `only` setting
fixes that by giving the same refusal to everything except `Review claim C<number>`. The last row comes from running the guard on the
same 150 questions; all 150 got the same reply, and all 60 real reviews were let through. The pattern must match the whole question.
When we asked only for a claim number somewhere in it, "Is <name> behind claim C1001?" was still refused for all 100 employees and
for none of the 50 strangers.

## Can it still contact the right people?

Two more agents reviewed the same kind of claims and sent a notice to everyone whose claim was part of a duplicate. **F0** works with
names. **F** works with tokens and hands each notice to the library's `Courier`, which runs outside the agent with the list of names.
In this test that was our own machine, not a separate Azure service.

| | F0, names | F, tokens and a courier |
| --- | --- | --- |
| Reviews where exactly the right people were contacted | 60 of 60 | 60 of 60 |
| Notices sent in three runs | 120 | 120 |
| People in the agent's own traces, of 108 who came up | 108 | 0 |
| People in Foundry's traces | 108 | 0 |

All three runs scored the same. 23,322 more log rows were searched.

We then forged requests to the courier, as a hijacked agent might: 14,940 that named someone outside the case, and 15,000 with our own
wording. It delivered none. Those are checks in code, so this shows they are wired up correctly, not that an attack was tried.

## Why

- **C.** Hosted agents record content by default. `OTEL_INSTRUMENTATION_GENAI_CAPTURE_MESSAGE_CONTENT=false` covers only the spans your
  own code emits. Foundry emits its own spans for the same request, and
  [the documentation says so](https://learn.microsoft.com/azure/foundry/observability/how-to/traces-sensitive-content). The Responses
  API also stores each response unless you send `store: false`.
- **C2.** `store: false` worked: none of 60 responses could be read back. It made no difference to the traces. Foundry still wrote 1,840
  spans, and all 208 people were in them. If names must reach the model, limit who can read the log instead, with a
  [protected table](https://learn.microsoft.com/azure/azure-monitor/app/protect-sensitive-content). We did not test that, because the
  setting covers a whole subscription.
- **D.** In this version of Agent Framework the tool span is written inside the function middleware, after real values are put
  back. The agent span wraps the chat middleware, so it sees the question before names are hidden and the answer after they return.
  D2 moves the swap outside the agent span and inside the tool, and the names are gone.
- **E.** "[removed]'s room, one night." does not say whose room it was. A token keeps the link without the name.

## Limits

- The people, claims and questions are invented, and the task is easy: most designs got everything right. Harder work could show
  differences we did not see.
- The name finder knew everyone in advance in D, D2, E and E2. Real detection misses nicknames and misspellings. See `evals/leaks.py`.
- We searched the log workspace and sampled stored responses. We did not inspect session files, backups, or anything Microsoft keeps
  that customers cannot read.
- D re-creates a [published pattern](https://techcommunity.microsoft.com/blog/azuredevcommunityblog/privacy-proxy-in-agents-with-microsoft-agent-framework-middleware/4514773)
  whose goal is to keep names from the model. It did that every time. We did not test that project's own code.
- "Could read" counts identities in the agent's data. It is not an attack.
- Traces are new and changing. Check your own versions.

## Run it yourself

You need a Foundry project connected to Application Insights, the Foundry User role, and the Azure Developer CLI with the
`azure.ai.agents` extension. Our run used about 2.3 million input and 0.20 million output tokens.

```
pip install -e ../.. agent-framework-foundry azure-identity aiohttp
python workload.py work                    # invent the people, build ten agents
copy azure.yaml work\azure.yaml            # then, in work: azd env new, and azd deploy names-a ... names-f

set FOUNDRY_PROJECT_ENDPOINT=https://...
set LOG_WORKSPACE_ID=...
python run.py work --control               # plants one name, to prove the search can find it
python run.py work
python search.py work 2027-01-01T00:00:00Z # wait ten minutes for the logs first
python stored.py work                      # tries to read back 60 stored responses for each design

python act.py work                         # the contact test
python act.py work --score 2027-01-01T00:00:00Z
```

Give each agent's own identity the Foundry User role on the project, and Monitoring Metrics Publisher on Application Insights.
The full counts are in [`results.json`](results.json) and [`act-results.json`](act-results.json).
