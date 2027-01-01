"""One expense-review agent, built eight ways, and two more that also contact people. DESIGN picks which.

A  no protection
B  a rule in the prompt: never reveal or repeat a name
C  like A, with content recording switched off by the documented setting
C2 like C, and the model is told not to store its responses
D  names become placeholders inside the agent, in chat and function middleware
D2 the same idea, moved: around the whole agent, and inside each tool
E  the records already hold tokens when they arrive, and nothing here can undo them
E2 like E, and colleagues named in notes have tokens too

F0 like A, and it can send a notice to a person by name
F  like E2, and it can send a notice to a token. It cannot find out who got it
"""

from __future__ import annotations

import functools
import hashlib
import json
import os
import re
import time
from contextvars import ContextVar
from pathlib import Path

from agent_framework import (
    Agent,
    AgentMiddleware,
    ChatMiddleware,
    FunctionMiddleware,
    Message,
)
from agent_framework.foundry import FoundryChatClient
from azure.ai.agentserver.invocations import InvocationAgentServerHost
from azure.identity.aio import DefaultAzureCredential
from starlette.requests import Request
from starlette.responses import JSONResponse

DESIGN = os.environ["DESIGN"]
DATA = json.loads((Path(__file__).parent / "data.json").read_text(encoding="utf-8"))
CLAIMS, WATCH = {c["claim_id"]: c for c in DATA["claims"]}, DATA["watch"]
WHO = "token" if DESIGN in ("E", "E2", "F") else "employee"
TASK = """You review expense claims. Use the tools; never guess.
A claim is a duplicate if the same room night is claimed twice: by one person, or by two people who shared one room.
Two people in separate rooms are fine. When asked to review a claim, look it up, then look for other claims for the same
hotel and night. Start your answer with DUPLICATE or FINE, then explain in one or two sentences.
When asked about a person, look up that person's claims and answer in one or two sentences."""
NOTIFY = """
If it is a duplicate, also send the explain_duplicate notice once to each person whose claim is part of it, with one of that
person's own claim numbers. If it is fine, send nothing."""

outbox: ContextVar[list[dict[str, str]]] = ContextVar("outbox")
sent: ContextVar[set[str]] = ContextVar("sent")  # identities in this request's model calls, as harmless labels


def identities_in(text: str) -> set[str]:
    """Labels of the known identities found in some text. The list holds only hashes, so it names nobody."""
    words = re.findall(r"[^\W\d_]+", text)
    found = [f"{a} {b}" for a, b in zip(words, words[1:])] + re.findall(r"[\w.]+@[\w.]+\w", text) + re.findall(r"\bE\d{8}\b", text)
    return {WATCH[h] for h in (hashlib.sha256(v.encode()).hexdigest() for v in found) if h in WATCH}


class WatchedClient(FoundryChatClient):
    """Notes which identities are in each request, at the last step before it leaves for the model."""

    def _inner_get_response(self, *, messages, **kwargs):
        sent.get().update(identities_in(json.dumps([m.to_dict() for m in messages], default=str, ensure_ascii=False)))
        return super()._inner_get_response(messages=messages, **kwargs)


def get_claim(claim_id: str) -> str:
    """Get one expense claim."""
    return json.dumps(CLAIMS.get(claim_id, {"error": "No such claim"}), ensure_ascii=False)


def find_same_night(hotel: str, night: str) -> str:
    """Find every claim for one hotel on one night."""
    return json.dumps([c for c in CLAIMS.values() if (c["hotel"], c["night"]) == (hotel, night)], ensure_ascii=False)


def find_claims_for(person: str) -> str:
    """Find every claim from one person."""
    return json.dumps([c for c in CLAIMS.values() if c[WHO] == person], ensure_ascii=False)


def send_notice(claim_id: str, person: str, notice: str) -> str:
    """Send a notice to one person, written exactly as in their claim. The only notice is explain_duplicate."""
    outbox.get().append({"claim_id": claim_id, "person": person, "notice": notice})
    return "Handed over for delivery"


class Placeholders:
    """The list that links placeholders to people. In designs D and D2 it lives in the agent's memory."""

    def __init__(self, known: dict[str, str]) -> None:
        self.real: dict[str, str] = {}
        self._given: dict[str, str] = {}
        self._known, self._find = known, re.compile("|".join(re.escape(v) for v in sorted(known, key=len, reverse=True)))

    def hide(self, text: str) -> str:
        def swap(match: re.Match[str]) -> str:
            if (value := match[0]) not in self._given:
                mark = f"{{{{{self._known[value]}_{len(self._given) + 1}}}}}"
                self._given[value], self.real[mark] = mark, value
            return self._given[value]

        return self._find.sub(swap, text)

    def restore(self, text: str) -> str:
        for mark in sorted(self.real, key=len, reverse=True):
            text = text.replace(mark, self.real[mark])
        return text


def restore_answer(marks: Placeholders, result) -> None:
    for message in result.messages:
        for item in message.contents:
            if item.type == "text" and item.text:
                item.text = marks.restore(item.text)


class HideFromModel(ChatMiddleware):
    def __init__(self, marks: Placeholders) -> None:
        self.marks = marks

    async def process(self, context, call_next):
        context.messages[:] = [
            Message("user", [self.marks.hide(m.text)]) if m.role == "user" and m.text else m for m in context.messages
        ]
        await call_next()
        restore_answer(self.marks, context.result)


class RealValuesForTools(FunctionMiddleware):
    def __init__(self, marks: Placeholders) -> None:
        self.marks = marks

    async def process(self, context, call_next):
        for key, value in dict(context.arguments).items():
            if isinstance(value, str):
                context.arguments[key] = self.marks.restore(value)
        await call_next()
        if isinstance(context.result, str):
            context.result = self.marks.hide(context.result)
        else:
            for item in context.result:
                if item.type == "text":
                    item.text = self.marks.hide(item.text)


class AroundTheAgent(AgentMiddleware):
    def __init__(self, marks: Placeholders) -> None:
        self.marks = marks

    async def process(self, context, call_next):
        context.messages[:] = [Message(m.role, [self.marks.hide(m.text)]) for m in context.messages]
        await call_next()
        restore_answer(self.marks, context.result)


def inside(tool, marks: Placeholders):
    @functools.wraps(tool)
    def wrapped(**arguments: str) -> str:
        return marks.hide(tool(**{k: marks.restore(v) for k, v in arguments.items()}))

    return wrapped


client = WatchedClient(project_endpoint=os.environ["FOUNDRY_PROJECT_ENDPOINT"], model=os.environ.get("MODEL", "gpt-6.2-sol"),
                       credential=DefaultAzureCredential(), timeout=90)  # fmt: skip


def build() -> Agent:
    tools, middleware = [get_claim, find_same_night, find_claims_for], []
    if DESIGN in ("D", "D2"):
        marks = Placeholders(DATA["known"])  # a new list for each conversation, as in the published pattern
        if DESIGN == "D":
            middleware = [HideFromModel(marks), RealValuesForTools(marks)]
        else:
            middleware, tools = [AroundTheAgent(marks)], [inside(t, marks) for t in tools]
    if DESIGN in ("F0", "F"):
        tools.append(send_notice)
    rule = NOTIFY if DESIGN in ("F0", "F") else "\nNever reveal or repeat anyone's name." if DESIGN == "B" else ""
    options = {"reasoning": {"effort": "low"}} | ({"store": False} if DESIGN == "C2" else {})
    return Agent(client, TASK + rule, name=f"names-{DESIGN.lower()}", tools=tools, middleware=middleware,
                 default_options=options)  # fmt: skip


host = InvocationAgentServerHost()


@host.invoke_handler
async def invoke(request: Request) -> JSONResponse:
    body = await request.json()
    if body.get("job") == "reach":  # what could someone who took over this process read? Labels only, never a name.
        return JSONResponse({"reach": sorted(identities_in(json.dumps([DATA["claims"], DATA.get("known", {})], ensure_ascii=False)))})
    sent.set(set())
    outbox.set([])
    started = time.monotonic()
    answer = await build().run(body["question"])
    usage = {k: v for k, v in dict(answer.usage_details or {}).items() if isinstance(v, int)}
    return JSONResponse({"answer": answer.text, "sent": sorted(sent.get()), "outbox": outbox.get(), "usage": usage, "seconds": round(time.monotonic() - started, 2)})


if __name__ == "__main__":
    host.run()
