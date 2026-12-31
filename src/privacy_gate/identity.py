"""People, pseudonyms and the vault that links them.

The vault is the only place where a token and a person meet. Run it under its
own identity and give no agent access to it.
"""

from __future__ import annotations

import hashlib
import hmac
from collections.abc import Iterable, Iterator, Mapping
from dataclasses import dataclass, field
from typing import Protocol

_ALPHABET = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"


@dataclass(frozen=True)
class Person:
    """A real person. Never pass this to an agent, a prompt or a log."""

    person_id: str
    names: tuple[str, ...]
    identifiers: tuple[str, ...] = ()
    details: Mapping[str, str] = field(default_factory=dict, hash=False)

    def __repr__(self) -> str:
        return "Person(<hidden>)"


class UnknownPerson(LookupError):
    """The record does not match anyone in the directory."""


class TokenCollision(RuntimeError):
    """Two people produced the same token. Change the scope or the key."""


class Vault(Protocol):
    def put(self, token: str, person_id: str) -> None: ...

    def get(self, token: str) -> str | None: ...


class MemoryVault:
    def __init__(self) -> None:
        self._links: dict[str, str] = {}

    def put(self, token: str, person_id: str) -> None:
        if self._links.setdefault(token, person_id) != person_id:
            raise TokenCollision("Token already belongs to someone else")

    def get(self, token: str) -> str | None:
        return self._links.get(token)


class Directory:
    """Finds a person from any identifier a source system might use."""

    def __init__(self, people: Iterable[Person]) -> None:
        self._people: dict[str, Person] = {}
        self._index: dict[str, str] = {}
        for person in people:
            self._people[person.person_id] = person
            for value in (person.person_id, *person.identifiers):
                owner = self._index.setdefault(value.casefold(), person.person_id)
                if owner != person.person_id:
                    raise ValueError("Two people share an identifier")

    def __iter__(self) -> Iterator[Person]:
        return iter(self._people.values())

    def __len__(self) -> int:
        return len(self._people)

    def get(self, person_id: str) -> Person:
        try:
            return self._people[person_id]
        except KeyError:
            raise UnknownPerson("Not in the directory") from None

    def resolve(self, identifier: object) -> Person:
        person_id = self._index.get(str(identifier).strip().casefold())
        if person_id is None:
            raise UnknownPerson("Not in the directory")
        return self._people[person_id]


class Pseudonymiser:
    """Turns people into stable tokens that cannot be reversed without the vault.

    `scope` limits where a token can be joined. Tokens from different scopes
    never match, so one leaked mapping does not unlock another dataset.
    """

    def __init__(self, key: bytes, scope: str, vault: Vault, prefix: str = "P") -> None:
        if len(key) < 32:
            raise ValueError("Use a random key of at least 32 bytes")
        if not scope:
            raise ValueError("A scope is required")
        self._key, self._scope, self._vault, self._prefix = key, scope, vault, prefix

    def token_for(self, person: Person) -> str:
        message = f"{self._scope}\x1f{person.person_id}".encode()
        number = int.from_bytes(hmac.new(self._key, message, hashlib.sha256).digest()[:7], "big")
        letters = []
        for _ in range(10):
            number, index = divmod(number, 32)
            letters.append(_ALPHABET[index])
        token = f"{self._prefix}-{''.join(letters[:5])}-{''.join(letters[5:])}"
        self._vault.put(token, person.person_id)
        return token
