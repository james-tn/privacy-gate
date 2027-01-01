"""Ask Foundry for 60 of each design's responses by ID, and count how many come back with a person in them.

    python stored.py <work folder>      run search.py first: this adds to its results.json
"""

from __future__ import annotations

import json
import os
import random
import sys
import urllib.error
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from search import DESIGNS, KINDS, credential

SAMPLE = 60
RESPONSES = os.environ["FOUNDRY_PROJECT_ENDPOINT"].rstrip("/") + "/openai/v1/responses/"


def fetch(path: str, token: str) -> str | None:
    """The stored text, or None if Foundry says there is no such response."""
    try:
        request = urllib.request.Request(RESPONSES + path, headers={"Authorization": f"Bearer {token}"})
        return json.dumps(json.load(urllib.request.urlopen(request, timeout=90)), ensure_ascii=False)
    except urllib.error.HTTPError as error:
        if error.code not in (400, 404):
            raise
        return None


def main() -> None:
    work = Path(sys.argv[1])
    private = json.loads((work / "private.json").read_text(encoding="utf-8"))
    ids: dict[str, set[str]] = {d: set() for d in DESIGNS}
    for row in json.loads((work / "rows.json").read_text(encoding="utf-8"))["AppDependencies"]:
        # Only finished model calls. Calls turned away by the rate limit have an ID too, but no response was made.
        if row.get("AppRoleName") == "responsesapi" and str(row.get("Name")).startswith("chat"):
            fields = row["Properties"] if isinstance(row["Properties"], dict) else json.loads(row["Properties"])
            design = fields["gen_ai.agent.id"].split(":")[0].removeprefix("names-").upper()
            ids[design].add(fields["gen_ai.response.id"])
    token, stored = credential.get_token("https://ai.azure.com/.default").token, {}
    for design, found in ids.items():
        known = [p[k] for p in private[design]["people"] for k in KINDS]
        sample = random.Random(5).sample(sorted(found), min(SAMPLE, len(found)))
        with ThreadPoolExecutor(4) as pool:
            back = list(pool.map(lambda i: (fetch(i, token), fetch(f"{i}/input_items", token)), sample))
        stored[design] = {"sampled": len(sample), "read_back": sum(a is not None for a, _ in back),
                          "with_an_identity": sum(any(v in f"{a} {b}" for v in known) for a, b in back)}  # fmt: skip
        print(design, stored[design], flush=True)
    results = json.loads((work / "results.json").read_text(encoding="utf-8"))
    (work / "results.json").write_text(json.dumps(results | {"stored_responses": stored}, indent=1, ensure_ascii=False), encoding="utf-8")


if __name__ == "__main__":
    main()
