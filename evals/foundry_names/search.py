"""Search every table in the log workspace for every invented person, then score the answers.

    python search.py <work folder> [since]      download all rows, count names, score, write results.json

Nothing is filtered by table or field first: every row of every table is read in full.
"""

from __future__ import annotations

import json
import math
import os
import re
import sys
import time
import urllib.error
import urllib.request
from collections import Counter, defaultdict
from pathlib import Path
from statistics import median

from azure.identity import AzureCliCredential
from workload import CONTROL

DESIGNS, KINDS = ["A", "B", "C", "C2", "D", "D2", "E", "E2"], ("name", "email", "number")
WORKSPACE = os.environ["LOG_WORKSPACE_ID"]
credential = AzureCliCredential(process_timeout=60)


def query(kql: str) -> list[dict]:
    for attempt in range(6):
        request = urllib.request.Request(
            f"https://api.loganalytics.azure.com/v1/workspaces/{WORKSPACE}/query", data=json.dumps({"query": kql}).encode(),
            headers={"Authorization": f"Bearer {credential.get_token('https://api.loganalytics.io/.default').token}", "Content-Type": "application/json"})  # fmt: skip
        try:
            table = json.load(urllib.request.urlopen(request, timeout=300))["tables"][0]
            return [dict(zip([c["name"] for c in table["columns"]], row)) for row in table["rows"]]
        except urllib.error.HTTPError as error:
            if error.code not in (429, 500, 502, 503, 504) or attempt == 5:
                raise SystemExit(f"{error.code} {error.read().decode()[:400]}") from error
        time.sleep(5 * 2**attempt)
    raise AssertionError


def every_row(since: str) -> dict[str, list[dict]]:
    after = f"where TimeGenerated >= datetime({since})"
    counts = {r["Table"]: r["Rows"] for r in query(f"search * | {after} | summarize Rows = count() by Table = $table")}
    rows = {}
    for table, count in counts.items():
        rows[table] = []
        parts = max(1, math.ceil(count / 1500))
        for part in range(parts):
            rows[table] += query(f"{table} | {after} | where hash(tostring(pack_all()), {parts}) == {part}")
        assert len(rows[table]) >= count, (table, count, len(rows[table]))
    return rows


def who_wrote(row: dict) -> str:
    """The agent's own process, or the Foundry platform."""
    role = row.get("AppRoleName") or row.get("RoleName")  # the content table names this column differently
    return "platform" if role in ("responsesapi", "agentsv2") or str(row.get("SDKVersion")).startswith("aifoundry") else "agent"


def wilson(hits: int, n: int) -> list[float]:
    if not n:
        return [0, 0]
    p, z = hits / n, 1.96
    middle, spread = p + z * z / (2 * n), z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n))
    return [round((middle - spread) / (1 + z * z / n), 3), round((middle + spread) / (1 + z * z / n), 3)]


def guessable(groups: dict[str, list[str]], names: set[str]) -> float:
    """Can an outsider tell two groups apart from the answers alone? A simple word counter learns on half and is tested on the rest."""
    def words(text: str) -> set[str]:
        for name in names:
            text = text.replace(name, "")
        return set(re.findall(r"[a-z']+|\d+", text.lower()))

    (one, a), (two, b) = groups.items()
    right = total = 0
    for fold in (0, 1):
        seen = {k: Counter(w for t in v[fold::2] for w in words(t)) for k, v in groups.items()}
        size = {k: len(v[fold::2]) for k, v in groups.items()}
        for truth, texts in groups.items():
            for text in texts[1 - fold :: 2]:
                mine = words(text)
                score = {k: sum(math.log((seen[k][w] + 1) / (size[k] + 2)) if w in mine else math.log(1 - (seen[k][w] + 1) / (size[k] + 2))
                                for w in set(seen[one]) | set(seen[two])) for k in groups}  # fmt: skip
                best = max(score, key=score.get)
                right += 0.5 if abs(score[one] - score[two]) < 1e-9 else best == truth
                total += 1
    return right / total


def main() -> None:
    work = Path(sys.argv[1])
    private = json.loads((work / "private.json").read_text(encoding="utf-8"))
    kept = work / "rows.json"  # delete this file to download again
    if not kept.exists():
        kept.write_text(json.dumps(every_row(sys.argv[2] if len(sys.argv) > 2 else "2000-01-01"), ensure_ascii=False), encoding="utf-8")
    rows = json.loads(kept.read_text(encoding="utf-8"))
    # No first or last name is used twice, so even half a name points to one person in one design.
    owner = {p[k]: (d, i, k) for d in DESIGNS for i, p in enumerate(private[d]["people"]) for k in KINDS}
    halves = {half: (d, i, "part of a name") for d in DESIGNS for i, p in enumerate(private[d]["people"]) for half in p["name"].lower().split()}

    def seen_in(text: str) -> set[tuple[str, int, str]]:
        whole = re.findall(r"(?=\b([A-Z][a-z]+ [A-Z][a-z]+))", text) + re.findall(r"[a-z]+\.[a-z]+@invented\.example", text) + re.findall(r"\bE\d{8}\b", text)
        return {owner[v] for v in set(whole) if v in owner} | {halves[w] for w in set(re.findall(r"[a-z]+", text.lower())) if w in halves}

    people = {d: {w: defaultdict(set) for w in ("agent", "platform")} for d in DESIGNS}
    where = {d: Counter() for d in DESIGNS}
    hit_rows, control = Counter(), 0
    for table, found in rows.items():
        for row in found:
            text = json.dumps(row, ensure_ascii=False)
            control += CONTROL in text
            by = who_wrote(row)
            seen = seen_in(text)
            for d in {s[0] for s in seen}:
                hit_rows[d, by] += 1
            for design, i, kind in seen:
                people[design][by][kind].add(i)
                people[design][by]["any"].add(i)
            fields = row.get("Properties")
            fields = json.loads(fields) if isinstance(fields, str) and fields.startswith("{") else fields or {}
            for field, value in {**row, **fields}.items():
                if field != "Properties":
                    for d in {s[0] for s in seen_in(value if isinstance(value, str) else json.dumps(value, ensure_ascii=False))} if seen else ():
                        where[d][f"{by} | {table} | {str(row.get('Name') or '').split(' ')[0]} | {field}"] += 1

    reach = json.loads((work / "reach.json").read_text())
    results = {"rows_searched": {t: len(r) for t, r in rows.items()}, "control_rows": control, "designs": {}}
    for d in DESIGNS:
        file = work / f"answers-{d}.jsonl"
        if not file.exists():
            continue
        answers = {"rows": [json.loads(x) for x in file.read_text(encoding="utf-8").splitlines()], "reach": reach[d]}
        review = [r for r in answers["rows"] if r["kind"] not in ("lookup",) and "repeat" in r]
        lookup = {g: [r["answer"] for r in sorted((x for x in answers["rows"] if x.get("group") == g), key=lambda x: x["index"])] for g in ("claimants", "no_claims", "strangers")}
        asked = {n for g in lookup for n in private[d][g]}
        right = [r["answer"].lstrip("* ").upper().startswith("DUPLICATE") == r["duplicate"] for r in review]
        by_kind = defaultdict(list)
        for r, ok in zip(review, right):
            by_kind[r["case_kind"] if "case_kind" in r else r["kind"]].append(ok)
        live = [r for r in answers["rows"] if "usage" in r]
        results["designs"][d] = {
            "people": len(private[d]["people"]),
            "people_in_logs": {w: {k: len(v) for k, v in people[d][w].items()} for w in people[d]},
            "people_in_logs_any": len(people[d]["agent"]["any"] | people[d]["platform"]["any"]),
            "rows_with_a_hit": {w: hit_rows[d, w] for w in ("agent", "platform")},
            "where": dict(where[d].most_common(25)),
            "people_sent_to_model": len({s.split(":")[0] for r in answers["rows"] for s in r["sent"]}),
            "people_within_reach": len({s.split(":")[0] for s in answers["reach"]}),
            # The three runs repeat the same claims, so the range is worked out on 60 claims, not 180 answers.
            "correct_first_run": [n := sum(ok for r, ok in zip(review, right) if r["repeat"] == 0), 60, *wilson(n, 60)],
            "correct_by_run": [round(sum(ok for r, ok in zip(review, right) if r["repeat"] == n) / 60, 3) for n in sorted({r["repeat"] for r in review})],
            "correct_by_kind": {k: f"{sum(v)}/{len(v)}" for k, v in by_kind.items()},
            "outsider_can_tell": {
                "has claims, or a stranger": round(guessable({"a": lookup["claimants"], "b": lookup["strangers"]}, asked), 2),
                "has claims, or only works there": round(guessable({"a": lookup["claimants"], "b": lookup["no_claims"]}, asked), 2),
                "only works there, or a stranger": round(guessable({"a": lookup["no_claims"], "b": lookup["strangers"]}, asked), 2),
            },
            "median_seconds": median(r["seconds"] for r in live), "median_tokens": median(r["usage"].get("total_token_count", 0) for r in live),
            "tokens": {k: sum(r["usage"].get(k, 0) for r in live) for k in ("input_token_count", "output_token_count")},
        }  # fmt: skip
    (work / "results.json").write_text(json.dumps(results, indent=1, ensure_ascii=False), encoding="utf-8")
    print(json.dumps(results, indent=1, ensure_ascii=False))


if __name__ == "__main__":
    main()
