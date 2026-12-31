"""Totals that can be shown to people who must not see individuals."""

from __future__ import annotations

from collections.abc import Mapping


def suppress_small(counts: Mapping[str, int], minimum: int = 10) -> dict[str, int | None]:
    """Hide small groups, and enough others that the total does not give them away.

    Hiding a single cell is not enough: anyone with the total can subtract the
    rest. So more cells are hidden until the hidden ones add up to `minimum`.
    """
    if minimum < 2:
        raise ValueError("minimum must be at least 2")
    if any(value < 0 for value in counts.values()):
        raise ValueError("Counts cannot be negative")
    hidden = {name for name, value in counts.items() if 0 < value < minimum}
    if hidden:
        for name, value in sorted(counts.items(), key=lambda item: (item[1], item[0])):
            if len(hidden) >= 2 and sum(counts[n] for n in hidden) >= minimum:
                break
            if value > 0:
                hidden.add(name)
    return {name: None if name in hidden else value for name, value in counts.items()}
