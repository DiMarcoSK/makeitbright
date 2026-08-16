"""Pipeline stage ordering for `makeitbright run --from-stage --to-stage`.

v0.1's `run` schedules eight of the ten designed pipeline stages.
`normalize` isn't its own scheduled stage -- M6 already normalizes inline
as part of `scan`
(`scanners.manager.run_scan` calls `findings.dedup.persist_raw_finding` for
every raw finding it parses) -- and `lifecycle` is out of v0.1 scope
entirely, so it's never scheduled either.
"""

from __future__ import annotations

STAGE_NAMES: tuple[str, ...] = (
    "search",
    "collect",
    "deduplicate",
    "acquire",
    "scan",
    "correlate",
    "evidence",
    "report",
)


def stage_index(stage: str) -> int:
    try:
        return STAGE_NAMES.index(stage)
    except ValueError as exc:
        raise ValueError(
            f"unknown stage {stage!r}; must be one of {', '.join(STAGE_NAMES)}"
        ) from exc


def stages_between(from_stage: str, to_stage: str) -> list[str]:
    """The ordered slice of `STAGE_NAMES` from `from_stage` to `to_stage`
    inclusive. Raises `ValueError` for an unknown stage name or a range
    given backwards (`from_stage` after `to_stage`).
    """
    start = stage_index(from_stage)
    end = stage_index(to_stage)
    if start > end:
        raise ValueError(
            f"--from-stage {from_stage!r} comes after --to-stage {to_stage!r} "
            f"in the pipeline order ({', '.join(STAGE_NAMES)})"
        )
    return list(STAGE_NAMES[start : end + 1])
