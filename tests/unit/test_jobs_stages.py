"""Unit tests for makeitbright.jobs.stages.
"""

from __future__ import annotations

import pytest

from makeitbright.jobs.stages import STAGE_NAMES, stage_index, stages_between


def test_stage_names_order() -> None:
    assert STAGE_NAMES == (
        "search",
        "collect",
        "deduplicate",
        "acquire",
        "scan",
        "correlate",
        "evidence",
        "report",
    )


def test_stage_index_known_stage() -> None:
    assert stage_index("search") == 0
    assert stage_index("report") == len(STAGE_NAMES) - 1


def test_stage_index_unknown_stage_raises() -> None:
    with pytest.raises(ValueError, match="unknown stage"):
        stage_index("lifecycle")


def test_stages_between_full_range() -> None:
    assert stages_between("search", "report") == list(STAGE_NAMES)


def test_stages_between_subrange() -> None:
    assert stages_between("acquire", "correlate") == ["acquire", "scan", "correlate"]


def test_stages_between_single_stage() -> None:
    assert stages_between("scan", "scan") == ["scan"]


def test_stages_between_backwards_range_raises() -> None:
    with pytest.raises(ValueError, match="comes after"):
        stages_between("report", "search")
