"""Result types for one `run_pipeline` invocation.

Kept separate from `jobs.orchestrator`'s control flow so `cli.commands.run`
and tests can depend on the shape of a pipeline result without importing
the orchestrator's stage-dispatch internals.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

# Per-stage terminal states this module's `PipelineOutcome` can see --
# `retry_scheduled`/`skipped` aren't produced by v0.1's orchestrator, but
# the vocabulary is kept consistent with the wider state table so a future
# retry scheduler doesn't need new state names.
_FAILED = "failed"
_UNHEALTHY = frozenset({"failed", "partial_complete", "cancelled"})


@dataclass
class StageOutcome:
    stage: str
    status: str
    detail: dict[str, Any] = field(default_factory=dict)


@dataclass
class PipelineOutcome:
    assessment_id: str
    job_run_id: str
    stages: list[StageOutcome] = field(default_factory=list)
    # The exception that stopped the pipeline early, if any -- re-raised by
    # `cli.commands.run` so the CLI exits with *that* error's specific exit
    # code rather than a generic one.
    error: BaseException | None = None

    @property
    def final_status(self) -> str:
        if any(s.status == _FAILED for s in self.stages):
            return "failed"
        if any(s.status in _UNHEALTHY for s in self.stages):
            return "partial_complete"
        return "completed"

    def to_dict(self) -> dict[str, Any]:
        return {
            "assessment_id": self.assessment_id,
            "job_run_id": self.job_run_id,
            "status": self.final_status,
            "stages": [
                {"stage": s.stage, "status": s.status, "detail": s.detail} for s in self.stages
            ],
        }
