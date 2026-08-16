"""Full-pipeline stage orchestration for `makeitbright run`.

- `jobs.stages`: the ordered stage list `run --from-stage/--to-stage` slices.
- `jobs.state`: `StageOutcome`/`PipelineOutcome` result types.
- `jobs.orchestrator`: `run_pipeline`, sequencing already-idempotent stage
  runners (`github.search.run_search`, ..., `reporting`) with `job_step`
  bookkeeping and graceful cancellation.
"""
