"""Redacted evidence generation and storage for in-scope findings.

- `evidence.generator`: builds one `EvidenceRecord` per `in_scope` finding
  from data already in the database -- never re-reads the mirror or scanner
  output, and never handles plaintext (everything it touches was already
  redacted before it reached `findings`/`raw_findings`).
- `evidence.store`: writes an `EvidenceRecord` to
  `evidence/{finding_id}/{evidence.json,context.redacted.txt,scanner.redacted.json}`
  under the assessment's evidence root, with path-traversal containment via
  `security.paths.ensure_within`.

There is no standalone `evidence` CLI command --
`evidence.generator.run_evidence` is invoked as an internal step by
`cli.commands.report` and by the `run` pipeline orchestrator (M9), matching
the stage order `correlate -> lifecycle -> evidence -> report`
(`lifecycle` itself stays out of v0.1 scope).
"""
