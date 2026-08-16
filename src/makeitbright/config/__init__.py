"""Configuration schema, loading and validation.

- `models`: the Pydantic v2 schema itself, plus every pure-data validation
  rule that needs no I/O (regex compiles, thresholds ordered, etc.).
- `loader`: YAML parsing, ``${VAR}`` expansion, path normalization and
  `config_hash`.
- `validation`: environment-dependent checks that need I/O (scanner binaries
  on PATH, token env var set, regex timeout smoke test, storage writability),
  returned as a `ValidationResult` rather than raised.
"""
