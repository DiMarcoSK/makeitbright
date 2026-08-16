"""Finding normalization and HMAC-based deduplication.

- `findings.normalize`: raw scanner finding -> normalized fields.
- `findings.dedup`: canonical fingerprint computation + finding/occurrence
  persistence.

Full exposure-lifecycle tracking beyond the best-effort
first/last-seen fields these modules already set is out of v0.1 scope.
"""
