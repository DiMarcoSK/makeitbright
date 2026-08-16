"""GitHub REST integration: search, collect, deduplicate, rate limiting.

- `github.search`: commit search + raw result persistence (`run_search`).
- `github.collect`: repository/commit metadata enrichment (`run_collect`).
- `github.deduplicate`: scope prefilter + acquisition queueing (`run_deduplicate`).
"""
