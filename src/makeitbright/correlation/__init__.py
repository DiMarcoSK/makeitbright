"""Scope correlation: matches findings against scope indicators and records
explainable reasons.

v0.1 ships the "minimal" version only -- binary `in_scope`/`out_of_scope`
via `correlation.engine.run_correlate`, using allow/deny lists plus
organization/domain matching from `correlation.indicators`. Weighted 0-100
scoring across the full indicator set is deferred to a later version, but
`correlation_reasons` rows already use the same vocabulary and weights so
no schema migration is needed when it lands.
"""
