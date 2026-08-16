"""GitHub commit search orchestration.

For each enabled query in `config.github.search.queries`: upsert a
`search_queries` row, page through `GitHubClient.search_commits`, upsert one
`search_results` row per item, and track completeness. A query is marked
`partial_complete` (rather than `completed`) when GitHub's 1,000-result
search window was hit or a page came back `incomplete_results=true` --
partial results are always persisted and the collection limitation is
recorded rather than silently dropped.

v0.1 simplification: query expansion is the literal `query` string from
config as-is -- automatic partitioning by organization/repository/date/term
 is not implemented yet;
a query that needs partitioning is surfaced as `partial_complete` instead of
being split automatically. Also note this module calls the synchronous
SQLAlchemy `Session` from async code: fine for SQLite's single-writer model
at v0.1 scale, revisit if `collect`/`scan` add real concurrent DB pressure.
"""

from __future__ import annotations

from dataclasses import dataclass

import structlog
from sqlalchemy.orm import Session

from makeitbright.config.models import AppConfig
from makeitbright.core.errors import GitHubAPIError
from makeitbright.github.client import GitHubClient
from makeitbright.github.rate_limit import RateLimiter
from makeitbright.storage import repositories as repo
from makeitbright.storage.models import SearchQuery

logger = structlog.get_logger(__name__)

# GitHub Search API's documented result-window cap: results past this offset
# are unreachable regardless of `total_count`.
GITHUB_MAX_SEARCH_RESULTS = 1000


@dataclass(frozen=True)
class SearchQueryOutcome:
    query_config_id: str
    query_row_id: str
    status: str
    result_count: int
    total_count: int | None
    incomplete_results: bool


async def run_search(
    session: Session,
    config: AppConfig,
    *,
    assessment_id: str,
    token: str,
    resume: bool = True,
    query_id_filter: str | None = None,
) -> list[SearchQueryOutcome]:
    """Run every enabled, matching query and return one outcome per query.

    Never raises for a single query's failure -- each query's exceptions are
    caught, recorded on its `search_queries` row, and reflected in its
    outcome's `status`, so one bad query doesn't abort the others.
    """
    if not config.github.search.enabled:
        return []

    rate_limiter = RateLimiter(
        config.github.rate_limits.search_requests_per_minute,
        jitter=config.github.rate_limits.jitter,
    )

    outcomes: list[SearchQueryOutcome] = []
    async with GitHubClient(
        token=token,
        endpoint=config.github.auth.endpoint,
        user_agent=config.github.auth.user_agent,
        timeout_seconds=config.github.timeouts.request_seconds,
        rate_limiter=rate_limiter,
        max_retries=config.github.rate_limits.max_retries,
        base_backoff_seconds=config.github.rate_limits.base_backoff_seconds,
        max_backoff_seconds=config.github.rate_limits.max_backoff_seconds,
    ) as client:
        for query_cfg in config.github.search.queries:
            if not query_cfg.enabled:
                continue
            if query_id_filter is not None and query_cfg.id != query_id_filter:
                continue
            outcome = await _run_single_query(
                session,
                client,
                query_cfg_id=query_cfg.id,
                query_type=query_cfg.type,
                source_query=query_cfg.query,
                partition_strategy=query_cfg.partition.strategy,
                assessment_id=assessment_id,
                per_page=config.github.search.per_page,
                resume=resume,
            )
            outcomes.append(outcome)
    return outcomes


async def _run_single_query(
    session: Session,
    client: GitHubClient,
    *,
    query_cfg_id: str,
    query_type: str,
    source_query: str,
    partition_strategy: str,
    assessment_id: str,
    per_page: int,
    resume: bool,
) -> SearchQueryOutcome:
    # v0.1: expanded_query == source_query (no partition expansion yet).
    expanded_query = source_query
    query_row = repo.find_search_query(
        session, assessment_id=assessment_id, search_type=query_type, expanded_query=expanded_query
    )
    if query_row is None:
        query_row = repo.upsert_search_query(
            session,
            assessment_id=assessment_id,
            search_type=query_type,
            source_query=source_query,
            expanded_query=expanded_query,
            partition_strategy=partition_strategy,
        )
        session.commit()

    if resume and query_row.status in ("completed", "partial_complete"):
        logger.info(
            "search_query_skip_completed",
            query_id=query_row.id,
            source_query=query_cfg_id,
            status=query_row.status,
        )
        return _outcome(query_cfg_id, query_row)

    start_page = (query_row.last_page_completed + 1) if resume else 1
    query_row = repo.update_search_query_progress(session, query_row.id, status="running")
    session.commit()
    logger.info(
        "search_started", query_id=query_row.id, source_query=query_cfg_id, start_page=start_page
    )

    page = start_page
    total_count: int | None = None
    incomplete_results = False

    try:
        while True:
            search_page = await client.search_commits(expanded_query, page=page, per_page=per_page)
            total_count = search_page.total_count
            incomplete_results = incomplete_results or search_page.incomplete_results

            new_results = 0
            for item in search_page.items:
                repository = item.get("repository") or {}
                owner = repository.get("owner") or {}
                repo.upsert_search_result(
                    session,
                    assessment_id=assessment_id,
                    query_id=query_row.id,
                    provider_result_key=item.get("sha") or item.get("url") or "",
                    repository_full_name=repository.get("full_name", ""),
                    repository_owner=owner.get("login", ""),
                    repository_name=repository.get("name", ""),
                    commit_sha=item.get("sha"),
                    html_url=item.get("html_url"),
                    api_url=item.get("url"),
                    score=item.get("score"),
                    raw_json=item,
                )
                new_results += 1

            query_row = repo.update_search_query_progress(
                session,
                query_row.id,
                total_count=total_count,
                incomplete_results=incomplete_results,
                result_count_delta=new_results,
                last_page_completed=page,
            )
            session.commit()
            logger.info(
                "search_page_completed",
                query_id=query_row.id,
                page=page,
                new_results=new_results,
                total_count=total_count,
            )

            reached_window_cap = page * per_page >= min(total_count or 0, GITHUB_MAX_SEARCH_RESULTS)
            if not search_page.has_next_page or reached_window_cap:
                break
            page += 1

    except GitHubAPIError as exc:
        query_row = repo.update_search_query_progress(session, query_row.id, status="failed")
        session.commit()
        logger.error("search_query_failed", query_id=query_row.id, error=str(exc))
        return _outcome(query_cfg_id, query_row)

    needs_partitioning = bool(total_count and total_count > GITHUB_MAX_SEARCH_RESULTS) or (
        incomplete_results
    )
    final_status = "partial_complete" if needs_partitioning else "completed"
    query_row = repo.update_search_query_progress(
        session, query_row.id, status=final_status, incomplete_results=incomplete_results
    )
    session.commit()

    if needs_partitioning:
        logger.warning(
            "search_incomplete",
            query_id=query_row.id,
            total_count=total_count,
            incomplete_results=incomplete_results,
        )
    else:
        logger.info(
            "search_completed", query_id=query_row.id, result_count=query_row.result_count
        )

    return _outcome(query_cfg_id, query_row)


def _outcome(query_cfg_id: str, query_row: SearchQuery) -> SearchQueryOutcome:
    return SearchQueryOutcome(
        query_config_id=query_cfg_id,
        query_row_id=query_row.id,
        status=query_row.status,
        result_count=query_row.result_count,
        total_count=query_row.total_count,
        incomplete_results=query_row.incomplete_results,
    )
