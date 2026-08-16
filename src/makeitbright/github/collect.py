"""Repository + commit metadata collection.

For every repository referenced by this assessment's `search_results`,
fetches canonical metadata via `GET /repos/{owner}/{repo}` and upserts a
`repositories` row; for every distinct commit SHA referenced under that
repository, fetches full commit metadata via
`GET /repos/{owner}/{repo}/commits/{sha}` and upserts a `commits` row. The
search API's embedded `item["commit"]` already carries author/committer/
message, but it is not necessarily complete or canonical (e.g. GitHub may
omit fields depending on search ranking internals) -- `collect` is the stage
that fetches the authoritative record via the commits API for every
distinct commit referenced.

Never aborts the whole stage for one repository or commit: a 404 (renamed,
deleted or made private since being indexed) marks that repository
`removed_or_unavailable` rather than
raising, and any other `GitHubAPIError` is logged and counted as a failure
so `--resume` retries just that repository/commit on the next run -- exactly
how `github.search.run_search` isolates one query's failure from the rest.
"""

from __future__ import annotations

from dataclasses import dataclass, field

import structlog
from sqlalchemy.orm import Session

from makeitbright.config.models import AppConfig
from makeitbright.core.errors import GitHubAPIError
from makeitbright.github.client import GitHubClient
from makeitbright.github.rate_limit import RateLimiter
from makeitbright.storage import repositories as repo
from makeitbright.storage.models import Repository

logger = structlog.get_logger(__name__)

# `acquisition_status` values that mean collect already reached a terminal
# outcome for this repository -- skip re-fetching its metadata on --resume.
# (`removed_or_unavailable` is terminal too: retrying a 404 costs an API
# call for an outcome that essentially never changes within one assessment.)
_COLLECT_DONE_STATUSES = frozenset({"metadata_complete", "removed_or_unavailable"})


@dataclass
class CollectOutcome:
    repositories_seen: int = 0
    repositories_collected: int = 0
    repositories_removed: int = 0
    repositories_failed: int = 0
    commits_collected: int = 0
    commits_failed: int = 0
    # Repository full_names collect could not resolve to owner/repo at all
    # (malformed data) -- kept separate from API failures since retrying
    # them would never help.
    repositories_skipped_malformed: list[str] = field(default_factory=list)


async def run_collect(
    session: Session,
    config: AppConfig,
    *,
    assessment_id: str,
    token: str,
    resume: bool = True,
) -> CollectOutcome:
    outcome = CollectOutcome()
    full_names = repo.distinct_search_result_repository_full_names(session, assessment_id)

    # `core_requests_per_hour` is GitHub's REST "core" budget, distinct from
    # the search endpoint's own limiter in `github.search.run_search`.
    rate_limiter = RateLimiter(
        max(1, config.github.rate_limits.core_requests_per_hour // 60),
        jitter=config.github.rate_limits.jitter,
    )

    async with GitHubClient(
        token=token,
        endpoint=config.github.auth.endpoint,
        user_agent=config.github.auth.user_agent,
        timeout_seconds=config.github.timeouts.metadata_seconds,
        rate_limiter=rate_limiter,
        max_retries=config.github.rate_limits.max_retries,
        base_backoff_seconds=config.github.rate_limits.base_backoff_seconds,
        max_backoff_seconds=config.github.rate_limits.max_backoff_seconds,
    ) as client:
        for full_name in full_names:
            outcome.repositories_seen += 1
            owner, sep, name = full_name.partition("/")
            if not sep or not owner or not name:
                logger.warning("collect_skip_malformed_full_name", full_name=full_name)
                outcome.repositories_skipped_malformed.append(full_name)
                continue

            existing = repo.find_repository(
                session, assessment_id=assessment_id, full_name=full_name
            )
            already_done = (
                existing is not None and existing.acquisition_status in _COLLECT_DONE_STATUSES
            )
            if resume and already_done:
                repository_row: Repository | None = existing
            else:
                repository_row = await _collect_repository(
                    session,
                    client,
                    assessment_id=assessment_id,
                    owner=owner,
                    name=name,
                    full_name=full_name,
                    outcome=outcome,
                )

            if repository_row is None or repository_row.acquisition_status != "metadata_complete":
                continue

            await _collect_commits_for_repository(
                session,
                client,
                assessment_id=assessment_id,
                repository=repository_row,
                resume=resume,
                outcome=outcome,
            )

    return outcome


async def _collect_repository(
    session: Session,
    client: GitHubClient,
    *,
    assessment_id: str,
    owner: str,
    name: str,
    full_name: str,
    outcome: CollectOutcome,
) -> Repository | None:
    try:
        data = await client.get_repository(owner, name)
    except GitHubAPIError as exc:
        logger.error("collect_repository_failed", full_name=full_name, error=str(exc))
        outcome.repositories_failed += 1
        # Leave whatever state already exists (or None) so the next
        # `--resume` retries this repository rather than being masked by a
        # stale "collected" status it never actually reached.
        return repo.find_repository(session, assessment_id=assessment_id, full_name=full_name)

    if data is None:
        logger.warning("collect_repository_not_found", full_name=full_name)
        outcome.repositories_removed += 1
        row = repo.upsert_repository(
            session,
            assessment_id=assessment_id,
            owner=owner,
            name=name,
            full_name=full_name,
            canonical_url=f"https://github.com/{full_name}",
            acquisition_status="removed_or_unavailable",
        )
        session.commit()
        return row

    owner_login = (data.get("owner") or {}).get("login", owner)
    parent = data.get("parent") or {}
    source = data.get("source") or {}
    row = repo.upsert_repository(
        session,
        assessment_id=assessment_id,
        owner=owner_login,
        name=data.get("name", name),
        # Keyed by the *original* full_name (from search_results), not
        # whatever casing the API echoes back -- see `upsert_repository`'s
        # unique constraint; GitHub search already returns canonical casing
        # in `item["repository"]["full_name"]`, so these coincide in
        # practice, but the identity key must stay stable regardless.
        full_name=full_name,
        canonical_url=data.get("html_url", f"https://github.com/{full_name}"),
        clone_url=data.get("clone_url"),
        default_branch=data.get("default_branch"),
        visibility=data.get("visibility"),
        is_private=bool(data.get("private", False)),
        is_fork=bool(data.get("fork", False)),
        is_archived=bool(data.get("archived", False)),
        is_disabled=bool(data.get("disabled", False)),
        parent_full_name=parent.get("full_name"),
        source_full_name=source.get("full_name"),
        size_kb=data.get("size"),
        acquisition_status="metadata_complete",
        metadata_json=data,
    )
    session.commit()
    outcome.repositories_collected += 1
    logger.info("collect_repository_completed", full_name=full_name)
    return row


async def _collect_commits_for_repository(
    session: Session,
    client: GitHubClient,
    *,
    assessment_id: str,
    repository: Repository,
    resume: bool,
    outcome: CollectOutcome,
) -> None:
    full_name = repository.full_name
    owner, _, name = full_name.partition("/")
    shas = repo.distinct_commit_shas(
        session, assessment_id=assessment_id, repository_full_name=full_name
    )
    if not shas:
        return

    already_collected = repo.existing_commit_shas(session, repository.id) if resume else set()
    new_count = 0
    for sha in shas:
        if resume and sha in already_collected:
            continue
        try:
            data = await client.get_commit(owner, name, sha)
        except GitHubAPIError as exc:
            logger.error("collect_commit_failed", full_name=full_name, sha=sha, error=str(exc))
            outcome.commits_failed += 1
            continue

        if data is None:
            logger.warning("collect_commit_not_found", full_name=full_name, sha=sha)
            outcome.commits_failed += 1
            continue

        commit_data = data.get("commit") or {}
        author = commit_data.get("author") or {}
        committer = commit_data.get("committer") or {}
        repo.upsert_commit(
            session,
            assessment_id=assessment_id,
            repository_id=repository.id,
            sha=data.get("sha", sha),
            html_url=data.get("html_url"),
            author_name=author.get("name"),
            author_email=author.get("email"),
            author_date=author.get("date"),
            committer_name=committer.get("name"),
            committer_email=committer.get("email"),
            committer_date=committer.get("date"),
            message=commit_data.get("message"),
            metadata_json=data,
        )
        session.commit()
        outcome.commits_collected += 1
        new_count += 1

    logger.info("collect_commits_completed", full_name=full_name, new_commits=new_count)
