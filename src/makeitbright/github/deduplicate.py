"""Repository scope prefilter + acquisition queueing.

Operates entirely on already-collected `repositories` rows -- no GitHub API
calls here. For every repository with `acquisition_status=metadata_complete`:

1. Decide `scope_status` from the config Sec. 18 scope allow/deny lists
   (`owner_denylist`, `repository_denylist`, `repository_allowlist`). This is
   the "simple" v0.1 prefilter -- full weighted correlation scoring is M7
   , and stays deferred past v0.1 entirely
   . Repositories this prefilter can't decide
   either way are left `discovered`, for M7 to resolve later.
2. Decide whether the repository enters the acquisition work queue
   (`acquisition_status=acquire_queued`) or is `skipped_by_policy`:
   out-of-scope repositories are skipped, and forks are skipped unless
   `scope.include_forks=true` or the repository is explicitly allowlisted.

Repositories `collect` hasn't finished with yet (`discovered`,
`metadata_pending`) or could not reach (`removed_or_unavailable`) are left
untouched entirely -- there is nothing to queue for either, and re-running
`deduplicate` before the next `collect --resume` would otherwise mistake
"not yet metadata_complete" for "out of scope".
"""

from __future__ import annotations

from dataclasses import dataclass

import structlog
from sqlalchemy.orm import Session

from makeitbright.config.models import AppConfig, ScopeConfig
from makeitbright.correlation.indicators import (
    is_owner_denylisted,
    is_repository_allowlisted,
    is_repository_denylisted,
)
from makeitbright.storage import repositories as repo
from makeitbright.storage.models import Repository

logger = structlog.get_logger(__name__)


@dataclass
class DeduplicateOutcome:
    repositories_evaluated: int = 0
    in_scope: int = 0
    out_of_scope: int = 0
    queued: int = 0
    skipped: int = 0


def run_deduplicate(
    session: Session, config: AppConfig, *, assessment_id: str
) -> DeduplicateOutcome:
    outcome = DeduplicateOutcome()
    for repository in repo.repositories_ready_for_dedup(session, assessment_id):
        outcome.repositories_evaluated += 1

        scope_status = _decide_scope_status(repository, config.scope)
        allowlisted = is_repository_allowlisted(repository.full_name, config.scope)
        is_fork_excluded = repository.is_fork and not config.scope.include_forks and not allowlisted
        queue = scope_status != "out_of_scope" and not is_fork_excluded
        acquisition_status = "acquire_queued" if queue else "skipped_by_policy"

        repo.update_repository_scope(
            session,
            repository.id,
            scope_status=scope_status,
            acquisition_status=acquisition_status,
        )
        session.commit()

        if scope_status == "in_scope":
            outcome.in_scope += 1
        elif scope_status == "out_of_scope":
            outcome.out_of_scope += 1
        if queue:
            outcome.queued += 1
        else:
            outcome.skipped += 1

        logger.info(
            "deduplicate_repository_decided",
            full_name=repository.full_name,
            scope_status=scope_status,
            acquisition_status=acquisition_status,
        )

    return outcome


def _decide_scope_status(repository: Repository, scope: ScopeConfig) -> str:
    denylisted = is_repository_denylisted(repository.full_name, scope) or is_owner_denylisted(
        repository.owner, scope
    )
    if denylisted:
        return "out_of_scope"
    if is_repository_allowlisted(repository.full_name, scope):
        return "in_scope"
    if repository.is_archived and not scope.include_archived:
        return "out_of_scope"
    # Neither allow- nor deny-listed: the simple v0.1 prefilter can't decide
    # -- left for M7's weighted correlation engine.
    return "discovered"
