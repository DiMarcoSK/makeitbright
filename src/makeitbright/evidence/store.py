"""Evidence file persistence:

```text
evidence/
  {finding_id}/
    evidence.json
    context.redacted.txt
    scanner.redacted.json
```

`finding_id` is always one of our own server-generated IDs (`core.types.new_id`,
e.g. ``fnd_...``) -- never attacker-controlled -- but the directory is still
built through `security.paths.ensure_within` rather than a raw string join,
matching the "path traversal" containment discipline used everywhere else a
filesystem path is derived (git.safety.mirror_path, storage.layout), so a
future caller can't accidentally turn this into a traversal primitive by
passing something else through unchecked.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from makeitbright.security.paths import ensure_within, safe_mkdir

_EVIDENCE_JSON = "evidence.json"
_CONTEXT_TXT = "context.redacted.txt"
_SCANNER_JSON = "scanner.redacted.json"


def evidence_dir_for_finding(evidence_root: Path, finding_id: str) -> Path:
    """The (unresolved, not-yet-created) directory a finding's evidence
    lives under. Raises `ScopeSecurityViolationError` if `finding_id`
    somehow resolves outside `evidence_root`.
    """
    return ensure_within(evidence_root, Path(finding_id))


def write_evidence(
    evidence_root: Path,
    finding_id: str,
    *,
    evidence_json: dict[str, Any],
    context_text: str,
    scanner_json: dict[str, Any],
) -> Path:
    """Write the three evidence files for one finding. Idempotent: re-running
    for the same `finding_id` overwrites the previous (redacted) content
    rather than erroring or duplicating.

    Returns the finding's evidence directory.
    """
    finding_dir = evidence_dir_for_finding(evidence_root, finding_id)
    safe_mkdir(finding_dir)

    (finding_dir / _EVIDENCE_JSON).write_text(
        json.dumps(evidence_json, indent=2, sort_keys=True, ensure_ascii=False),
        encoding="utf-8",
    )
    (finding_dir / _CONTEXT_TXT).write_text(context_text, encoding="utf-8")
    (finding_dir / _SCANNER_JSON).write_text(
        json.dumps(scanner_json, indent=2, sort_keys=True, ensure_ascii=False),
        encoding="utf-8",
    )
    return finding_dir
