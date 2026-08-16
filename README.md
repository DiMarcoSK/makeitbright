# makeitbright

**An internal AppSec tool that finds your organization's leaked secrets in public GitHub code — including Git history — without ever storing the secrets themselves.**

Credentials committed to a public repository don't stop being exposed when the file is fixed or the repo goes private: the secret is still sitting in Git history, reachable forever unless someone rewrites it. `makeitbright` runs **authorized** sweeps of public GitHub (commit search + full mirror history scanning) for indicators tied to your organization, correlates what it finds against your declared scope, and produces a redacted, auditable report — while treating every secret it touches as something that must never be persisted in plaintext, including inside its own database and logs.

> Read-only, defensive tool. It never pushes to GitHub, opens issues/PRs, exploits found credentials, or writes to any third-party system.

## Status

The full pipeline is implemented, tested, and validated against a real installed Gitleaks binary:

```text
init → validate-config → search → collect → deduplicate → acquire
     → scan (Gitleaks) → normalize → correlate → evidence → report
```

`run --resume` drives that whole pipeline end to end and survives interruption (or a scheduled re-run days later) without reprocessing or duplicating work.

On top of the base pipeline:

- **Discovery mode** (`scope.mode: discovery`) — unscoped, GitHub-wide sweeps that report aggregate threat-intel statistics (`stats`) instead of any specific repository, file, or author identity.
- **Secret-liveness validation** (opt-in, `validation.enabled`) — AWS/GitHub/Stripe validators make a read-only live call to confirm a found credential is still active, without ever persisting the plaintext. Structurally disabled in discovery mode.
- **Continuous operation** — `run --resume` reattaches to the latest assessment for a config regardless of status, so it's safe to call on a schedule (cron / Task Scheduler / CI).
- **Webhook alerting** (opt-in, `alerting.enabled`) — `notify` posts new findings above a severity threshold to a generic HTTPS webhook, with SSRF-aware target validation and a delivery cursor that only advances on success.
- **CLI-only triage** — `triage list`/`triage set` let a team mark a finding acknowledged/false-positive/suppressed/remediated without ever hiding it from `report`/`stats`.
- **Human-readable reports** — `report --format json|html|markdown`.

**Not yet built:** TruffleHog scanning, weighted/scored correlation (currently allow/deny only), ticketing integration for triage, CSV/PDF reports.

## Why it's built this way

- **Persist first, process later** — raw search results and scanner output are written to storage before any transformation, so every stage is resumable and auditable.
- **Redact at boundaries** — a central `security` layer is the only code allowed to touch secret material. Everything else only ever sees an HMAC-SHA256 fingerprint (per-assessment pepper, never reused) or a display-redacted string like `sk-proj-********abcd`.
- **No plaintext secrets, ever** — not in the database, not in logs, not in evidence files, not in reports. `security.retain_unredacted_scanner_output=true` is rejected at config-load time; it doesn't exist as a real option.
- **Idempotent, deterministic writes** — every stage upserts on a natural uniqueness key, so `run --resume` after a crash, a rate-limit stall, or a scheduled re-run never duplicates or corrupts data.
- **Scanners are replaceable adapters** — Gitleaks is the only one wired up today, but `ScannerAdapter`/`ScannerManager` exist so TruffleHog and custom rules plug in later without touching normalization.
- **Explainable correlation** — every scope decision (`in_scope`/`out_of_scope`) writes a `correlation_reason` row. Nothing is a silent score.
- **Subprocess safety** — Git and Gitleaks are invoked as argument arrays, never through a shell; tokens go in via environment variables, never CLI args; no Git hooks or submodule/LFS fetch by default.
- **Outbound network config gets extra suspicion** — the webhook target for `notify` is checked both at config-load time and again, independently, right before every send (best-effort SSRF mitigation, not a guarantee).

## Requirements

- Python 3.12+
- [Gitleaks](https://github.com/gitleaks/gitleaks) on `PATH` (or pointed to via `scanning.gitleaks.binary`)
- `git` on `PATH`
- A GitHub personal access token with `public_repo`/read scope, for `search`/`collect` (never passed as a CLI argument — see `github.auth.token_env` below)

## Installation

```bash
python -m venv .venv
./.venv/Scripts/pip install -e ".[dev]"   # Windows
# source .venv/bin/activate && pip install -e ".[dev]"  # Linux/macOS

pytest
makeitbright --help
```

## Quick start

```bash
# 1. Generate a starter config + storage layout
makeitbright init --output config.yaml --storage-root ./data

# 2. Edit config.yaml: set scope.organizations / scope.domains to what you're
#    actually authorized to assess, and point github.auth.token_env at the
#    env var holding your token (default: GITHUB_TOKEN).

export GITHUB_TOKEN=ghp_...          # never write the token into the config
makeitbright validate-config --config config.yaml

# 3. Run everything end to end
makeitbright run --config config.yaml

# ...or drive it stage by stage
makeitbright search --config config.yaml
makeitbright collect --config config.yaml
makeitbright deduplicate --config config.yaml
makeitbright acquire --config config.yaml
makeitbright scan --config config.yaml
makeitbright correlate --config config.yaml
makeitbright report --config config.yaml --format html

# Check progress at any point, and resume a killed (or scheduled) run
# without redoing work
makeitbright status --config config.yaml
makeitbright run --config config.yaml --resume

# Triage a finding, then alert on what's new since the last notify
makeitbright triage set <finding_id> --config config.yaml --status acknowledged --assignee alice
makeitbright notify --config config.yaml
```

Every command accepts `--config`, `--json` (machine-readable output), and returns a specific exit code — useful for wiring into CI/scheduled jobs rather than parsing text output.

| Exit code | Meaning |
|---:|---|
| 0 | Success |
| 2 | Invalid CLI/config |
| 10 | Partial completion |
| 20 | Scope/security policy violation |
| 30 | External dependency missing (git/gitleaks not found) |
| 40 | GitHub API/auth failure |
| 45 | Alerting/webhook delivery failure |
| 50 | Storage failure |
| 60 | Scanner failure |
| 70 | Unexpected internal error |

## How data is laid out

```text
data/
  makeitbright.sqlite3          # WAL-mode SQLite: full lineage, one shared DB across assessments
  assessments/{assessment_id}/
    mirrors/                    # git --mirror clones (full ref history)
    raw/{scanner}/               # redacted raw scanner reports
    evidence/{finding_id}/       # evidence.json, context.redacted.txt, scanner.redacted.json
    reports/                    # report.json / report.html / report.md
    tmp/                        # scratch space, cleaned on success
    pepper.bin                  # per-assessment HMAC pepper (never reused across assessments)
```

Lineage is `assessment → search_query → search_result → repository → commit → scanner_run → raw_finding → finding → finding_occurrence / correlation_reason / evidence`. The unit of acquisition is the **repository**, not the commit: a repo discovered via hundreds of commit hits is still cloned and scanned exactly once.

## Project layout

```text
src/makeitbright/
  cli/          # Typer commands, exit-code mapping, output formatting
  config/       # Pydantic schema, YAML loader, validation
  github/       # REST client (GET-only), search, rate limiting
  git/          # mirror acquisition, safe paths, git subprocess wrappers
  scanners/     # ScannerAdapter + ScannerManager, Gitleaks adapter
  findings/     # normalization, HMAC fingerprint dedup
  validation/   # opt-in secret-liveness validators (aws/github/stripe)
  correlation/  # scope allow/deny indicators + decision engine
  evidence/     # redacted per-finding evidence generation
  alerting/     # generic outbound webhook delivery for `notify`
  storage/      # SQLAlchemy models, Alembic migrations, idempotent upserts
  reporting/    # aggregation + JSON/HTML/Markdown rendering
  jobs/         # stage ordering + full-pipeline orchestration/resume
  security/     # redaction, HMAC fingerprinting, path safety, exception scrubbing, webhook target checks
  core/         # shared types, time, error/exit-code classes
```

## Development

```bash
make lint    # ruff check + mypy
make format  # ruff format + ruff check --fix
make test    # pytest
```

474 tests (unit, integration, security) cover config validation, redaction, HMAC fingerprint stability, safe path generation, normalization, deduplication keys, correlation decisions, secret validation, webhook SSRF checks, triage, and CLI exit codes — plus dedicated security tests that inspect raw database bytes, evidence files, report output, and captured logs to confirm no fixture secret ever appears unredacted anywhere. Test fixtures use an obvious, non-functional marker prefix (`MIB_FAKE_SECRET_DO_NOT_USE`) — never real-looking credentials.
