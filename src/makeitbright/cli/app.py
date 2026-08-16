"""Typer application entrypoint: registers commands, initializes structlog
with the redaction processor, and maps exceptions to CLI exit codes.
"""

from __future__ import annotations

import functools
import logging
import sys
from collections.abc import Callable

import structlog
import typer

from makeitbright.cli import commands
from makeitbright.config.models import LoggingConfig
from makeitbright.core.errors import MakeItBrightError
from makeitbright.security.exceptions import format_exception_safe
from makeitbright.security.redaction import structlog_redaction_processor

app = typer.Typer(
    name="makeitbright",
    help="Authorized GitHub secret-exposure assessment tool.",
    no_args_is_help=True,
    add_completion=False,
)

# First sub-command group in this CLI (everything else is flat) --
# `triage list`/`triage set`. Typer
# supports this natively via `add_typer`.
triage_app = typer.Typer(
    name="triage", help="CLI-only case management for findings.", no_args_is_help=True
)


class _StderrProxy:
    """A `file`-like object that resolves `sys.stderr` fresh on every write.

    `structlog.PrintLoggerFactory(file=sys.stderr)` would otherwise capture
    *this call's* `sys.stderr` object once and keep writing to it forever --
    stale and closed as soon as anything replaces `sys.stderr` afterwards
    (`typer.testing.CliRunner` does exactly this between invocations, and
    tests that call library code directly, bypassing the CLI entirely, can
    run in between two CLI-driving tests and inherit whatever the last one
    left configured). Looking `sys.stderr` up per write sidesteps the whole
    class of "I/O operation on closed file" staleness.
    """

    def write(self, message: str) -> int:
        return sys.stderr.write(message)

    def flush(self) -> None:
        sys.stderr.flush()

    def isatty(self) -> bool:
        return sys.stderr.isatty()


def configure_logging(config: LoggingConfig | None = None) -> None:
    """Initialize structlog with the central redaction processor wired in as
    the first processor after context/timestamp enrichment, so nothing
    downstream ever renders an unredacted field.
    """
    level_name = config.level if config else "INFO"
    quiet = config.quiet if config else False
    level = logging.CRITICAL + 1 if quiet else getattr(logging, level_name, logging.INFO)

    logging.basicConfig(level=level, format="%(message)s", stream=sys.stderr)

    renderer = (
        structlog.processors.JSONRenderer()
        if config and config.format == "json"
        else structlog.dev.ConsoleRenderer()
    )
    structlog.configure(
        processors=[
            structlog.contextvars.merge_contextvars,
            structlog.processors.add_log_level,
            structlog.processors.TimeStamper(fmt="iso", utc=True),
            structlog_redaction_processor,
            renderer,
        ],
        wrapper_class=structlog.make_filtering_bound_logger(level),
        # `PrintLogger` only ever calls .write()/.flush()/.isatty() on this --
        # `_StderrProxy` deliberately implements just that, not the full
        # `TextIO` protocol.
        logger_factory=structlog.PrintLoggerFactory(file=_StderrProxy()),  # type: ignore[arg-type]
        cache_logger_on_first_use=True,
    )


def handle_errors[T, **P](func: Callable[P, T]) -> Callable[P, T]:
    """Command decorator: map raised errors to CLI exit codes and ensure no
    secret-shaped text reaches stderr unredacted.
    """

    @functools.wraps(func)
    def wrapper(*args: P.args, **kwargs: P.kwargs) -> T:
        try:
            return func(*args, **kwargs)
        except MakeItBrightError as exc:
            typer.secho(format_exception_safe(exc), fg=typer.colors.RED, err=True)
            raise typer.Exit(code=exc.exit_code) from None
        except typer.Exit:
            raise
        except Exception as exc:  # unexpected internal error
            typer.secho(format_exception_safe(exc), fg=typer.colors.RED, err=True)
            raise typer.Exit(code=70) from None

    return wrapper


@app.callback()
def _initialize() -> None:
    """Runs once before every command.

    A plain `main()`-only call to `configure_logging()` would miss any
    invocation that reaches `app()` directly rather than through `main()` --
    notably `typer.testing.CliRunner`, which every CLI test in this repo
    uses. Without this callback, structlog falls back to its own default
    (stdout) configuration during tests, and command log lines end up mixed
    into `--json` output on stdout instead of staying on stderr.
    """
    configure_logging()


app.command("init")(handle_errors(commands.init))
app.command("validate-config")(handle_errors(commands.validate_config_cmd))
app.command("search")(handle_errors(commands.search))
app.command("collect")(handle_errors(commands.collect))
app.command("deduplicate")(handle_errors(commands.deduplicate))
app.command("acquire")(handle_errors(commands.acquire))
app.command("scan")(handle_errors(commands.scan))
app.command("correlate")(handle_errors(commands.correlate))
app.command("report")(handle_errors(commands.report))
app.command("status")(handle_errors(commands.status))
app.command("stats")(handle_errors(commands.stats))
app.command("notify")(handle_errors(commands.notify))
app.command("run")(handle_errors(commands.run))

triage_app.command("list")(handle_errors(commands.triage_list))
triage_app.command("set")(handle_errors(commands.triage_set))
app.add_typer(triage_app)


def main() -> None:
    app()


if __name__ == "__main__":
    main()
