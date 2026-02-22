from __future__ import annotations

from pathlib import Path

import click

from skill_auditor.models import Finding, SkipWarning
from skill_auditor.reporters.json_reporter import render_json
from skill_auditor.reporters.sarif_reporter import render_sarif
from skill_auditor.reporters.text_reporter import render_text
from skill_auditor.scanner import DEFAULT_EXCLUDE, DEFAULT_INCLUDE, run_scan


@click.command(context_settings={"help_option_names": ["-h", "--help"]})
@click.argument("target", type=click.Path(exists=True, file_okay=False, path_type=Path))
@click.option("--include", "includes", multiple=True, help="Glob include patterns.")
@click.option("--exclude", "excludes", multiple=True, help="Glob exclude patterns.")
@click.option("--format", "output_format", type=click.Choice(["text", "json", "sarif"]), default="text")
@click.option("--output", type=click.Path(path_type=Path), help="Write output to file.")
@click.option("--no-process-pool", is_flag=True, default=False, help="Disable process pool for large scans.")
def main(
    target: Path,
    includes: tuple[str, ...],
    excludes: tuple[str, ...],
    output_format: str,
    output: Path | None,
    no_process_pool: bool,
) -> None:
    include_patterns = list(includes) if includes else DEFAULT_INCLUDE
    exclude_patterns = list(excludes) if excludes else DEFAULT_EXCLUDE
    findings, skips, scanned_files = run_scan(
        root=target,
        includes=include_patterns,
        excludes=exclude_patterns,
        use_process_pool=not no_process_pool,
    )

    rendered = _render(output_format, findings, skips, scanned_files)

    if output is None:
        click.echo(rendered)
    else:
        output.parent.mkdir(parents=True, exist_ok=True)
        output.write_text(rendered, encoding="utf-8")
        click.echo(f"Wrote report to {output}")

    if any(finding.severity == "high" for finding in findings):
        raise SystemExit(2)


def _render(output_format: str, findings: list[Finding], skips: list[SkipWarning], scanned_files: int) -> str:
    if output_format == "json":
        return render_json(findings=findings, skips=skips, scanned_files=scanned_files)
    if output_format == "sarif":
        return render_sarif(findings=findings)
    return render_text(findings=findings, skips=skips, scanned_files=scanned_files)


if __name__ == "__main__":
    main()
