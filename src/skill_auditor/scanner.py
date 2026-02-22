from __future__ import annotations

from collections.abc import Iterable
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path

from skill_auditor.models import FileData, Finding, SkipWarning
from skill_auditor.rules import discover_rules
from skill_auditor.rules.base import Rule

MAX_FILE_SIZE_BYTES = 1024 * 1024
DEFAULT_INCLUDE = ["**/*.py", "**/*.sh", "**/SKILL.md", "**/*.md", "**/*.yml", "**/*.yaml", "**/*.json"]
DEFAULT_EXCLUDE = ["**/.git/**", "**/.venv/**", "**/node_modules/**", "**/__pycache__/**"]


def _dedupe_paths(paths: Iterable[Path]) -> list[Path]:
    seen: set[Path] = set()
    out: list[Path] = []
    for path in sorted(paths):
        resolved = path.resolve()
        if resolved not in seen:
            seen.add(resolved)
            out.append(path)
    return out


def collect_files(root: Path, includes: list[str], excludes: list[str]) -> list[Path]:
    included: set[Path] = set()
    for pattern in includes:
        included.update(path for path in root.glob(pattern) if path.is_file())

    excluded: set[Path] = set()
    for pattern in excludes:
        excluded.update(path for path in root.glob(pattern))

    filtered = [path for path in included if path not in excluded]
    return _dedupe_paths(filtered)


def load_files(root: Path, files: list[Path]) -> tuple[list[FileData], list[SkipWarning]]:
    loaded: list[FileData] = []
    skips: list[SkipWarning] = []
    for path in files:
        size = path.stat().st_size
        relpath = str(path.relative_to(root))
        if size > MAX_FILE_SIZE_BYTES:
            skips.append(SkipWarning(path=relpath, reason=">1MB skipped"))
            continue
        loaded.append(FileData(path=path, relpath=relpath, content=path.read_text(encoding="utf-8", errors="ignore")))
    return loaded, skips


def _run_rules_on_file(file_data: FileData) -> list[Finding]:
    findings: list[Finding] = []
    for rule in discover_rules():
        findings.extend(rule.check(file_data))
    return findings


def run_scan(
    root: Path,
    includes: list[str] | None = None,
    excludes: list[str] | None = None,
    use_process_pool: bool = True,
    rules: list[Rule] | None = None,
) -> tuple[list[Finding], list[SkipWarning], int]:
    include_patterns = includes if includes is not None else DEFAULT_INCLUDE
    exclude_patterns = excludes if excludes is not None else DEFAULT_EXCLUDE
    all_files = collect_files(root, include_patterns, exclude_patterns)
    loaded, skips = load_files(root, all_files)
    active_rules = rules if rules is not None else discover_rules()

    findings: list[Finding] = []
    if use_process_pool and len(loaded) > 50 and rules is None:
        with ProcessPoolExecutor() as executor:
            for batch in executor.map(_run_rules_on_file, loaded):
                findings.extend(batch)
    else:
        for file_data in loaded:
            for rule in active_rules:
                findings.extend(rule.check(file_data))

    return findings, skips, len(all_files)
