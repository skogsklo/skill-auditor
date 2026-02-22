# SPEC.md — skill-auditor v2 : Giga-Optimisation

This repository contains an implementation aligned with the requested v2 scope:

- package refactor to `src/skill_auditor`
- Click CLI entrypoint: `skill-audit`
- recursive scan with include/exclude globs and deduplication
- warning + skip for files larger than 1MB
- rule auto-discovery from `skill_auditor.rules`
- optional process pool on scans above 50 files
- reporters: text, JSON, SARIF
- strict typing and quality gates via mypy/ruff/pytest coverage
- CI workflow to run quality and tests
