# skill-auditor

## 1. Overview
`skill-auditor` is a fast static scanner for skills/repositories that flags risky patterns and emits machine-readable reports.

## 2. Features
- Click CLI (`skill-audit`)
- Rule auto-discovery from `skill_auditor.rules`
- Include/exclude glob filtering with file deduplication
- >1MB file skip warnings
- Optional process pool for scans with more than 50 files
- Report formats: text, JSON, SARIF

## 3. Installation
```bash
python -m pip install -e .
```

## 4. Usage
```bash
skill-audit /path/to/project
skill-audit /path/to/project --format json --output report.json
skill-audit /path/to/project --include '**/*.py' --exclude '**/.git/**'
```

## 5. Output Formats
- `text`: human-readable findings and skip warnings
- `json`: structured summary/findings/skipped payload
- `sarif`: SARIF 2.1.0 output for security tooling integration

## 6. Rule System
Rules subclass `skill_auditor.rules.base.Rule` and are discovered automatically at runtime.

## 7. Development
```bash
python -m pip install -e .[dev]
ruff check .
mypy src
pytest
```

## 8. Testing & Coverage
The test suite targets >90% coverage and validates scanner logic, CLI behavior, and reporters.

## 9. CI
GitHub Actions runs `ruff`, `mypy`, and `pytest` on pushes and pull requests.

## 10. License
MIT
