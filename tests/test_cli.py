from __future__ import annotations

import json
from pathlib import Path

from click.testing import CliRunner

from skill_auditor.cli import main


def test_cli_json_output_file(tmp_path: Path) -> None:
    (tmp_path / "safe.py").write_text("print('ok')", encoding="utf-8")
    out_file = tmp_path / "report.json"

    runner = CliRunner()
    result = runner.invoke(main, [str(tmp_path), "--format", "json", "--output", str(out_file)])
    assert result.exit_code == 0
    data = json.loads(out_file.read_text(encoding="utf-8"))
    assert data["summary"]["scanned_files"] >= 1


def test_cli_exit_code_high_findings(tmp_path: Path) -> None:
    (tmp_path / "bad.sh").write_text("rm -rf /", encoding="utf-8")
    runner = CliRunner()
    result = runner.invoke(main, [str(tmp_path)])
    assert result.exit_code == 2
