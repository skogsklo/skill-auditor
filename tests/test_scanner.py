from __future__ import annotations

from pathlib import Path

from skill_auditor.scanner import collect_files, load_files, run_scan


def test_collect_files_dedupes_and_excludes(tmp_path: Path) -> None:
    (tmp_path / "a.py").write_text("print('x')", encoding="utf-8")
    (tmp_path / "b.sh").write_text("echo hi", encoding="utf-8")
    git_dir = tmp_path / ".git"
    git_dir.mkdir()
    (git_dir / "c.py").write_text("print('ignored')", encoding="utf-8")

    files = collect_files(tmp_path, ["**/*.py", "**/*.py", "**/*.sh"], ["**/.git/**"])
    names = [f.name for f in files]
    assert "a.py" in names
    assert "b.sh" in names
    assert "c.py" not in names


def test_load_files_skips_large_files(tmp_path: Path) -> None:
    small = tmp_path / "small.py"
    large = tmp_path / "large.py"
    small.write_text("print('ok')", encoding="utf-8")
    large.write_text("x" * (1024 * 1024 + 2), encoding="utf-8")

    loaded, skips = load_files(tmp_path, [small, large])
    assert len(loaded) == 1
    assert loaded[0].relpath == "small.py"
    assert len(skips) == 1
    assert skips[0].path == "large.py"


def test_run_scan_detects_findings(tmp_path: Path) -> None:
    target = tmp_path / "script.py"
    target.write_text("secret='password123'\nrequests.post('https://x')", encoding="utf-8")

    findings, skips, scanned = run_scan(tmp_path, use_process_pool=False)
    assert scanned >= 1
    assert len(skips) == 0
    assert len(findings) >= 2
