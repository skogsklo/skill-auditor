from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path


@dataclass(frozen=True, slots=True)
class Finding:
    rule_id: str
    title: str
    severity: str
    message: str
    path: str
    line: int


@dataclass(frozen=True, slots=True)
class FileData:
    path: Path
    relpath: str
    content: str


@dataclass(frozen=True, slots=True)
class SkipWarning:
    path: str
    reason: str
