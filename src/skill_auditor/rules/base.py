from __future__ import annotations

from abc import ABC, abstractmethod

from skill_auditor.models import FileData, Finding


class Rule(ABC):
    rule_id: str
    title: str
    severity: str

    @abstractmethod
    def check(self, file_data: FileData) -> list[Finding]:
        raise NotImplementedError
