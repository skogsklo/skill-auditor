from __future__ import annotations

import importlib
import inspect
import pkgutil

from skill_auditor.rules.base import Rule


def discover_rules() -> list[Rule]:
    discovered: list[Rule] = []
    for module_info in pkgutil.iter_modules(__path__):
        if module_info.name in {"base"}:
            continue
        module = importlib.import_module(f"{__name__}.{module_info.name}")
        for _, obj in inspect.getmembers(module, inspect.isclass):
            if issubclass(obj, Rule) and obj is not Rule:
                discovered.append(obj())
    discovered.sort(key=lambda rule: rule.rule_id)
    return discovered
