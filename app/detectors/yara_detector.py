from __future__ import annotations

"""编译项目本地 YARA 规则，并把规则命中转换为规则名称列表。"""

from pathlib import Path
from typing import Any


class YaraDetector:
    """Compile local YARA rules once, then apply them to each eligible file."""

    def __init__(self, rules_directory: Path) -> None:
        """启动时编译所有规则一次；缺少 yara-python 时以可选能力降级。"""
        self.available = False
        self.unavailable_reason: str | None = None
        self._rules: Any = None

        rule_files = sorted(
            path
            for path in rules_directory.iterdir()
            if path.is_file() and path.suffix in {".yar", ".yara"}
        )
        if not rule_files:
            raise ValueError(f"no .yar or .yara files found in {rules_directory}")

        try:
            import yara  # type: ignore[import-not-found]
        except ImportError:
            self.unavailable_reason = (
                "yara-python is not installed; run the scanner in Docker "
                "or install requirements.txt"
            )
            return

        namespaces = {f"rules_{index}": str(path) for index, path in enumerate(rule_files)}
        self._rules = yara.compile(filepaths=namespaces)
        self.available = True

    def scan(self, path: Path) -> list[str]:
        """对一个文件应用已编译规则；超时设为 10 秒并只返回规则名。"""
        if not self.available or self._rules is None:
            return []
        matches = self._rules.match(str(path), timeout=10)
        return sorted({match.rule for match in matches})
