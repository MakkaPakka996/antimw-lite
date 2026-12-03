from __future__ import annotations

"""将扫描记录追加到 JSON Lines 文件，便于逐行读取和后续审计。"""

import json
from pathlib import Path

from app.models import ScanRecord


class JsonLinesReporter:
    """每次 write 写入一条独立 JSON 记录，不改写已有历史。"""

    def __init__(self, path: Path) -> None:
        """保存报告路径，并预先创建其父目录。"""
        self.path = path
        self.path.parent.mkdir(parents=True, exist_ok=True)

    def write(self, record: ScanRecord) -> None:
        """追加 UTF-8 JSON 行；每个文件无论结果如何都会留有记录。"""
        with self.path.open("a", encoding="utf-8") as handle:
            handle.write(json.dumps(record.to_dict(), ensure_ascii=False, sort_keys=True))
            handle.write("\n")
