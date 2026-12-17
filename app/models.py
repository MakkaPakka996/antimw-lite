from __future__ import annotations

"""跨检测器、扫描流程、JSONL 报告和 Web API 共用的数据结构。"""

from dataclasses import asdict, dataclass, field
from typing import Any


@dataclass(frozen=True)
class HeuristicResult:
    """启发式检测输出：可解释的标记列表及 0–100 风险分数。"""
    flags: list[str] = field(default_factory=list)
    score: int = 0


@dataclass
class ScanRecord:
    """单个文件的扫描证据与处理结果，是报告和界面的核心数据对象。"""
    timestamp: str
    scan_id: str
    path: str
    size: int | None = None
    sha256: str | None = None
    hash_match: str | None = None
    yara_matches: list[str] = field(default_factory=list)
    heuristic_flags: list[str] = field(default_factory=list)
    heuristic_score: int = 0
    verdict: str = "clean"
    action: str = "report_only"
    ai_analysis: dict[str, Any] | None = None
    errors: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        """转换为普通字典，便于后续 JSON 序列化。"""
        return asdict(self)
