from __future__ import annotations

"""以文件名、扩展名、文件头和样本熵生成可解释的弱证据分数。"""

import math
from collections import Counter
from pathlib import Path

from app.models import HeuristicResult

EXECUTABLE_EXTENSIONS = {
    ".bin",
    ".com",
    ".dll",
    ".dylib",
    ".elf",
    ".exe",
    ".scr",
    ".so",
}
DECOY_EXTENSIONS = {
    ".doc",
    ".docx",
    ".jpeg",
    ".jpg",
    ".pdf",
    ".png",
    ".txt",
    ".xls",
    ".xlsx",
    ".zip",
}
SUSPICIOUS_NAME_TOKENS = {"crack", "keygen", "payload", "dropper", "ransom", "stealer"}


class HeuristicDetector:
    """将多个低置信度特征累加；阈值判定由 decision.py 统一负责。"""

    def inspect(self, path: Path, sample: bytes) -> HeuristicResult:
        """检查文件属性与有限大小的内容样本，返回标记及封顶分数。"""
        flags: list[str] = []
        score = 0
        suffixes = [suffix.lower() for suffix in path.suffixes]
        final_suffix = suffixes[-1] if suffixes else ""
        executable_header = _has_executable_header(sample)

        # 例如 invoice.pdf.exe：最后一段是可执行类型，前一段像文档类型。
        if len(suffixes) >= 2 and final_suffix in EXECUTABLE_EXTENSIONS:
            flags.append("double_extension_executable:30")
            score += 30
            if any(suffix in DECOY_EXTENSIONS for suffix in suffixes[:-1]):
                flags.append("misleading_document_extension:30")
                score += 30

        # 后缀与魔数不一致可能表示伪装；这里仅加分，不单独认定恶意。
        if executable_header and final_suffix not in EXECUTABLE_EXTENSIONS:
            flags.append("executable_header_extension_mismatch:35")
            score += 35
        elif final_suffix in EXECUTABLE_EXTENSIONS and sample and not executable_header:
            flags.append("executable_extension_without_header:25")
            score += 25

        # 高熵只是压缩/加密内容的线索，因此作为有限权重的启发式特征。
        if len(sample) >= 4096 and _entropy(sample) >= 7.2:
            flags.append("high_entropy_sample:20")
            score += 20

        lowered_name = path.name.lower()
        if any(token in lowered_name for token in SUSPICIOUS_NAME_TOKENS):
            flags.append("suspicious_filename:15")
            score += 15

        return HeuristicResult(flags=flags, score=min(score, 100))


def _has_executable_header(sample: bytes) -> bool:
    """识别常见 Windows、ELF、Mach-O 和通用 Mach-O 文件头魔数。"""
    if sample.startswith(b"MZ") or sample.startswith(b"\x7fELF"):
        return True
    return sample.startswith(
        (
            b"\xfe\xed\xfa\xce",
            b"\xfe\xed\xfa\xcf",
            b"\xce\xfa\xed\xfe",
            b"\xcf\xfa\xed\xfe",
            b"\xca\xfe\xba\xbe",
        )
    )


def _entropy(data: bytes) -> float:
    """计算 Shannon 熵（bits/byte）；分布越均匀，数值通常越高。"""
    counts = Counter(data)
    length = len(data)
    return -sum((count / length) * math.log2(count / length) for count in counts.values())
