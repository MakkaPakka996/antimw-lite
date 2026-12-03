from __future__ import annotations

"""读取扫描配置，并在程序启动时验证配置文件与哈希名单。"""

import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any


@dataclass(frozen=True)
class ScanSettings:
    """扫描器使用的不可变参数，单位均在字段名或注释中说明。"""

    max_file_bytes: int = 50 * 1024 * 1024
    chunk_size: int = 1024 * 1024
    sample_bytes: int = 1024 * 1024
    heuristic_threshold: int = 50


def load_settings(path: Path | None, max_file_mb: int | None = None) -> ScanSettings:
    """加载 JSON 配置；命令行给出的文件大小上限优先于配置文件。"""
    raw: dict[str, Any] = {}
    if path is not None:
        with path.open("r", encoding="utf-8") as handle:
            loaded = json.load(handle)
        if not isinstance(loaded, dict):
            raise ValueError("configuration root must be a JSON object")
        raw = loaded

    # 先验证 JSON 输入，再统一转换为字节，避免无效配置进入扫描流程。
    configured_mb = _positive_int(raw.get("max_file_mb", 50), "max_file_mb")
    effective_mb = _positive_int(max_file_mb, "max_file_mb") if max_file_mb else configured_mb
    return ScanSettings(
        max_file_bytes=effective_mb * 1024 * 1024,
        chunk_size=_positive_int(raw.get("chunk_size", 1024 * 1024), "chunk_size"),
        sample_bytes=_positive_int(raw.get("sample_bytes", 1024 * 1024), "sample_bytes"),
        heuristic_threshold=_bounded_int(
            raw.get("heuristic_threshold", 50), "heuristic_threshold", 1, 100
        ),
    )


def load_hashes(path: Path) -> set[str]:
    """读取 SHA-256 名单，并拒绝长度或字符不合法的条目。"""
    with path.open("r", encoding="utf-8") as handle:
        loaded = json.load(handle)
    if not isinstance(loaded, list) or not all(isinstance(item, str) for item in loaded):
        raise ValueError(f"{path} must contain a JSON array of SHA-256 strings")
    hashes = {item.strip().lower() for item in loaded if item.strip()}
    invalid = [
        item
        for item in hashes
        if len(item) != 64 or any(c not in "0123456789abcdef" for c in item)
    ]
    if invalid:
        raise ValueError(f"{path} contains an invalid SHA-256 value")
    return hashes


def _positive_int(value: Any, name: str) -> int:
    """要求配置项为严格正整数（布尔值在 Python 中也是 int 子类）。"""
    if isinstance(value, bool) or not isinstance(value, int) or value <= 0:
        raise ValueError(f"{name} must be a positive integer")
    return value


def _bounded_int(value: Any, name: str, minimum: int, maximum: int) -> int:
    """验证整数范围，例如启发式阈值必须在 1 到 100 之间。"""
    parsed = _positive_int(value, name)
    if not minimum <= parsed <= maximum:
        raise ValueError(f"{name} must be between {minimum} and {maximum}")
    return parsed
