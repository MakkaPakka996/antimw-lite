from __future__ import annotations

"""隔离时只保存副本并校验副本哈希；绝不删除或覆盖原始文件。"""

import hashlib
import json
import shutil
import uuid
from datetime import UTC, datetime
from pathlib import Path


class QuarantineManager:
    """为命中样本生成随机 ID、内容副本和元数据文件。"""

    def __init__(self, directory: Path) -> None:
        """确保隔离目录存在，避免扫描时才创建失败。"""
        self.directory = directory
        self.directory.mkdir(parents=True, exist_ok=True)

    def copy(self, source: Path, relative_path: str, expected_sha256: str, verdict: str) -> str:
        """复制样本并复核 SHA-256；校验失败时移除不完整副本并报错。"""
        item_id = uuid.uuid4().hex
        evidence_path = self.directory / f"{item_id}.sample"
        metadata_path = self.directory / f"{item_id}.json"
        shutil.copyfile(source, evidence_path, follow_symlinks=False)

        # 二次计算隔离副本的摘要，确认复制过程没有改变证据内容。
        copied_sha256 = _sha256(evidence_path)
        if copied_sha256 != expected_sha256:
            evidence_path.unlink(missing_ok=True)
            raise OSError("quarantine copy hash verification failed")

        metadata = {
            "quarantine_id": item_id,
            "original_path": relative_path,
            "sha256": expected_sha256,
            "verdict": verdict,
            "copied_at": datetime.now(UTC).isoformat(),
        }
        with metadata_path.open("x", encoding="utf-8") as handle:
            json.dump(metadata, handle, ensure_ascii=False, indent=2, sort_keys=True)
            handle.write("\n")
        return item_id


def _sha256(path: Path) -> str:
    """以固定大小的数据块计算摘要，避免把整个文件读入内存。"""
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()
