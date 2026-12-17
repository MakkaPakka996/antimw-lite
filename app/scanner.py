from __future__ import annotations

"""核心扫描编排：安全遍历文件，收集证据，判定、隔离并记录结果。"""

import hashlib
import os
import uuid
from collections.abc import Iterator
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Protocol

from app.ai_analysis import AIAnalyzerLike
from app.config import ScanSettings
from app.decision import decide_verdict
from app.detectors.hash_detector import HashDetector
from app.detectors.heuristic_detector import HeuristicDetector
from app.models import ScanRecord
from app.quarantine import QuarantineManager
from app.reporting import JsonLinesReporter


class YaraLike(Protocol):
    """定义扫描器需要的最小 YARA 接口，便于测试时注入替身。"""

    def scan(self, path: Path) -> list[str]: ...


@dataclass(frozen=True)
class Candidate:
    """目录遍历产物；status 为 file、skipped 或 error。"""
    path: Path
    status: str = "file"
    reason: str | None = None


class Scanner:
    """协调各组件完成一次扫描；检测规则本身由独立 detector 实现。"""

    def __init__(
        self,
        *,
        root: Path,
        settings: ScanSettings,
        hash_detector: HashDetector,
        yara_detector: YaraLike | None,
        heuristic_detector: HeuristicDetector,
        reporter: JsonLinesReporter,
        quarantine: QuarantineManager,
        ai_analyzer: AIAnalyzerLike | None = None,
        ai_status: str = "disabled",
    ) -> None:
        """保存依赖并为本次扫描生成 ID，供每条记录关联同一任务。"""
        self.root = root
        self.settings = settings
        self.hash_detector = hash_detector
        self.yara_detector = yara_detector
        self.heuristic_detector = heuristic_detector
        self.reporter = reporter
        self.quarantine = quarantine
        self.ai_analyzer = ai_analyzer
        self.ai_status = ai_status
        self.scan_id = str(uuid.uuid4())

    def scan(self) -> dict[str, object]:
        """验证扫描根目录，逐个处理候选文件，写报告并汇总各类判定。"""
        if self.root.is_symlink():
            raise ValueError("scan root must not be a symbolic link")
        if not self.root.exists():
            raise FileNotFoundError(f"scan root does not exist: {self.root}")
        if not self.root.is_file() and not self.root.is_dir():
            raise ValueError("scan root must be a regular file or directory")

        counts = {name: 0 for name in ("clean", "suspicious", "malicious", "skipped", "error")}
        for candidate in self._walk(self.root):
            # 不可扫描的路径也写成记录，让符号链接或权限错误可追踪。
            if candidate.status != "file":
                record = self._event_record(candidate)
            else:
                record = self._scan_file(candidate.path)
            self.reporter.write(record)
            counts[record.verdict] += 1

        return {
            "scan_id": self.scan_id,
            "counts": counts,
            "findings": counts["suspicious"] + counts["malicious"],
            "report": str(self.reporter.path),
            "ai": self.ai_status,
        }

    def _walk(self, path: Path) -> Iterator[Candidate]:
        """递归枚举目录；不跟随符号链接，特殊文件记录为 skipped。"""
        if path.is_file():
            yield Candidate(path)
            return
        try:
            entries = sorted(os.scandir(path), key=lambda entry: entry.name.lower())
        except OSError as exc:
            yield Candidate(path, "error", f"cannot enumerate directory: {exc}")
            return

        for entry in entries:
            entry_path = Path(entry.path)
            try:
                if entry.is_symlink():
                    yield Candidate(entry_path, "skipped", "symbolic links are not followed")
                elif entry.is_dir(follow_symlinks=False):
                    yield from self._walk(entry_path)
                elif entry.is_file(follow_symlinks=False):
                    yield Candidate(entry_path)
                else:
                    yield Candidate(entry_path, "skipped", "not a regular file")
            except OSError as exc:
                yield Candidate(entry_path, "error", f"cannot inspect path: {exc}")

    def _scan_file(self, path: Path) -> ScanRecord:
        """执行单文件流水线：大小检查 → 哈希 → YARA → 启发式 → 判定 → 隔离。"""
        relative_path = self._relative(path)
        record = ScanRecord(timestamp=_now(), scan_id=self.scan_id, path=relative_path)
        try:
            stat = path.stat(follow_symlinks=False)
            record.size = stat.st_size
            if stat.st_size > self.settings.max_file_bytes:
                record.verdict = "skipped"
                record.action = "skipped_size_limit"
                record.errors.append(
                    f"file exceeds configured limit of {self.settings.max_file_bytes} bytes"
                )
                return record

            # 同一次顺序读取同时计算完整哈希和保留有限内容样本，降低 I/O。
            record.sha256, sample = self._hash_and_sample(path)
            record.hash_match = self.hash_detector.match(record.sha256)
            if self.yara_detector is not None:
                record.yara_matches = self.yara_detector.scan(path)
            heuristic = self.heuristic_detector.inspect(path, sample)
            record.heuristic_flags = heuristic.flags
            record.heuristic_score = heuristic.score
        except OSError as exc:
            record.errors.append(f"file processing error: {exc}")
        except Exception as exc:  # detector errors must be visible in the report
            record.errors.append(f"detector error: {exc}")

        # 检测器只产出证据；所有优先级规则集中在 decision.py。
        record.verdict = decide_verdict(
            hash_match=record.hash_match,
            yara_matches=record.yara_matches,
            heuristic_score=record.heuristic_score,
            heuristic_threshold=self.settings.heuristic_threshold,
            errors=record.errors,
        )
        # AI 只解释已有发现，不参与 verdict；调用失败也不能把原判定改成 error。
        if self.ai_analyzer is not None and record.verdict in {"suspicious", "malicious"}:
            try:
                record.ai_analysis = self.ai_analyzer.analyze(record)
            except Exception:
                record.ai_analysis = {
                    "status": "unavailable",
                    "risk": "unknown",
                    "reason": "analyzer_failed",
                    "summary": "AI explanation failed; deterministic evidence remains authoritative.",
                    "reasons": [],
                    "recommendation": "Review the local detector evidence manually.",
                }
        # 可疑或恶意只复制到隔离区；原始样本保持不动以满足实验可复查性。
        if record.verdict in {"malicious", "suspicious"} and record.sha256:
            try:
                quarantine_id = self.quarantine.copy(
                    path, relative_path, record.sha256, record.verdict
                )
                record.action = f"copied_to_quarantine:{quarantine_id}"
            except OSError as exc:
                record.action = "quarantine_failed"
                record.errors.append(f"quarantine error: {exc}")
        elif record.verdict == "error":
            record.action = "error_recorded"
        return record

    def _hash_and_sample(self, path: Path) -> tuple[str, bytes]:
        """按 chunk_size 流式读取完整文件，并仅保留 sample_bytes 个前缀字节。"""
        digest = hashlib.sha256()
        sample = bytearray()
        with path.open("rb") as handle:
            while chunk := handle.read(self.settings.chunk_size):
                digest.update(chunk)
                remaining = self.settings.sample_bytes - len(sample)
                if remaining > 0:
                    sample.extend(chunk[:remaining])
        return digest.hexdigest(), bytes(sample)

    def _event_record(self, candidate: Candidate) -> ScanRecord:
        """把跳过或目录遍历错误转换为统一格式的扫描记录。"""
        errors = [candidate.reason] if candidate.reason else []
        return ScanRecord(
            timestamp=_now(),
            scan_id=self.scan_id,
            path=self._relative(candidate.path),
            verdict=candidate.status,
            action="skipped" if candidate.status == "skipped" else "error_recorded",
            errors=errors,
        )

    def _relative(self, path: Path) -> str:
        """报告相对于扫描根目录的路径，避免暴露主机上的绝对路径。"""
        if self.root.is_file():
            return path.name
        try:
            return path.relative_to(self.root).as_posix()
        except ValueError:
            return path.name


def _now() -> str:
    """使用 UTC ISO-8601 时间戳，确保跨时区记录可比较。"""
    return datetime.now(UTC).isoformat()
