from __future__ import annotations

import json
import os
import tempfile
import unittest
from pathlib import Path

from app.config import ScanSettings
from app.detectors.hash_detector import HashDetector
from app.detectors.heuristic_detector import HeuristicDetector
from app.quarantine import QuarantineManager
from app.reporting import JsonLinesReporter
from app.scanner import Scanner


class StubYara:
    """用固定结果替代外部 YARA 引擎，使扫描器测试稳定且快速。"""

    def __init__(self, matches: list[str] | None = None) -> None:
        self.matches = matches or []

    def scan(self, path: Path) -> list[str]:
        return list(self.matches)


class StubAI:
    """替代远程模型，验证 AI 只解释本地检测结果。"""

    def __init__(self) -> None:
        self.calls = 0

    def analyze(self, record: object) -> dict[str, object]:
        self.calls += 1
        return {
            "status": "ok",
            "risk": "high",
            "summary": "A deterministic detector found strong evidence.",
            "reasons": ["YARA evidence"],
            "recommendation": "Review the quarantine copy.",
        }


class ScannerTests(unittest.TestCase):
    """用临时目录验证扫描、隔离、大小限制和符号链接安全行为。"""

    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.base = Path(self.temp.name)
        self.scan_root = self.base / "input"
        self.scan_root.mkdir()
        self.report_path = self.base / "output" / "results.jsonl"
        self.quarantine_path = self.base / "quarantine"

    def tearDown(self) -> None:
        self.temp.cleanup()

    def scanner(
        self,
        yara: StubYara | None = None,
        max_bytes: int = 1024 * 1024,
        ai: StubAI | None = None,
    ) -> Scanner:
        return Scanner(
            root=self.scan_root,
            settings=ScanSettings(max_file_bytes=max_bytes),
            hash_detector=HashDetector.from_sets(set(), set()),
            yara_detector=yara or StubYara(),
            heuristic_detector=HeuristicDetector(),
            reporter=JsonLinesReporter(self.report_path),
            quarantine=QuarantineManager(self.quarantine_path),
            ai_analyzer=ai,
            ai_status="enabled" if ai else "disabled",
        )

    def records(self) -> list[dict[str, object]]:
        text = self.report_path.read_text(encoding="utf-8")
        return [json.loads(line) for line in text.splitlines()]

    def test_clean_file_is_reported_without_modification(self) -> None:
        """普通文件应有报告记录，但原文件保持不变且不隔离。"""
        source = self.scan_root / "notes.txt"
        source.write_text("ordinary course notes", encoding="utf-8")
        original = source.read_bytes()

        summary = self.scanner().scan()

        self.assertEqual(summary["counts"]["clean"], 1)
        self.assertEqual(self.records()[0]["verdict"], "clean")
        self.assertEqual(source.read_bytes(), original)
        self.assertEqual(list(self.quarantine_path.iterdir()), [])

    def test_yara_finding_is_copied_not_deleted(self) -> None:
        """YARA 命中的文件应产生隔离副本和元数据，源文件仍存在。"""
        source = self.scan_root / "eicar.com.txt"
        source.write_text("harmless test content", encoding="utf-8")

        summary = self.scanner(StubYara(["Course_EICAR_Test_File"])).scan()

        self.assertEqual(summary["counts"]["malicious"], 1)
        self.assertTrue(source.exists())
        self.assertEqual(len(list(self.quarantine_path.glob("*.sample"))), 1)
        self.assertEqual(len(list(self.quarantine_path.glob("*.json"))), 1)

    def test_ai_explains_finding_without_changing_verdict(self) -> None:
        """AI 只补充解释字段，最终判定仍由 YARA 决策规则产生。"""
        source = self.scan_root / "eicar.com.txt"
        source.write_text("harmless test content", encoding="utf-8")
        ai = StubAI()

        summary = self.scanner(StubYara(["Course_EICAR_Test_File"]), ai=ai).scan()

        self.assertEqual(summary["counts"]["malicious"], 1)
        self.assertEqual(summary["ai"], "enabled")
        self.assertEqual(ai.calls, 1)
        self.assertEqual(self.records()[0]["ai_analysis"]["risk"], "high")

    def test_large_file_is_skipped(self) -> None:
        """超过配置上限的文件应跳过并记录具体动作。"""
        (self.scan_root / "large.bin").write_bytes(b"A" * 128)

        summary = self.scanner(max_bytes=64).scan()

        self.assertEqual(summary["counts"]["skipped"], 1)
        self.assertEqual(self.records()[0]["action"], "skipped_size_limit")

    @unittest.skipUnless(hasattr(os, "symlink"), "symbolic links are not supported")
    def test_symbolic_link_is_not_followed(self) -> None:
        """目录中的符号链接不得把扫描范围带到根目录之外。"""
        outside = self.base / "outside.txt"
        outside.write_text("outside scan root", encoding="utf-8")
        (self.scan_root / "link.txt").symlink_to(outside)

        summary = self.scanner().scan()

        self.assertEqual(summary["counts"]["skipped"], 1)
        self.assertIn("symbolic links", self.records()[0]["errors"][0])

    def test_misleading_executable_is_suspicious(self) -> None:
        """双扩展名和可执行头等启发式证据应使样本变为 suspicious。"""
        source = self.scan_root / "invoice.pdf.exe"
        source.write_bytes(b"MZ" + b"\x00" * 100)

        summary = self.scanner().scan()

        self.assertEqual(summary["counts"]["suspicious"], 1)
        record = self.records()[0]
        self.assertGreaterEqual(record["heuristic_score"], 50)
        self.assertTrue(source.exists())


if __name__ == "__main__":
    unittest.main()
