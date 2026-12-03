from __future__ import annotations

import hashlib
import io
import json
import tempfile
import unittest
from pathlib import Path

from app.web import create_app

EICAR = "X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"
DENY_FIXTURE = b"harmless deny fixture"


class WebTests(unittest.TestCase):
    """通过 Flask 测试客户端验证 API，而无需启动真实网络服务。"""

    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.base = Path(self.temp.name)
        project = Path(__file__).resolve().parents[1]
        config = self.base / "config.json"
        config.write_text(
            json.dumps(
                {
                    "chunk_size": 1024,
                    "heuristic_threshold": 50,
                    "max_file_mb": 1,
                    "sample_bytes": 1024,
                }
            ),
            encoding="utf-8",
        )
        allow_hashes = self.base / "allow.json"
        deny_hashes = self.base / "deny.json"
        allow_hashes.write_text("[]", encoding="utf-8")
        deny_hashes.write_text(
            json.dumps([hashlib.sha256(DENY_FIXTURE).hexdigest()]), encoding="utf-8"
        )
        demo = self.base / "demo"
        demo.mkdir()
        (demo / "eicar.com.txt").write_text(EICAR, encoding="ascii")
        (demo / "deny-hash-fixture.txt").write_bytes(DENY_FIXTURE)
        (demo / "invoice.pdf.exe").write_text("MZ harmless fixture", encoding="ascii")
        self.app = create_app(
            {
                "TESTING": True,
                "CONFIG_PATH": str(config),
                "ALLOW_HASHES_PATH": str(allow_hashes),
                "DENY_HASHES_PATH": str(deny_hashes),
                "RULES_PATH": str(project / "rules"),
                "REPORT_PATH": str(self.base / "reports" / "results.jsonl"),
                "QUARANTINE_PATH": str(self.base / "quarantine"),
                "UPLOAD_PATH": str(self.base / "uploads"),
                "DEMO_PATH": str(demo),
            }
        )
        self.client = self.app.test_client()

    def tearDown(self) -> None:
        self.temp.cleanup()

    def test_health_and_initial_status(self) -> None:
        """健康端点可用，且全新临时存储中的状态计数为零。"""
        health = self.client.get("/api/health")
        status = self.client.get("/api/status")

        self.assertEqual(health.status_code, 200)
        self.assertEqual(health.get_json()["status"], "ok")
        self.assertEqual(status.get_json()["files"], 0)

    def test_uploaded_clean_file_is_scanned(self) -> None:
        """上传的干净文件可扫描，处理后临时上传目录被清理。"""
        response = self.client.post(
            "/api/scan",
            data={"files": (io.BytesIO(b"ordinary course notes"), "notes.txt")},
            content_type="multipart/form-data",
        )

        self.assertEqual(response.status_code, 200)
        payload = response.get_json()
        self.assertEqual(payload["records"][0]["verdict"], "clean")
        self.assertEqual(list((self.base / "uploads").iterdir()), [])

    def test_safe_demo_suite_covers_detection_paths(self) -> None:
        """安全演示夹具覆盖 YARA、哈希黑名单、启发式及隔离副本路径。"""
        response = self.client.post("/api/demo")

        self.assertEqual(response.status_code, 200)
        payload = response.get_json()
        verdicts = {record["path"]: record["verdict"] for record in payload["records"]}
        self.assertEqual(verdicts["eicar.com.txt"], "malicious")
        self.assertEqual(verdicts["deny-hash-fixture.txt"], "malicious")
        self.assertEqual(verdicts["invoice.pdf.exe"], "suspicious")
        self.assertEqual(len(list((self.base / "quarantine").glob("*.sample"))), 3)


if __name__ == "__main__":
    unittest.main()
