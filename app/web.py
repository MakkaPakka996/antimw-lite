from __future__ import annotations

"""Flask Web/API 层：接收上传或演示请求，并调用核心 Scanner。"""

import json
import os
import shutil
import threading
import uuid
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from flask import Flask, jsonify, render_template, request
from werkzeug.exceptions import HTTPException, RequestEntityTooLarge
from werkzeug.utils import secure_filename

from app.ai_analysis import DeepSeekAnalyzer
from app.config import ScanSettings, load_hashes, load_settings
from app.detectors.hash_detector import HashDetector
from app.detectors.heuristic_detector import HeuristicDetector
from app.detectors.yara_detector import YaraDetector
from app.quarantine import QuarantineManager
from app.reporting import JsonLinesReporter
from app.scanner import Scanner


@dataclass(frozen=True)
class WebPaths:
    """Web 服务所需的配置、规则、报告、隔离和临时目录位置。"""
    config: Path
    deny_hashes: Path
    allow_hashes: Path
    rules: Path
    reports: Path
    quarantine: Path
    uploads: Path
    demo_path: Path
    ai_enabled: bool
    ai_api_key: str
    ai_base_url: str
    ai_model: str


class WebScanner:
    """持有扫描组件并串行化扫描请求，防止 JSONL 并发写入交错。"""

    def __init__(self, paths: WebPaths) -> None:
        """启动时加载设置和名单；YARA 规则只编译一次并缓存。"""
        self.paths = paths
        self.settings: ScanSettings = load_settings(paths.config)
        self.hash_detector = HashDetector.from_sets(
            load_hashes(paths.deny_hashes), load_hashes(paths.allow_hashes)
        )
        candidate_yara = YaraDetector(paths.rules)
        self.yara_detector = candidate_yara if candidate_yara.available else None
        self.yara_status = "ready" if candidate_yara.available else "unavailable"
        self.yara_message = candidate_yara.unavailable_reason
        self.ai_analyzer = None
        self.ai_status = "disabled"
        if paths.ai_enabled:
            if paths.ai_api_key:
                self.ai_analyzer = DeepSeekAnalyzer(
                    api_key=paths.ai_api_key,
                    base_url=paths.ai_base_url,
                    model=paths.ai_model,
                )
                self.ai_status = "enabled"
            else:
                self.ai_status = "missing_key"
        self.lock = threading.Lock()
        paths.reports.parent.mkdir(parents=True, exist_ok=True)
        paths.quarantine.mkdir(parents=True, exist_ok=True)
        paths.uploads.mkdir(parents=True, exist_ok=True)

    def scan(self, target: Path) -> tuple[dict[str, object], list[dict[str, Any]]]:
        """调用核心扫描器，并从追加式报告中过滤出本次 scan_id 的记录。"""
        with self.lock:
            scanner = Scanner(
                root=target,
                settings=self.settings,
                hash_detector=self.hash_detector,
                yara_detector=self.yara_detector,
                heuristic_detector=HeuristicDetector(),
                reporter=JsonLinesReporter(self.paths.reports),
                quarantine=QuarantineManager(self.paths.quarantine),
                ai_analyzer=self.ai_analyzer,
                ai_status=self.ai_status,
            )
            summary = scanner.scan()
            records = [
                record
                for record in self.read_records()
                if record.get("scan_id") == summary["scan_id"]
            ]
            return summary, records

    def read_records(self) -> list[dict[str, Any]]:
        """读取 JSONL 历史；坏行跳过，避免一条损坏记录阻断控制台。"""
        if not self.paths.reports.exists():
            return []
        records: list[dict[str, Any]] = []
        with self.paths.reports.open("r", encoding="utf-8") as handle:
            for line in handle:
                try:
                    record = json.loads(line)
                except json.JSONDecodeError:
                    continue
                if isinstance(record, dict):
                    records.append(record)
        return records

    def status(self) -> dict[str, Any]:
        """汇总历史扫描、判定数、YARA 状态及最近 20 条活动供 UI 展示。"""
        records = self.read_records()
        counts = {name: 0 for name in ("clean", "suspicious", "malicious", "skipped", "error")}
        for record in records:
            verdict = record.get("verdict")
            if verdict in counts:
                counts[verdict] += 1
        scan_ids = {record.get("scan_id") for record in records if record.get("scan_id")}
        return {
            "engine": "ready",
            "yara": self.yara_status,
            "yara_message": self.yara_message,
            "ai": self.ai_status,
            "ai_model": self.paths.ai_model if self.ai_status == "enabled" else None,
            "counts": counts,
            "files": len(records),
            "scans": len(scan_ids),
            "findings": counts["suspicious"] + counts["malicious"],
            "quarantined": len(list(self.paths.quarantine.glob("*.sample"))),
            "max_file_mb": self.settings.max_file_bytes // (1024 * 1024),
            "recent": list(reversed(records[-20:])),
        }


def create_app(overrides: dict[str, Any] | None = None) -> Flask:
    """构造 Flask 应用；参数覆盖主要用于测试中隔离输入与输出目录。"""
    app = Flask(__name__)
    app.config.from_mapping(
        CONFIG_PATH=os.getenv("ANTIMW_CONFIG", "/app/data/config.json"),
        DENY_HASHES_PATH=os.getenv("ANTIMW_DENY_HASHES", "/app/data/deny_hashes.json"),
        ALLOW_HASHES_PATH=os.getenv("ANTIMW_ALLOW_HASHES", "/app/data/allow_hashes.json"),
        RULES_PATH=os.getenv("ANTIMW_RULES", "/app/rules"),
        REPORT_PATH=os.getenv("ANTIMW_REPORT", "/output/results.jsonl"),
        QUARANTINE_PATH=os.getenv("ANTIMW_QUARANTINE", "/quarantine"),
        UPLOAD_PATH=os.getenv("ANTIMW_UPLOADS", "/uploads"),
        DEMO_PATH=os.getenv("ANTIMW_DEMO_PATH", "/scan/demo"),
        AI_ENABLED=os.getenv("ANTIMW_AI_ENABLED", "0").strip().lower()
        in {"1", "true", "yes", "on"},
        AI_API_KEY=os.getenv("DEEPSEEK_API_KEY", ""),
        AI_BASE_URL=os.getenv("DEEPSEEK_BASE_URL", "https://api.deepseek.com"),
        AI_MODEL=os.getenv("DEEPSEEK_MODEL", "deepseek-flash"),
        MAX_CONTENT_LENGTH=55 * 1024 * 1024,
    )
    if overrides:
        app.config.update(overrides)

    paths = WebPaths(
        config=Path(app.config["CONFIG_PATH"]),
        deny_hashes=Path(app.config["DENY_HASHES_PATH"]),
        allow_hashes=Path(app.config["ALLOW_HASHES_PATH"]),
        rules=Path(app.config["RULES_PATH"]),
        reports=Path(app.config["REPORT_PATH"]),
        quarantine=Path(app.config["QUARANTINE_PATH"]),
        uploads=Path(app.config["UPLOAD_PATH"]),
        demo_path=Path(app.config["DEMO_PATH"]),
        ai_enabled=bool(app.config["AI_ENABLED"]),
        ai_api_key=str(app.config["AI_API_KEY"]),
        ai_base_url=str(app.config["AI_BASE_URL"]),
        ai_model=str(app.config["AI_MODEL"]),
    )
    engine = WebScanner(paths)
    app.extensions["antimw_engine"] = engine

    @app.get("/")
    def index() -> str:
        """返回单页控制台模板；交互逻辑由静态 app.js 承担。"""
        return render_template("index.html")

    @app.get("/api/health")
    def health() -> Any:
        """容器健康检查端点，不触发实际文件扫描。"""
        return jsonify(
            {"status": "ok", "engine": "ready", "yara": engine.yara_status, "ai": engine.ai_status}
        )

    @app.get("/api/status")
    def status() -> Any:
        """提供仪表板计数与最近扫描记录。"""
        with engine.lock:
            return jsonify(engine.status())

    @app.post("/api/scan")
    def scan_uploads() -> Any:
        """接收多文件表单，安全化文件名，扫描后删除临时上传目录。"""
        uploads = [item for item in request.files.getlist("files") if item.filename]
        if not uploads:
            return jsonify({"error": "请选择至少一个文件"}), 400
        if len(uploads) > 20:
            return jsonify({"error": "一次最多扫描 20 个文件"}), 400

        # 每个请求使用独立随机目录，避免同名上传冲突或覆盖其他请求。
        scan_directory = paths.uploads / uuid.uuid4().hex
        scan_directory.mkdir(parents=True, exist_ok=False)
        try:
            for index, uploaded in enumerate(uploads, start=1):
                safe_name = secure_filename(uploaded.filename or "")
                if not safe_name:
                    safe_name = f"upload-{index}.bin"
                destination = _unique_destination(scan_directory, safe_name)
                uploaded.save(destination)
            summary, records = engine.scan(scan_directory)
            return jsonify({"summary": summary, "records": records})
        finally:
            # 上传区只作临时输入；持久保留的命中副本由隔离组件管理。
            shutil.rmtree(scan_directory, ignore_errors=True)

    @app.post("/api/demo")
    def scan_demo() -> Any:
        """扫描容器内随项目提供的安全演示夹具，不接收用户上传。"""
        if not paths.demo_path.is_dir():
            return jsonify({"error": "安全样本套件不存在"}), 404
        summary, records = engine.scan(paths.demo_path)
        return jsonify({"summary": summary, "records": records})

    @app.errorhandler(RequestEntityTooLarge)
    def too_large(_error: RequestEntityTooLarge) -> Any:
        """将 Flask 的请求体大小错误转换为前端可显示的 JSON 错误。"""
        return jsonify({"error": "上传内容超过 55 MB 限制"}), 413

    @app.errorhandler(Exception)
    def unhandled_error(error: Exception) -> Any:
        """保留 HTTP 异常语义，其余异常写服务端日志并返回 JSON 500。"""
        if isinstance(error, HTTPException):
            return error
        app.logger.exception("unhandled request error")
        return jsonify({"error": f"请求失败：{error}"}), 500

    return app


def _unique_destination(directory: Path, filename: str) -> Path:
    """为重复文件名加数字后缀，保证同一批上传中文件不会互相覆盖。"""
    destination = directory / filename
    counter = 1
    while destination.exists():
        stem = Path(filename).stem
        suffix = Path(filename).suffix
        destination = directory / f"{stem}-{counter}{suffix}"
        counter += 1
    return destination
