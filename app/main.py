from __future__ import annotations

"""命令行入口：解析参数，组装扫描组件并启动 CLI 或 Web 服务。"""

import argparse
import json
import sys
from pathlib import Path

from app.ai_analysis import load_ai_analyzer_from_environment
from app.config import load_hashes, load_settings
from app.detectors.hash_detector import HashDetector
from app.detectors.heuristic_detector import HeuristicDetector
from app.detectors.yara_detector import YaraDetector
from app.quarantine import QuarantineManager
from app.reporting import JsonLinesReporter
from app.scanner import Scanner


def build_parser() -> argparse.ArgumentParser:
    """声明 scan（命令行扫描）和 web（本地控制台）两种子命令。"""
    parser = argparse.ArgumentParser(
        prog="antimw",
        description="Small educational anti-malware scanner. It never deletes source files.",
    )
    subparsers = parser.add_subparsers(dest="command", required=True)
    scan = subparsers.add_parser("scan", help="scan one file or directory")
    scan.add_argument("target", type=Path, help="file or directory to scan")
    scan.add_argument("--rules", type=Path, default=Path("rules"))
    scan.add_argument("--config", type=Path, default=Path("data/config.json"))
    scan.add_argument("--deny-hashes", type=Path, default=Path("data/deny_hashes.json"))
    scan.add_argument("--allow-hashes", type=Path, default=Path("data/allow_hashes.json"))
    scan.add_argument("--report", type=Path, default=Path("reports/results.jsonl"))
    scan.add_argument("--quarantine", type=Path, default=Path("quarantine"))
    scan.add_argument("--max-file-mb", type=int, default=None)

    web = subparsers.add_parser("web", help="run the local visual experiment console")
    web.add_argument("--host", default="127.0.0.1")
    web.add_argument("--port", type=int, default=8080)
    return parser


def run_scan(args: argparse.Namespace) -> int:
    """根据 CLI 参数装配检测器、报告器和隔离管理器，然后开始扫描。"""
    try:
        # 启动阶段集中加载配置；YARA 不可用时允许哈希与启发式检测继续运行。
        settings = load_settings(args.config, args.max_file_mb)
        hash_detector = HashDetector.from_sets(
            load_hashes(args.deny_hashes), load_hashes(args.allow_hashes)
        )
        yara_detector = YaraDetector(args.rules)
        active_yara = yara_detector if yara_detector.available else None
        if yara_detector.unavailable_reason:
            print(f"warning: {yara_detector.unavailable_reason}", file=sys.stderr)
        ai_analyzer, ai_status = load_ai_analyzer_from_environment()
        if ai_status == "missing_key":
            print("warning: AI is enabled but DEEPSEEK_API_KEY is missing", file=sys.stderr)

        scanner = Scanner(
            root=args.target,
            settings=settings,
            hash_detector=hash_detector,
            yara_detector=active_yara,
            heuristic_detector=HeuristicDetector(),
            reporter=JsonLinesReporter(args.report),
            quarantine=QuarantineManager(args.quarantine),
            ai_analyzer=ai_analyzer,
            ai_status=ai_status,
        )
        summary = scanner.scan()
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        print(f"startup or scan failure: {exc}", file=sys.stderr)
        return 2

    print(json.dumps(summary, indent=2, sort_keys=True))
    return 1 if int(summary["findings"]) > 0 else 0


def main(argv: list[str] | None = None) -> int:
    """分派子命令；web 模式使用 Waitress 提供本地 HTTP 服务。"""
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.command == "scan":
        return run_scan(args)
    if args.command == "web":
        from waitress import serve

        from app.web import create_app

        serve(create_app(), host=args.host, port=args.port, threads=4)
        return 0
    parser.error("unknown command")
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
