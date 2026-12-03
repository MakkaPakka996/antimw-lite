"""Create the harmless standard EICAR test file for a controlled demonstration."""

from pathlib import Path

# 官方 EICAR 测试字符串是无害的反病毒测试标记，不是可执行恶意软件。
EICAR = "X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"


def main() -> None:
    """将测试字符串保存为 .txt 夹具，供 YARA 规则识别和课程演示。"""
    destination = Path(__file__).resolve().parents[1] / "samples" / "eicar.com.txt"
    destination.write_text(EICAR, encoding="ascii")
    print(f"created harmless EICAR test file: {destination}")


if __name__ == "__main__":
    main()
