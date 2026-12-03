from __future__ import annotations

"""将各检测器的证据合并为最终判定。"""


def decide_verdict(
    *,
    hash_match: str | None,
    yara_matches: list[str],
    heuristic_score: int,
    heuristic_threshold: int,
    errors: list[str],
) -> str:
    # 错误优先：无法可靠完成检查时不能把样本误报为 clean。
    if errors:
        return "error"
    # 黑名单或任意 YARA 命中属于强证据，优先判为恶意。
    if hash_match == "deny" or yara_matches:
        return "malicious"
    # 白名单只覆盖启发式分数，不覆盖上面的明确恶意证据。
    if hash_match == "allow":
        return "clean"
    # 启发式是弱证据，超过阈值只给 suspicious，不直接标为 malicious。
    if heuristic_score >= heuristic_threshold:
        return "suspicious"
    return "clean"
