import unittest

from app.decision import decide_verdict


class DecisionTests(unittest.TestCase):
    """验证判定优先级，确保弱启发式不能压过强证据或错误状态。"""

    def test_deny_hash_is_malicious(self) -> None:
        """黑名单命中应直接得到恶意判定。"""
        verdict = decide_verdict(
            hash_match="deny",
            yara_matches=[],
            heuristic_score=0,
            heuristic_threshold=50,
            errors=[],
        )
        self.assertEqual(verdict, "malicious")

    def test_yara_match_is_malicious(self) -> None:
        """任意 YARA 规则命中应作为强证据判为恶意。"""
        verdict = decide_verdict(
            hash_match=None,
            yara_matches=["Course_EICAR_Test_File"],
            heuristic_score=0,
            heuristic_threshold=50,
            errors=[],
        )
        self.assertEqual(verdict, "malicious")

    def test_allow_hash_suppresses_heuristic_only(self) -> None:
        """白名单覆盖启发式分数，但不测试覆盖更高优先级的强证据。"""
        verdict = decide_verdict(
            hash_match="allow",
            yara_matches=[],
            heuristic_score=100,
            heuristic_threshold=50,
            errors=[],
        )
        self.assertEqual(verdict, "clean")

    def test_errors_are_visible(self) -> None:
        """检测错误必须明确返回 error，不能误报为 clean。"""
        verdict = decide_verdict(
            hash_match=None,
            yara_matches=[],
            heuristic_score=0,
            heuristic_threshold=50,
            errors=["read failed"],
        )
        self.assertEqual(verdict, "error")


if __name__ == "__main__":
    unittest.main()
