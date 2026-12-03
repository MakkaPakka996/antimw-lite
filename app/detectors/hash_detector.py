from __future__ import annotations

"""用 SHA-256 白名单和黑名单执行快速、确定性的精确匹配。"""

from dataclasses import dataclass


@dataclass(frozen=True)
class HashDetector:
    """使用不可变集合保存两类名单，以便常数时间查询。"""
    deny_hashes: frozenset[str]
    allow_hashes: frozenset[str]

    @classmethod
    def from_sets(cls, deny_hashes: set[str], allow_hashes: set[str]) -> HashDetector:
        """将载入的 set 转为 frozenset，避免扫描过程中名单被意外修改。"""
        return cls(frozenset(deny_hashes), frozenset(allow_hashes))

    def match(self, sha256: str) -> str | None:
        """返回 deny、allow 或 None；deny 优先于 allow。"""
        normalized = sha256.lower()
        if normalized in self.deny_hashes:
            return "deny"
        if normalized in self.allow_hashes:
            return "allow"
        return None
