# 用包含风险代码的 diff 验证规则只报告新增行的问题。
import unittest

from evoagent.diff_parser import parse_unified_diff
from evoagent.reviewer import LocalRuleReviewer


class LocalReviewerTests(unittest.TestCase):
    # 混合上下文和新增的风险代码，核对报告只指向新增行。
    def test_detects_security_findings_only_on_added_lines(self):
        diff = """--- a/app.py
+++ b/app.py
@@ -1,2 +1,3 @@
-eval(old_input)
+password = "super-secret"
+eval(user_input)
 safe = True
"""
        findings = LocalRuleReviewer().review(diff, parse_unified_diff(diff))
        self.assertEqual({"SEC-EVAL", "SEC-HARDCODED-SECRET"}, {item.rule_id for item in findings})
        self.assertTrue(all(item.line in {1, 2} for item in findings))


# 直接执行本测试模块时调用 unittest 入口。
if __name__ == "__main__":
    unittest.main()

