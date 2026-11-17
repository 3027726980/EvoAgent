# 验证 unified diff 的新增行使用新文件坐标。
import unittest

from evoagent.diff_parser import parse_unified_diff


DIFF = """diff --git a/app.py b/app.py
index 123..456 100644
--- a/app.py
+++ b/app.py
@@ -2,3 +2,4 @@ def run():
 keep = True
-old = 1
+new = 2
+eval(user_input)
 tail = 3
"""


class DiffParserTests(unittest.TestCase):
    # 同时包含上下文行和删除行，检查它们对新增行定位的影响。
    def test_parses_added_line_numbers(self):
        parsed = parse_unified_diff(DIFF)
        self.assertEqual(["app.py"], parsed.files)
        self.assertEqual([(3, "new = 2"), (4, "eval(user_input)")], [(x.line, x.content) for x in parsed.added_lines])


# 直接执行本测试模块时调用 unittest 入口。
if __name__ == "__main__":
    unittest.main()

