# 验证数据拆分、指纹和预测与标注的一对一匹配。
import os
import tempfile
import unittest

from evoagent.evaluation_experiments import load_controlled_pr_cases
from evoagent.evolution import RegressionEvaluator
from evoagent.evaluation_harness import (
    dataset_fingerprint,
    load_jsonl,
    one_to_one_match,
)
from evoagent.models import Finding, Severity


class EndToEndEvaluationTests(unittest.TestCase):
    # 核对样本规模、阳性分布、来源和仓库级拆分。
    def test_generated_dataset_has_repository_level_split_and_expected_counts(self):
        cases = load_controlled_pr_cases()
        self.assertEqual(100, len(cases))
        self.assertEqual(40, sum(bool(item["expected_findings"]) for item in cases))
        self.assertEqual(60, sum(not item["expected_findings"] for item in cases))
        validation_repos = {
            item["repository"] for item in cases if item["split"] == "validation"
        }
        holdout_repos = {
            item["repository"] for item in cases if item["split"] == "holdout"
        }
        self.assertEqual(8, len(validation_repos))
        self.assertEqual(2, len(holdout_repos))
        self.assertFalse(validation_repos & holdout_repos)
        self.assertEqual(
            {"offline-fixture"},
            {item["source"]["kind"] for item in cases},
        )

    # 用重复预测验证一条真值只会计入一次匹配。
    def test_one_to_one_matching_counts_duplicate_prediction_once(self):
        expected = [{
            "path": "src/a.py", "start_line": 10, "end_line": 12,
            "cwe": "CWE-95", "severity": "critical",
        }]
        predicted = [
            Finding(
                "SEC-EVAL", Severity.CRITICAL, "a", "long enough explanation",
                "src/a.py", line, "eval(x)", "replace eval safely",
                "add malicious input test", 0.9,
            )
            for line in (10, 11)
        ]
        matches = one_to_one_match(expected, predicted)
        self.assertEqual(1, len(matches))

    # 核对显式 CWE 的匹配优先于模型给出的任意规则名。
    def test_one_to_one_matching_uses_explicit_cwe_not_random_rule_id(self):
        expected = [{
            "path": "src/a.py", "start_line": 10, "end_line": 10,
            "cwe": "CWE-95", "severity": "critical",
        }]
        predicted = [Finding(
            "MODEL-GENERATED-LABEL", Severity.CRITICAL, "a",
            "long enough explanation", "src/a.py", 10, "eval(x)",
            "replace eval safely", "add malicious input test", 0.9,
            cwe="CWE-95",
        )]
        self.assertEqual(1, len(one_to_one_match(expected, predicted)))

    # 验证没有有效 CWE 的未知规则无法匹配标准标注。
    def test_one_to_one_matching_rejects_unknown_rule_without_cwe(self):
        expected = [{
            "path": "src/a.py", "start_line": 10, "end_line": 10,
            "cwe": "CWE-95", "severity": "critical",
        }]
        predicted = [Finding(
            "MODEL-GENERATED-LABEL", Severity.CRITICAL, "a",
            "long enough explanation", "src/a.py", 10, "eval(x)",
            "replace eval safely", "add malicious input test", 0.9,
        )]
        self.assertEqual([], one_to_one_match(expected, predicted))

    # 回放模型自定义规则名，确认合法 CWE 可以匹配真值。
    def test_prompt_replay_accepts_model_label_when_cwe_is_canonical(self):
        case = {
            "name": "canonical-cwe",
            "diff": "--- a/a.py\n+++ b/a.py\n@@ -1 +1 @@\n-old\n+eval(data)\n",
            "expected": [{
                "path": "a.py", "line": 1, "rule_id": "SEC-EVAL",
                "min_severity": "high",
            }],
        }

        class Reviewer:
            name = "test"

            # 返回带合法 CWE 和自定义规则名的模型预测。
            def review(self, _diff, parsed):
                line = parsed.added_lines[0]
                return [Finding(
                    "MODEL-LABEL", Severity.CRITICAL, "x", "x",
                    line.path, line.line, line.content, "fix", "test", 0.9,
                    cwe="CWE-95",
                )]

        report = RegressionEvaluator(lambda _prompt: Reviewer()).run("p", [case])
        self.assertEqual(1, report["case_results"][0]["tp"])

    # 将样本重新写入和加载后核对内容指纹。
    def test_dataset_round_trip_has_stable_fingerprint(self):
        cases = load_controlled_pr_cases()
        handle, path = tempfile.mkstemp(suffix=".jsonl")
        os.close(handle)
        # 将样本写入临时 JSONL，再加载并比较规范化指纹。
        try:
            import json
            with open(path, "w", encoding="utf-8") as output:
                # 将各案例按行写入临时文件，覆盖实际加载入口。
                for case in cases:
                    output.write(json.dumps(case, ensure_ascii=False) + "\n")
            loaded = load_jsonl(path)
            self.assertEqual(dataset_fingerprint(cases), dataset_fingerprint(loaded))
        # 验证结束后清理临时数据文件。
        finally:
            os.unlink(path)


# 直接执行本测试模块时调用 unittest 入口。
if __name__ == "__main__":
    unittest.main()
