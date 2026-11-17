# 加载标注 PR、匹配预测和真值，并汇总检出及修复指标。
"""End-to-end PR diff evaluation with reproducible matching and repair gates."""
import hashlib
import json
import re
import time
from dataclasses import dataclass
from typing import Any, Dict, Iterable, List, Optional, Tuple

from .diff_parser import parse_unified_diff
from .finding_identity import RULE_TO_CWE, canonical_identity
from .models import Finding, Severity
from .reviewer import Reviewer
from .verifier import RepairVerifier


SEVERITY_RANK = {"low": 0, "medium": 1, "high": 2, "critical": 3}

@dataclass
class Match:
    expected_index: int
    predicted_index: int
    location_distance: int


# 以固定键序和分隔符生成 JSON，用于稳定计算样本指纹。
def _canonical_json(value: Any) -> str:
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"))


# 对规范化后的案例计算可复核的内容指纹。
def dataset_fingerprint(cases: Iterable[dict]) -> str:
    """Fingerprint exactly what is scored, independent of JSONL formatting."""
    digest = hashlib.sha256()
    # 按案例 ID 的固定顺序更新哈希，使输入顺序不影响指纹。
    for case in sorted(cases, key=lambda item: str(item["id"])):
        digest.update(_canonical_json(case).encode("utf-8"))
        digest.update(b"\n")
    return digest.hexdigest()


# 逐行解码评测 JSONL 并校验记录结构，保留出错行号。
def load_jsonl(path: str) -> List[dict]:
    cases = []
    with open(path, "r", encoding="utf-8") as handle:
        # 按物理行号解析 JSONL，方便报告有问题的数据行。
        for line_number, raw in enumerate(handle, 1):
            # 空行不计为评测样本。
            if not raw.strip():
                continue
            # 解析一条 JSONL 记录，随后检查结构与标注。
            try:
                case = json.loads(raw)
            # JSON 格式非法时补上文件行号，方便定位样本。
            except json.JSONDecodeError as exc:
                raise ValueError("invalid JSON on line %d: %s" % (line_number, exc)) from exc
            validate_case(case, line_number)
            cases.append(case)
    ids = [str(case["id"]) for case in cases]
    # 重复 ID 会破坏样本对齐，加载时直接拒绝。
    if len(ids) != len(set(ids)):
        raise ValueError("dataset contains duplicate case ids")
    return cases


# 检查单条案例及其问题标注的必填字段、类型与取值范围。
def validate_case(case: dict, line_number: int = 0) -> None:
    prefix = "dataset line %d" % line_number if line_number else "evaluation case"
    # 核对案例必须包含的身份、分组、diff 和标注字段。
    for field in ("id", "repository", "pull_request", "split", "diff", "expected_findings"):
        # 缺少必填字段时在错误中指出案例和字段。
        if field not in case:
            raise ValueError("%s is missing %s" % (prefix, field))
    # 拆分必须属于训练、验证或留出之一。
    if case["split"] not in {"train", "validation", "holdout"}:
        raise ValueError("%s has invalid split" % prefix)
    parsed = parse_unified_diff(str(case["diff"]))
    # 没有可定位的新增行时无法对该 diff 评分。
    if not parsed.files or not parsed.added_lines:
        raise ValueError("%s does not contain a scoreable unified diff" % prefix)
    # 问题标注必须是列表，允许空列表表示干净样本。
    if not isinstance(case["expected_findings"], list):
        raise ValueError("%s expected_findings must be an array" % prefix)
    added_locations = {
        (_normalized_path(item.path), int(item.line)) for item in parsed.added_lines
    }
    # 逐条校验真值的结构、严重级别和位置。
    for expected in case["expected_findings"]:
        # 检查定位和问题身份所需的全部标注字段。
        for field in ("path", "start_line", "end_line", "cwe", "severity"):
            # 缺少标注字段时终止加载，避免影响后续评分。
            if field not in expected:
                raise ValueError("%s finding is missing %s" % (prefix, field))
        # 不受支持的严重级别无法参与评分。
        if str(expected["severity"]).lower() not in SEVERITY_RANK:
            raise ValueError("%s finding has invalid severity" % prefix)
        # 标注行区间的起始行不能晚于结束行。
        if int(expected["start_line"]) > int(expected["end_line"]):
            raise ValueError("%s finding has an inverted line range" % prefix)
        expected_path = _normalized_path(str(expected["path"]))
        # 标注路径和区间至少应覆盖一条实际新增行。
        if not any(
            path == expected_path
            and int(expected["start_line"]) <= line <= int(expected["end_line"])
            for path, line in added_locations
        ):
            raise ValueError("%s finding does not cover an added line" % prefix)


# 统一文件路径分隔符和前缀，使 diff 与标注路径可比较。
def _normalized_path(path: str) -> str:
    value = path.replace("\\", "/").strip()
    return value[2:] if value.startswith(("a/", "b/")) else value


# 只有文件、位置范围、严重级别和问题标识符合约束时才建立匹配边。
def _candidate_edges(
    expected: List[dict], predicted: List[Finding], line_tolerance: int,
) -> Dict[int, List[Tuple[int, int]]]:
    edges: Dict[int, List[Tuple[int, int]]] = {}
    # 逐条真值构建匹配边，先取得位置与规范标识。
    for expected_index, truth in enumerate(expected):
        start = int(truth["start_line"])
        end = int(truth["end_line"])
        truth_path = _normalized_path(str(truth["path"]))
        truth_identity = canonical_identity(
            truth.get("rule_id", ""), truth.get("cwe", "")
        )
        options = []
        # 比较当前真值和每条预测，记录符合条件的候选及距离。
        for predicted_index, finding in enumerate(predicted):
            # 文件不同的预测不可能与当前真值匹配。
            if _normalized_path(finding.path) != truth_path:
                continue
            # 真值指定问题身份时，预测必须匹配对应的规范标识。
            if truth_identity and canonical_identity(
                finding.rule_id, getattr(finding, "cwe", "")
            ) != truth_identity:
                continue
            # 预测落在标注区间内时位置距离为零。
            if start <= finding.line <= end:
                distance = 0
            # 区间外预测使用到最近边界的距离。
            else:
                distance = min(abs(finding.line - start), abs(finding.line - end))
            # 只保留位于行号容差内的候选匹配边。
            if distance <= line_tolerance:
                options.append((predicted_index, distance))
        edges[expected_index] = sorted(options, key=lambda item: (item[1], item[0]))
    return edges


# 通过可重分配的匹配关系避免一条预测重复覆盖多条标注。
def one_to_one_match(
    expected: List[dict], predicted: List[Finding], line_tolerance: int = 2,
) -> List[Match]:
    """Maximum-cardinality bipartite matching with deterministic edge ordering."""
    edges = _candidate_edges(expected, predicted, line_tolerance)
    prediction_owner: Dict[int, int] = {}

    # 沿可用匹配边重新分配已有预测，为当前标注寻找唯一匹配。
    def assign(expected_index: int, visited: set) -> bool:
        # 尝试各可用预测，并在必要时重分配已有匹配。
        for predicted_index, _distance in edges.get(expected_index, []):
            # 本轮已经检查过的预测直接跳过，避免递归回环。
            if predicted_index in visited:
                continue
            visited.add(predicted_index)
            previous = prediction_owner.get(predicted_index)
            # 空闲预测或能重新分配旧真值时，把预测分给当前真值。
            if previous is None or assign(previous, visited):
                prediction_owner[predicted_index] = expected_index
                return True
        return False

    # Constrained truths go first so flexible ranges do not consume their only edge.
    order = sorted(range(len(expected)), key=lambda index: (len(edges[index]), index))
    # 按候选边的约束程度依次尝试分配真值。
    for expected_index in order:
        assign(expected_index, set())

    matches = []
    # 将最终预测归属与位置距离转换为一对一匹配结果。
    for predicted_index, expected_index in prediction_owner.items():
        distance = next(
            distance for index, distance in edges[expected_index]
            if index == predicted_index
        )
        matches.append(Match(expected_index, predicted_index, distance))
    return sorted(matches, key=lambda item: (item.expected_index, item.predicted_index))


class FixtureRepairer:
    """Conservative deterministic repairer used by the controlled benchmark.

    Production repositories should replace this with a worktree-based repair runner.
    The same evaluator and gates can consume either implementation.
    """

    # 在评测夹具内验证受支持的修复规则，并保留验证结果。
    def repair(self, case: dict, finding: Finding) -> Dict[str, Any]:
        validation = dict(case.get("repair_validation") or {})
        path = finding.path
        content = str((case.get("after_files") or {}).get(path, ""))
        checks = []
        risk_pattern = str(validation.get("risk_pattern", ""))
        reproducible = bool(risk_pattern and re.search(risk_pattern, content, re.MULTILINE))
        checks.append({"name": "risk-reproduction", "passed": reproducible})
        # 标注没有声明可自动修复时，保留原夹具并记录未生成补丁。
        if not validation.get("auto_fixable", False):
            checks.append({"name": "patch-generated", "passed": False})
            return {"passed": False, "checks": checks, "content": content}

        repaired = self._transform(content, finding)
        patch_applied = repaired != content
        checks.append({"name": "patch-generated", "passed": patch_applied})
        compile_result = RepairVerifier().verify_contents({path: repaired})
        compile_passed = bool(compile_result["passed"])
        checks.append({"name": "compile", "passed": compile_passed})
        risk_removed = bool(risk_pattern) and not re.search(
            risk_pattern, repaired, re.MULTILINE
        )
        checks.append({"name": "risk-removed", "passed": risk_removed})
        required = list(validation.get("required_after_patterns") or [])
        regression_passed = all(
            re.search(pattern, repaired, re.MULTILINE) for pattern in required
        )
        checks.append({"name": "regression-tests", "passed": regression_passed})
        return {
            "passed": all(item["passed"] for item in checks),
            "checks": checks,
            "content": repaired,
        }

    # 按已支持的修复规则改写夹具内容，供前后验证比较。
    @staticmethod
    def _transform(content: str, finding: Finding) -> str:
        rule = finding.rule_id
        # 为离线 eval 样本应用预设替换，并补齐 json 导入。
        if rule == "SEC-EVAL":
            value = re.sub(r"\beval\s*\(", "json.loads(", content)
            return FixtureRepairer._ensure_import(value, "json")
        # 为离线 Shell 样本关闭显式 shell 参数。
        if rule == "SEC-SUBPROCESS-SHELL":
            return re.sub(r"shell\s*=\s*True", "shell=False", content)
        # 为离线硬编码凭据样本改用环境变量并补齐导入。
        if rule == "SEC-HARDCODED-SECRET":
            value = re.sub(
                r"(?m)^(\s*)(password|passwd|api_key|secret|token)\s*=\s*['\"][^'\"]+['\"]",
                lambda match: '%s%s = os.environ["%s"]' % (
                    match.group(1), match.group(2), match.group(2).upper()
                ),
                content,
            )
            return FixtureRepairer._ensure_import(value, "os")
        # 为离线 SQL 拼接样本应用参数化查询夹具转换。
        if rule == "SEC-SQL-CONCAT":
            return re.sub(
                r'(?m)^(\s*)cursor\.execute\(.+$',
                r'\1cursor.execute("SELECT * FROM users WHERE id = ?", (value,))',
                content,
            )
        # 为离线宽泛捕获样本缩小处理的异常类型。
        if rule == "REL-EMPTY-EXCEPT":
            return content.replace("except Exception:", "except ValueError:")
        # 为离线调试输出样本移除独立打印行。
        if rule == "REL-DEBUG-PRINT":
            return re.sub(r"(?m)^\s*(print|console\.log)\s*\(.+\)\s*$\n?", "", content)
        # 为离线路径校验样本应用预设的路径处理转换。
        if rule == "SEC-PATH-TRAVERSAL":
            return re.sub(
                r"open\(base\s*/\s*user_path\)\.read\(\)",
                "read_under_base(base, user_path)",
                content,
            )
        return content

    # 缺少依赖导入时补充模块声明，使修复夹具可解析。
    @staticmethod
    def _ensure_import(content: str, module: str) -> str:
        # 文件已导入模块时直接保留，避免重复导入。
        if re.search(r"(?m)^\s*(import %s|from %s import)" % (module, module), content):
            return content
        return "import %s\n" % module + content


class EndToEndEvaluationHarness:
    # 保存离线修复验证器，供匹配到的样本复用。
    def __init__(
        self, line_tolerance: int = 2, repairer: Optional[FixtureRepairer] = None,
    ):
        self.line_tolerance = line_tolerance
        self.repairer = repairer

    # 逐案执行审查和修复验证，聚合计数并附上数据集指纹。
    def run(self, reviewer: Reviewer, cases: List[dict], name: str = "") -> Dict[str, Any]:
        started = time.monotonic()
        totals = self._empty_totals()
        case_results = []
        # 逐案运行审查及验证，累加计数并保留原始结果。
        for case in cases:
            result = self._run_case(reviewer, case)
            case_results.append(result)
            self._accumulate(totals, result)
        metrics = self._metrics(totals)
        by_split = {}
        # 分别计算训练、验证和留出集的指标。
        for split in ("train", "validation", "holdout"):
            selected = [item for item in case_results if item["split"] == split]
            split_totals = self._empty_totals()
            # 将当前拆分的单案结果累加到该分组分母与分子。
            for item in selected:
                self._accumulate(split_totals, item)
            by_split[split] = self._metrics(split_totals)
        source_kinds = sorted({
            str((case.get("source") or {}).get("kind", "unknown")) for case in cases
        })
        return {
            "schema_version": 1,
            "name": name or reviewer.name,
            "reviewer": reviewer.name,
            "dataset": {
                "cases": len(cases),
                "repositories": len({case["repository"] for case in cases}),
                "risk_cases": sum(bool(case["expected_findings"]) for case in cases),
                "clean_cases": sum(not case["expected_findings"] for case in cases),
                "source_kinds": source_kinds,
                "sha256": dataset_fingerprint(cases),
            },
            "metrics": metrics,
            "by_split": by_split,
            "duration_seconds": round(time.monotonic() - started, 4),
            "case_results": case_results,
        }

    # 分别记录真阳性、误报和漏报，再核验匹配问题的修复结果。
    def _run_case(self, reviewer: Reviewer, case: dict) -> Dict[str, Any]:
        expected = [
            item for item in case["expected_findings"]
            if bool(item.get("should_comment", True))
        ]
        result = {
            "id": case["id"],
            "repository": case["repository"],
            "pull_request": case["pull_request"],
            "split": case["split"],
            "expected": len(expected),
            "predicted": 0,
            "tp": 0,
            "fp": 0,
            "fn": len(expected),
            "severity_hits": 0,
            "high_total": sum(
                str(item["severity"]).lower() in {"high", "critical"} for item in expected
            ),
            "high_hits": 0,
            "clean_hit": False,
            "execution_success": False,
            "repair_attempted": 0,
            "repair_passed": 0,
            "e2e_success": False,
            "matches": [],
            "repair": [],
            "error": None,
        }
        # 执行单条样本的审查、定位匹配和修复验证。
        try:
            parsed = parse_unified_diff(case["diff"])
            review_case = getattr(reviewer, "review_case", None)
            findings = (
                review_case(case, parsed)
                if review_case else reviewer.review(case["diff"], parsed)
            )
            matches = one_to_one_match(expected, findings, self.line_tolerance)
            result["predicted"] = len(findings)
            result["tp"] = len(matches)
            result["fp"] = len(findings) - len(matches)
            result["fn"] = len(expected) - len(matches)
            result["clean_hit"] = not expected and not findings
            result["execution_success"] = True
            matched_expected = set()
            # 对每组真值和预测匹配计算严重级别及修复结果。
            for match in matches:
                truth = expected[match.expected_index]
                finding = findings[match.predicted_index]
                severity_hit = finding.severity.value == str(truth["severity"]).lower()
                high = str(truth["severity"]).lower() in {"high", "critical"}
                result["severity_hits"] += int(severity_hit)
                result["high_hits"] += int(high)
                matched_expected.add(match.expected_index)
                result["matches"].append({
                    "expected_index": match.expected_index,
                    "predicted_index": match.predicted_index,
                    "path": finding.path,
                    "line": finding.line,
                    "cwe": canonical_identity(
                        finding.rule_id, getattr(finding, "cwe", "")
                    ),
                    "rule_id": finding.rule_id,
                    "expected_severity": truth["severity"],
                    "predicted_severity": finding.severity.value,
                    "severity_hit": severity_hit,
                    "location_distance": match.location_distance,
                })
                # 配置了修复验证器时才计算此命中的修复成功率。
                if self.repairer is not None:
                    result["repair_attempted"] += 1
                    repair = self.repairer.repair(case, finding)
                    result["repair_passed"] += int(repair["passed"])
                    result["repair"].append({
                        "expected_index": match.expected_index,
                        "passed": repair["passed"],
                        "checks": repair["checks"],
                    })
            result["e2e_success"] = bool(
                expected
                and len(matched_expected) == len(expected)
                and result["repair_attempted"] == len(expected)
                and result["repair_passed"] == len(expected)
            )
        # 将异常保存到该样本结果，便于汇总执行失败。
        except Exception as exc:
            result["error"] = str(exc)[:1000]
        return result

    # 初始化预测、标注、修复和异常的分项计数。
    @staticmethod
    def _empty_totals() -> Dict[str, int]:
        return {
            "cases": 0, "risk_cases": 0, "clean_cases": 0, "tp": 0, "fp": 0,
            "fn": 0, "severity_hits": 0, "high_total": 0, "high_hits": 0,
            "clean_hits": 0, "execution_successes": 0, "repair_attempted": 0,
            "repair_passed": 0, "e2e_successes": 0,
        }

    # 将单案判定累加到全量统计，保留分项分母。
    @staticmethod
    def _accumulate(totals: Dict[str, int], result: dict) -> None:
        totals["cases"] += 1
        totals["risk_cases"] += int(result["expected"] > 0)
        totals["clean_cases"] += int(result["expected"] == 0)
        # 从单案结果累加明确的基础评分计数。
        for field in (
            "tp", "fp", "fn", "severity_hits", "high_total", "high_hits",
            "repair_attempted", "repair_passed",
        ):
            totals[field] += int(result[field])
        totals["clean_hits"] += int(result["clean_hit"])
        totals["execution_successes"] += int(result["execution_success"])
        totals["e2e_successes"] += int(result["e2e_success"])

    # 根据全量计数计算准确率、覆盖率和修复指标。
    @staticmethod
    def _metrics(totals: Dict[str, int]) -> Dict[str, Any]:
        # 处理无适用样本的比例指标，避免零分母。
        def ratio(numerator: int, denominator: int, empty: float = 1.0) -> float:
            return round(numerator / denominator, 4) if denominator else empty

        precision = ratio(totals["tp"], totals["tp"] + totals["fp"], 0.0)
        recall = ratio(totals["tp"], totals["tp"] + totals["fn"], 1.0)
        f1 = round(
            2 * precision * recall / (precision + recall), 4
        ) if precision + recall else 0.0
        return {
            **totals,
            "precision": precision,
            "recall": recall,
            "f1": f1,
            "severity_accuracy": ratio(totals["severity_hits"], totals["tp"]),
            "high_risk_recall": ratio(totals["high_hits"], totals["high_total"]),
            "clean_accuracy": ratio(totals["clean_hits"], totals["clean_cases"]),
            "execution_success_rate": ratio(
                totals["execution_successes"], totals["cases"], 0.0
            ),
            "safe_fix_rate": ratio(
                totals["repair_passed"], totals["repair_attempted"], 0.0
            ),
            "e2e_security_fix_rate": ratio(
                totals["e2e_successes"], totals["risk_cases"], 0.0
            ),
        }


# 从两个评测汇总计算指标差值和主要变化。
def comparison_summary(
    baseline: dict, candidate: dict, minimum_f1_improvement: float = 0.02,
    minimum_execution_success: float = 0.98, minimum_safe_fix_rate: float = 0.75,
    minimum_e2e_fix_rate: float = 0.60,
) -> Dict[str, Any]:
    metrics = (
        "precision", "recall", "f1", "severity_accuracy", "high_risk_recall",
        "clean_accuracy", "execution_success_rate", "safe_fix_rate",
        "e2e_security_fix_rate",
    )
    quantitative_gates = {
        "validation_f1_improvement": {
            "passed": (
                candidate["by_split"]["validation"]["f1"]
                >= baseline["by_split"]["validation"]["f1"] + minimum_f1_improvement
            ),
            "minimum_delta": minimum_f1_improvement,
        },
        "high_risk_recall_non_regression": {
            "passed": (
                candidate["metrics"]["high_risk_recall"]
                >= baseline["metrics"]["high_risk_recall"]
            ),
        },
        "clean_accuracy_non_regression": {
            "passed": (
                candidate["metrics"]["clean_accuracy"]
                >= baseline["metrics"]["clean_accuracy"]
            ),
        },
        "holdout_f1_non_regression": {
            "passed": (
                candidate["by_split"]["holdout"]["f1"]
                >= baseline["by_split"]["holdout"]["f1"]
            ),
        },
        "execution_success": {
            "passed": (
                candidate["metrics"]["execution_success_rate"]
                >= minimum_execution_success
            ),
            "minimum": minimum_execution_success,
        },
        "safe_fix_rate": {
            "passed": candidate["metrics"]["safe_fix_rate"] >= minimum_safe_fix_rate,
            "minimum": minimum_safe_fix_rate,
        },
        "e2e_security_fix_rate": {
            "passed": (
                candidate["metrics"]["e2e_security_fix_rate"] >= minimum_e2e_fix_rate
            ),
            "minimum": minimum_e2e_fix_rate,
        },
    }
    source_kinds = set(candidate["dataset"].get("source_kinds") or [])
    provenance_gate = {
        "passed": source_kinds == {"public-github-pr"},
        "required_source_kind": "public-github-pr",
        "actual_source_kinds": sorted(source_kinds),
    }
    gates = dict(quantitative_gates)
    gates["production_data_provenance"] = provenance_gate
    quantitative_passed = all(
        item["passed"] for item in quantitative_gates.values()
    )
    return {
        "dataset_sha256": candidate["dataset"]["sha256"],
        "baseline": baseline["name"],
        "candidate": candidate["name"],
        "deltas": {
            metric: round(
                candidate["metrics"][metric] - baseline["metrics"][metric], 4
            )
            for metric in metrics
        },
        "release_gate": {
            "passed": all(item["passed"] for item in gates.values()),
            "quantitative_passed": quantitative_passed,
            "production_activation_allowed": (
                quantitative_passed and provenance_gate["passed"]
            ),
            "gates": gates,
        },
    }
