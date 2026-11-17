# 以白名单规则生成确定性修复，并在提交前验证目标文件。
import ast
import re
from datetime import datetime, timezone
from typing import Dict, List

from .github import GitHubClient
from .verifier import RepairVerifier


class SafeFixer:
    """Creates conservative fixes on a dedicated branch; never writes to the PR head."""

    # 按受支持的规则产生单行修复候选，供文本修改路径使用。
    def propose_line(self, line: str, finding: dict) -> str:
        rule = finding.get("rule_id")
        # 调试打印规则在文本路径中移除整行内容。
        if rule == "REL-DEBUG-PRINT":
            return ""
        # 受支持的 Shell 调用问题通过关闭 shell 参数生成候选。
        if rule == "SEC-SUBPROCESS-SHELL":
            return re.sub(r"shell\s*=\s*True", "shell=False", line)
        # 硬编码凭据规则先定位可安全识别的单变量赋值。
        if rule == "SEC-HARDCODED-SECRET":
            match = re.match(r"(\s*)([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(['\"]).+?\3\s*$", line)
            # 单行赋值符合预期时，保留缩进并改为读取同名环境变量。
            if match:
                return '%s%s = os.environ["%s"]' % (match.group(1), match.group(2), match.group(2).upper())
        return line

    # Python 文件优先走结构化修改，其余按报告中的路径和行号应用受支持的规则。
    def apply(self, content: str, findings: List[dict], path: str) -> Dict[str, object]:
        # 支持 AST 反解的 Python 文件优先走结构化修复。
        if path.endswith(".py") and hasattr(ast, "unparse"):
            structured = self._apply_python_ast(content, findings, path)
            # AST 已完成实际修改时直接返回其结果。
            if structured["rules"]:
                return structured
        lines = content.splitlines()
        changed = []
        needs_os = False
        # 从文件底部向上处理命中项，按报告的新文件坐标定位。
        for finding in sorted((x for x in findings if x.get("path") == path), key=lambda x: x.get("line", 0), reverse=True):
            index = int(finding.get("line", 0)) - 1
            # 越界行号无法在当前基线文件找到，跳过。
            if index < 0 or index >= len(lines):
                continue
            replacement = self.propose_line(lines[index], finding)
            # 只有替换前后有差异时才记入已修复规则。
            if replacement != lines[index]:
                needs_os = needs_os or "os.environ" in replacement
                lines[index] = replacement
                changed.append(finding.get("rule_id"))
        # 改用环境变量且文件没有导入 os 时补充导入。
        if needs_os and not any(re.match(r"\s*(import os|from os import)", line) for line in lines):
            lines.insert(0, "import os")
        return {"content": "\n".join(lines) + ("\n" if content.endswith("\n") else ""), "rules": changed}

    # 只转换与问题行号和规则匹配的 AST 节点，按需要补充 os 导入。
    def _apply_python_ast(
        self, content: str, findings: List[dict], path: str,
    ) -> Dict[str, object]:
        targets = {
            (int(item.get("line", 0)), item.get("rule_id"))
            for item in findings if item.get("path") == path
        }
        changed = []
        needs_os = False

        class Transformer(ast.NodeTransformer):
            # 仅对命中指定规则和行号的调试表达式执行移除或占位。
            def visit_Expr(inner, node):
                # 仅移除报告指定行上独立执行的 print 调用。
                if (
                    (node.lineno, "REL-DEBUG-PRINT") in targets
                    and isinstance(node.value, ast.Call)
                    and isinstance(node.value.func, ast.Name)
                    and node.value.func.id == "print"
                ):
                    changed.append("REL-DEBUG-PRINT")
                    return None
                return inner.generic_visit(node)

            # 检查目标调用的 shell 参数，只处理白名单中的已知模式。
            def visit_Call(inner, node):
                node = inner.generic_visit(node)
                # 仅在报告定位命中 Shell 参数规则时检查当前调用。
                if (node.lineno, "SEC-SUBPROCESS-SHELL") in targets:
                    # 遍历实参，寻找能够结构化修改的 shell 关键字参数。
                    for keyword in node.keywords:
                        # 只将显式 shell=True 替换为 False，其他表达式交由人工判断。
                        if (
                            keyword.arg == "shell"
                            and isinstance(keyword.value, ast.Constant)
                            and keyword.value.value is True
                        ):
                            keyword.value = ast.Constant(False)
                            changed.append("SEC-SUBPROCESS-SHELL")
                return node

            # 识别目标凭据赋值，并生成从环境读取的 AST 表达式。
            def visit_Assign(inner, node):
                nonlocal needs_os
                node = inner.generic_visit(node)
                # 仅将指定行的单变量字符串赋值改为环境变量读取。
                if (
                    (node.lineno, "SEC-HARDCODED-SECRET") in targets
                    and len(node.targets) == 1
                    and isinstance(node.targets[0], ast.Name)
                    and isinstance(node.value, ast.Constant)
                    and isinstance(node.value.value, str)
                ):
                    name = node.targets[0].id
                    node.value = ast.Subscript(
                        value=ast.Attribute(
                            value=ast.Name(id="os", ctx=ast.Load()),
                            attr="environ", ctx=ast.Load(),
                        ),
                        slice=ast.Constant(name.upper()), ctx=ast.Load(),
                    )
                    needs_os = True
                    changed.append("SEC-HARDCODED-SECRET")
                return node

        # 解析原文件的 AST，只转换与修复报告命中的节点。
        try:
            tree = Transformer().visit(ast.parse(content, filename=path))
        # 原始代码无法解析时返回原文和空规则集，供调用方决定是否尝试文本路径。
        except SyntaxError:
            return {"content": content, "rules": []}
        # 没有匹配到可修改节点时保留原文和空规则结果。
        if not changed:
            return {"content": content, "rules": []}
        # 环境变量替换引入 os 依赖时，检查并补充所需导入。
        if needs_os and not any(
            isinstance(node, (ast.Import, ast.ImportFrom))
            and (
                (isinstance(node, ast.Import) and any(alias.name == "os" for alias in node.names))
                or (isinstance(node, ast.ImportFrom) and node.module == "os")
            )
            for node in tree.body
        ):
            tree.body.insert(0, ast.Import(names=[ast.alias(name="os")]))
        ast.fix_missing_locations(tree)
        value = ast.unparse(tree) + "\n"
        compile(value, path, "exec")
        return {"content": value, "rules": sorted(set(changed))}

    # 保存修复完成后用于验证文件和仓库的检查器。
    def __init__(self, verifier: RepairVerifier = None):
        self.verifier = verifier or RepairVerifier()

    # 收集同一 PR 的候选修复，验证通过后才写入 GitHub 修复分支。
    def create_fix_commits(self, client: GitHubClient, repository: str, pull_request: int, report: dict) -> dict:
        pull = client.get_pull_request(repository, pull_request)
        source_ref = pull["head"]["ref"]
        source_sha = pull["head"]["sha"]
        source_repository = pull["head"].get("repo", {}).get("full_name") or repository
        stamp = datetime.now(timezone.utc).strftime("%Y%m%d%H%M%S")
        branch = "evoagent/fix-pr-%d-%s" % (pull_request, stamp)
        planned = []
        by_path = {}
        # 按目标文件聚合报告中的问题，便于一起生成改动。
        for finding in report.get("findings", []):
            by_path.setdefault(finding["path"], []).append(finding)
        # 为各目标文件读取同一基线提交并尝试应用确定性规则。
        for path, findings in by_path.items():
            current = client.get_file(source_repository, path, source_ref)
            result = self.apply(current["decoded_content"], findings, path)
            # 当前文件没有任何支持的修复时，不加入提交计划。
            if not result["rules"]:
                continue
            planned.append((path, current, result))
        # 全部问题都无法自动修复时返回空提交结果。
        if not planned:
            return {"branch": None, "source_sha": source_sha, "commits": [],
                    "note": "No finding was eligible for deterministic automatic repair."}
        verification = self.verifier.verify_contents({
            path: result["content"] for path, _current, result in planned
        })
        files = {path: result["content"] for path, _current, result in planned}
        # 结构校验通过且配置了仓库测试时，进一步在归档副本中运行测试。
        if verification["passed"] and self.verifier.test_command:
            archive = client.download_archive(source_repository, source_sha)
            verification = self.verifier.verify_archive(archive, files)
        # 任一检查失败都返回阻断结果，避免发布未经验证的修改。
        if not verification["passed"]:
            return {
                "branch": None, "source_sha": source_sha, "commits": [],
                "verification": verification,
                "note": "Repair was blocked because compilation or tests failed.",
            }
        commit = client.create_atomic_commit(
            repository, branch, source_sha, files,
            "fix: apply verified EvoAgent repairs for PR #%d" % pull_request,
        )
        draft = client.create_draft_pull_request(
            repository,
            "fix: verified EvoAgent repairs for #%d" % pull_request,
            branch, pull.get("base", {}).get("ref", "main"),
            "Automated deterministic repair. All configured compile and test gates passed.",
        )
        commits = [{
            "paths": sorted(files),
            "rules": sorted({
                rule for _path, _current, result in planned for rule in result["rules"]
            }),
            "sha": commit.get("sha"),
        }]
        return {"branch": branch, "source_sha": source_sha, "commits": commits,
                "draft_pull_request": {
                    "number": draft.get("number"), "url": draft.get("html_url")
                },
                "verification": verification,
                "note": "Verified repairs were published as one atomic commit in a draft pull request."}
