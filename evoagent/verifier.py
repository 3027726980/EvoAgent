# 验证修复文件的结构和仓库测试，提供自动提交前的证据。
"""Compilation and test gates for generated repairs."""
import os
import shlex
import subprocess
import tempfile
import time
import zipfile
import io
import tokenize
from io import BytesIO
from typing import Dict, Iterable


class RepairVerifier:
    # 保存管理员配置的仓库测试命令与执行超时。
    def __init__(self, test_command: str = "", timeout_seconds: int = 120):
        self.test_command = test_command
        self.timeout_seconds = timeout_seconds

    # 对 Python 文件做语法及词法检查，汇总受检文件结果。
    def verify_contents(self, files: Dict[str, str]) -> dict:
        started = time.monotonic()
        checks = []
        # 逐个检查修复影响的文件，按文件类型选择验证方式。
        for path, content in files.items():
            # 对 Python 文件执行编译和分词检查。
            if path.endswith(".py"):
                # 对 Python 文件先编译再检查词法结构，确认修复内容可解析。
                try:
                    compile(content, path, "exec")
                    checks.append({"name": "compile:%s" % path, "passed": True})
                    list(tokenize.generate_tokens(io.StringIO(content).readline))
                    checks.append({"name": "cst-tokenize:%s" % path, "passed": True})
                # 将编译语法错误关联到具体文件和行号。
                except SyntaxError as exc:
                    checks.append({
                        "name": "compile:%s" % path, "passed": False,
                        "detail": "%s:%s: %s" % (path, exc.lineno, exc.msg),
                    })
                # 将分词或缩进检查失败保存为验证结果。
                except (tokenize.TokenError, IndentationError) as exc:
                    checks.append({
                        "name": "cst-tokenize:%s" % path, "passed": False,
                        "detail": str(exc)[:1000],
                    })
        return {
            "passed": all(item["passed"] for item in checks),
            "checks": checks,
            "duration_seconds": round(time.monotonic() - started, 4),
        }

    # 在受限环境运行仓库测试，汇总退出状态、输出和耗时。
    def verify_worktree(self, root: str) -> dict:
        # 未配置仓库命令时返回空测试记录，由上层门禁判断是否可发布。
        if not self.test_command:
            return {"passed": True, "checks": [], "note": "No repository test command configured."}
        root = os.path.abspath(root)
        # 测试必须在存在的工作树中运行。
        if not os.path.isdir(root):
            raise ValueError("verification worktree does not exist")
        command = shlex.split(self.test_command, posix=os.name != "nt")
        started = time.monotonic()
        env = {
            key: value for key, value in os.environ.items()
            if key in {"PATH", "SYSTEMROOT", "WINDIR", "LANG", "LC_ALL", "TMP", "TEMP"}
        }
        with tempfile.TemporaryDirectory(prefix="evoagent-verify-") as temp:
            env["TMPDIR"] = temp
            # 在临时副本执行仓库测试，收集退出状态和有界输出。
            try:
                result = subprocess.run(
                    command, cwd=root, env=env, text=True, capture_output=True,
                    timeout=self.timeout_seconds, check=False,
                )
                passed = result.returncode == 0
                detail = (result.stdout + "\n" + result.stderr)[-8000:]
            # 测试超时按验证失败处理，结果附带配置的超时秒数。
            except subprocess.TimeoutExpired as exc:
                passed = False
                detail = "verification exceeded %d seconds" % self.timeout_seconds
        return {
            "passed": passed,
            "checks": [{"name": "repository-tests", "passed": passed, "detail": detail}],
            "duration_seconds": round(time.monotonic() - started, 4),
        }

    # 在临时目录展开仓库归档，对同一份代码分别运行修复前和修复后的检查。
    def verify_archive(self, archive: bytes, files: Dict[str, str]) -> dict:
        """Verify changed files inside an isolated copy of the complete repository."""
        with tempfile.TemporaryDirectory(prefix="evoagent-repair-") as root:
            with zipfile.ZipFile(BytesIO(archive)) as bundle:
                # 在解包前逐个规范化并验证归档成员路径。
                for member in bundle.infolist():
                    normalized = os.path.normpath(member.filename).replace("\\", "/")
                    # 拒绝归档中的绝对路径和上级目录路径。
                    if normalized.startswith("../") or normalized.startswith("/"):
                        raise ValueError("repository archive contains an unsafe path")
                    target = os.path.abspath(os.path.join(root, normalized))
                    # 再用绝对路径检查归档成员是否仍位于临时目录内。
                    if not target.startswith(os.path.abspath(root) + os.sep):
                        raise ValueError("repository archive escapes the sandbox")
                    bundle.extract(member, root)
            entries = [item for item in os.scandir(root) if item.is_dir()]
            worktree = entries[0].path if len(entries) == 1 else root
            # 逐个把候选修复内容写入临时工作树。
            for path, content in files.items():
                target = os.path.abspath(os.path.join(worktree, path))
                # 任何补丁文件写入前都必须通过工作树边界检查。
                if not target.startswith(os.path.abspath(worktree) + os.sep):
                    raise ValueError("repair path escapes the repository")
                os.makedirs(os.path.dirname(target), exist_ok=True)
                with open(target, "w", encoding="utf-8", newline="") as handle:
                    handle.write(content)
            compile_result = self.verify_contents(files)
            # 修复内容无法通过结构验证时直接返回，跳过仓库测试。
            if not compile_result["passed"]:
                return compile_result
            test_result = self.verify_worktree(worktree)
            checks = compile_result["checks"] + test_result["checks"]
            return {
                "passed": compile_result["passed"] and test_result["passed"],
                "checks": checks,
                "duration_seconds": round(
                    compile_result.get("duration_seconds", 0)
                    + test_result.get("duration_seconds", 0), 4
                ),
            }

    # 要求基线与补丁版本均有测试证据且通过检查，同时记录是否检测到回归。
    @staticmethod
    def compare(before: dict, after: dict) -> dict:
        before_tests = [
            item for item in before.get("checks", [])
            if item.get("name") == "repository-tests"
        ]
        after_tests = [
            item for item in after.get("checks", [])
            if item.get("name") == "repository-tests"
        ]
        passed = bool(
            before.get("passed") and after.get("passed")
            and before_tests and after_tests
            and all(item.get("passed") for item in after_tests)
        )
        return {
            "passed": passed,
            "baseline_passed": bool(before.get("passed")),
            "patched_passed": bool(after.get("passed")),
            "test_evidence_present": bool(before_tests and after_tests),
            "behavioral_regression_detected": bool(
                before.get("passed") and not after.get("passed")
            ),
        }
