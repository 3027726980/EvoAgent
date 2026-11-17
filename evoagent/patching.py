# 生成并验证模型补丁，限制修改路径并用前后测试结果约束发布。
"""LLM unified-patch generation with structural and sandbox verification."""
from dataclasses import dataclass
from datetime import datetime, timezone
import json
import re
from typing import Any, Dict, List, Optional, Tuple

from .llm import JsonChatClient
from .telemetry import ExecutionLedger
from .verifier import RepairVerifier


PATCH_PROMPT = r"""你是 Fix Agent。针对已验证的问题生成一份最小统一 diff，避免无关改动。
补丁只可修改 allowed_paths 中的路径，保留缺陷修复之外的行为。仅返回 JSON：
{"patch":"--- a/path\n+++ b/path\n@@ ...","behavioral_claims":["..."],"related_tests":["..."]}。
请勿使用 Markdown 代码围栏。证据不足时返回 {"patch":"","reason":"..."}。"""


@dataclass
class Hunk:
    old_start: int
    old_count: int
    new_start: int
    new_count: int
    lines: List[str]


@dataclass
class FilePatch:
    path: str
    hunks: List[Hunk]


HUNK_HEADER = re.compile(r"^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@")


# 检查文件头、允许路径、块行数和重复文件，拒绝无法安全解释的补丁。
def parse_unified_patch(value: str, allowed_paths: List[str]) -> List[FilePatch]:
    lines = value.replace("\r\n", "\n").splitlines()
    patches: List[FilePatch] = []
    index = 0
    allowed = {item.replace("\\", "/") for item in allowed_paths}
    # 逐个读取统一补丁的文件段，检查头部与目标路径。
    while index < len(lines):
        # 文件段之前只允许空白，其他内容不属于合法补丁。
        if not lines[index].startswith("--- "):
            # 遇到非空且非文件头的内容时报告格式错误。
            if lines[index].strip():
                raise ValueError("patch contains content outside a file header")
            index += 1
            continue
        old_path = lines[index][4:].split("\t", 1)[0]
        index += 1
        # 旧文件头后必须紧跟新文件头，才能得到完整的文件对。
        if index >= len(lines) or not lines[index].startswith("+++ "):
            raise ValueError("patch is missing new-file header")
        new_path = lines[index][4:].split("\t", 1)[0]
        index += 1
        path = new_path[2:] if new_path.startswith("b/") else new_path
        old_normalized = old_path[2:] if old_path.startswith("a/") else old_path
        # 只允许修改报告授予的同一文件路径，拒绝改名与额外文件。
        if path != old_normalized or path not in allowed:
            raise ValueError("patch path is not allowed: %s" % path)
        # 拒绝绝对路径及上级目录段，避免补丁越出工作树。
        if path.startswith("/") or ".." in path.split("/"):
            raise ValueError("unsafe patch path")
        hunks = []
        # 读取当前文件内的各个变更块，遇到新文件头时停止。
        while index < len(lines) and not lines[index].startswith("--- "):
            match = HUNK_HEADER.match(lines[index])
            # 预期位置不是块头时，只接受标准的文件末尾标记。
            if not match:
                # 无末尾换行标记不计入补丁行数，读取后继续扫描。
                if lines[index] == "\\ No newline at end of file":
                    index += 1
                    continue
                raise ValueError("invalid hunk header: %s" % lines[index][:100])
            old_start = int(match.group(1))
            old_count = int(match.group(2) or 1)
            new_start = int(match.group(3))
            new_count = int(match.group(4) or 1)
            index += 1
            body = []
            # 逐行读取当前块正文，区分上下文、删除和新增。
            while index < len(lines):
                line = lines[index]
                # 遇到下一个块头或文件头时结束当前块。
                if line.startswith("@@ ") or line.startswith("--- "):
                    break
                # 拒绝没有合法前缀的补丁正文行。
                if not line.startswith((" ", "+", "-", "\\")):
                    raise ValueError("invalid unified patch line")
                # 反斜杠标记行不参与实际代码修改。
                if not line.startswith("\\"):
                    body.append(line)
                index += 1
            actual_old = sum(line[0] in {" ", "-"} for line in body)
            actual_new = sum(line[0] in {" ", "+"} for line in body)
            # 实际的新旧行数必须与块头声明一致。
            if actual_old != old_count or actual_new != new_count:
                raise ValueError("hunk line counts do not match header")
            hunks.append(Hunk(old_start, old_count, new_start, new_count, body))
        # 文件段至少要有一个可应用的变更块。
        if not hunks:
            raise ValueError("file patch contains no hunks")
        patches.append(FilePatch(path, hunks))
    # 模型没有返回可解析的文件补丁时拒绝后续验证。
    if not patches:
        raise ValueError("model returned no valid file patches")
    # 同一文件只允许出现一次，避免修改顺序产生歧义。
    if len({item.path for item in patches}) != len(patches):
        raise ValueError("a file may appear only once in a generated patch")
    return patches


# 按原文件坐标应用补丁，要求上下文和删除行逐行匹配源文件。
def apply_file_patch(content: str, patch: FilePatch) -> str:
    source = content.replace("\r\n", "\n").splitlines()
    output = []
    cursor = 0
    # 依次按旧文件坐标应用各块，并拷贝块之间的未修改文本。
    for hunk in patch.hunks:
        target = hunk.old_start - 1
        # 拒绝回退到已处理区域或越过源文件边界的块。
        if target < cursor or target > len(source):
            raise ValueError("overlapping or out-of-range patch hunk")
        output.extend(source[cursor:target])
        cursor = target
        # 按行前缀决定是否消耗源行或向新文件写入文本。
        for line in hunk.lines:
            prefix, text = line[0], line[1:]
            # 上下文与删除行都必须与当前位置的源行吻合。
            if prefix in {" ", "-"}:
                # 源行缺失或内容不匹配时停止，避免误改其他位置。
                if cursor >= len(source) or source[cursor] != text:
                    raise ValueError("patch context does not match source at line %d" % (cursor + 1))
                # 上下文行应保留到输出，删除行只移动源文件游标。
                if prefix == " ":
                    output.append(text)
                cursor += 1
            # 新增行只写到输出，不消耗原始行。
            elif prefix == "+":
                output.append(text)
    output.extend(source[cursor:])
    trailing = "\n" if content.endswith(("\n", "\r\n")) else ""
    return "\n".join(output) + trailing


class VerifiedPatchFixer:
    # 注入补丁生成模型、验证器和生成预算。
    def __init__(self, client: JsonChatClient, verifier: RepairVerifier):
        self.client = client
        self.verifier = verifier

    # 由报告证据确定可修改文件，在结构校验和测试对比通过后才创建草稿 PR。
    def create_fix_commits(
        self, client, repository: str, pull_request: int, report: dict,
    ) -> dict:
        pull = client.get_pull_request(repository, pull_request)
        source_ref = pull["head"]["ref"]
        source_sha = pull["head"]["sha"]
        source_repository = pull["head"].get("repo", {}).get("full_name") or repository
        paths = sorted({
            str(item.get("path")) for item in report.get("findings", [])
            if item.get("path") and (item.get("gate") or {}).get("passed", True)
        })
        # 没有可由报告证据定位的文件时只返回修复建议。
        if not paths:
            return {"status": "suggestion-only", "branch": None, "commits": [],
                    "note": "No verified finding is eligible for patch generation."}
        originals = {}
        # 按允许路径读取目标提交中的原文件，作为验证基线。
        for path in paths:
            originals[path] = client.get_file(
                source_repository, path, source_ref
            )["decoded_content"]
        ledger = ExecutionLedger("fix-agent")
        generated = self.client.complete_json(
            "fix-agent", PATCH_PROMPT,
            json.dumps({
                "allowed_paths": paths, "findings": report.get("findings", []),
                "files": originals,
            }, ensure_ascii=False), ledger, 8000,
        )
        patch_text = str(generated.get("patch", ""))
        # 模型没有给出补丁时返回原因，不进入写入流程。
        if not patch_text.strip():
            return {
                "status": "suggestion-only", "branch": None, "commits": [],
                "reason": str(generated.get("reason", "insufficient evidence"))[:1000],
                "execution": ledger.summary(),
                "note": "The Fix Agent did not produce an evidence-backed patch.",
            }
        patches = parse_unified_patch(patch_text, paths)
        files = dict(originals)
        # 在内存中把每份文件补丁应用到对应原文。
        for patch in patches:
            files[patch.path] = apply_file_patch(originals[patch.path], patch)
        changed = {path: content for path, content in files.items() if content != originals[path]}
        # 生成内容和原文件相同时，没有可提交的变更。
        if not changed:
            raise ValueError("generated patch makes no change")
        structural = self.verifier.verify_contents(changed)
        # 语法或结构验证失败时返回验证详情，停止提交。
        if not structural["passed"]:
            return {
                "status": "blocked", "branch": None, "commits": [],
                "patch": patch_text, "verification": {"structural": structural},
                "execution": ledger.summary(),
                "note": "Patch failed AST/CST or compilation checks.",
            }
        # 缺少前后测试证据时返回建议，停止写入远程修复分支。
        if not self.verifier.test_command:
            return {
                "status": "suggestion-only", "branch": None, "commits": [],
                "patch": patch_text, "verification": {"structural": structural},
                "execution": ledger.summary(),
                "note": "No repository test command is configured; this is a suggestion, not a successful automatic fix.",
            }
        archive = client.download_archive(source_repository, source_sha)
        baseline = self.verifier.verify_archive(archive, {})
        patched = self.verifier.verify_archive(archive, changed)
        comparison = self.verifier.compare(baseline, patched)
        # 修复前后对照不满足门禁时返回阻断结果。
        if not comparison["passed"]:
            return {
                "status": "blocked", "branch": None, "commits": [],
                "patch": patch_text,
                "verification": {
                    "structural": structural, "before": baseline,
                    "after": patched, "comparison": comparison,
                },
                "execution": ledger.summary(),
                "note": "Patch was blocked by before/after sandbox verification.",
            }
        stamp = datetime.now(timezone.utc).strftime("%Y%m%d%H%M%S")
        branch = "evoagent/fix-pr-%d-%s" % (pull_request, stamp)
        commit = client.create_atomic_commit(
            repository, branch, source_sha, changed,
            "fix: apply verified EvoAgent patch for PR #%d" % pull_request,
        )
        draft = client.create_draft_pull_request(
            repository, "fix: verified EvoAgent patch for #%d" % pull_request,
            branch, pull.get("base", {}).get("ref", "main"),
            "LLM-generated patch. AST/CST, compilation and configured tests passed in an isolated checkout. This PR is intentionally a draft.",
        )
        return {
            "status": "verified-draft", "branch": branch, "source_sha": source_sha,
            "commits": [{"sha": commit.get("sha"), "paths": sorted(changed)}],
            "draft_pull_request": {"number": draft.get("number"), "url": draft.get("html_url")},
            "patch": patch_text,
            "behavioral_claims": generated.get("behavioral_claims") or [],
            "related_tests": generated.get("related_tests") or [],
            "verification": {
                "structural": structural, "before": baseline,
                "after": patched, "comparison": comparison,
            },
            "execution": ledger.summary(),
            "note": "Verified patch was published only as a draft pull request.",
        }


# 未配置模型时返回建议状态，避免将无验证的修复提交给 GitHub。
class SuggestionOnlyFixer:
    # 模型不可用时，将报告中的修复建议整理为仅建议结果。
    def create_fix_commits(self, client, repository, pull_request, report):
        return {
            "status": "suggestion-only", "branch": None, "commits": [],
            "suggestions": [item.get("fix", "") for item in report.get("findings", [])],
            "note": "No model is configured. Suggestions are not described as an automatic fix.",
        }
