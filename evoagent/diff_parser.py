# 将统一 diff 解析成变更文件和可直接用于定位的新增行。
import re
from dataclasses import dataclass
from typing import List

from .models import ChangedLine


@dataclass
class ParsedDiff:
    files: List[str]
    added_lines: List[ChangedLine]


HUNK = re.compile(r"^@@ -(?:\d+)(?:,\d+)? \+(\d+)(?:,(\d+))? @@")


# 扫描统一 diff 的新文件路径和块坐标，输出实际新增行。
def parse_unified_diff(diff: str) -> ParsedDiff:
    files: List[str] = []
    added: List[ChangedLine] = []
    current_path = ""
    new_line = 0
    in_hunk = False

    # 按行扫描统一 diff，以文件头和块头维护新文件坐标。
    for raw in diff.splitlines():
        # 新文件头切换当前路径并结束上一文件的变更块。
        if raw.startswith("+++ "):
            current_path = raw[4:].strip()
            # 去掉统一 diff 中的新文件路径前缀。
            if current_path.startswith("b/"):
                current_path = current_path[2:]
            # 只登记真实文件，并避免同一文件在清单中重复出现。
            if current_path != "/dev/null" and current_path not in files:
                files.append(current_path)
            in_hunk = False
            continue
        # 每个块按块头重置新文件行号。删除行不推进新文件行号。
        match = HUNK.match(raw)
        # 以块头的新文件起始行重置游标。
        if match:
            new_line = int(match.group(1))
            in_hunk = True
            continue
        # 跳过未进入变更块时的元数据行。
        if not in_hunk:
            continue
        # 新增行记入审查输入，并推进新文件游标。
        if raw.startswith("+") and not raw.startswith("+++"):
            added.append(ChangedLine(current_path or "unknown", new_line, raw[1:]))
            new_line += 1
        # 删除行不存在于新文件，因此不占新文件坐标。
        elif raw.startswith("-") and not raw.startswith("---"):
            continue
        # 末尾换行标记描述文件状态，不占源代码行号。
        elif raw.startswith("\\ No newline"):
            continue
        # 上下文行也存在于新文件，只推进游标。
        else:
            new_line += 1

    return ParsedDiff(files=files, added_lines=added)

