# 根据带人工标注的清单获取 GitHub PR diff，并生成评测用 JSONL。
"""Import labelled public GitHub PR diffs into the Evaluation Harness JSONL format.

The manifest must contain repository, pull_request, split, expected_findings and
repair_validation. Public PR content alone is not ground truth, so unlabelled
records are intentionally rejected.
"""
import argparse
import json
import os
import sys
import urllib.error
import urllib.request


ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
# 脚本直接运行时把项目根目录加入模块搜索路径。
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from evoagent.diff_parser import parse_unified_diff  # noqa: E402
from evoagent.evaluation_harness import validate_case  # noqa: E402
from evoagent.evaluation_v2 import validate_real_dataset  # noqa: E402


# 用同一 PR API 请求 diff 表示，访问受限仓库时带上调用凭据。
def fetch_diff(repository, pull_request, token=""):
    url = "https://api.github.com/repos/%s/pulls/%d" % (repository, pull_request)
    headers = {
        "Accept": "application/vnd.github.v3.diff",
        "User-Agent": "evoagent-evaluation-importer",
        "X-GitHub-Api-Version": "2022-11-28",
    }
    # 配置了 GitHub 令牌时将其用于 API 认证。
    if token:
        headers["Authorization"] = "Bearer " + token
    request = urllib.request.Request(url, headers=headers)
    # 获取指定 PR 的 diff 内容，使用固定请求超时。
    try:
        with urllib.request.urlopen(request, timeout=60) as response:
            return response.read().decode("utf-8", errors="replace"), url
    # 将 GitHub HTTP 错误补上仓库和 PR 编号后抛出。
    except urllib.error.HTTPError as exc:
        raise RuntimeError(
            "GitHub returned HTTP %d for %s#%d"
            % (exc.code, repository, pull_request)
        ) from exc


# 读取标注清单并获取各 PR diff，校验评测就绪条件后写出 JSONL。
def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("manifest", help="Labelled JSONL manifest")
    parser.add_argument("output", help="Evaluation JSONL output")
    parser.add_argument("--limit", type=int, default=300)
    args = parser.parse_args()
    token = os.environ.get("GITHUB_TOKEN", "")
    records = []
    with open(args.manifest, "r", encoding="utf-8") as handle:
        # 逐行读取带人工标注的 PR 清单，并记录来源行号。
        for line_number, raw in enumerate(handle, 1):
            # 清单中的空行不构成输入记录。
            if not raw.strip():
                continue
            item = json.loads(raw)
            # 没有显式人工标注的 PR 不进入数据集。
            if "expected_findings" not in item:
                raise ValueError(
                    "manifest line %d has no human-reviewed expected_findings"
                    % line_number
                )
            # 每条问题标注都必须说明是否应该发布评论。
            if any("should_comment" not in finding for finding in item["expected_findings"]):
                raise ValueError(
                    "manifest line %d has a finding without human should_comment label"
                    % line_number
                )
            diff, _api_url = fetch_diff(
                str(item["repository"]), int(item["pull_request"]), token
            )
            parsed = parse_unified_diff(diff)
            record = {
                "schema_version": 1,
                "id": item.get(
                    "id", "%s#%s" % (item["repository"], item["pull_request"])
                ),
                "repository": item["repository"],
                "pull_request": int(item["pull_request"]),
                "split": item["split"],
                "source": {
                    "kind": "public-github-pr",
                    "public_url": "https://github.com/%s/pull/%d"
                    % (item["repository"], int(item["pull_request"])),
                },
                "diff": diff,
                "after_files": item.get("after_files", {}),
                "expected_findings": item["expected_findings"],
                "repair_validation": item.get("repair_validation", {}),
            }
            validate_case(record)
            # 无新增行的 PR 不符合当前评分输入要求。
            if not parsed.added_lines:
                raise ValueError("PR %s has no added lines" % record["id"])
            records.append(record)
            # 达到请求样本上限后停止获取更多 PR。
            if len(records) >= args.limit:
                break
    # 清单不足以提供要求的样本数量时报告实际数量。
    if len(records) < args.limit:
        raise ValueError(
            "manifest produced %d records; %d required" % (len(records), args.limit)
        )
    # 写出前核对样本来源、标注及数据集拆分。
    readiness = validate_real_dataset(records, args.limit)
    # 数据集未通过正式就绪门槛时停止写出。
    if not readiness["ready"]:
        raise ValueError("dataset failed production readiness gates: %s" % readiness["gates"])
    os.makedirs(os.path.dirname(os.path.abspath(args.output)), exist_ok=True)
    with open(args.output, "w", encoding="utf-8", newline="\n") as handle:
        # 按 JSONL 格式写出每条通过校验的 PR 记录。
        for record in records:
            handle.write(json.dumps(record, ensure_ascii=False, sort_keys=True) + "\n")
    print("wrote %d labelled public PRs to %s" % (len(records), args.output))


# 作为独立脚本运行时才解析参数并启动实验。
if __name__ == "__main__":
    main()
