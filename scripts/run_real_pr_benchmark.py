# 检查真实 PR 数据能否进入正式评测流程。
"""Validate a real PR dataset before wiring model-backed reviewer factories."""
import argparse
import json
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
# 脚本直接运行时把项目根目录加入模块搜索路径。
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from evoagent.evaluation_harness import load_jsonl  # noqa: E402
from evoagent.evaluation_v2 import validate_real_dataset  # noqa: E402


# 从命令行读取真实样本并报告能否进入正式评测。
def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("dataset", help="Labelled public/historical PR JSONL")
    parser.add_argument("--minimum", type=int, default=300)
    args = parser.parse_args()
    # 输出样本、来源和拆分的就绪状态，供后续评测使用。
    result = validate_real_dataset(load_jsonl(args.dataset), args.minimum)
    print(json.dumps(result, ensure_ascii=False, indent=2, sort_keys=True))
    # 正式评测数据门槛未通过时用退出码 2 通知调用者。
    if not result["ready"]:
        raise SystemExit(2)


# 作为独立脚本运行时才解析参数并启动实验。
if __name__ == "__main__":
    main()
