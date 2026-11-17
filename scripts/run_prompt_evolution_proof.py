# 从命令行运行离线提示词演进回放，并保存结构化报告。
import argparse
import os
import sys


ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
# 脚本直接运行时把项目根目录加入模块搜索路径。
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from evoagent.evolution_proof import (  # noqa: E402
    DEFAULT_PROMPT_DATASET,
    run_prompt_evolution_proof,
    write_report,
)


# 解析数据和输出路径，执行离线演进验证并写出报告。
def main() -> None:
    parser = argparse.ArgumentParser(
        description="Run an auditable feedback-driven prompt evolution replay."
    )
    parser.add_argument("--dataset", default="")
    parser.add_argument(
        "--output-dir", default=os.path.join("output", "prompt-evolution-proof")
    )
    args = parser.parse_args()
    os.makedirs(args.output_dir, exist_ok=True)
    dataset_path = args.dataset or DEFAULT_PROMPT_DATASET
    # 将实验状态放在专用输出数据库中，与服务任务分开。
    database_path = os.path.join(args.output_dir, "prompt-evolution-proof.db")
    # 拒绝复用已有输出库，避免历史版本干扰可复现的演进过程。
    if os.path.exists(database_path):
        raise SystemExit(
            "proof database already exists; choose a fresh --output-dir for an immutable run"
        )
    report = run_prompt_evolution_proof(dataset_path, database_path)
    paths = write_report(report, args.output_dir)
    print("decision:", report["evolution_run"]["decision"])
    print("run_id:", report["evolution_run"]["run_id"])
    print("json:", paths["json"])
    print("markdown:", paths["markdown"])


# 作为独立脚本运行时才解析参数并启动实验。
if __name__ == "__main__":
    main()
