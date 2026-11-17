# 验证 dotenv 的赋值与引号处理，以及进程环境优先级。
import os
import tempfile
import unittest
from unittest.mock import patch

from evoagent.config import load_dotenv


class DotenvTests(unittest.TestCase):
    # 用带引号和普通赋值的 dotenv 样本检查解析结果。
    def test_loads_valid_assignments_and_quoted_values(self):
        with tempfile.NamedTemporaryFile("w", encoding="utf-8", delete=False) as handle:
            handle.write("# comment\n")
            handle.write("export EVOAGENT_LLM_PROVIDER=deepseek\n")
            handle.write('EVOAGENT_DEEPSEEK_API_KEY="test-key"\n')
            handle.write("invalid line\n")
            path = handle.name
        # 用隔离的环境变量加载测试 dotenv，避免本机配置干扰。
        try:
            with patch.dict(os.environ, {}, clear=True):
                load_dotenv([path])
                self.assertEqual("deepseek", os.environ["EVOAGENT_LLM_PROVIDER"])
                self.assertEqual("test-key", os.environ["EVOAGENT_DEEPSEEK_API_KEY"])
        # 无论断言是否成功，都移除临时 dotenv。
        finally:
            os.unlink(path)

    # 预设进程变量，再验证 dotenv 不会覆盖同名值。
    def test_process_environment_has_priority(self):
        with tempfile.NamedTemporaryFile("w", encoding="utf-8", delete=False) as handle:
            handle.write("EVOAGENT_LLM_PROVIDER=deepseek\n")
            path = handle.name
        # 预先设置同名进程变量，再加载 dotenv 验证优先级。
        try:
            with patch.dict(os.environ, {"EVOAGENT_LLM_PROVIDER": "custom"}, clear=True):
                load_dotenv([path])
                self.assertEqual("custom", os.environ["EVOAGENT_LLM_PROVIDER"])
        # 测试结束时清理临时配置文件。
        finally:
            os.unlink(path)
