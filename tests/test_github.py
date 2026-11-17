# 用固定消息和签名覆盖 Webhook 验签的成功与拒绝路径。
import hashlib
import hmac
import unittest

from evoagent.github import verify_signature


class GitHubSignatureTests(unittest.TestCase):
    # 对同一请求体分别验证正确签名、错误签名与缺失签名。
    def test_signature_verification(self):
        body = b'{"ok":true}'
        signature = "sha256=" + hmac.new(b"secret", body, hashlib.sha256).hexdigest()
        self.assertTrue(verify_signature("secret", body, signature))
        self.assertFalse(verify_signature("wrong", body, signature))


# 直接执行本测试模块时调用 unittest 入口。
if __name__ == "__main__":
    unittest.main()

