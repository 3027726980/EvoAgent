# 提供密码哈希、Bearer 会话和角色权限判断。
"""Authentication, signed sessions and tenant-aware role checks."""
import base64
import hashlib
import hmac
import json
import os
import time
import uuid
from dataclasses import dataclass
from typing import Dict, Iterable, Optional


ROLE_PERMISSIONS = {
    "admin": {"read", "review", "fix", "manage", "audit"},
    "maintainer": {"read", "review", "fix"},
    "auditor": {"read", "audit"},
}


# 为每个密码生成随机盐，保存算法参数与派生结果以支持后续验证。
def hash_password(password: str, salt: Optional[bytes] = None) -> str:
    # 生成密码哈希前执行最小长度校验。
    if len(password) < 10:
        raise ValueError("password must contain at least 10 characters")
    salt = salt or os.urandom(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, 310_000)
    return "pbkdf2_sha256$310000$%s$%s" % (
        base64.urlsafe_b64encode(salt).decode("ascii").rstrip("="),
        base64.urlsafe_b64encode(digest).decode("ascii").rstrip("="),
    )


# 用存储的盐和迭代参数重新派生密码哈希，并进行恒定时间比较。
def verify_password(password: str, encoded: str) -> bool:
    # 解析存储的密码算法、迭代次数、盐和摘要，并重新计算哈希。
    try:
        algorithm, rounds, salt_text, digest_text = encoded.split("$", 3)
        # 只接受当前实现支持的 PBKDF2-SHA256 存储格式。
        if algorithm != "pbkdf2_sha256":
            return False
        salt = base64.urlsafe_b64decode(salt_text + "=" * (-len(salt_text) % 4))
        expected = base64.urlsafe_b64decode(digest_text + "=" * (-len(digest_text) % 4))
        actual = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, int(rounds))
        return hmac.compare_digest(actual, expected)
    # 存储的编码或参数无效时拒绝该密码校验。
    except (ValueError, TypeError):
        return False


# 将签名或载荷编码成无填充的 Base64 URL 字符串。
def _b64(value: bytes) -> str:
    return base64.urlsafe_b64encode(value).decode("ascii").rstrip("=")


# 补回 Base64 填充，再解码会话载荷。
def _unb64(value: str) -> bytes:
    return base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))


@dataclass(frozen=True)
class Principal:
    user_id: str
    username: str
    tenant_id: str
    role: str

    # 按当前会话角色查询允许的权限集合。
    def can(self, permission: str) -> bool:
        return permission in ROLE_PERMISSIONS.get(self.role, set())


class AuthManager:
    # 初始化会话签名和有效期，并按配置创建初始管理员。
    def __init__(
        self, store, secret: str, ttl_seconds: int = 3600,
        bootstrap_username: str = "", bootstrap_password: str = "",
        default_tenant_id: str = "default",
    ):
        self.store = store
        self.secret = secret.encode("utf-8")
        self.ttl_seconds = ttl_seconds
        self.default_tenant_id = default_tenant_id
        # 初始管理员的用户名与密码均已配置时才尝试创建。
        if bootstrap_username and bootstrap_password:
            self.store.create_user(
                str(uuid.uuid5(uuid.NAMESPACE_URL, "evoagent:" + bootstrap_username)),
                bootstrap_username, hash_password(bootstrap_password),
                default_tenant_id, "admin",
            )

    # 先核对用户密码，再签发包含租户、角色及有效期的会话令牌。
    def login(self, username: str, password: str, tenant_id: str = "") -> Dict[str, object]:
        user = self.store.get_user(username)
        # 用户不存在、已停用或密码不匹配时统一返回凭据错误。
        if not user or not user["active"] or not verify_password(password, user["password_hash"]):
            raise PermissionError("invalid username or password")
        memberships = {item["tenant_id"]: item["role"] for item in user["memberships"]}
        selected = tenant_id or (next(iter(memberships)) if len(memberships) == 1 else "")
        # 未选定租户或用户不属于该租户时拒绝登录。
        if not selected or selected not in memberships:
            raise PermissionError("user is not a member of the requested tenant")
        now = int(time.time())
        payload = {
            "sub": user["id"], "username": user["username"], "tenant": selected,
            "role": memberships[selected], "iat": now, "exp": now + self.ttl_seconds,
        }
        token = self._encode(payload)
        return {"access_token": token, "token_type": "Bearer", "expires_in": self.ttl_seconds,
                "tenant_id": selected, "role": memberships[selected]}

    # 验证 Bearer 令牌，将签名载荷恢复为请求身份。
    def authenticate(self, authorization: str) -> Principal:
        # 只接受 Bearer 认证头，避免把其他认证方案当成会话令牌。
        if not authorization.startswith("Bearer "):
            raise PermissionError("Bearer token is required")
        payload = self._decode(authorization[7:].strip())
        return Principal(
            str(payload["sub"]), str(payload["username"]),
            str(payload["tenant"]), str(payload["role"]),
        )

    # 检查请求身份是否具备所需的全部权限。
    @staticmethod
    def require(principal: Principal, permissions: Iterable[str]) -> None:
        missing = [permission for permission in permissions if not principal.can(permission)]
        # 只要有一项所需权限缺失，就拒绝此次操作。
        if missing:
            raise PermissionError("permission denied")

    # 将会话头和载荷编码后签名，组装可传输的令牌。
    def _encode(self, payload: Dict[str, object]) -> str:
        header = _b64(b'{"alg":"HS256","typ":"JWT"}')
        body = _b64(json.dumps(payload, separators=(",", ":"), sort_keys=True).encode("utf-8"))
        signing_input = (header + "." + body).encode("ascii")
        signature = _b64(hmac.new(self.secret, signing_input, hashlib.sha256).digest())
        return header + "." + body + "." + signature

    # 先比对 HMAC 签名，再检查令牌有效期和载荷。
    def _decode(self, token: str) -> Dict[str, object]:
        # 先验证会话签名，再解码载荷并检查有效期和角色。
        try:
            header, body, supplied = token.split(".", 2)
            signing_input = (header + "." + body).encode("ascii")
            expected = _b64(hmac.new(self.secret, signing_input, hashlib.sha256).digest())
            # 用恒定时间比较签名，签名失败时不信任载荷。
            if not hmac.compare_digest(expected, supplied):
                raise PermissionError("invalid token")
            payload = json.loads(_unb64(body).decode("utf-8"))
            # 签名有效的令牌仍须在有效期内。
            if int(payload["exp"]) < int(time.time()):
                raise PermissionError("token has expired")
            # 角色必须在服务支持的权限表中。
            if payload.get("role") not in ROLE_PERMISSIONS:
                raise PermissionError("invalid role")
            return payload
        # 将已分类的签名、有效期和角色错误交回上层。
        except PermissionError:
            raise
        # 格式或载荷错误统一转换为令牌权限异常，并保留原始原因。
        except Exception as exc:
            raise PermissionError("invalid token") from exc
