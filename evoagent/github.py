# 封装 GitHub API、Webhook 签名和 GitHub App 安装身份。
import hashlib
import hmac
import json
import urllib.error
import urllib.request
import urllib.parse
import base64
import random
import threading
import time
from datetime import datetime, timezone
from typing import Dict


# 使用原始请求体计算 HMAC，按恒定时间方式比较签名。
def verify_signature(secret: str, body: bytes, signature: str) -> bool:
    # 缺少密钥或算法前缀不符时，无法验证 Webhook 来源。
    if not secret or not signature.startswith("sha256="):
        return False
    expected = "sha256=" + hmac.new(secret.encode("utf-8"), body, hashlib.sha256).hexdigest()
    return hmac.compare_digest(expected, signature)


class GitHubClient:
    # 保存 API 凭据、超时和允许请求的 GitHub 主机。
    def __init__(self, token: str, timeout: int = 30, max_attempts: int = 4):
        self.token = token
        self.timeout = timeout
        self.max_attempts = max_attempts

    # 构建 GitHub API 请求头，按需附带授权信息。
    def _headers(self, accept: str = "application/vnd.github+json") -> Dict[str, str]:
        headers = {"Accept": accept, "User-Agent": "EvoAgent/0.1", "X-GitHub-Api-Version": "2022-11-28"}
        # 仅在提供令牌时附加 Bearer 授权头。
        if self.token:
            headers["Authorization"] = "Bearer " + self.token
        return headers

    # 使用 GitHub 的 diff 媒体类型读取 PR 变更文本。
    def fetch_diff(self, url: str) -> str:
        body = self._request(
            "GET", url, accept="application/vnd.github.v3.diff", raw=True
        )
        return body.decode("utf-8", errors="replace")

    # 向指定 PR 关联的 issue 发布一条审查评论。
    def post_comment(self, api_url: str, markdown: str) -> None:
        url = api_url.rstrip("/") + "/comments"
        request = urllib.request.Request(
            url,
            data=json.dumps({"body": markdown}).encode("utf-8"),
            headers=dict(self._headers(), **{"Content-Type": "application/json"}),
            method="POST",
        )
        with urllib.request.urlopen(request, timeout=self.timeout):
            return None

    # 按任务标记定位已有评论，重复回写时更新同一条记录。
    def upsert_comment(self, api_url: str, markdown: str, marker: str) -> None:
        """Update this service's existing review comment instead of creating duplicates."""
        comments_url = api_url.rstrip("/") + "/comments"
        comments = self._json("GET", comments_url + "?per_page=100")
        body = marker + "\n" + markdown
        # 在已有 PR 评论中寻找本任务的固定标记。
        for comment in comments:
            # 已有同一标记时更新该评论，避免重试重复发布。
            if marker in str(comment.get("body", "")):
                self._json("PATCH", comment["url"], {"body": body})
                return
        self._json("POST", comments_url, {"body": body})

    # 发送 GitHub 请求并将 UTF-8 响应解码为 JSON。
    def _json(self, method: str, url: str, payload=None):
        return self._request(method, url, payload)

    # 核对目标 URL，构造请求并返回原始响应体。
    def _request(
        self, method: str, url: str, payload=None,
        accept: str = "application/vnd.github+json", raw: bool = False,
    ):
        data = json.dumps(payload).encode("utf-8") if payload is not None else None
        # 将请求次数限制在配置上限，逐次处理响应和可重试错误。
        for attempt in range(1, self.max_attempts + 1):
            request = urllib.request.Request(
                url, data=data,
                headers=dict(self._headers(accept), **{"Content-Type": "application/json"}),
                method=method,
            )
            # 在单次请求超时约束下向 GitHub 发出请求，并核验响应最终地址。
            try:
                with urllib.request.urlopen(request, timeout=self.timeout) as response:
                    body = response.read()
                    # 请求原始内容时直接返回字节，供 diff 或归档读取。
                    if raw:
                        return body
                    return json.loads(body.decode("utf-8")) if body else {}
            # 根据 HTTP 状态和配额信息区分可重试错误，按服务端等待时间或退避策略重试。
            except urllib.error.HTTPError as exc:
                retryable = exc.code in {429, 500, 502, 503, 504}
                # 配额耗尽也可能返回 403，将这种响应纳入重试。
                if exc.code == 403 and exc.headers.get("X-RateLimit-Remaining") == "0":
                    retryable = True
                # 非暂时性错误或已耗尽重试时返回诊断信息。
                if not retryable or attempt >= self.max_attempts:
                    detail = exc.read(1000).decode("utf-8", errors="replace")
                    raise RuntimeError(
                        "GitHub API %s %s returned HTTP %d: %s"
                        % (method, url, exc.code, detail)
                    ) from exc
                retry_after = exc.headers.get("Retry-After")
                reset = exc.headers.get("X-RateLimit-Reset")
                # 优先使用服务端给出的重试等待秒数。
                if retry_after:
                    delay = float(retry_after)
                # 未指定等待秒数时，以配额重置时间计算等待量。
                elif reset:
                    delay = max(0.0, float(reset) - time.time())
                # 缺少服务端提示时使用有界的带抖动退避。
                else:
                    delay = min(2 ** (attempt - 1) + random.random(), 10)
                time.sleep(min(delay, 30))
            # 连接或超时异常按请求次数退避，超过上限后抛回原异常。
            except (urllib.error.URLError, TimeoutError) as exc:
                # 网络错误到达最后一次尝试时向上报告。
                if attempt >= self.max_attempts:
                    raise RuntimeError("GitHub API request failed: %s" % exc) from exc
                time.sleep(min(2 ** (attempt - 1) + random.random(), 10))

    # 获取指定仓库和 PR 编号对应的元数据。
    def get_pull_request(self, repository: str, number: int) -> dict:
        return self._json("GET", "https://api.github.com/repos/%s/pulls/%d" % (repository, number))

    # 按分支或提交读取文件，解码 GitHub 返回的文件内容。
    def get_file(self, repository: str, path: str, ref: str) -> dict:
        quoted = urllib.parse.quote(path, safe="/")
        result = self._json("GET", "https://api.github.com/repos/%s/contents/%s?ref=%s" % (
            repository, quoted, urllib.parse.quote(ref, safe="")
        ))
        result["decoded_content"] = base64.b64decode(result["content"]).decode("utf-8")
        return result

    # 读取仓库元数据，供后续权限和默认分支判断使用。
    def get_repository(self, repository: str) -> dict:
        return self._json("GET", "https://api.github.com/repos/%s" % repository)

    # 调用仓库 API 核验当前凭据可访问指定目标。
    def ensure_repository_access(self, repository: str) -> None:
        result = self.get_repository(repository)
        # 读取到的完整仓库名必须与授权目标相符。
        if str(result.get("full_name", "")).lower() != repository.lower():
            raise PermissionError("GitHub installation is not authorized for this repository")

    # 创建指向指定提交 SHA 的 Git 分支引用。
    def create_branch(self, repository: str, branch: str, sha: str) -> None:
        self._json("POST", "https://api.github.com/repos/%s/git/refs" % repository,
                   {"ref": "refs/heads/" + branch, "sha": sha})

    # 通过 Contents API 更新指定分支上的单个文件。
    def commit_file(self, repository: str, path: str, branch: str, content: str, sha: str, message: str) -> dict:
        quoted = urllib.parse.quote(path, safe="/")
        return self._json("PUT", "https://api.github.com/repos/%s/contents/%s" % (repository, quoted), {
            "message": message, "content": base64.b64encode(content.encode("utf-8")).decode("ascii"),
            "sha": sha, "branch": branch,
        })

    # 先构建包含全部修复文件的 Git 树和提交，再推进分支引用。
    def create_atomic_commit(
        self, repository: str, branch: str, parent_sha: str,
        files: Dict[str, str], message: str,
    ) -> dict:
        parent = self._json(
            "GET", "https://api.github.com/repos/%s/git/commits/%s"
            % (repository, parent_sha)
        )
        tree = self._json(
            "POST", "https://api.github.com/repos/%s/git/trees" % repository,
            {
                "base_tree": parent["tree"]["sha"],
                "tree": [
                    {"path": path, "mode": "100644", "type": "blob", "content": content}
                    for path, content in sorted(files.items())
                ],
            },
        )
        commit = self._json(
            "POST", "https://api.github.com/repos/%s/git/commits" % repository,
            {"message": message, "tree": tree["sha"], "parents": [parent_sha]},
        )
        self.create_branch(repository, branch, commit["sha"])
        return commit

    # 将修复分支向基线分支提交为草稿 PR。
    def create_draft_pull_request(
        self, repository: str, title: str, head: str, base: str, body: str,
    ) -> dict:
        return self._json(
            "POST", "https://api.github.com/repos/%s/pulls" % repository,
            {"title": title, "head": head, "base": base, "body": body, "draft": True},
        )

    # 下载指定提交或分支的 ZIP 归档，供本地验证使用。
    def download_archive(self, repository: str, ref: str) -> bytes:
        return self._request(
            "GET", "https://api.github.com/repos/%s/zipball/%s"
            % (repository, urllib.parse.quote(ref, safe="")),
            accept="application/vnd.github+json", raw=True,
        )


class GitHubAppAuthenticator:
    _cache = {}
    _lock = threading.Lock()
    # 保存 GitHub App ID 和签名私钥路径。
    def __init__(self, app_id: str, private_key_path: str):
        self.app_id = app_id
        self.private_key_path = private_key_path

    # 使用 App 私钥签发短期 JWT，供换取安装级令牌。
    def app_jwt(self) -> str:
        # 仅在生成安装认证时加载 JWT 依赖。
        try:
            import jwt
        # 缺少 JWT 库时给出 GitHub App 模式所需的依赖。
        except ImportError as exc:
            raise RuntimeError("GitHub App mode requires: pip install PyJWT[crypto]") from exc
        with open(self.private_key_path, "rb") as handle:
            key = handle.read()
        now = int(time.time())
        return jwt.encode({"iat": now - 60, "exp": now + 540, "iss": self.app_id}, key, algorithm="RS256")

    # 用 App JWT 换取安装级令牌，并按过期时间复用。
    def installation_token(self, installation_id: int) -> str:
        cache_key = (self.app_id, int(installation_id))
        with self._lock:
            cached = self._cache.get(cache_key)
            # 安装令牌距离过期仍有两分钟以上时直接使用缓存。
            if cached and cached["expires_at"] > time.time() + 120:
                return cached["token"]
        request = urllib.request.Request(
            "https://api.github.com/app/installations/%d/access_tokens" % installation_id,
            data=b"{}", method="POST",
            headers={"Authorization": "Bearer " + self.app_jwt(), "Accept": "application/vnd.github+json",
                     "X-GitHub-Api-Version": "2022-11-28", "User-Agent": "EvoAgent/0.3",
                     "Content-Type": "application/json"},
        )
        with urllib.request.urlopen(request, timeout=30) as response:
            result = json.loads(response.read().decode("utf-8"))
        expires = result.get("expires_at", "")
        # 将安装令牌的过期时间转换为可供缓存判断的时间戳。
        try:
            expires_at = datetime.fromisoformat(expires.replace("Z", "+00:00")).timestamp()
        # 服务端时间字段无法解析时，给缓存使用有限的默认有效期。
        except ValueError:
            expires_at = time.time() + 3000
        with self._lock:
            self._cache[cache_key] = {"token": result["token"], "expires_at": expires_at}
        return result["token"]
