# HTTP 入口处理认证、路由和响应序列化，审查业务由 ReviewService 执行。
import hashlib
import json
import mimetypes
import os
import re
import urllib.parse
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, Dict

from .config import Settings
from .auth import Principal
from .github import verify_signature
from .metrics import metrics
from .modes import public_taxonomy, resolve_mode
from .report import to_markdown
from .service import ReviewService


TASK = re.compile(r"^/v1/tasks/([0-9a-f-]+)$")
REPORT = re.compile(r"^/v1/tasks/([0-9a-f-]+)/report$")
FIX = re.compile(r"^/v1/tasks/([0-9a-f-]+)/fix$")
FEEDBACK = re.compile(r"^/v1/tasks/([0-9a-f-]+)/feedback$")
CANCEL = re.compile(r"^/v1/tasks/([0-9a-f-]+)/cancel$")
RESUME = re.compile(r"^/v1/tasks/([0-9a-f-]+)/resume$")
ROLLBACK = re.compile(r"^/v1/skills/([A-Za-z0-9_-]+)/versions/(\d+)/activate$")
SKILL_ARTIFACT_VERSIONS = re.compile(r"^/v1/skill-evolution/([a-z0-9_-]+)/versions$")
SKILL_ARTIFACT_ACTIVATE = re.compile(
    r"^/v1/skill-evolution/([a-z0-9_-]+)/versions/(\d+)/activate$"
)
WEB_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "web"))


class ApiHandler(BaseHTTPRequestHandler):
    service: ReviewService
    settings: Settings
    server_version = "EvoAgent/0.3"

    # 将 HTTP 处理器的访问记录接入模块日志。
    def log_message(self, fmt: str, *args: Any) -> None:
        print("%s - %s" % (self.address_string(), fmt % args))

    # 写入状态和内容头，再结束响应头以便发送正文。
    def _headers(self, status: int, content_type: str, length: int) -> None:
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(length))
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "same-origin")
        self.end_headers()

    # 根据路由所需权限建立请求身份，后续用该身份的租户范围查询数据。
    def _principal(self, permission: str = "read") -> Principal:
        # 关闭认证的部署使用默认身份，后续路由仍可通过统一身份接口访问存储。
        if not self.settings.auth_required:
            return Principal(
                "local", "local-development", self.settings.default_tenant_id, "admin"
            )
        principal = self.service.auth.authenticate(self.headers.get("Authorization", ""))
        self.service.auth.require(principal, (permission,))
        return principal

    # 将权限失败转换为 HTTP 401，并让调用方在响应后结束路由。
    def _authenticate_or_send(self, permission: str = "read"):
        # 从请求令牌建立具有指定权限的身份。
        try:
            return self._principal(permission)
        # 身份校验失败时发送 401，调用方据此终止路由。
        except PermissionError as exc:
            self._send_json(401, {"error": str(exc)})
            return None

    # 按 UTF-8 编码 JSON 响应，用编码后的字节数设置长度。
    def _send_json(self, status: int, value: Dict[str, Any]) -> None:
        body = json.dumps(value, ensure_ascii=False, default=str).encode("utf-8")
        self._headers(status, "application/json; charset=utf-8", len(body))
        self.wfile.write(body)

    # 使用指定媒体类型发送 UTF-8 文本响应。
    def _send_text(self, status: int, text: str, content_type: str = "text/plain; charset=utf-8") -> None:
        body = text.encode("utf-8")
        self._headers(status, content_type, len(body))
        self.wfile.write(body)

    # 将静态资源限定在 Web 根目录内，按扩展名返回内容类型。
    def _serve_file(self, filename: str) -> None:
        path = os.path.abspath(os.path.join(WEB_ROOT, filename))
        # 路径越出 Web 根目录时返回 404，阻止读取其他文件。
        if not path.startswith(WEB_ROOT + os.sep) and path != WEB_ROOT:
            self._send_json(404, {"error": "not found"})
            return
        # 从已约束到 Web 根目录的路径读取静态资源。
        try:
            with open(path, "rb") as handle:
                body = handle.read()
        # 文件缺失或无法读取时返回 404。
        except OSError:
            self._send_json(404, {"error": "not found"})
            return
        content_type = mimetypes.guess_type(path)[0] or "application/octet-stream"
        # 对文本资源和脚本显式指定 UTF-8，保持中文内容的解码一致。
        if content_type.startswith("text/") or content_type in {"application/javascript", "application/json"}:
            content_type += "; charset=utf-8"
        self._headers(200, content_type, len(body))
        self.wfile.write(body)

    # 读取前按配置限制请求体大小，避免将超限请求完整读入内存。
    def _read_body(self) -> bytes:
        # 先解析 Content-Length，之后才按长度读取正文。
        try:
            length = int(self.headers.get("Content-Length", "0"))
        # 长度头格式非法时返回可映射为 400 的输入错误。
        except ValueError:
            raise ValueError("invalid Content-Length")
        limit = self.settings.max_diff_bytes + 256 * 1024
        # 拒绝空请求体或超出大小限制的正文。
        if length <= 0 or length > limit:
            raise ValueError("request body is empty or too large")
        return self.rfile.read(length)

    # 将请求体解析为 JSON 对象，供各写入路由读取字段。
    @staticmethod
    def _read_json(body: bytes) -> Dict[str, Any]:
        # 按 UTF-8 解码正文并解析 JSON。
        try:
            value = json.loads(body.decode("utf-8"))
        # 将非法编码或 JSON 统一报告为请求格式错误。
        except (UnicodeDecodeError, json.JSONDecodeError):
            raise ValueError("request body must be valid UTF-8 JSON")
        # 写入路由按字段取值，要求 JSON 根节点是对象。
        if not isinstance(value, dict):
            raise ValueError("JSON root must be an object")
        return value

    # 分发静态资源、健康检查与已认证的查询请求。
    def do_GET(self) -> None:
        parsed_url = urllib.parse.urlparse(self.path)
        path = parsed_url.path
        query = urllib.parse.parse_qs(parsed_url.query)
        # 访问首页时返回管理台 HTML。
        if path == "/":
            self._serve_file("index.html")
            return
        # 返回管理台的通用样式。
        if path == "/assets/app.css":
            self._serve_file("app.css")
            return
        # 返回登录遮罩的独立样式。
        if path == "/assets/login.css":
            self._serve_file("login.css")
            return
        # 返回管理台交互脚本。
        if path == "/assets/app.js":
            self._serve_file("app.js")
            return
        if path == "/assets/review-workflow.js":
            self._serve_file("review-workflow.js")
            return
        # 健康检查返回服务状态、审查器和能力信息。
        if path == "/health":
            mode = resolve_mode(
                None, bool(self.service.llm_config)
            )
            self._send_json(200, {"status": "ok", "reviewer": self.service.reviewer.name,
                                  "runtime": self.service.harness.name,
                                  "queue": self.service.queue.backend,
                                  "llm_provider": self.service.llm_config.get("provider", "local"),
                                  "llm_model": self.service.llm_config.get("model", ""),
                                  "run_mode": mode.to_dict(),
                                  "taxonomy": public_taxonomy()})
            return
        # 静态页面和健康检查在认证前处理，其余读取路由进入权限判断。
        principal = self._authenticate_or_send("read")
        # 认证辅助函数已经发送错误响应时立即结束路由。
        if principal is None:
            return
        # 输出 Prometheus 文本指标，供监控系统采集。
        if path == "/metrics":
            self._send_text(200, metrics.prometheus(), "text/plain; version=0.0.4; charset=utf-8")
            return
        # 汇总当前租户的任务统计和模型运行能力。
        if path == "/api/dashboard":
            mode = resolve_mode(
                None, bool(self.service.llm_config)
            )
            self._send_json(200, {"stats": self.service.store.dashboard_stats(principal.tenant_id),
                                  "tasks": self.service.store.list_tasks(10, principal.tenant_id),
                                  "queue": self.service.queue.backend,
                                  "orchestrator": self.service.reviewer.name,
                                  "llm": {
                                      "enabled": bool(self.service.llm_config),
                                      "provider": self.service.llm_config.get("provider", "local"),
                                      "model": self.service.llm_config.get("model", ""),
                                  },
                                  "run_mode": mode.to_dict(),
                                  "taxonomy": public_taxonomy()})
            return
        # 按当前租户读取数量受限的最近任务。
        if path == "/api/tasks":
            self._send_json(200, {"tasks": self.service.store.list_tasks(
                int(query.get("limit", [50])[0]), principal.tenant_id)})
            return
        # 返回当前租户可用的扫描器、Agent Skill 和模型配置摘要。
        if path == "/api/skills":
            self._send_json(200, {
                "skills": self.service.list_skills(principal.tenant_id),
                "llm": {
                    "enabled": bool(self.service.llm_config),
                    "provider": self.service.llm_config.get("provider", "local"),
                    "model": self.service.llm_config.get("model", ""),
                },
            })
            return
        # 读取失败反馈用于演进管理，入口要求审计权限。
        if path == "/api/failures":
            # 没有审计权限时拒绝读取失败反馈。
            if not principal.can("audit"):
                self._send_json(403, {"error": "permission denied"})
                return
            self._send_json(200, {"cases": self.service.store.list_failure_cases(
                False, 100, principal.tenant_id
            )})
            return
        # 查询当前租户的管理审计事件。
        if path == "/api/audit":
            # 没有审计权限时拒绝读取审计事件。
            if not principal.can("audit"):
                self._send_json(403, {"error": "permission denied"})
                return
            self._send_json(200, {"events": self.service.store.list_audit(
                principal.tenant_id, int(query.get("limit", [100])[0])
            )})
            return
        # 返回当前租户的最近告警。
        if path == "/api/alerts":
            self._send_json(200, {"alerts": self.service.store.list_alerts(principal.tenant_id)})
            return
        # 返回当前租户代码审查提示词的灰度部署信息。
        if path == "/api/deployments/llm-review":
            self._send_json(200, {"deployment": self.service.store.get_deployment(
                principal.tenant_id, "llm-review"
            )})
            return
        # 管理员可查看队列中的终止失败消息。
        if path == "/api/queue/dead-letters":
            # 没有管理权限时拒绝查看死信载荷。
            if not principal.can("manage"):
                self._send_json(403, {"error": "permission denied"})
                return
            self._send_json(200, {"messages": self.service.queue.dead_letters(
                int(query.get("limit", [100])[0])
            )})
            return
        # 读取评测案例时应用数据拆分和可见性限制。
        if path == "/v1/evaluation/cases":
            split = query.get("split", ["validation"])[0]
            # 留出集只在评测内部使用，阻止通过接口查看标注。
            if split == "holdout":
                self._send_json(403, {"error": "holdout cases are not exposed through the API"})
                return
            self._send_json(200, {
                "cases": self.service.store.list_evaluation_cases(split, True, 100)
            })
            return
        # 返回最近的提示词演进评测记录。
        if path == "/v1/evolution/runs":
            self._send_json(200, {
                "runs": self.service.store.list_evolution_runs(int(query.get("limit", [50])[0]))
            })
            return
        # 汇总回放就绪情况，并附上当前模型信息。
        if path == "/v1/evolution/status":
            status = self.service.evolution.status()
            status["provider"] = self.service.llm_config.get("provider", "local")
            status["model"] = self.service.llm_config.get("model", "")
            self._send_json(200, status)
            return
        # 查询当前租户某个 Agent Skill 的版本和回放就绪状态。
        if path == "/v1/skill-evolution/status":
            # 没有管理权限时拒绝查询 Skill 演进状态。
            if not principal.can("manage"):
                self._send_json(403, {"error": "permission denied"})
                return
            skill_name = query.get("skill_name", ["evolved-review"])[0]
            self._send_json(200, self.service.skill_evolution.status(
                skill_name, principal.tenant_id
            ))
            return
        # 返回当前租户的 Skill 演进历史。
        if path == "/v1/skill-evolution/runs":
            # 没有管理权限时拒绝查询 Skill 演进历史。
            if not principal.can("manage"):
                self._send_json(403, {"error": "permission denied"})
                return
            self._send_json(200, {"runs": self.service.store.list_skill_evolution_runs(
                int(query.get("limit", [50])[0]), principal.tenant_id
            )})
            return
        match = SKILL_ARTIFACT_VERSIONS.match(path)
        # 路径匹配 Skill 版本列表时，读取当前租户的对应制品记录。
        if match:
            # 没有管理权限时拒绝查看 Skill 版本。
            if not principal.can("manage"):
                self._send_json(403, {"error": "permission denied"})
                return
            self._send_json(200, {"versions": self.service.store.list_skill_artifact_versions(
                match.group(1), principal.tenant_id
            )})
            return
        # 安装入口将浏览器重定向到已配置的 GitHub App。
        if path == "/github/install":
            # 尚未设置 App 标识时无法构造安装地址，返回 503。
            if not self.settings.github_app_slug:
                self._send_json(503, {"error": "EVOAGENT_GITHUB_APP_SLUG is not configured"})
                return
            self.send_response(302)
            self.send_header("Location", "https://github.com/apps/%s/installations/new" % self.settings.github_app_slug)
            self.end_headers()
            return
        # GitHub 安装回调将安装 ID 和账户绑定到本服务。
        if path == "/github/setup":
            # 将安装回调的查询参数转换为 GitHub 安装 ID。
            try:
                installation_id = int(query.get("installation_id", [""])[0])
            # 安装 ID 缺失或无法转换时返回 400。
            except ValueError:
                self._send_json(400, {"error": "missing installation_id"})
                return
            self.service.store.save_installation(installation_id, query.get("account", ["github-app"])[0])
            self.send_response(302)
            self.send_header("Location", "/#github")
            self.end_headers()
            return
        report_match = REPORT.match(path)
        task_match = TASK.match(path)
        feedback_match = FEEDBACK.match(path)
        # 匹配任务反馈路径时，按当前租户读取记录。
        if feedback_match:
            # 缺少审查权限时拒绝查询任务反馈。
            if not principal.can("review"):
                self._send_json(403, {"error": "permission denied"})
                return
            task = self.service.store.get(feedback_match.group(1), principal.tenant_id)
            # 查不到当前租户的任务时返回 404。
            if not task:
                self._send_json(404, {"error": "task not found"})
                return
            self._send_json(200, {"cases": self.service.store.list_task_failure_cases(
                feedback_match.group(1), principal.tenant_id
            )})
            return
        # 匹配报告路径时，将已完成的任务报告渲染为 Markdown。
        if report_match:
            task = self.service.store.get(report_match.group(1), principal.tenant_id)
            # 任务不可见或尚无报告时返回 404。
            if not task or not task.get("report"):
                self._send_json(404, {"error": "task or report not found"})
                return
            self._send_text(200, to_markdown(task["report"]), "text/markdown; charset=utf-8")
            return
        # 匹配任务详情路径时，按请求身份的租户范围读取任务。
        if task_match:
            task = self.service.store.get(task_match.group(1), principal.tenant_id)
            # 当前租户下没有该任务时返回 404。
            if not task:
                self._send_json(404, {"error": "task not found"})
                return
            progress = self.service.task_review_progress(task)
            if progress is not None:
                task["review_progress"] = progress
            self._send_json(200, task)
            return
        self._send_json(404, {"error": "not found"})

    # 在请求体大小和权限校验下分发写入请求，并映射业务异常。
    def do_POST(self) -> None:
        parsed_url = urllib.parse.urlparse(self.path)
        path = parsed_url.path
        query = urllib.parse.parse_qs(parsed_url.query)
        # 在统一异常映射下读取正文并分发 POST 路由。
        try:
            body = self._read_body()
            # 登录入口读取凭据并签发租户会话令牌。
            if path == "/v1/auth/login":
                # 认证功能关闭时无需签发会话，返回状态冲突。
                if not self.settings.auth_required:
                    self._send_json(409, {"error": "authentication is disabled"})
                    return
                payload = self._read_json(body)
                # 验证用户名、密码及租户成员关系，再生成登录结果。
                try:
                    result = self.service.auth.login(
                        str(payload.get("username", "")), str(payload.get("password", "")),
                        str(payload.get("tenant_id", "")),
                    )
                # 登录凭据或租户无效时返回 401。
                except PermissionError as exc:
                    self._send_json(401, {"error": str(exc)})
                    return
                self._send_json(200, result)
                return
            # 创建审查任务前校验权限、请求字段和可选的角色及 Skill。
            if path == "/v1/reviews":
                principal = self._principal("review")
                payload = self._read_json(body)
                pr = payload.get("pull_request")
                # 允许省略 PR 编号，提供时必须是整数。
                if pr is not None and not isinstance(pr, int):
                    raise ValueError("pull_request must be an integer")
                args = (str(payload.get("repository", "")), str(payload.get("diff", "")), pr)
                enabled_agents = payload.get("enabled_agents")
                # 角色选项须为名称列表，避免把字符串或其他类型当作列表处理。
                if enabled_agents is not None and (
                    not isinstance(enabled_agents, list)
                    or not all(isinstance(item, str) for item in enabled_agents)
                ):
                    raise ValueError("enabled_agents must be an array of role names")
                enabled_skills = payload.get("enabled_skills")
                # Skill 选项须为名称列表，具体可用性在服务层检查。
                if enabled_skills is not None and (
                    not isinstance(enabled_skills, list)
                    or not all(isinstance(item, str) for item in enabled_skills)
                ):
                    raise ValueError("enabled_skills must be an array of Agent Skill names")
                options = {
                    "tenant_id": principal.tenant_id,
                    "mode": str(payload.get("mode", "")),
                    "repository_root": str(payload.get("repository_root", "")),
                    "enabled_agents": enabled_agents,
                    "enabled_skills": enabled_skills,
                }
                # 异步请求入队后立即返回 202 和任务信息。
                if query.get("async", ["false"])[0].lower() == "true":
                    result = self.service.enqueue_review(*args, **options)
                    self._send_json(202, result)
                # 同步请求在报告生成后返回 201。
                else:
                    self._send_json(201, self.service.create_review(
                        *args, **options
                    ))
                self.service.store.audit(
                    principal.tenant_id, principal.username, "review.create",
                    str(payload.get("repository", "")), {
                        "async": query.get("async", ["false"])[0],
                        "mode": str(payload.get("mode", "")),
                    },
                )
                return
            # Webhook 使用原始请求体校验签名，再交给服务层按投递 ID 去重。
            if path == "/webhooks/github":
                # 当前 Webhook 入口只处理 pull_request 事件，其他事件返回忽略。
                if self.headers.get("X-GitHub-Event", "") != "pull_request":
                    self._send_json(202, {"ignored": True, "reason": "unsupported GitHub event"})
                    return
                # 缺少 Webhook 密钥时无法验证发送方，拒绝接收。
                if not self.settings.github_webhook_secret:
                    self._send_json(503, {"error": "GitHub webhook secret is not configured"})
                    return
                # 签名与原始正文不匹配时返回 401，停止处理事件。
                if not verify_signature(self.settings.github_webhook_secret, body,
                                        self.headers.get("X-Hub-Signature-256", "")):
                    self._send_json(401, {"error": "invalid webhook signature"})
                    return
                payload = self._read_json(body)
                updated_at = (payload.get("pull_request") or {}).get("updated_at")
                # 有 PR 更新时间时，按配置检查允许的重放时间窗口。
                if updated_at:
                    # 将 PR 更新时间解析为带时区的时间值，用于防重放窗口判断。
                    try:
                        event_time = datetime.fromisoformat(updated_at.replace("Z", "+00:00"))
                    # GitHub 时间戳格式错误时拒绝本次事件。
                    except ValueError:
                        raise ValueError("invalid pull_request.updated_at")
                    age = abs((datetime.now(timezone.utc) - event_time).total_seconds())
                    # 超出窗口的事件不再进入队列，返回 409。
                    if age > self.settings.webhook_max_age_seconds:
                        self._send_json(409, {"error": "webhook is outside the replay window"})
                        return
                delivery_id = self.headers.get("X-GitHub-Delivery", "")
                digest = hashlib.sha256(body).hexdigest()
                self._send_json(202, self.service.handle_github_pull_request(
                    payload, delivery_id, digest
                ))
                return
            match = FIX.match(path)
            # 匹配修复请求时校验修复权限，再获取所需的安装标识。
            if match:
                principal = self._principal("fix")
                payload = self._read_json(body)
                installation_id = payload.get("installation_id")
                # 安装 ID 提供时必须是整数，缺省时由服务选择客户端。
                if installation_id is not None and not isinstance(installation_id, int):
                    raise ValueError("installation_id must be an integer")
                result = self.service.create_fix(
                    match.group(1), installation_id, principal.tenant_id
                )
                self.service.store.audit(
                    principal.tenant_id, principal.username, "repair.create",
                    match.group(1), {"branch": result.get("branch")},
                )
                self._send_json(201, result)
                return
            match = FEEDBACK.match(path)
            # 匹配反馈写入路径时校验审查权限和任务归属，再保存反馈。
            if match:
                principal = self._principal("review")
                payload = self._read_json(body)
                result = self.service.record_feedback(
                    match.group(1), str(payload.get("category", "")), payload.get("finding"),
                    str(payload.get("note", "")), principal.tenant_id,
                )
                self.service.store.audit(
                    principal.tenant_id, principal.username, "feedback.record", match.group(1),
                    {"category": result["category"]},
                )
                self._send_json(201, result)
                return
            match = CANCEL.match(path)
            # 匹配取消路径时在当前租户下设置任务取消标志并记录审计。
            if match:
                principal = self._principal("review")
                ok = self.service.cancel_task(match.group(1), principal.tenant_id)
                self.service.store.audit(
                    principal.tenant_id, principal.username, "task.cancel", match.group(1)
                )
                self._send_json(202 if ok else 404, {"cancel_requested": ok})
                return
            match = RESUME.match(path)
            # 匹配恢复路径时提交持久化任务，并记录管理操作。
            if match:
                principal = self._principal("review")
                result = self.service.resume_task(
                    match.group(1), principal.tenant_id,
                    expected_state=query.get("expected_state", [None])[0],
                )
                self.service.store.audit(
                    principal.tenant_id, principal.username, "task.resume", match.group(1)
                )
                self._send_json(202, result)
                return
            # 具备管理权限的请求可重新加载内置和已启用的 Skill。
            if path == "/v1/skills/reload":
                principal = self._principal("manage")
                self._send_json(200, {"skills": self.service.reload_skills(),
                                      "note": "New tasks now use the reloaded skill set."})
                return
            # 配置当前租户的提示词灰度或影子比例，并记录审计。
            if path == "/v1/deployments/llm-review":
                principal = self._principal("manage")
                payload = self._read_json(body)
                result = self.service.releases.configure(
                    principal.tenant_id, "llm-review", payload
                )
                self.service.store.audit(
                    principal.tenant_id, principal.username, "deployment.configure",
                    "llm-review", payload,
                )
                self._send_json(201, result)
                return
            # 管理员可按消息 ID 将指定死信载荷重新投递。
            if path == "/v1/queue/dead-letters/replay":
                principal = self._principal("manage")
                payload = self._read_json(body)
                ok = self.service.queue.replay_dead_letter(
                    str(payload.get("message_id", ""))
                )
                self._send_json(202 if ok else 404, {"replayed": ok})
                return
            # 管理员可录入经校验的评测案例。
            if path == "/v1/evaluation/cases":
                self._principal("manage")
                payload = self._read_json(body)
                result = self.service.evolution.add_evaluation_case(
                    str(payload.get("name", "")),
                    str(payload.get("diff", "")),
                    payload.get("expected_findings", []),
                    str(payload.get("split", "validation")),
                    "api",
                )
                self._send_json(201, result)
                return
            # 使用当前租户的已记录反馈自动生成并评估提示词候选。
            if path == "/v1/evolution/auto":
                principal = self._principal("manage")
                payload = self._read_json(body)
                result = self.service.evolution.auto_propose(
                    str(payload.get("skill_name", "llm-review")), principal.tenant_id
                )
                # 候选实际激活时重建审查器，使新提示词生效。
                if result["decision"] == "activated":
                    self.service.reload_skills()
                self._send_json(201, result)
                return
            # 回放管理员提交的提示词候选，并返回评测决定。
            if path == "/v1/evolution/propose":
                self._principal("manage")
                payload = self._read_json(body)
                result = self.service.evolution.propose(
                    str(payload.get("skill_name", "")), str(payload.get("prompt", "")),
                    float(payload["regression_score"]) if "regression_score" in payload else None,
                )
                # 手工候选通过门禁并激活后刷新当前审查器。
                if result["decision"] == "activated":
                    self.service.reload_skills()
                self._send_json(201, result)
                return
            # 基于当前租户反馈生成 Agent Skill 候选并回放。
            if path == "/v1/skill-evolution/auto":
                principal = self._principal("manage")
                payload = self._read_json(body)
                result = self.service.skill_evolution.auto_propose(
                    str(payload.get("skill_name", "evolved-review")), principal.tenant_id
                )
                # 自动生成的 Skill 实际激活后刷新运行时。
                if result["decision"] == "activated":
                    self.service.reload_skills()
                self.service.store.audit(
                    principal.tenant_id, principal.username, "skill.evolution.auto",
                    str(payload.get("skill_name", "evolved-review")),
                    {"decision": result["decision"], "run_id": result.get("run_id")},
                )
                self._send_json(201, result)
                return
            # 接收管理员提交的 Agent Skill 制品，评估后返回版本和决定。
            if path == "/v1/skill-evolution/propose":
                principal = self._principal("manage")
                payload = self._read_json(body)
                artifact = payload.get("artifact")
                # 兼容直接提交 skill_md 正文的调用，将其封装为制品输入。
                if artifact is None and "skill_md" in payload:
                    artifact = {
                        "name": str(payload.get("skill_name", "")),
                        "skill_md": payload.get("skill_md"),
                        "supporting_files": payload.get("supporting_files") or {},
                    }
                result = self.service.skill_evolution.propose(
                    str(payload.get("skill_name", "")), artifact,
                    principal.tenant_id,
                )
                # 新制品通过回放并激活后刷新运行时。
                if result["decision"] == "activated":
                    self.service.reload_skills()
                self.service.store.audit(
                    principal.tenant_id, principal.username, "skill.evolution.propose",
                    str(payload.get("skill_name", "")),
                    {"decision": result["decision"], "run_id": result.get("run_id")},
                )
                self._send_json(201, result)
                return
            match = SKILL_ARTIFACT_ACTIVATE.match(path)
            # 匹配 Skill 回滚路径时，按租户激活指定历史版本。
            if match:
                principal = self._principal("manage")
                ok = self.service.skill_evolution.rollback(
                    match.group(1), int(match.group(2)), principal.tenant_id
                )
                # 制品回滚成功后让新审查请求使用指定版本。
                if ok:
                    self.service.reload_skills()
                self.service.store.audit(
                    principal.tenant_id, principal.username, "skill.evolution.activate",
                    match.group(1), {"version": int(match.group(2)), "activated": ok},
                )
                self._send_json(200 if ok else 404, {"activated": ok})
                return
            match = ROLLBACK.match(path)
            # 匹配提示词回滚路径时，激活指定的历史提示词。
            if match:
                self._principal("manage")
                ok = self.service.evolution.rollback(match.group(1), int(match.group(2)))
                # 提示词回滚成功后刷新已组装的审查器。
                if ok:
                    self.service.reload_skills()
                self._send_json(200 if ok else 404, {"activated": ok})
                return
            self._send_json(404, {"error": "not found"})
        # 将请求字段或业务参数校验失败映射为 HTTP 400。
        except ValueError as exc:
            self._send_json(400, {"error": str(exc)})
        # 将已进入写入路由的权限失败映射为 HTTP 403。
        except PermissionError as exc:
            self._send_json(403, {"error": str(exc)})
        # 将未预期的错误计入指标并返回 HTTP 500。
        except Exception as exc:
            metrics.inc("http_errors_total")
            self._send_json(500, {"error": "operation failed", "detail": str(exc)})


# 从配置组装服务和 HTTP 处理器，结束时释放队列等运行资源。
def run() -> None:
    settings = Settings.from_env()
    service = ReviewService(settings)
    handler = type("ConfiguredApiHandler", (ApiHandler,), {"service": service, "settings": settings})
    server = ThreadingHTTPServer((settings.host, settings.port), handler)
    print("EvoAgent dashboard: http://%s:%d" % (settings.host, settings.port))
    print("Persistence: %s | Queue: %s | Orchestrator: %s" % (
        "postgresql" if settings.database_url else "sqlite", service.queue.backend, service.reviewer.name
    ))
    # 启动 HTTP 请求循环，等待退出信号。
    try:
        server.serve_forever()
    # 键盘中断触发正常退出路径。
    except KeyboardInterrupt:
        pass
    # 退出时关闭异步队列与 HTTP 监听器。
    finally:
        service.queue.close()
        server.server_close()
