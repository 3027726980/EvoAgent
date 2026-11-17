# 从磁盘或版本制品加载 Agent Skill，按分派阶段开放指令和资源。
"""Agent Skill packages backed by ``SKILL.md``.

Skills are prompt-time capabilities, not executable Python reviewers. Discovery
loads only name/description metadata; bodies and resources are exposed after a
Lead selects a skill for a worker.
"""
import hashlib
import os
import re
import threading
from dataclasses import dataclass, field
from typing import Dict, List, Mapping, Optional, Tuple

import yaml

from .reviewer import Reviewer


SKILL_NAME = re.compile(r"[a-z0-9][a-z0-9-]{0,63}")
MAX_SKILL_MD_BYTES = 128 * 1024
MAX_RESOURCE_BYTES = 1024 * 1024
MAX_RESOURCES = 100


# 统一资源路径格式，拒绝绝对路径和跨目录引用。
def _safe_relative_path(value: str) -> str:
    value = str(value).replace("\\", "/").strip("/")
    # 辅助资源必须有相对路径，入口文件由单独字段加载。
    if not value or value == "SKILL.md":
        raise ValueError("invalid skill resource path")
    parts = value.split("/")
    # 拒绝空路径段、当前目录段和上级目录段，限制包内访问。
    if any(part in {"", ".", ".."} for part in parts):
        raise ValueError("skill resource path escapes its package: %s" % value)
    return value


# 分离并安全解析 YAML 元数据，保留 Markdown 正文供 Worker 使用。
def _split_skill_markdown(content: str) -> Tuple[dict, str]:
    # 在解析前限制入口正文的 UTF-8 字节数。
    if len(content.encode("utf-8")) > MAX_SKILL_MD_BYTES:
        raise ValueError("SKILL.md exceeds %d bytes" % MAX_SKILL_MD_BYTES)
    normalized = content.replace("\r\n", "\n").lstrip("\ufeff")
    lines = normalized.splitlines()
    # 入口文件必须从 YAML 元数据分隔线开始。
    if not lines or lines[0].strip() != "---":
        raise ValueError("SKILL.md must start with YAML frontmatter")
    # 查找 frontmatter 的结束分隔线。
    try:
        end = next(index for index in range(1, len(lines)) if lines[index].strip() == "---")
    # 找不到结束分隔线时拒绝加载该 Skill。
    except StopIteration as exc:
        raise ValueError("SKILL.md frontmatter is not terminated") from exc
    # 安全解析分隔线内的 YAML 元数据。
    try:
        frontmatter = yaml.safe_load("\n".join(lines[1:end])) or {}
    # YAML 格式错误时报告明确的 Skill 配置错误。
    except yaml.YAMLError as exc:
        raise ValueError("SKILL.md contains invalid YAML frontmatter") from exc
    # 元数据必须是可按键访问的对象。
    if not isinstance(frontmatter, dict):
        raise ValueError("SKILL.md frontmatter must be an object")
    body = "\n".join(lines[end + 1:]).strip()
    # 正文为空时缺少可分派给 Worker 的指令，拒绝加载。
    if not body:
        raise ValueError("SKILL.md instructions must not be empty")
    return frontmatter, body


@dataclass(frozen=True)
class AgentSkill:
    name: str
    description: str
    instructions: str
    content: str
    source: str = "disk"
    version: str = "1"
    directory: str = ""
    resource_paths: Tuple[str, ...] = ()
    resource_contents: Mapping[str, str] = field(default_factory=dict, repr=False)
    allowed_tools: Tuple[str, ...] = ()
    content_sha256: str = ""

    # 解析 frontmatter 和正文，校验名称、描述与允许的工具。
    @classmethod
    def from_markdown(
        cls, content: str, source: str = "memory", version: str = "1",
        directory: str = "", resources: Optional[Mapping[str, str]] = None,
        expected_name: str = "",
    ) -> "AgentSkill":
        frontmatter, body = _split_skill_markdown(content)
        name = str(frontmatter.get("name", expected_name)).strip().lower()
        description = str(frontmatter.get("description", "")).strip()
        # 目录已声明包名时，frontmatter 名称必须一致。
        if expected_name and name != expected_name:
            raise ValueError("SKILL.md name must match its package directory")
        # Skill 名只接受小写字母、数字和连字符。
        if not SKILL_NAME.fullmatch(name):
            raise ValueError("skill name must use lowercase letters, digits and hyphens")
        # 描述必须非空且有长度限制，供 Lead 低成本选择能力。
        if not description or len(description) > 1536:
            raise ValueError("skill description must contain 1 to 1536 characters")
        raw_tools = frontmatter.get("allowed-tools", [])
        # 兼容以空白分隔的工具名称字符串。
        if isinstance(raw_tools, str):
            raw_tools = raw_tools.split()
        # 归一化后工具权限必须是字符串列表。
        if not isinstance(raw_tools, list) or not all(isinstance(item, str) for item in raw_tools):
            raise ValueError("allowed-tools must be a string or an array of strings")
        resource_contents = {}
        # 逐项检查版本制品资源的路径、类型和编码大小。
        for raw_path, value in dict(resources or {}).items():
            path = _safe_relative_path(raw_path)
            # 只接受可直接加载的文本资源。
            if not isinstance(value, str):
                raise ValueError("versioned skill resources must be UTF-8 text")
            # 单个文本资源超出字节上限时拒绝整个制品。
            if len(value.encode("utf-8")) > MAX_RESOURCE_BYTES:
                raise ValueError("skill resource exceeds size limit: %s" % path)
            resource_contents[path] = value
        # 资源总数超过包限制时拒绝加载。
        if len(resource_contents) > MAX_RESOURCES:
            raise ValueError("skill package contains too many resources")
        normalized = content.replace("\r\n", "\n").lstrip("\ufeff").strip() + "\n"
        digest_parts = [normalized]
        # 按路径排序计算摘要，使资源遍历顺序不影响版本哈希。
        for path in sorted(resource_contents):
            digest_parts.extend([path, "\0", resource_contents[path]])
        digest = hashlib.sha256("\0".join(digest_parts).encode("utf-8")).hexdigest()
        return cls(
            name=name, description=description, instructions=body, content=normalized,
            source=source, version=str(version), directory=os.path.abspath(directory) if directory else "",
            resource_paths=tuple(sorted(resource_contents)), resource_contents=resource_contents,
            allowed_tools=tuple(dict.fromkeys(raw_tools)), content_sha256=digest,
        )

    # 读取目录中符合规则的资源，并核对 Skill 名与目录名。
    @classmethod
    def from_directory(cls, directory: str) -> "AgentSkill":
        directory = os.path.abspath(directory)
        skill_path = os.path.join(directory, "SKILL.md")
        # 入口文件禁止使用符号链接，保持内容来自包目录。
        if os.path.islink(skill_path):
            raise ValueError("SKILL.md symlinks are not allowed")
        with open(skill_path, "r", encoding="utf-8") as handle:
            content = handle.read()
        resources: Dict[str, str] = {}
        # 遍历包内资源目录，并排除链接目录。
        for root, directories, files in os.walk(directory, followlinks=False):
            directories[:] = [item for item in directories if not os.path.islink(os.path.join(root, item))]
            # 检查目录中的文件是否能作为辅助资源读取。
            for filename in files:
                path = os.path.join(root, filename)
                relative = os.path.relpath(path, directory).replace("\\", "/")
                # 入口正文已单独加载，不计为辅助资源。
                if relative == "SKILL.md":
                    continue
                # 拒绝符号链接资源，避免读取包外文件。
                if os.path.islink(path):
                    raise ValueError("skill resource symlinks are not allowed: %s" % relative)
                # 在打开文件前检查磁盘资源的字节上限。
                if os.path.getsize(path) > MAX_RESOURCE_BYTES:
                    raise ValueError("skill resource exceeds size limit: %s" % relative)
                # 按 UTF-8 读取允许打包的辅助资源。
                try:
                    with open(path, "r", encoding="utf-8") as handle:
                        resources[relative] = handle.read()
                # 非 UTF-8 资源跳过，避免把二进制内容放进模型上下文。
                except UnicodeDecodeError:
                    continue
        return cls.from_markdown(
            content, source="disk", directory=directory, resources=resources,
            expected_name=os.path.basename(directory).lower(),
        )

    # 将版本存储中的制品和资源恢复为运行时 AgentSkill。
    @classmethod
    def from_artifact(cls, artifact: dict, version: str = "1") -> "AgentSkill":
        # 存储制品必须是包含元数据与文件的对象。
        if not isinstance(artifact, dict):
            raise ValueError("agent skill artifact must be an object")
        files = artifact.get("files") or {}
        # 文件映射须提供文本形式的 SKILL.md。
        if not isinstance(files, dict) or not isinstance(files.get("SKILL.md"), str):
            raise ValueError("agent skill artifact must contain files.SKILL.md")
        expected = str(artifact.get("name", "")).strip().lower()
        resources = {key: value for key, value in files.items() if key != "SKILL.md"}
        return cls.from_markdown(
            files["SKILL.md"], source="evolved-db", version=version,
            resources=resources, expected_name=expected,
        )

    # 分派阶段只向 Lead 展示名称和描述。
    def catalog_entry(self) -> dict:
        return {"name": self.name, "description": self.description}

    # 选中后才向 Worker 提供正文和资源列表。
    def runtime_entry(self) -> dict:
        return {
            "name": self.name, "description": self.description,
            "instructions": self.instructions, "resources": list(self.resource_paths),
        }

    # 仅从已声明的资源列表读取文本，并约束包内路径。
    def read_resource(self, path: str) -> str:
        path = _safe_relative_path(path)
        # 只允许读取加载时已登记的资源路径。
        if path not in self.resource_paths:
            raise FileNotFoundError("skill resource not found: %s/%s" % (self.name, path))
        # 持久化制品内的资源可直接从内存返回。
        if path in self.resource_contents:
            return self.resource_contents[path]
        absolute = os.path.abspath(os.path.join(self.directory, *path.split("/")))
        # 磁盘资源仍需通过解析后目录边界检查。
        if not absolute.startswith(self.directory + os.sep):
            raise PermissionError("skill resource path escapes its package")
        with open(absolute, "r", encoding="utf-8") as handle:
            value = handle.read(MAX_RESOURCE_BYTES + 1)
        # 读取后重新限制实际文本大小，保护模型输入。
        if len(value.encode("utf-8")) > MAX_RESOURCE_BYTES:
            raise ValueError("skill resource exceeds size limit: %s" % path)
        return value

    # 将当前 Skill 与关联资源导出为可版本化的制品。
    def to_artifact(self) -> dict:
        files = {"SKILL.md": self.content}
        # 导出时逐个读取当前 Skill 的声明资源。
        for path in self.resource_paths:
            files[path] = self.read_resource(path)
        return {
            "schema_version": 2, "format": "agent-skill", "name": self.name,
            "description": self.description, "files": files,
            "content_sha256": self.content_sha256,
        }


@dataclass
class SkillInfo:
    name: str
    version: str
    description: str
    source: str
    sandboxed: bool = False
    permissions: tuple = ()
    kind: str = "scanner"


class SkillRegistry:
    """Registry for deterministic scanners and filesystem Agent Skills."""

    # 保存 Skill 根目录，初始化扫描器与 Agent Skill 索引。
    def __init__(self, skills_dir: str, *_legacy_args, **_legacy_kwargs):
        self.skills_dir = os.path.abspath(skills_dir)
        self._skills: Dict[str, Reviewer] = {}
        self._info: Dict[str, SkillInfo] = {}
        self._agent_skills: Dict[str, AgentSkill] = {}
        self._lock = threading.RLock()

    # 注册程序内的 Reviewer，并记录版本与展示信息。
    def register(
        self, name: str, reviewer: Reviewer, version: str = "1.0.0",
        description: str = "", source: str = "builtin", sandboxed: bool = False,
        permissions: tuple = (),
    ) -> None:
        # 扫描器注册名必须符合注册表支持的格式。
        if not name.replace("-", "_").isidentifier():
            raise ValueError("invalid scanner name: %s" % name)
        with self._lock:
            self._skills[name] = reviewer
            self._info[name] = SkillInfo(
                name, version, description, source, sandboxed, permissions, "scanner"
            )

    # 返回可作为确定性规则使用的已注册 Reviewer。
    def reviewers(self) -> List[Reviewer]:
        with self._lock:
            return list(self._skills.values())

    # 返回已加载的提示词型 Agent Skill。
    def agent_skills(self) -> List[AgentSkill]:
        with self._lock:
            return list(self._agent_skills.values())

    # 通过名称查询单个已加载的 Agent Skill。
    def get_agent_skill(self, name: str) -> Optional[AgentSkill]:
        with self._lock:
            return self._agent_skills.get(name)

    # 生成供 Lead 选择用的 Skill 名称与描述列表。
    def catalog(self) -> List[dict]:
        with self._lock:
            return [self._agent_skills[name].catalog_entry() for name in sorted(self._agent_skills)]

    # 从注册索引中移除指定名称。
    def unregister(self, name: str) -> None:
        with self._lock:
            self._skills.pop(name, None)
            self._info.pop(name, None)

    # 汇总扫描器和 Agent Skill 的公开元数据。
    def list(self) -> List[dict]:
        with self._lock:
            values = []
            # 复制各扫描器的元数据，使调用方可安全读取公开权限列表。
            for item in self._info.values():
                value = vars(item).copy()
                value["permissions"] = list(value["permissions"])
                values.append(value)
            values.extend({
                "name": skill.name, "version": skill.version,
                "description": skill.description, "source": skill.source,
                "sandboxed": False, "permissions": list(skill.allowed_tools),
                "kind": "agent-skill", "content_sha256": skill.content_sha256,
                "resources": list(skill.resource_paths),
            } for skill in self._agent_skills.values())
            return values

    # 先完整加载并校验磁盘上的 Skill，再一次替换注册表中的已加载版本。
    def reload(self) -> List[dict]:
        os.makedirs(self.skills_dir, exist_ok=True)
        discovered: Dict[str, AgentSkill] = {}
        # 扫描根目录下的 Skill 包并构建新注册表。
        for entry in os.scandir(self.skills_dir):
            # 非目录项或目录链接不会被当作 Skill 包。
            if not entry.is_dir(follow_symlinks=False):
                continue
            skill_path = os.path.join(entry.path, "SKILL.md")
            # 缺少标准入口的目录跳过。
            if not os.path.isfile(skill_path):
                continue
            skill = AgentSkill.from_directory(entry.path)
            # 同名 Skill 会造成分派冲突，加载时直接拒绝。
            if skill.name in discovered:
                raise ValueError("duplicate Agent Skill name: %s" % skill.name)
            discovered[skill.name] = skill
        with self._lock:
            self._agent_skills = discovered
        return self.list()
