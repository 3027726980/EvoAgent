// 管理台入口，负责视图切换、API 请求和表单交互。
// 查询指定容器下第一个匹配选择器的元素。
const $ = (selector, root = document) => root.querySelector(selector);
// 将匹配的元素集合转为数组，供视图切换与事件绑定遍历。
const $$ = (selector, root = document) => [...root.querySelectorAll(selector)];

const titles = {
  overview: "运行总览",
  review: "发起审查",
  tasks: "任务中心",
  skills: "Skill 注册中心",
  evolution: "演进实验室",
};

const stateLabels = {
  PENDING: "等待中",
  PLANNING: "规划中",
  EXECUTING: "执行中",
  REVIEWING: "汇总中",
  SUCCESS: "已完成",
  FAILED: "失败",
  CANCELLED: "已取消",
};

const retryableTaskStates = new Set(["FAILED", "CANCELLED"]);
const activeTaskStates = new Set(["PENDING", "PLANNING", "EXECUTING", "REVIEWING"]);
const taskPollIntervalMs = 2500;
let selectedTask = null;
let selectedTaskData = null;
let taskDetailRequest = 0;
let taskDetailSnapshot = "";
let taskPollTimer = null;
let workflowView = null;
let selectedReviewNode = null;
let taskFixResult = null;
let submittedTask = null;
let accessToken = localStorage.getItem("evoagent_token") || "";
let toastTimer = null;
const reduceMotion = window.matchMedia("(prefers-reduced-motion: reduce)");

// 把 API 或表单返回的文字放进 HTML 模板前先转义。
function escapeHtml(value) {
  const node = document.createElement("div");
  node.textContent = value ?? "";
  return node.innerHTML;
}

// 将 API 时间显示为本地月日和时分，保留无法解析的原始值。
function formatTime(value) {
  // 未提供时间时使用统一占位文案。
  if (!value) return "时间未知";
  const date = new Date(value);
  // 无法解析的时间保留服务端原始文本，避免显示无效日期。
  return Number.isNaN(date.getTime())
    ? String(value)
    : new Intl.DateTimeFormat("zh-CN", {
        month: "2-digit", day: "2-digit", hour: "2-digit", minute: "2-digit",
      }).format(date);
}

// 以两空格缩进序列化对象，供报告和评测结果区域阅读。
function formatJson(value) {
  return JSON.stringify(value, null, 2);
}

// 统一携带会话令牌，并处理未授权响应与 API 错误。
async function api(path, options = {}) {
  const headers = { ...(options.headers || {}) };
  // 已保存会话令牌时为业务 API 请求附加 Bearer 认证。
  if (accessToken) headers.Authorization = `Bearer ${accessToken}`;
  const response = await fetch(path, { ...options, headers });
  const contentType = response.headers.get("content-type") || "";
  // 根据响应类型选择 JSON 或文本解码，兼容错误及下载响应。
  const data = contentType.includes("json") ? await response.json() : await response.text();

  // 会话缺失或失效时重新显示登录层，提示用户取得有效令牌。
  if (response.status === 401) {
    $("#login-overlay").classList.remove("hidden");
    $("#logout").classList.add("hidden");
  }
  // 非成功响应整理为统一异常，由具体视图决定如何显示错误。
  if (!response.ok) {
    const plainText = typeof data === "string" && !/<[a-z][\s\S]*>/i.test(data) ? data.trim() : "";
    const message = typeof data === "object"
      ? data.error || data.detail
      : plainText || `请求失败 (${response.status})`;
    throw new Error(message || response.statusText || "请求失败");
  }
  return data;
}

// 显示短时反馈，重新计时以免上一条消息的定时器提前关闭。
function toast(message) {
  const element = $("#toast");
  element.textContent = message;
  element.classList.add("show");
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => element.classList.remove("show"), 2600);
}

// 统一管理请求按钮的禁用状态、可访问性属性与原标签恢复。
function setButtonBusy(button, busy, busyText) {
  // 调用页面没有对应按钮时跳过界面更新。
  if (!button) return;
  button.setAttribute("aria-busy", String(busy));
  // 请求开始时保留按钮原内容，禁用重复点击并显示忙碌文本。
  if (busy) {
    button.dataset.label = button.innerHTML;
    button.disabled = true;
    button.textContent = busyText;
  } else {
    // 请求结束后恢复按钮交互。
    button.disabled = false;
    // 之前保存过按钮标签时恢复其原始内容。
    if (button.dataset.label) button.innerHTML = button.dataset.label;
  }
}

// 用 URL hash 保存当前视图，按视图拉取任务、Skill 或演进数据。
function show(view, updateHash = true) {
  // 未知路由回到总览，并同步 URL。
  if (!titles[view]) {
    view = "overview";
    history.replaceState(null, "", "#overview");
  }
  // 先取消所有旧视图的激活状态，再启用目标页。
  $$(".view").forEach((element) => element.classList.remove("active"));
  // 逐个更新导航项的选中状态和辅助技术标记。
  $$(".nav-item").forEach((element) => {
    const active = element.dataset.view === view;
    element.classList.toggle("active", active);
    element.setAttribute("aria-current", active ? "page" : "false");
  });
  $(`#view-${view}`).classList.add("active");
  $("#page-title").textContent = titles[view];
  document.title = `${titles[view]} · EvoAgent`;
  // 点击导航时同步地址栏，从 hash 变动进入时沿用当前地址。
  if (updateHash) history.replaceState(null, "", `#${view}`);

  // 进入任务页时拉取最新任务列表。
  if (view === "tasks") {
    loadTasks();
    scheduleTaskPoll();
  } else {
    clearTimeout(taskPollTimer);
    $("#review-json-dialog").close();
  }
  // 进入 Skill 页时刷新已加载能力。
  if (view === "skills") loadSkills();
  // 进入演进页时读取反馈与评测记录。
  if (view === "evolution") loadFailures();
  window.scrollTo({ top: 0, behavior: reduceMotion.matches ? "auto" : "smooth" });
}

// 为各主导航按钮绑定对应视图，点击后同步 URL。
$$(".nav-item").forEach((button) => button.addEventListener("click", () => show(button.dataset.view)));
// 为页面内各快捷跳转按钮绑定相同的路由入口。
$$("[data-jump]").forEach((button) => button.addEventListener("click", () => show(button.dataset.jump)));
// 地址栏 hash 变化时切换视图，无需再次写入地址。
window.addEventListener("hashchange", () => show(location.hash.slice(1), false));

// 把任务集合渲染为可点击的列表行，并展示仓库、时间与状态。
function taskRows(tasks) {
  // 任务列表为空时展示首次审查入口提示。
  if (!tasks?.length) {
    return '<div class="empty-state"><span><b>还没有审查任务</b>提交一个 Diff 开始首次审查</span></div>';
  }
  // 为每个任务生成独立按钮，保留任务 ID 供详情请求使用。
  return tasks.map((task) => {
    const state = String(task.state || "PENDING").toUpperCase();
    const repository = escapeHtml(task.repository || "未命名仓库");
    const pr = task.pull_request ? `PR #${escapeHtml(task.pull_request)}` : "手动审查";
    return `
      <button class="task-row" data-task="${escapeHtml(task.id)}" type="button" aria-pressed="${task.id === selectedTask}">
        <span class="task-main">
          <span class="task-glyph">PR</span>
          <span class="task-copy">
            <span class="task-name">${repository}</span>
            <span class="task-meta"><span>${pr}</span><span>${escapeHtml(formatTime(task.created_at))}</span></span>
          </span>
        </span>
        <span class="status state-${state.toLowerCase()}">${stateLabels[state] || escapeHtml(state)}</span>
      </button>`;
  }).join("");
}

// 为指定容器内的任务按钮绑定详情请求，兼容不同列表。
function bindTasks(root) {
  // 逐个绑定当前渲染的列表项，避免重建 DOM 后事件失效。
  $$("[data-task]", root).forEach((row) => row.addEventListener("click", () => openTask(row.dataset.task)));
}

// 将单项指标的值、说明和状态样式组装为看板卡片。
function statCard(label, value, note, style, icon) {
  return `<article class="stat ${style}">
    <div class="stat-head"><span>${label}</span><i>${icon}</i></div>
    <b>${value}</b><small>${note}</small>
  </article>`;
}

// 从后端能力状态渲染模型配置与审查运行模式。
function renderLlmRuntime(llm = {}, runMode = {}) {
  const enabled = Boolean(llm.enabled);
  const failed = Boolean(llm.error);
  const provider = String(llm.provider || "local");
  const model = String(llm.model || "");
  // 区分服务读取失败、模型可用和缺少配置三种运行状态。
  const detail = failed
    ? "暂时无法读取模型配置"
    : enabled
      ? `${provider} / ${model || "默认模型"}，参与上下文审查与风险判断`
      : "未配置模型；agentic 审查暂不可用";
  const state = failed ? "读取失败" : enabled ? "已启用" : "待配置";
  const runtime = failed
    ? "运行时状态未知"
    : enabled
      ? `${provider} / ${model || "模型已配置"}`
      : "agentic / 需要模型配置";

  const chain = $("#execution-chain");
  // 概览存在执行链容器时渲染 Scanner、模型角色与门禁。
  if (chain) {
    const scanner = '<div class="agent-step"><b>01</b><span><strong>Tool / Scanner</strong><small>规则、AST 与代码搜索提供事实</small></span><em>事实</em></div>';
    const gate = '<i class="flow-line"></i><div class="agent-step"><b>03</b><span><strong>Gate</strong><small>格式、证据、置信度与发布门禁</small></span><em class="done">门禁</em></div>';
    const llmStep = `<i class="flow-line"></i><div class="agent-step is-active" id="llm-agent-step"><b>02</b><span><strong>4-role LLM Agents</strong><small id="llm-agent-detail">${escapeHtml(detail)}</small></span><em id="llm-agent-state">${escapeHtml(state)}</em></div>`;
    chain.innerHTML = scanner + llmStep + gate;
  }

  const step = $("#llm-agent-step");
  // 模型步骤已经渲染时同步启用、禁用和错误样式。
  if (step) {
    step.classList.remove("is-pending");
    step.classList.toggle("is-active", enabled);
    step.classList.toggle("is-disabled", !enabled && !failed);
    step.classList.toggle("is-error", failed);
    const detailNode = $("#llm-agent-detail");
    const stateNode = $("#llm-agent-state");
    // 模型详情节点存在时写入当前配置说明。
    if (detailNode) detailNode.textContent = detail;
    // 模型状态节点存在时同步简短状态标签。
    if (stateNode) stateNode.textContent = state;
  }

  const status = $("#llm-runtime-status");
  status.className = `runtime-status ${failed ? "is-error" : enabled ? "is-active" : "is-disabled"}`;
  status.textContent = state;
  const capability = $("#llm-capability");
  capability.classList.toggle("is-active", enabled);
  capability.classList.toggle("is-disabled", !enabled && !failed);
  capability.classList.toggle("is-error", failed);
  $("#llm-capability-detail").textContent = detail;
  $("#llm-runtime-model").textContent = runtime;
}

// 从看板接口加载当前租户的任务、队列及模型状态。
async function loadDashboard() {
  // 成功响应同时更新模型能力、统计和最近任务列表。
  try {
    const data = await api("/api/dashboard");
    renderLlmRuntime(data.llm, data.run_mode);
    const modeSelect = $("#review-mode");
    // 审查模式控件存在时按后端模型状态决定能否使用。
    if (modeSelect) {
      modeSelect.value = "agentic";
      modeSelect.disabled = !data.llm?.enabled;
    }
    $("#system-status").textContent = `${data.queue} · ${data.orchestrator}`;
    const stats = data.stats || {};
    const rate = Math.round(Number(stats.success_rate || 0) * 100);
    $("#stats").innerHTML = [
      statCard("总任务", stats.tasks_total ?? 0, "累计审查任务", "", "ALL"),
      statCard("已完成", stats.tasks_success ?? 0, "通过质量门禁", "success", "OK"),
      statCard("失败", stats.tasks_failed ?? 0, "需要进一步处理", "failed", "ERR"),
      statCard("成功率", `${rate}%`, "全部任务成功率", "rate", "RATE"),
      statCard("待处理案例", stats.unresolved_failure_cases ?? 0, "未解决反馈", "feedback", "OPEN"),
      statCard("活跃 Skills", stats.active_skill_versions ?? 0, "当前生效版本", "skills", "SK"),
    ].join("");
    $("#recent-tasks").innerHTML = taskRows((data.tasks || []).slice(0, 5));
    bindTasks($("#recent-tasks"));
  } catch (error) {
    // 加载失败时替换看板占位、更新连接状态并展示错误。
    renderLlmRuntime({ error: true }, {});
    $("#system-status").textContent = "服务连接异常";
    $("#stats").innerHTML = '<div class="empty-state"><span><b>暂时无法读取数据</b>请检查服务状态后重试</span></div>';
    $("#recent-tasks").innerHTML = '<div class="empty-state"><span>数据加载失败</span></div>';
    toast(error.message);
  }
}

// 读取并渲染任务页的完整列表，为新列表绑定详情入口。
async function loadTasks() {
  const root = $("#all-tasks");
  root.innerHTML = '<div class="list-loading"></div><div class="list-loading"></div>';
  // 等待当前租户的任务数据，成功后替换加载占位。
  try {
    const data = await api("/api/tasks");
    root.innerHTML = taskRows(data.tasks || []);
    bindTasks(root);
    updateSelectedTaskRow();
  } catch (error) {
    // 请求失败时保留列表错误状态，并通过提示展示原因。
    root.innerHTML = '<div class="empty-state"><span>任务加载失败</span></div>';
    toast(error.message);
  }
}

// 从任务行进入任务页并读取所选详情。
async function openTask(id) {
  if (!$("#view-tasks").classList.contains("active")) show("tasks");
  const request = loadTaskDetail(id);
  if (window.matchMedia("(max-width: 960px)").matches) {
    $(".report-panel").scrollIntoView({ behavior: reduceMotion.matches ? "auto" : "smooth" });
  }
  await request;
}

// 更新选中的任务行，轮询时无需重建列表。
function updateSelectedTaskRow() {
  $$("#all-tasks [data-task]").forEach((row) => {
    const selected = row.dataset.task === selectedTask;
    row.setAttribute("aria-pressed", String(selected));
    if (!selected || !selectedTaskData) return;
    const state = selectedTaskData.state;
    const status = $(".status", row);
    status.className = Object.hasOwn(stateLabels, state) ? `status state-${state.toLowerCase()}` : "status";
    status.textContent = stateLabels[state] || state;
  });
}

function resetTaskDetail(id = null) {
  selectedTask = id;
  selectedTaskData = null;
  taskDetailSnapshot = "";
  workflowView = null;
  selectedReviewNode = null;
  taskFixResult = null;
  $("#review-json-dialog").close();
  $("#task-title").textContent = "任务详情";
  $("#task-caption").textContent = id ? "正在加载任务…" : "请选择一个任务。";
  $("#task-update-status").textContent = "";
  ["#task-review-content", "#task-json-button", "#retry-task", "#create-fix",
    "#task-fix-result", "#feedback-panel"].forEach((selector) => $(selector).classList.add("hidden"));
  $("#task-report").replaceChildren();
  $("#workflow-node").replaceChildren();
  $("#workflow-steps").replaceChildren();
  updateSelectedTaskRow();
}

// 仅在任务页轮询当前非终态任务，并等待上次请求完成后再安排下一次。
function scheduleTaskPoll() {
  clearTimeout(taskPollTimer);
  if (!selectedTask || !activeTaskStates.has(selectedTaskData?.state)
      || document.hidden || !$("#view-tasks").classList.contains("active")
      || !$("#login-overlay").classList.contains("hidden")) return;
  // 定时器绑定当前请求。用户主动刷新或切换任务后，旧定时器应失效。
  const id = selectedTask;
  const request = taskDetailRequest;
  taskPollTimer = setTimeout(() => {
    if (request === taskDetailRequest) loadTaskDetail(id);
  }, taskPollIntervalMs);
}

document.addEventListener("visibilitychange", scheduleTaskPoll);

// 选中节点后，轮询继续更新进度，但保留用户正在查看的节点。
function renderTaskWorkflow() {
  const { nodes, active, stopped } = workflowView;
  const activeNode = nodes.find((node) => node.id === active);
  const node = nodes.find((item) => item.id === selectedReviewNode) || activeNode || nodes.at(-1);
  // 实时更新会替换节点按钮，恢复键盘焦点以便继续操作。
  const steps = $("#workflow-steps");
  const focusedNode = steps.contains(document.activeElement) ? document.activeElement.dataset.reviewNode : null;
  const stagesHtml = reviewWorkflow.renderStages(workflowView, node.id);
  if (steps.innerHTML !== stagesHtml) {
    steps.innerHTML = stagesHtml;
    if (focusedNode) $$("[data-review-node]", steps).find((button) =>
      button.dataset.reviewNode === focusedNode)?.focus({ preventScroll: true });
  }
  const overview = $("#workflow-node");
  const jsonFocused = overview.contains(document.activeElement) && document.activeElement.dataset.reviewJson;
  const nodeHtml = reviewWorkflow.renderNode(node, selectedTaskData, active, stopped);
  if (overview.innerHTML !== nodeHtml) {
    overview.innerHTML = nodeHtml;
    if (jsonFocused) $("[data-review-json]", overview)?.focus({ preventScroll: true });
  }
  const current = selectedTaskData.state === "PENDING" ? "等待执行"
    : stopped ? `${stateLabels[selectedTaskData.state]}于 · ${activeNode?.title || "审查"}`
    : selectedTaskData.state === "SUCCESS" ? "审查已完成"
    : `当前 · ${activeNode?.title || "审查"}`;
  if ($("#workflow-current").textContent !== current) $("#workflow-current").textContent = current;
}

// 切换任务时重置界面；轮询期间保留最后成功读取的结果。
async function loadTaskDetail(id) {
  clearTimeout(taskPollTimer);
  const request = ++taskDetailRequest;
  if (selectedTask !== id) resetTaskDetail(id);
  try {
    const task = await api(`/v1/tasks/${encodeURIComponent(id)}`);
    // 切换任务后可能收到此前请求的响应，只接受最后一次详情请求。
    if (request !== taskDetailRequest) return;
    $("#task-update-status").textContent = "";
    // 相同数据跳过渲染，保留用户展开的报告内容和当前焦点。
    const snapshot = JSON.stringify(task);
    if (snapshot === taskDetailSnapshot) return;
    const previous = selectedTaskData;
    selectedTaskData = task;
    taskDetailSnapshot = snapshot;
    workflowView = reviewWorkflow.model(task);
    renderTaskWorkflow();
    updateSelectedTaskRow();
    $("#task-title").textContent = task.repository || "审查任务";
    $("#task-caption").textContent = [
      task.pull_request ? `PR #${task.pull_request}` : "手动审查",
      stateLabels[task.state] || task.state,
      formatTime(task.created_at),
    ].join(" · ");
    if (!previous || task.state !== previous.state || task.report || previous.report) {
      $("#task-report").innerHTML = reviewWorkflow.renderReport(task.report, task.state);
    }
    $("#task-review-content").classList.remove("hidden");
    $("#task-json-button").classList.remove("hidden");
    $("#report-json-button").classList.toggle("hidden", !task.report);
    $("#retry-task").classList.toggle("hidden", !retryableTaskStates.has(task.state));
    $("#create-fix").classList.toggle("hidden", !(task.report && task.pull_request));
    const feedbackReady = task.state === "SUCCESS" && task.report;
    $("#feedback-panel").classList.toggle("hidden", !feedbackReady);
    // 报告首次进入成功态时初始化反馈选项，避免后续刷新打断正在填写的反馈。
    if (feedbackReady && previous?.state !== "SUCCESS") {
      populateFeedbackFindings(task.report.findings || []);
      await loadTaskFeedback(id);
    }
  } catch (error) {
    if (request !== taskDetailRequest) return;
    if (!selectedTaskData) $("#task-caption").textContent = "无法加载任务。";
    $("#task-update-status").textContent = `读取任务失败：${error.message}`;
  } finally {
    if (request === taskDetailRequest) scheduleTaskPoll();
  }
}

$("#workflow-steps").addEventListener("click", (event) => {
  const button = event.target.closest("[data-review-node]");
  if (!button || !workflowView) return;
  // 再次点击已选节点时恢复跟随当前进度。
  selectedReviewNode = selectedReviewNode === button.dataset.reviewNode ? null : button.dataset.reviewNode;
  renderTaskWorkflow();
});

// 详情按钮会随工作流重绘，在稳定的面板上处理点击并按入口取对应的数据。
$(".report-panel").addEventListener("click", (event) => {
  const button = event.target.closest("[data-review-json]");
  if (!button || !selectedTaskData) return;
  const { nodes, active } = workflowView;
  const node = nodes.find((item) => item.id === selectedReviewNode)
    || nodes.find((item) => item.id === active) || nodes.at(-1);
  const entries = {
    task: ["任务 JSON", selectedTaskData],
    node: [`${node.title} · 节点 JSON`, {
      status: node.status, ...node.payload,
      ...(node.id === active && selectedTaskData.error ? { error: selectedTaskData.error } : {}),
    }],
    report: ["最终审查报告 · JSON", selectedTaskData.report],
    fix: ["修复结果 · JSON", taskFixResult],
  };
  const [title, data] = entries[button.dataset.reviewJson];
  if (!data) return;
  $("#review-json-title").textContent = title;
  // 按纯文本展示 JSON，保留源码中的引号和 HTML 字符。
  $("#review-json-content").textContent = formatJson(data);
  $("#review-json-dialog").showModal();
});

$("#review-json-dialog").addEventListener("close", () => {
  $("#review-json-content").textContent = "";
});

const feedbackLabels = {
  false_positive: "误报",
  missed_issue: "漏报",
  bad_fix: "坏修复",
  accepted: "已接受",
};

// 用当前报告的问题构建反馈引用选项。
function populateFeedbackFindings(findings) {
  const select = $("#feedback-finding");
  // 用问题在报告中的索引作为选项值，同时允许不关联已有问题。
  select.innerHTML = '<option value="">不关联已有结论</option>' + findings.map((finding, index) => {
    const identity = `${finding.rule_id || "未命名规则"} · ${finding.path || "未知文件"}:${finding.line || "?"}`;
    return `<option value="${index}">${escapeHtml(identity)}</option>`;
  }).join("");
  $("#feedback-result").textContent = "";
}

// 根据反馈类别、问题位置和解决状态渲染当前任务的历史。
function renderTaskFeedback(cases) {
  const root = $("#task-feedback-history");
  // 没有反馈时直接展示空状态。
  if (!cases.length) {
    root.innerHTML = '<p class="feedback-empty">尚无反馈。提交后，它会在这里保留并进入后续评测。</p>';
    return;
  }
  // 将每条反馈的规则、说明和处理状态渲染为独立记录。
  root.innerHTML = `<p class="list-section-label">本任务反馈</p>${cases.map((item) => {
    const payload = item.payload || {};
    const finding = payload.finding || {};
    const reference = finding.rule_id
      ? `${finding.rule_id}${finding.path ? ` · ${finding.path}:${finding.line || "?"}` : ""}`
      : "未关联审查结论";
    return `<div class="feedback-case">
      <span class="feedback-case-type">${escapeHtml(feedbackLabels[item.category] || item.category)}</span>
      <span class="feedback-case-copy"><b>${escapeHtml(reference)}</b><small>${escapeHtml(payload.note || "未填写说明")}</small></span>
      <span class="status ${item.resolved ? "state-success" : "state-pending"}">${item.resolved ? "已解决" : "待评测"}</span>
    </div>`;
  }).join("")}`;
}

// 加载当前任务反馈，成功后先确认选中任务仍匹配。
async function loadTaskFeedback(taskId) {
  const root = $("#task-feedback-history");
  root.innerHTML = '<p class="feedback-empty">正在读取本任务反馈…</p>';
  // 读取指定任务的历史记录，再核对响应对应的任务。
  try {
    const data = await api(`/v1/tasks/${encodeURIComponent(taskId)}/feedback`);
    // 切换任务后丢弃旧任务迟到的反馈响应。
    if (selectedTask === taskId) renderTaskFeedback(data.cases || []);
  } catch (error) {
    // 用反馈区的错误文案替换加载占位。
    if (selectedTask === taskId) {
      root.innerHTML = `<p class="feedback-empty">无法读取反馈历史：${escapeHtml(error.message)}</p>`;
    }
  }
}

// 加载后端 Skill 列表，并将模型审查能力单独显示。
async function loadSkills() {
  const root = $("#skill-list");
  root.innerHTML = '<div class="skill-card loading"></div><div class="skill-card loading"></div>';
  // 读取 Skill 和模型状态，将剩余能力渲染为注册卡片。
  try {
    const data = await api("/api/skills");
    renderLlmRuntime(data.llm);
    const skills = (data.skills || []).filter((skill) => skill.name !== "llm-review");
    // 按返回的 Skill 逐个生成卡片，空列表使用单独提示。
    root.innerHTML = skills.length ? skills.map((skill) => `
      <article class="skill-card">
        <span class="skill-label">${skill.sandboxed ? "SANDBOXED SKILL" : "ACTIVE SKILL"}</span>
        <h3>${escapeHtml(skill.name)}</h3>
        <p>${escapeHtml(skill.description || "暂无能力描述")}</p>
        <span class="skill-meta">v${escapeHtml(skill.version)} · ${escapeHtml(skill.source)}</span>
      </article>`).join("") : '<div class="empty-state"><span><b>尚未加载 Skill</b>扫描目录以加载可用能力</span></div>';
  } catch (error) {
    // 列表加载失败时同步模型读取状态并给出提示。
    renderLlmRuntime({ error: true });
    root.innerHTML = '<div class="empty-state"><span>Skills 加载失败</span></div>';
    toast(error.message);
  }
}

// 并行加载反馈、回放就绪状态和最近评测，再渲染演进视图。
async function loadFailures() {
  // 并行请求失败反馈、演进就绪状态和近期回放结果。
  try {
    const [failuresData, status, runsData] = await Promise.all([
      api("/api/failures"),
      api("/v1/evolution/status"),
      api("/v1/evolution/runs?limit=5"),
    ]);
    $("#evolution-status").textContent = formatJson(status);
    const cases = failuresData.cases || [];
    const runs = runsData.runs || [];
    // 只显示最近八条失败反馈，并在无数据时提供空状态。
    const failureHtml = cases.length
      ? cases.slice(0, 8).map((item) => `
          <div class="task-row">
            <span class="task-main"><span class="task-glyph">FC</span><span class="task-copy">
              <span class="task-name">${escapeHtml(feedbackLabels[item.category] || item.category)}</span>
              <span class="task-meta"><span>${escapeHtml(item.task_id)}</span><span>${escapeHtml((item.payload || {}).note || "无说明")}</span></span>
            </span></span>
            <span class="status ${item.resolved ? "state-success" : "state-pending"}">${item.resolved ? "已解决" : "待处理"}</span>
          </div>`).join("")
      : '<div class="empty-state"><span><b>暂无失败反馈</b>系统当前没有未处理案例</span></div>';
    // 将各次评测的版本、决定和分数整理为历史列表。
    const historyHtml = runs.length
      ? `<p class="list-section-label">最近评测</p>${runs.map((run) => `
          <div class="task-row">
            <span class="task-main"><span class="task-glyph">V${escapeHtml(run.candidate_version)}</span><span class="task-copy">
              <span class="task-name">${escapeHtml(run.decision)}</span>
              <span class="task-meta">${Number(run.candidate_score).toFixed(3)} vs ${Number(run.baseline_score).toFixed(3)}</span>
            </span></span>
          </div>`).join("")}`
      : "";
    $("#failure-list").innerHTML = failureHtml + historyHtml;
  } catch (error) {
    // 依赖请求失败时显示统一错误状态，避免保留加载文案。
    $("#evolution-status").textContent = "暂时无法读取评测状态。";
    $("#failure-list").innerHTML = '<div class="empty-state"><span>反馈加载失败</span></div>';
    toast(error.message);
  }
}

// 将统一 diff 和目标仓库提交给审查 API，表单选项决定是否异步。
$("#review-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  const form = event.currentTarget;
  const button = $('button[type="submit"]', form);
  const values = new FormData(form);
  const body = { repository: values.get("repository"), diff: values.get("diff"), mode: values.get("mode") };
  // 只在用户输入 PR 编号时发送数值字段。
  if (values.get("pull_request")) body.pull_request = Number(values.get("pull_request"));
  const asyncQuery = values.get("async") ? "?async=true" : "";
  const output = $("#review-result");
  $("#open-review-task").classList.add("hidden");
  submittedTask = null;
  output.textContent = "正在提交审查任务…";
  setButtonBusy(button, true, "正在提交…");
  // 提交审查请求，成功后写入结果并刷新概览。
  try {
    const data = await api(`/v1/reviews${asyncQuery}`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(body),
    });
    submittedTask = data.task_id;
    const finished = data.state === "SUCCESS";
    output.textContent = finished ? "审查已完成，可在任务中心查看报告。" : "任务已提交，可在任务中心跟踪进度。";
    $("#open-review-task").classList.toggle("hidden", !submittedTask);
    toast("审查任务已成功提交");
    loadDashboard();
    if (submittedTask && $("#view-review").classList.contains("active")) openTask(submittedTask);
  } catch (error) {
    // 将 API 错误展示在审查结果区域，保留表单供调整。
    output.textContent = error.message;
  } finally {
    // 无论提交结果如何，都解除按钮忙碌状态。
    setButtonBusy(button, false);
  }
});

$("#open-review-task").addEventListener("click", () => {
  if (submittedTask) openTask(submittedTask);
});

// 用当前任务 ID 继续已有审查，并防止重复提交。
$("#retry-task").addEventListener("click", async (event) => {
  const button = event.currentTarget;
  const taskId = selectedTask;
  const state = selectedTaskData?.state;
  if (button.disabled || !taskId || !retryableTaskStates.has(state)) return;

  setButtonBusy(button, true, "正在提交…");
  try {
    const taskPath = `/v1/tasks/${encodeURIComponent(taskId)}`;
    const result = await api(`${taskPath}/resume?expected_state=${encodeURIComponent(state)}`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: "{}",
    });
    toast(result.resumed ? "任务已重新入队，将从检查点继续" : "任务状态已更新");
    // 同步最新状态，同时保留用户在等待期间选中的其他任务。
    await Promise.all([loadTasks(), selectedTask === taskId ? loadTaskDetail(taskId) : null]);
  } catch (error) {
    toast(`重试失败：${error.message}`);
  } finally {
    setButtonBusy(button, false);
  }
});

// 用当前选中的 PR 任务请求后端生成修复。
$("#create-fix").addEventListener("click", async () => {
  // 未选择任务时无法确定修复目标。
  const taskId = selectedTask;
  if (!taskId) return;
  const button = $("#create-fix");
  setButtonBusy(button, true, "正在创建…");
  // 向选中任务的修复接口提交请求，并展示返回结果。
  try {
    const data = await api(`/v1/tasks/${encodeURIComponent(taskId)}/fix`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: "{}",
    });
    const message = data.branch ? `修复分支：${data.branch} · ${data.commits?.length || 0} 个提交`
      : "没有创建修复分支，可查看详情了解原因。";
    if (selectedTask === taskId) {
      taskFixResult = data;
      $("#task-fix-summary").textContent = message;
      $("#task-fix-result").classList.remove("hidden");
    }
    toast(message);
  } catch (error) {
    // 修复请求失败时用提示显示后端原因。
    toast(error.message);
  } finally {
    // 无论修复是否成功，都恢复按钮交互。
    setButtonBusy(button, false);
  }
});

// 切换反馈类别时，同步漏报专用字段与填写提示。
$("#feedback-category").addEventListener("change", (event) => {
  const missed = event.target.value === "missed_issue";
  $("#feedback-missed-fields").classList.toggle("hidden", !missed);
  $("#feedback-hint").textContent = missed
    ? "补充规则和位置可让候选评测学习更精确的检查点。"
    : "提交后可在本任务和演进实验室查看状态。";
});

// 普通反馈引用报告中的问题，漏报可补充规则、路径和新增行号。
$("#feedback-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  // 缺少选中任务或已完成报告时，不提交反馈。
  if (!selectedTask || !selectedTaskData?.report) return;
  const form = event.currentTarget;
  const button = $('button[type="submit"]', form);
  const values = new FormData(form);
  const category = String(values.get("category"));
  const selectedIndex = values.get("finding_index");
  const findings = selectedTaskData.report.findings || [];
  const finding = selectedIndex === "" ? {} : { ...(findings[Number(selectedIndex)] || {}) };
  // 漏报可额外填写定位，便于后端从 diff 核对缺失问题。
  if (category === "missed_issue") {
    const ruleId = String(values.get("rule_id") || "").trim();
    const path = String(values.get("path") || "").trim();
    const line = Number(values.get("line"));
    // 用户填写规则 ID 时将其附到反馈问题中。
    if (ruleId) finding.rule_id = ruleId;
    // 用户填写文件路径时补充该定位字段。
    if (path) finding.path = path;
    // 行号仅接受大于零的整数，以匹配新文件坐标。
    if (Number.isInteger(line) && line > 0) finding.line = line;
  }
  const output = $("#feedback-result");
  output.textContent = "正在保存反馈…";
  setButtonBusy(button, true, "正在提交…");
  // 提交反馈，成功后刷新本任务历史和总览指标。
  try {
    const data = await api(`/v1/tasks/${encodeURIComponent(selectedTask)}/feedback`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        category,
        finding: Object.keys(finding).length ? finding : null,
        note: String(values.get("note") || "").trim(),
      }),
    });
    output.textContent = `${feedbackLabels[data.category] || data.category}已记录；可在演进实验室等待候选评测。`;
    form.reset();
    $("#feedback-missed-fields").classList.add("hidden");
    $("#feedback-hint").textContent = "提交后可在本任务和演进实验室查看状态。";
    await Promise.all([loadTaskFeedback(selectedTask), loadDashboard()]);
    toast("反馈已记录");
  } catch (error) {
    // 请求失败时将原因保留在反馈表单旁。
    output.textContent = `提交失败：${error.message}`;
  } finally {
    // 恢复提交按钮，使用户可以更正并再次尝试。
    setButtonBusy(button, false);
  }
});

// 管理员触发重载后重新读取 Skill 和模型能力。
$("#reload-skills").addEventListener("click", async () => {
  const button = $("#reload-skills");
  setButtonBusy(button, true, "正在扫描…");
  // 请求服务扫描 Skill，再更新列表。
  try {
    await api("/v1/skills/reload", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: "{}",
    });
    await loadSkills();
    toast("Skills 已重新加载");
  } catch (error) {
    // 重载失败时展示 API 返回的错误。
    toast(error.message);
  } finally {
    // 重载结束后解除按钮忙碌状态。
    setButtonBusy(button, false);
  }
});

// 手动候选交给后端回放门禁，界面只呈现评测决定。
$("#evolution-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  const form = event.currentTarget;
  const button = $('button[type="submit"]', form);
  const values = new FormData(form);
  setButtonBusy(button, true, "正在评测…");
  // 将用户提交的候选交给回放接口并展示评测决定。
  try {
    const data = await api("/v1/evolution/propose", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ skill_name: values.get("skill_name"), prompt: values.get("prompt") }),
    });
    $("#evolution-result").classList.remove("empty");
    $("#evolution-result").textContent = formatJson(data);
    toast("新旧版本回放评测已完成");
    loadFailures();
  } catch (error) {
    // 回放请求失败时显示错误，保留候选表单。
    toast(error.message);
  } finally {
    // 回放结束后重新允许提交。
    setButtonBusy(button, false);
  }
});

// 由后端收集反馈并生成候选，完成后刷新历史。
$("#auto-evolve").addEventListener("click", async () => {
  const button = $("#auto-evolve");
  setButtonBusy(button, true, "正在生成…");
  // 请求基于已记录反馈自动生成候选并更新回放状态。
  try {
    const data = await api("/v1/evolution/auto", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ skill_name: "llm-review" }),
    });
    $("#evolution-result").classList.remove("empty");
    $("#evolution-result").textContent = formatJson(data);
    toast("反馈候选评测已完成");
    loadFailures();
  } catch (error) {
    // 自动演进失败时展示后端原因。
    toast(error.message);
  } finally {
    // 处理结束后恢复自动演进按钮。
    setButtonBusy(button, false);
  }
});

// 按当前 URL 视图刷新对应数据。
$("#refresh").addEventListener("click", async () => {
  const view = location.hash.slice(1) || "overview";
  // 总览页刷新任务统计与运行能力。
  if (view === "overview") await loadDashboard();
  // 任务页同时刷新列表和当前详情，让终态及时更新可用操作。
  else if (view === "tasks") {
    await Promise.all([loadTasks(), selectedTask ? loadTaskDetail(selectedTask) : null]);
  }
  // Skill 页刷新可用能力和模型信息。
  else if (view === "skills") await loadSkills();
  // 演进页刷新反馈与近期评测。
  else if (view === "evolution") await loadFailures();
  // 其他视图刷新共有的总览数据。
  else await loadDashboard();
  toast("数据已刷新");
});

// 使用后端返回的会话令牌，登录成功后关闭登录层并刷新数据。
$("#login-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  const form = event.currentTarget;
  const button = $('button[type="submit"]', form);
  const values = new FormData(form);
  setButtonBusy(button, true, "正在登录…");
  // 提交登录凭据，成功时存储令牌并重新加载租户看板。
  try {
    const data = await api("/v1/auth/login", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        username: values.get("username"),
        password: values.get("password"),
        tenant_id: values.get("tenant_id"),
      }),
    });
    accessToken = data.access_token;
    localStorage.setItem("evoagent_token", accessToken);
    $("#login-overlay").classList.add("hidden");
    $("#logout").classList.remove("hidden");
    $("#login-error").textContent = "";
    await loadDashboard();
  } catch (error) {
    // 将登录失败原因放在凭据表单内。
    $("#login-error").textContent = error.message;
  } finally {
    // 登录请求结束后恢复提交按钮。
    setButtonBusy(button, false);
  }
});

// 清除当前浏览器保存的会话，并重新显示登录层。
$("#logout").addEventListener("click", () => {
  accessToken = "";
  localStorage.removeItem("evoagent_token");
  clearTimeout(taskPollTimer);
  ++taskDetailRequest;
  resetTaskDetail();
  submittedTask = null;
  $("#open-review-task").classList.add("hidden");
  $("#login-overlay").classList.remove("hidden");
  $("#logout").classList.add("hidden");
});

const diffInput = $('textarea[name="diff"]', $("#review-form"));
const diffStats = $("#diff-stats");
// 在提交前实时显示当前 diff 的行数和字符数。
function updateDiffStats() {
  const value = diffInput.value;
  const lines = value ? value.split(/\r?\n/).length : 0;
  diffStats.textContent = `${lines} 行，${value.length} 字符`;
}
// 每次编辑 diff 时更新输入规模提示。
diffInput.addEventListener("input", updateDiffStats);
updateDiffStats();

// 浏览器已有令牌时先显示退出入口，实际权限由 API 判断。
if (accessToken) $("#logout").classList.remove("hidden");
show(location.hash.slice(1) || "overview", false);
loadDashboard();
